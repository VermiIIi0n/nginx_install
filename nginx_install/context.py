from __future__ import annotations

import asyncio
from collections.abc import Callable, Sequence
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
import io
import json
import logging
import os
from pathlib import Path
import pwd
import secrets
import shlex
import shutil
import subprocess
import sys
import threading
from typing import TYPE_CHECKING, Any
from urllib.request import getproxies

import httpx
from rich.progress import Progress

from . import host
from .sources import (
    extract_url_secrets,
    is_git_commit_sha,
    normalize_git_url,
    redact_argv,
    redact_text,
    redact_url,
    safe_extract_tar,
    select_latest_release_tag,
    validate_git_ref,
    validate_git_url,
    verify_sha256,
)
from .workspace import find_built_nginx_binary

if TYPE_CHECKING:
    from .config import Config


HOST_SCRIPT_PATH = Path(__file__).resolve().with_name("host.py")
SOURCES_SCRIPT_PATH = Path(__file__).resolve().with_name("sources.py")


def _system_python_executable() -> str:
    for cand in ("/usr/bin/python3", "/usr/local/bin/python3"):
        if os.path.isfile(cand) and os.access(cand, os.X_OK):
            return cand
    found = shutil.which("python3")
    if found:
        return found
    return sys.executable


class _RedactingFormatter(logging.Formatter):
    def __init__(self, fmt: str, secrets_provider: Callable[[], Sequence[str]]):
        super().__init__(fmt)
        self._secrets_provider = secrets_provider

    def format(self, record: logging.LogRecord) -> str:
        rendered = super().format(record)
        return redact_text(rendered, self._secrets_provider())


class Result:
    def __init__(
        self,
        returncode: int,
        output: io.StringIO | str | None,
        error: io.StringIO | str | None,
        cmds: tuple[str, ...] | list[str],
        *,
        redact_secrets: Sequence[str] = (),
    ):
        self.returncode = returncode
        self.output = output
        self.error = error
        self._redact_secrets = tuple(redact_secrets)
        self.cmds = redact_argv(cmds, self._redact_secrets)

    def raise_for_returncode(self) -> None:
        if self.returncode != 0:
            output = redact_text(self.get_output_str(), self._redact_secrets)
            error = redact_text(self.get_error_str(), self._redact_secrets)
            raise subprocess.CalledProcessError(
                self.returncode,
                self.cmds,
                output,
                error,
            )

    def get_output_str(self) -> str:
        if self.output is None:
            return ""
        if isinstance(self.output, str):
            return self.output
        return self.output.getvalue()

    def get_error_str(self) -> str:
        if self.error is None:
            return ""
        if isinstance(self.error, str):
            return self.error
        return self.error.getvalue()

    @property
    def ok(self) -> bool:
        return self.returncode == 0

    @property
    def failed(self) -> bool:
        return self.returncode != 0


class Context:
    def __init__(
        self,
        cfg: Config,
        build_dir: Path,
        dry_run: bool,
        verbose: bool,
        quiet: bool,
        user: str,
        *,
        workspace_root: Path | None = None,
        root_dir: Path | None = None,
        systemctl_bin: str | None = None,
        ldconfig_bin: str | None = None,
        log_dir: Path | None = None,
    ):
        self.cfg = cfg
        self.core = cfg.core
        """Same as `cfg.core`, the `NginxInstaller` instance."""
        self.build_dir = build_dir.resolve()
        self.workspace_root = (workspace_root or build_dir).resolve()
        self.dry_run = dry_run
        self.verbose = verbose
        self.quiet = quiet
        self.user = user
        """Unprivileged build user."""
        self.root_dir = (root_dir or Path("/")).resolve()
        self.systemctl_bin = systemctl_bin
        self.ldconfig_bin = ldconfig_bin
        self._log_dir_override = log_dir.resolve() if log_dir is not None else None

        self.resolved_version: str | None = None
        self.needs_ldconfig: bool = False
        self.staged_inventory: dict[str, dict[str, Any]] | None = None
        self.stage_dir_override: Path | None = None
        self.active_owners: list[str] = ["core"]
        self.required_shared_libs: list[str] = []
        self.runtime_packages: list[str] = []
        self.workspace_lock: Any = None

        self._secrets_lock = threading.Lock()
        self._secrets: set[str] = set()
        if cfg.network.proxy:
            self.register_url_secrets(cfg.network.proxy)
        for inst in cfg.installers:
            url_val = getattr(inst, "url", None)
            if isinstance(url_val, str) and url_val:
                self.register_url_secrets(url_val)
            lk_val = getattr(inst, "license_key", None)
            if isinstance(lk_val, str) and lk_val:
                self.register_secret(lk_val)

        proxy = cfg.network.proxy
        sys_proxies = getproxies()
        if proxy is None:
            if "http" in sys_proxies:
                proxy = sys_proxies["http"]
            if "https" in sys_proxies:
                proxy = sys_proxies["https"]
        elif proxy.strip() == "":
            proxy = None
        if proxy:
            self.register_url_secrets(proxy)

        self.client = httpx.AsyncClient(
            headers={"User-Agent": cfg.network.user_agent},
            trust_env=False,
            proxy=proxy,
            **cfg.network.extra,
        )

        self._log_handlers: list[logging.Handler] = []
        self.logger = self._configure_logger(cfg, verbose, quiet)

        self.progress = Progress(disable=quiet)
        if not quiet:
            self.progress.start()

        self._executor = ThreadPoolExecutor(max_workers=16)
        self._procs_lock = threading.Lock()
        self._active_procs: set[subprocess.Popen[Any]] = set()

    def register_secret(self, secret: str) -> None:
        if secret:
            with self._secrets_lock:
                self._secrets.add(secret)

    def register_url_secrets(self, url: str) -> None:
        extracted = extract_url_secrets(url)
        if extracted:
            with self._secrets_lock:
                self._secrets.update(extracted)

    def get_registered_secrets(self) -> tuple[str, ...]:
        with self._secrets_lock:
            return tuple(self._secrets)

    def _chown_to_build_user_if_root(self, path: Path) -> None:
        if os.geteuid() != 0:
            return
        try:
            pw = pwd.getpwnam(self.user)
        except KeyError:
            return
        if pw.pw_uid == 0:
            return
        try:
            os.lchown(path, pw.pw_uid, pw.pw_gid)
        except OSError:
            pass

    def ensure_build_dir_owned(self, path: Path) -> Path:
        """Create a directory inside the build workspace and chown it to build_user when root."""
        missing: list[Path] = []
        cursor = path
        while not cursor.exists() and cursor != cursor.parent:
            missing.append(cursor)
            cursor = cursor.parent
        path.mkdir(parents=True, exist_ok=True)
        if os.geteuid() == 0:
            for created in reversed(missing):
                if created.resolve().is_relative_to(self.workspace_root):
                    self._chown_to_build_user_if_root(created)
            if path.resolve().is_relative_to(self.workspace_root):
                self._chown_to_build_user_if_root(path)
        return path

    def _configure_logger(
        self, cfg: Config, verbose: bool, quiet: bool
    ) -> logging.Logger:
        log_level_name = "DEBUG" if verbose else cfg.logging.level.upper()
        log_level = getattr(logging, log_level_name, logging.INFO)
        formatter = _RedactingFormatter(
            cfg.logging.format,
            self.get_registered_secrets,
        )

        logger = logging.getLogger(f"nginx_install.{id(self)}")
        logger.setLevel(log_level)
        logger.propagate = False

        logs_dir = (
            self._log_dir_override
            if self._log_dir_override is not None
            else (self.build_dir / "logs")
        )
        logs_dir.mkdir(parents=True, exist_ok=True)
        if logs_dir.resolve().is_relative_to(self.workspace_root):
            self._chown_to_build_user_if_root(logs_dir)
        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        log_file = logs_dir / f"nginx_install-{stamp}.log"
        file_handler = logging.FileHandler(log_file, encoding="utf-8")
        file_handler.setLevel(log_level)
        file_handler.setFormatter(formatter)
        logger.addHandler(file_handler)
        self._log_handlers.append(file_handler)
        if log_file.resolve().is_relative_to(self.workspace_root):
            self._chown_to_build_user_if_root(log_file)

        if cfg.logging.console and not quiet:
            stream_handler = logging.StreamHandler()
            stream_handler.setLevel(log_level)
            stream_handler.setFormatter(formatter)
            logger.addHandler(stream_handler)
            self._log_handlers.append(stream_handler)

        return logger

    @property
    def nginx_src_dir(self) -> Path:
        return self.build_dir / "nginx"

    @property
    def modules_dir(self) -> Path:
        return self.build_dir / "modules"

    @property
    def deps_dir(self) -> Path:
        return self.build_dir / "deps"

    @property
    def stage_dir(self) -> Path:
        return self.stage_dir_override or (self.build_dir / "stage")

    @property
    def build_user(self) -> str:
        return self.user

    def print(self, *args: Any, **kw: Any) -> None:
        if not self.quiet:
            print(*args, **kw)

    def terminate_active_processes(self) -> None:
        with self._procs_lock:
            procs = list(self._active_procs)
        for proc in procs:
            try:
                if proc.poll() is None:
                    proc.terminate()
            except OSError:
                pass

    def stop_active_commands(self) -> None:
        """Terminate any still-running background commands and wait for worker threads."""
        self.terminate_active_processes()
        self._executor.shutdown(wait=True)

    async def aclose(self) -> None:
        try:
            await self.client.aclose()
        finally:
            try:
                self.progress.stop()
            except Exception:
                pass
            self._executor.shutdown(wait=False)
            for handler in list(self._log_handlers):
                self.logger.removeHandler(handler)
                try:
                    handler.close()
                except Exception:
                    pass
            self._log_handlers.clear()

    async def run_cmd(
        self,
        cmds: str | Sequence[str],
        cwd: Path | str | None = None,
        *,
        shell: bool = False,
        run_in_dry: bool = False,
        user: str | None = None,
        allow_root: bool = False,
        env: dict[str, str] | None = None,
        stdin_data: bytes | str | None = None,
        redact_secrets: Sequence[str] = (),
        mirror_output: bool = True,
        **kw: Any,
    ) -> Result:
        """Run a command asynchronously without shell interpretation by default."""
        loop = asyncio.get_running_loop()
        return await loop.run_in_executor(
            self._executor,
            lambda: self.sync_run_cmd(
                cmds,
                cwd,
                shell=shell,
                run_in_dry=run_in_dry,
                user=user,
                allow_root=allow_root,
                env=env,
                stdin_data=stdin_data,
                redact_secrets=redact_secrets,
                mirror_output=mirror_output,
                **kw,
            ),
        )

    def sync_run_cmd(
        self,
        cmds: str | Sequence[str],
        cwd: Path | str | None = None,
        *,
        shell: bool = False,
        run_in_dry: bool = False,
        user: str | None = None,
        allow_root: bool = False,
        env: dict[str, str] | None = None,
        stdin_data: bytes | str | None = None,
        redact_secrets: Sequence[str] = (),
        mirror_output: bool = True,
        **kw: Any,
    ) -> Result:
        cwd_str = str(cwd) if isinstance(cwd, Path) else cwd

        if shell:
            if not isinstance(cmds, str):
                raise ValueError("shell=True requires a single command string")
            raw_argv = ["/bin/bash", "-c", cmds]
        else:
            if isinstance(cmds, str):
                raise ValueError(
                    "String commands require shell=True; pass an argument sequence for shell=False"
                )
            raw_argv = [str(part) for part in cmds]
            if not raw_argv:
                raise ValueError("Command argument sequence must not be empty")

        secrets_pool: list[str] = list(self.get_registered_secrets())
        secrets_pool.extend(redact_secrets)
        for part in raw_argv:
            if "://" in part or "@" in part:
                secrets_pool.extend(extract_url_secrets(part))
        all_secrets = tuple(sorted({s for s in secrets_pool if s}, key=len, reverse=True))
        safe_display_argv = redact_argv(raw_argv, all_secrets)

        rendered = shlex.join(safe_display_argv)
        if (self.dry_run or self.verbose) and not self.quiet:
            print(f"Issue command: {rendered}")
        self.logger.debug("Command: %s (cwd=%s, user=%s)", rendered, cwd_str, user)

        if self.dry_run and not run_in_dry:
            return Result(0, None, None, safe_display_argv, redact_secrets=all_secrets)

        exec_argv = list(raw_argv)
        popen_kw: dict[str, Any] = dict(kw)
        proc_env: dict[str, str] | None = dict(env) if env is not None else None

        current_euid = os.geteuid()
        try:
            current_user = pwd.getpwuid(current_euid).pw_name
        except KeyError:
            current_user = ""

        effective_user = user
        if effective_user is None and current_euid == 0 and not allow_root:
            effective_user = self.user

        if not allow_root:
            if current_euid == 0:
                if not effective_user:
                    raise PermissionError(
                        "Refusing to execute build command as root; specify a non-root build user"
                    )
                try:
                    pw = pwd.getpwnam(effective_user)
                except KeyError as exc:
                    raise PermissionError(
                        f"Configured build user {effective_user!r} does not exist"
                    ) from exc
                if pw.pw_uid == 0:
                    raise PermissionError(
                        f"Refusing to execute build command as root account {effective_user!r}"
                    )
                extra_groups = os.getgrouplist(pw.pw_name, pw.pw_gid)
                popen_kw["user"] = pw.pw_uid
                popen_kw["group"] = pw.pw_gid
                popen_kw["extra_groups"] = extra_groups
                base_env = dict(os.environ) if proc_env is None else proc_env
                base_env["USER"] = pw.pw_name
                base_env["LOGNAME"] = pw.pw_name
                base_env["HOME"] = pw.pw_dir
                proc_env = base_env
            elif effective_user is not None and effective_user != current_user:
                if effective_user == "root":
                    raise PermissionError(
                        "Refusing to execute unprivileged command as root"
                    )
                try:
                    target_pw = pwd.getpwnam(effective_user)
                except KeyError:
                    target_pw = None
                if target_pw is not None and target_pw.pw_uid == 0:
                    raise PermissionError(
                        f"Refusing to execute unprivileged command as root account {effective_user!r}"
                    )
                exec_argv = ["sudo", "-u", effective_user, "--", *exec_argv]
        elif effective_user is not None and effective_user != current_user:
            if current_euid == 0:
                pw = pwd.getpwnam(effective_user)
                extra_groups = os.getgrouplist(pw.pw_name, pw.pw_gid)
                popen_kw["user"] = pw.pw_uid
                popen_kw["group"] = pw.pw_gid
                popen_kw["extra_groups"] = extra_groups
                base_env = dict(os.environ) if proc_env is None else proc_env
                base_env["USER"] = pw.pw_name
                base_env["LOGNAME"] = pw.pw_name
                base_env["HOME"] = pw.pw_dir
                proc_env = base_env
            elif effective_user == "root":
                exec_argv = ["sudo", "--", *exec_argv]
            else:
                exec_argv = ["sudo", "-u", effective_user, "--", *exec_argv]

        stdin_opt = subprocess.PIPE if stdin_data is not None else subprocess.DEVNULL
        proc = subprocess.Popen(
            exec_argv,
            cwd=cwd_str,
            shell=False,
            stdin=stdin_opt,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=proc_env,
            **popen_kw,
        )
        with self._procs_lock:
            self._active_procs.add(proc)

        try:
            out_io = io.StringIO()
            err_io = io.StringIO()
            if proc.stdout is None or proc.stderr is None:
                raise RuntimeError("subprocess stdout or stderr pipe is unavailable")

            def _drain_stream(stream: io.BufferedReader | Any, target: io.StringIO, mirror: bool) -> None:
                line_buf = ""
                try:
                    while True:
                        chunk = stream.read(8192)
                        if not chunk:
                            break
                        text = chunk.decode("utf-8", errors="replace") if isinstance(chunk, bytes) else chunk
                        target.write(text)
                        if mirror:
                            line_buf += text
                            if "\n" in line_buf:
                                completed, line_buf = line_buf.rsplit("\n", 1)
                                print(redact_text(completed + "\n", all_secrets), end="", flush=True)
                    if mirror and line_buf:
                        print(redact_text(line_buf, all_secrets), end="", flush=True)
                finally:
                    stream.close()

            mirror_stdout = self.verbose and not self.quiet and mirror_output
            t_out = threading.Thread(
                target=_drain_stream, args=(proc.stdout, out_io, mirror_stdout), daemon=True
            )
            t_err = threading.Thread(
                target=_drain_stream, args=(proc.stderr, err_io, False), daemon=True
            )
            t_out.start()
            t_err.start()

            if stdin_data is not None and proc.stdin is not None:
                raw_in = stdin_data.encode("utf-8") if isinstance(stdin_data, str) else stdin_data
                try:
                    proc.stdin.write(raw_in)
                except BrokenPipeError:
                    pass
                finally:
                    try:
                        proc.stdin.close()
                    except BrokenPipeError:
                        pass

            t_out.join()
            t_err.join()
            proc.wait()
        finally:
            with self._procs_lock:
                self._active_procs.discard(proc)

        return Result(
            proc.returncode,
            out_io,
            err_io,
            safe_display_argv,
            redact_secrets=all_secrets,
        )

    async def extract_tar(self, archive_path: Path, dest_dir: Path) -> Path:
        """Safely extract a tar archive under the selected build user account."""
        if self.dry_run:
            return dest_dir

        self.ensure_build_dir_owned(dest_dir)
        if os.geteuid() != 0:
            return await asyncio.to_thread(safe_extract_tar, archive_path, dest_dir)

        if archive_path.resolve().is_relative_to(self.workspace_root):
            self._chown_to_build_user_if_root(archive_path)

        sys_python = _system_python_executable()
        script_bytes = await asyncio.to_thread(SOURCES_SCRIPT_PATH.read_bytes)
        rs = await self.run_cmd(
            [sys_python, "-I", "-S", "-", "extract", str(archive_path), str(dest_dir)],
            user=self.build_user,
            stdin_data=script_bytes,
            mirror_output=False,
        )
        rs.raise_for_returncode()
        return dest_dir.resolve()

    async def download(
        self,
        url: str,
        path: Path | str,
        *,
        title: str = "Downloading",
        run_in_dry: bool = False,
        expected_sha256: str | None = None,
        auth: httpx.Auth | tuple[str, str] | None = None,
    ) -> Path:
        dest = Path(path)
        self.register_url_secrets(url)
        safe_url = redact_url(url)

        if self.dry_run and not run_in_dry:
            self.print(f"Download {safe_url} to {dest}")
            self.logger.debug("Dry-run skip download: %s -> %s", safe_url, dest)
            return dest

        self.ensure_build_dir_owned(dest.parent)
        tmp_path = dest.parent / f".{dest.name}.{secrets.token_hex(6)}.part"
        task = self.progress.add_task(title, total=100000)
        try:
            stream_kwargs: dict[str, Any] = {"follow_redirects": True}
            if auth is not None:
                stream_kwargs["auth"] = auth

            try:
                async with self.client.stream("GET", url, **stream_kwargs) as r:
                    if r.status_code != 200:
                        await r.aread()
                        self.logger.error(
                            "Failed to download %s, HTTP status %d",
                            safe_url,
                            r.status_code,
                        )
                        raise RuntimeError(
                            f"Download failed for {safe_url}: HTTP {r.status_code}"
                        )

                    content_length = int(r.headers.get("content-length", "0") or 0)
                    if content_length > 0:
                        self.progress.update(task, total=content_length)

                    with tmp_path.open("wb") as f:
                        async for chunk in r.aiter_bytes():
                            await asyncio.to_thread(f.write, chunk)
                            self.progress.update(task, advance=len(chunk))
            except httpx.HTTPError as exc:
                self.logger.error(
                    "HTTP error downloading %s: %s", safe_url, type(exc).__name__
                )
                raise RuntimeError(
                    f"HTTP error downloading {safe_url}: {type(exc).__name__}"
                ) from None

            if expected_sha256 is not None:
                await asyncio.to_thread(verify_sha256, tmp_path, expected_sha256)

            os.replace(tmp_path, dest)
            if dest.resolve().is_relative_to(self.workspace_root):
                self._chown_to_build_user_if_root(dest)
            return dest
        except Exception:
            tmp_path.unlink(missing_ok=True)
            raise
        finally:
            self.progress.remove_task(task)

    async def _resolve_git_target(
        self,
        url: str,
        *,
        ref: str | None = None,
        prefer_release_tag: bool = False,
    ) -> tuple[str, str]:
        """Resolve `(ref_label, commit_sha)` from a remote Git repository via `git ls-remote`."""
        self.register_url_secrets(url)
        url_secrets = extract_url_secrets(url)
        if ref is not None:
            clean_ref = validate_git_ref(ref)
            if is_git_commit_sha(clean_ref):
                return clean_ref.lower(), clean_ref.lower()
            rs = await self.run_cmd(
                [
                    "git",
                    "ls-remote",
                    "--",
                    url,
                    f"refs/tags/{clean_ref}^{{}}",
                    f"refs/tags/{clean_ref}",
                    f"refs/heads/{clean_ref}",
                    clean_ref,
                ],
                user=self.build_user,
                redact_secrets=url_secrets,
            )
            rs.raise_for_returncode()
            lines = [
                line.strip().split("\t", 1)
                for line in rs.get_output_str().splitlines()
                if "\t" in line.strip()
            ]
            # Prefer peeled annotated tag, then lightweight tag, then branch/other ref
            for suffix in (f"refs/tags/{clean_ref}^{{}}", f"refs/tags/{clean_ref}", f"refs/heads/{clean_ref}"):
                for sha, rname in lines:
                    if rname == suffix and is_git_commit_sha(sha):
                        return clean_ref, sha.lower()
            for sha, _ in lines:
                if is_git_commit_sha(sha):
                    return clean_ref, sha.lower()
            raise RuntimeError(f"Could not resolve Git ref {clean_ref!r} in {redact_url(url)}")

        if prefer_release_tag:
            tags_rs = await self.run_cmd(
                ["git", "ls-remote", "--tags", "--", url],
                user=self.build_user,
                redact_secrets=url_secrets,
            )
            tags_rs.raise_for_returncode()
            selected = select_latest_release_tag(tags_rs.get_output_str())
            if selected is not None:
                return selected

        head_rs = await self.run_cmd(
            ["git", "ls-remote", "--symref", "--", url, "HEAD", "refs/heads/main", "refs/heads/master"],
            user=self.build_user,
            redact_secrets=url_secrets,
        )
        head_rs.raise_for_returncode()
        symref_branch = "HEAD"
        refs_map: dict[str, str] = {}
        for raw_line in head_rs.get_output_str().splitlines():
            line = raw_line.strip()
            if line.startswith("ref:") and "\tHEAD" in line:
                symref_branch = line.split("\t", 1)[0].removeprefix("ref:").strip().removeprefix("refs/heads/")
            elif "\t" in line:
                sha, rname = line.split("\t", 1)
                if is_git_commit_sha(sha):
                    refs_map[rname] = sha.lower()

        if "HEAD" in refs_map:
            return symref_branch, refs_map["HEAD"]
        if "refs/heads/main" in refs_map:
            return "main", refs_map["refs/heads/main"]
        if "refs/heads/master" in refs_map:
            return "master", refs_map["refs/heads/master"]
        raise RuntimeError(f"Could not resolve default branch for {redact_url(url)}")

    async def _verify_git_checkout(
        self,
        url: str,
        path: Path,
        expected_commit: str,
        *,
        submodules: bool = False,
    ) -> None:
        self.register_url_secrets(url)
        url_secrets = extract_url_secrets(url)
        rs = await self.run_cmd(
            ["git", "-C", str(path), "rev-parse", "--is-inside-work-tree"],
            user=self.build_user,
            redact_secrets=url_secrets,
        )
        if rs.failed or rs.get_output_str().strip() != "true":
            raise RuntimeError(f"Existing directory {path} is not a valid Git worktree")

        rs = await self.run_cmd(
            ["git", "-C", str(path), "remote", "get-url", "origin"],
            user=self.build_user,
            redact_secrets=url_secrets,
            mirror_output=False,
        )
        rs.raise_for_returncode()
        actual_origin = normalize_git_url(rs.get_output_str())
        expected_origin = normalize_git_url(url)
        if actual_origin != expected_origin:
            raise RuntimeError(
                f"Existing checkout at {path} has origin {redact_url(actual_origin)!r}, "
                f"expected {redact_url(expected_origin)!r}"
            )

        rs = await self.run_cmd(
            ["git", "-C", str(path), "rev-parse", "HEAD"],
            user=self.build_user,
        )
        rs.raise_for_returncode()
        actual_head = rs.get_output_str().strip().lower()
        if actual_head != expected_commit:
            raise RuntimeError(
                f"Existing checkout at {path} is at commit {actual_head}, "
                f"expected {expected_commit}"
            )

        rs = await self.run_cmd(
            ["git", "-C", str(path), "status", "--porcelain", "--untracked-files=all"],
            user=self.build_user,
        )
        rs.raise_for_returncode()
        if rs.get_output_str().strip():
            raise RuntimeError(
                f"Existing checkout at {path} has uncommitted or untracked files"
            )

        if submodules:
            rs = await self.run_cmd(
                ["git", "-C", str(path), "submodule", "status", "--recursive"],
                user=self.build_user,
            )
            rs.raise_for_returncode()
            for line in rs.get_output_str().splitlines():
                if not line:
                    continue
                if line[0] != " ":
                    raise RuntimeError(
                        f"Existing checkout at {path} has uninitialized or modified submodule: {line}"
                    )

    async def git_clone(
        self,
        url: str,
        path: Path,
        *,
        ref: str | None = None,
        prefer_release_tag: bool = False,
        title: str = "Cloning",
        allow_existing: bool = True,
        run_in_dry: bool = False,
        submodules: bool = False,
    ) -> Path:
        _ = title
        clean_url = validate_git_url(url)
        clean_ref = validate_git_ref(ref) if ref is not None else None
        self.register_url_secrets(clean_url)
        url_secrets = extract_url_secrets(clean_url)
        safe_url = redact_url(clean_url)

        if self.dry_run and not run_in_dry:
            target_desc = (
                clean_ref
                if clean_ref is not None
                else ("latest release tag or default branch" if prefer_release_tag else "default branch")
            )
            self.print(f"Git clone {safe_url} ({target_desc}) to {path}")
            return path

        ref_label, resolved_commit = await self._resolve_git_target(
            clean_url,
            ref=clean_ref,
            prefer_release_tag=prefer_release_tag,
        )
        self.logger.info(
            "Resolved %s -> %s (%s)", safe_url, ref_label, resolved_commit[:12]
        )

        if path.exists():
            if not allow_existing:
                raise FileExistsError(f"{path} already exists")
            self.logger.debug("Verifying existing git checkout at %s", path)
            await self._verify_git_checkout(
                clean_url, path, resolved_commit, submodules=submodules
            )
            return path

        self.ensure_build_dir_owned(path.parent)
        try:
            rs = await self.run_cmd(
                ["git", "clone", "--no-checkout", "--", clean_url, str(path)],
                user=self.build_user,
                redact_secrets=url_secrets,
            )
            rs.raise_for_returncode()

            rs = await self.run_cmd(
                ["git", "-C", str(path), "checkout", "--detach", resolved_commit],
                user=self.build_user,
                redact_secrets=url_secrets,
            )
            if rs.failed:
                fetch_rs = await self.run_cmd(
                    ["git", "-C", str(path), "fetch", "--depth", "1", "origin", resolved_commit],
                    user=self.build_user,
                    redact_secrets=url_secrets,
                )
                fetch_rs.raise_for_returncode()
                rs = await self.run_cmd(
                    ["git", "-C", str(path), "checkout", "--detach", resolved_commit],
                    user=self.build_user,
                    redact_secrets=url_secrets,
                )
                rs.raise_for_returncode()

            if submodules:
                sub_rs = await self.run_cmd(
                    ["git", "-C", str(path), "submodule", "update", "--init", "--recursive"],
                    user=self.build_user,
                    redact_secrets=url_secrets,
                )
                sub_rs.raise_for_returncode()

            await self._verify_git_checkout(
                clean_url, path, resolved_commit, submodules=submodules
            )
            return path
        except Exception:
            if path.exists():
                shutil.rmtree(path, ignore_errors=True)
            raise

    async def run_host_action(
        self,
        action: str,
        payload: dict[str, Any],
    ) -> dict[str, Any]:
        req = dict(payload)
        req.setdefault("root_dir", str(self.root_dir))
        if self.systemctl_bin is not None:
            req.setdefault("systemctl_bin", self.systemctl_bin)
        if self.ldconfig_bin is not None:
            req.setdefault("ldconfig_bin", self.ldconfig_bin)

        if self.dry_run:
            self.print(f"[dry-run] Host action: {action}")
            self.logger.debug("Dry-run skip host action %s", action)
            return {"status": "dry_run", "action": action}

        if os.geteuid() == 0 or self.root_dir != Path("/"):
            return await asyncio.to_thread(host.handle_request, action, req)

        sys_python = _system_python_executable()
        rs = await self.run_cmd(
            [sys_python, "-I", "-S", str(HOST_SCRIPT_PATH), action],
            user="root",
            allow_root=True,
            stdin_data=json.dumps(req),
        )
        rs.raise_for_returncode()
        out = rs.get_output_str().strip()
        if not out:
            return {"status": "ok"}
        parsed = json.loads(out)
        if not isinstance(parsed, dict):
            raise RuntimeError(f"Unexpected host helper response: {out!r}")
        return parsed

    async def has_core_built(self) -> bool:
        return await asyncio.to_thread(
            lambda: find_built_nginx_binary(self.nginx_src_dir, self.core.flavor) is not None
        )
