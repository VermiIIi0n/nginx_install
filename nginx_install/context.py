from __future__ import annotations

import asyncio
from collections.abc import Callable, Iterable, Sequence
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from functools import partial
import io
import json
import logging
import os
from pathlib import Path
import pwd
import secrets
import shlex
import shutil
import stat
import subprocess
import sys
import threading
from typing import TYPE_CHECKING, Any, TypeVar
from urllib.request import getproxies

import httpx
from rich.progress import Progress

from . import host
from .sensitive import sensitive_values
from .sources import (
    extract_url_refusal_secrets,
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
DEFAULT_TRUSTED_HOST_HELPER_PATH = Path("/usr/local/libexec/nginx_install/host.py")
FALLBACK_TRUSTED_HOST_HELPER_PATH = Path("/usr/lib/nginx_install/host.py")
TRUSTED_HOST_HELPER_PATHS: tuple[Path, ...] = (
    DEFAULT_TRUSTED_HOST_HELPER_PATH,
    Path("/usr/libexec/nginx_install/host.py"),
    FALLBACK_TRUSTED_HOST_HELPER_PATH,
)

_T = TypeVar("_T")


# --- credential discovery ---------------------------------------------------
#
# The one place that finds this machine's credentials. Two sets come out of it:
# - the redaction set (withheld_secrets): every secret, in every form it may
#   appear in, which all output hides;
# - the refusal set (refusal_secrets): the same set without user names that
#   come with a password in a URL, which a bundle, or a failed build's logs,
#   is refused for. Only values taken from URLs need 8 characters to count
#   there; a license key, MAXMIND_KEY or any other sensitive setting is
#   refused at any length.
# A secret is a value under a sensitive key at any depth of the config (see
# sensitive.py), MAXMIND_KEY, or a credential in the proxy or an installer's
# URL. MaxMind account ids (account_id at any depth, and MAXMIND_ID) are
# matched apart from these, only as an account key's value (see
# sources.AccountMatcher). Each value is also matched in its JSON-escaped
# form, as it would appear inside meta.json.

# Shorter values taken from URLs are left out of refusal_secrets: they match by chance.
_REFUSAL_MIN_LENGTH = 8


def _with_json_forms(values: set[str]) -> set[str]:
    """values, each also as it is written inside a JSON string, where that differs."""
    found = {value for value in values if value}
    found |= {json.dumps(value)[1:-1] for value in found}
    return found


def _config_urls(cfg: Config) -> list[str]:
    urls = [cfg.network.proxy, *(getattr(inst, "url", None) for inst in cfg.installers)]
    return [url for url in urls if isinstance(url, str) and url]


def config_secrets(cfg: Config) -> set[str]:
    """The secrets the config holds, in every form output may show them:
    every value under a sensitive key at any depth, and the credentials in
    the proxy and installer URLs (user names included)."""
    found, _ = sensitive_values(cfg)
    for url in _config_urls(cfg):
        found.update(extract_url_secrets(url))
    return _with_json_forms(found)


def env_secrets() -> set[str]:
    """The secret known before any config is loaded: MAXMIND_KEY from the environment."""
    maxmind_key = os.environ.get("MAXMIND_KEY", "")
    return _with_json_forms({maxmind_key}) if maxmind_key else set()


def refusal_secrets(cfg: Config) -> set[str]:
    """The withheld values a bundle, or a build's kept files, is refused for.

    Every value under a sensitive key at any depth of the config (license
    keys included) and MAXMIND_KEY, at any length; and the passwords,
    user:password pairs, tokens (a user part with no password) and sensitive
    query values in the proxy and installer URLs, as written and decoded,
    each of at least 8 characters. User names that come with a password are
    left out: they are often ordinary words that a build may hold by chance.
    Output and messages are redacted with withheld_secrets, which holds all
    of these.
    """
    found, _ = sensitive_values(cfg)
    found |= {value for value in env_secrets() if value}
    for url in _config_urls(cfg):
        found.update(
            value
            for value in extract_url_refusal_secrets(url)
            if len(value) >= _REFUSAL_MIN_LENGTH
        )
    return _with_json_forms(found)


def withheld_secrets(cfg: Config) -> set[str]:
    """Every value that never leaves this machine, which output and messages
    redact: the config's secrets, the MaxMind key, and every refusal secret,
    so that a value that refuses a bundle is always hidden in output too, in
    the same form. The MaxMind account ids are matched apart (see account_ids).
    """
    return config_secrets(cfg) | env_secrets() | refusal_secrets(cfg)


def account_ids(cfg: Config | None) -> set[str]:
    """The MaxMind account ids: every account_id setting at any depth, and
    MAXMIND_ID from the environment.

    Not searched for on their own (a short number would match unrelated
    bytes), but hidden in output, and refused in a bundle, wherever one is
    given as an account key's value.
    """
    found: set[str] = set()
    if cfg is not None:
        _, found = sensitive_values(cfg)
    env_id = os.environ.get("MAXMIND_ID", "").strip()
    if env_id:
        found.add(env_id)
    return found


def _is_root_protected_stat(st: os.stat_result) -> bool:
    if st.st_uid != 0:
        return False
    mode = stat.S_IMODE(st.st_mode)
    if mode & 0o002:
        return False
    if (mode & 0o020) and st.st_gid != 0:
        return False
    return True


def _is_root_protected_dir(path: Path) -> bool:
    """Return True if path and every ancestor directory up to '/' is a non-symlink
    directory owned by root and not writable by non-root accounts."""
    if not path.is_absolute() or ".." in path.parts:
        return False
    cur = Path("/")
    try:
        st_root = os.lstat(cur)
    except OSError:
        return False
    if stat.S_ISLNK(st_root.st_mode) or not stat.S_ISDIR(st_root.st_mode):
        return False
    if not _is_root_protected_stat(st_root):
        return False
    for part in path.parts[1:]:
        cur = cur / part
        try:
            st = os.lstat(cur)
        except OSError:
            return False
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
            return False
        if not _is_root_protected_stat(st):
            return False
    return True


def _is_root_protected_path(path: Path) -> bool:
    """Return True if path is a non-symlink regular file owned by root inside
    strictly root-protected, non-symlink parent directories up to '/'."""
    if not path.is_absolute() or ".." in path.parts or path == Path("/"):
        return False
    if not _is_root_protected_dir(path.parent):
        return False
    try:
        st = os.lstat(path)
    except OSError:
        return False
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        return False
    return _is_root_protected_stat(st)


def resolve_privileged_host_helper(
    *,
    trusted_paths: Sequence[Path] | None = None,
    package_helper: Path | None = None,
) -> Path:
    """Locate a root-protected host.py suitable for privileged execution via sudo.

    Refuses to run a user-writable checkout or virtualenv copy of host.py.
    """
    candidates = (
        tuple(trusted_paths) if trusted_paths is not None else TRUSTED_HOST_HELPER_PATHS
    )
    for cand in candidates:
        if _is_root_protected_path(cand):
            return cand

    pkg_path = package_helper if package_helper is not None else HOST_SCRIPT_PATH
    if _is_root_protected_path(pkg_path):
        return pkg_path

    raise PermissionError(
        f"Refusing to execute privileged host helper from non-root-protected path "
        f"{pkg_path}. Install the helper into a root-owned location first with: "
        f"sudo nginx-install install-helper"
    )


def _helper_destination(dest: Path | None, is_live_root: bool) -> Path:
    if dest is None:
        if (
            is_live_root
            and Path("/usr/local").exists()
            and not _is_root_protected_dir(Path("/usr/local"))
        ):
            dest = FALLBACK_TRUSTED_HOST_HELPER_PATH
        else:
            dest = DEFAULT_TRUSTED_HOST_HELPER_PATH

    if not dest.is_absolute() or ".." in dest.parts or dest == Path("/"):
        raise ValueError(f"Invalid helper destination path: {dest!r}")
    return dest


def _verify_helper_parent(parent: Path) -> None:
    """Require a root-protected ancestor before creating subdirectories."""
    existing_anc = parent
    while not existing_anc.exists() and existing_anc != Path("/"):
        existing_anc = existing_anc.parent
    if not _is_root_protected_dir(existing_anc):
        raise PermissionError(
            f"Refusing to install privileged host helper under non-root-protected "
            f"directory {existing_anc}"
        )


def install_trusted_host_helper(
    dest: Path | None = None,
    *,
    root_dir: Path = Path("/"),
    source_path: Path | None = None,
) -> Path:
    """Install host.py under a root-protected directory with mode 0644."""
    resolved_root = root_dir.resolve()
    is_live_root = resolved_root == Path("/")
    if is_live_root and os.geteuid() != 0:
        raise PermissionError(
            "Installing the privileged host helper requires root privileges "
            "(run with: sudo nginx-install install-helper)"
        )

    dest = _helper_destination(dest, is_live_root)
    src = source_path if source_path is not None else HOST_SCRIPT_PATH
    if not src.is_file():
        raise FileNotFoundError(f"Host helper source file not found: {src}")
    data = src.read_bytes()

    norm_dest = os.path.normpath(str(dest))
    norm_parent = os.path.dirname(norm_dest)

    if is_live_root:
        _verify_helper_parent(Path(norm_parent))

    installed_path = host.write_helper_file(resolved_root, norm_dest, data)
    if is_live_root and not _is_root_protected_path(installed_path):
        raise PermissionError(
            f"Installed helper at {installed_path} failed root-protection verification"
        )
    return installed_path


def _command_argv(cmds: str | Sequence[str], shell: bool) -> list[str]:
    if shell:
        if not isinstance(cmds, str):
            raise ValueError("shell=True requires a single command string")
        raw_argv = ["/bin/bash", "-c", cmds]
    else:
        if isinstance(cmds, str):
            raise ValueError(
                "String commands require shell=True; pass an argument "
                "sequence for shell=False"
            )
        raw_argv = [str(part) for part in cmds]
        if not raw_argv:
            raise ValueError("Command argument sequence must not be empty")
    return raw_argv


def _set_process_user(
    user: str | None,
    allow_root: bool,
    popen_kw: dict[str, Any],
    env: dict[str, str] | None,
) -> dict[str, str]:
    if user is None or (not allow_root and not user):
        raise PermissionError(
            "Refusing to execute build command as root; specify a non-root build user"
        )
    try:
        pw = pwd.getpwnam(user)
    except KeyError as exc:
        if allow_root:
            raise
        raise PermissionError(f"Configured build user {user!r} does not exist") from exc
    if not allow_root and pw.pw_uid == 0:
        raise PermissionError(
            f"Refusing to execute build command as root account {user!r}"
        )
    extra_groups = _safe_getgrouplist(pw.pw_name, pw.pw_gid)
    popen_kw["user"] = pw.pw_uid
    popen_kw["group"] = pw.pw_gid
    popen_kw["extra_groups"] = extra_groups
    base_env = dict(os.environ) if env is None else env
    base_env["USER"] = pw.pw_name
    base_env["LOGNAME"] = pw.pw_name
    base_env["HOME"] = pw.pw_dir
    return base_env


def _sudo_argv(argv: list[str], user: str, allow_root: bool) -> list[str]:
    if user == "root":
        if not allow_root:
            raise PermissionError("Refusing to execute unprivileged command as root")
        return ["sudo", "--", *argv]
    if not allow_root:
        try:
            target_pw = pwd.getpwnam(user)
        except KeyError:
            target_pw = None
        if target_pw is not None and target_pw.pw_uid == 0:
            raise PermissionError(
                f"Refusing to execute unprivileged command as root account {user!r}"
            )
    return ["sudo", "-u", user, "--", *argv]


def _drain_stream(
    stream: Any,
    target: io.StringIO,
    mirror: bool,
    all_secrets: Sequence[str],
    accounts: Sequence[str] = (),
) -> None:
    line_buf = ""
    try:
        while True:
            chunk = stream.read(8192)
            if not chunk:
                break
            text = (
                chunk.decode("utf-8", errors="replace")
                if isinstance(chunk, bytes)
                else chunk
            )
            target.write(text)
            if mirror:
                line_buf += text
                if "\n" in line_buf:
                    completed, line_buf = line_buf.rsplit("\n", 1)
                    print(
                        redact_text(completed + "\n", all_secrets, accounts),
                        end="",
                        flush=True,
                    )
        if mirror and line_buf:
            print(redact_text(line_buf, all_secrets, accounts), end="", flush=True)
    finally:
        stream.close()


def _capture_output(
    proc: subprocess.Popen[bytes],
    stdin_data: bytes | str | None,
    mirror_stdout: bool,
    all_secrets: Sequence[str],
    accounts: Sequence[str] = (),
) -> tuple[io.StringIO, io.StringIO]:
    out_io = io.StringIO()
    err_io = io.StringIO()
    if proc.stdout is None or proc.stderr is None:
        raise RuntimeError("subprocess stdout or stderr pipe is unavailable")

    t_out = threading.Thread(
        target=_drain_stream,
        args=(proc.stdout, out_io, mirror_stdout, all_secrets, accounts),
        daemon=True,
    )
    t_err = threading.Thread(
        target=_drain_stream,
        args=(proc.stderr, err_io, False, all_secrets),
        daemon=True,
    )
    t_out.start()
    t_err.start()

    if stdin_data is not None and proc.stdin is not None:
        raw_in = (
            stdin_data.encode("utf-8") if isinstance(stdin_data, str) else stdin_data
        )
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
    return out_io, err_io


class _ScopedCoreProxy:
    """Collect per-installer flags for merging in configuration order."""

    def __init__(self, core: Any):
        object.__setattr__(self, "_core", core)
        base_conf = list(core.configure_opts)
        base_cc = list(core.cc_opts)
        base_ld = list(core.ld_opts)
        object.__setattr__(self, "_base_configure_opts", base_conf)
        object.__setattr__(self, "_base_cc_opts", base_cc)
        object.__setattr__(self, "_base_ld_opts", base_ld)
        object.__setattr__(self, "configure_opts", list(base_conf))
        object.__setattr__(self, "cc_opts", list(base_cc))
        object.__setattr__(self, "ld_opts", list(base_ld))

    @staticmethod
    def _diff_added(base: list[str], current: list[str]) -> list[str]:
        if len(current) >= len(base) and current[: len(base)] == base:
            return list(current[len(base) :])
        remaining = list(base)
        added: list[str] = []
        for item in current:
            if item in remaining:
                remaining.remove(item)
            else:
                added.append(item)
        return added

    @property
    def added_configure_opts(self) -> list[str]:
        return self._diff_added(
            object.__getattribute__(self, "_base_configure_opts"),
            list(object.__getattribute__(self, "configure_opts")),
        )

    @property
    def added_cc_opts(self) -> list[str]:
        return self._diff_added(
            object.__getattribute__(self, "_base_cc_opts"),
            list(object.__getattribute__(self, "cc_opts")),
        )

    @property
    def added_ld_opts(self) -> list[str]:
        return self._diff_added(
            object.__getattribute__(self, "_base_ld_opts"),
            list(object.__getattribute__(self, "ld_opts")),
        )

    def __getattr__(self, name: str) -> Any:
        return getattr(object.__getattribute__(self, "_core"), name)

    def __setattr__(self, name: str, value: Any) -> None:
        if name in ("configure_opts", "cc_opts", "ld_opts"):
            object.__setattr__(self, name, list(value))
            return
        setattr(object.__getattribute__(self, "_core"), name, value)


class _ScopedPrepareContext:
    """Per-installer Context proxy capturing prepare option mutations in isolation."""

    def __init__(self, ctx: Context):
        object.__setattr__(self, "_ctx", ctx)
        object.__setattr__(self, "core_proxy", _ScopedCoreProxy(ctx.core))
        object.__setattr__(self, "set_needs_ldconfig", False)

    @property
    def core(self) -> _ScopedCoreProxy:
        return object.__getattribute__(self, "core_proxy")

    @property
    def needs_ldconfig(self) -> bool:
        return bool(
            object.__getattribute__(self, "set_needs_ldconfig")
            or object.__getattribute__(self, "_ctx").needs_ldconfig
        )

    @needs_ldconfig.setter
    def needs_ldconfig(self, value: bool) -> None:
        if value:
            object.__setattr__(self, "set_needs_ldconfig", True)

    def __getattr__(self, name: str) -> Any:
        return getattr(object.__getattribute__(self, "_ctx"), name)

    def __setattr__(self, name: str, value: Any) -> None:
        if name == "needs_ldconfig":
            if value:
                object.__setattr__(self, "set_needs_ldconfig", True)
            return
        setattr(object.__getattribute__(self, "_ctx"), name, value)


def _safe_getgrouplist(username: str, gid: int) -> list[int]:
    try:
        return os.getgrouplist(username, gid)
    except (OverflowError, OSError):
        return [gid]


def _system_python_executable() -> str:
    for cand in ("/usr/bin/python3", "/usr/local/bin/python3"):
        if os.path.isfile(cand) and os.access(cand, os.X_OK):
            return cand
    found = shutil.which("python3")
    if found:
        return found
    return sys.executable


class _RedactingFormatter(logging.Formatter):
    def __init__(
        self,
        fmt: str,
        secrets_provider: Callable[[], Sequence[str]],
        accounts_provider: Callable[[], Sequence[str]] = tuple,
    ):
        super().__init__(fmt)
        self._secrets_provider = secrets_provider
        self._accounts_provider = accounts_provider

    def format(self, record: logging.LogRecord) -> str:
        rendered = super().format(record)
        return redact_text(rendered, self._secrets_provider(), self._accounts_provider())


class Result:
    def __init__(
        self,
        returncode: int,
        output: io.StringIO | str | None,
        error: io.StringIO | str | None,
        cmds: tuple[str, ...] | list[str],
        *,
        redact_secrets: Sequence[str] = (),
        redact_accounts: Sequence[str] = (),
    ):
        self.returncode = returncode
        self.output = output
        self.error = error
        self._redact_secrets = tuple(redact_secrets)
        self._redact_accounts = tuple(redact_accounts)
        self.cmds = redact_argv(cmds, self._redact_secrets, self._redact_accounts)

    def raise_for_returncode(self) -> None:
        if self.returncode != 0:
            secrets_, accounts = self._redact_secrets, self._redact_accounts
            output = redact_text(self.get_output_str(), secrets_, accounts)
            error = redact_text(self.get_error_str(), secrets_, accounts)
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
        install_scratch: Path | None = None,
        root_dir: Path | None = None,
        systemctl_bin: str | None = None,
        ldconfig_bin: str | None = None,
        apt_get_bin: str | None = None,
        dpkg_query_bin: str | None = None,
        dpkg_bin: str | None = None,
        reload_bin: str | None = None,
        log_dir: Path | None = None,
    ):
        self.cfg = cfg
        self.core = cfg.core
        """Same as `cfg.core`, the `NginxInstaller` instance."""
        self.build_dir = build_dir.resolve()
        self.workspace_root = (workspace_root or build_dir).resolve()
        self.install_scratch = (
            install_scratch.resolve() if install_scratch is not None else None
        )
        """A private directory for install-time downloads and their
        extraction, owned by the account that extracts (see extract_tar), so
        a bundle's extraction can stay root's alone. None outside install."""
        self.dry_run = dry_run
        self.verbose = verbose
        self.quiet = quiet
        self.user = user
        """Unprivileged build user."""
        self.root_dir = (root_dir or Path("/")).resolve()
        self.systemctl_bin = systemctl_bin
        self.ldconfig_bin = ldconfig_bin
        self.apt_get_bin = apt_get_bin
        self.dpkg_query_bin = dpkg_query_bin
        self.dpkg_bin = dpkg_bin
        self.reload_bin = reload_bin
        self._log_dir_override = log_dir.resolve() if log_dir is not None else None

        self.resolved_version: str | None = None
        self.needs_ldconfig: bool = False
        self.staged_inventory: dict[str, dict[str, Any]] | None = None
        self.stage_dir_override: Path | None = None
        self.active_owners: list[str] = ["core"]
        self.required_shared_libs: list[str] = []
        self.runtime_packages: list[str] = []
        self.workspace_lock: Any = None
        self.jobs: int = os.cpu_count() or 1
        """Parallel jobs for `make` (the `--jobs` CLI option)."""
        self.configure_cpu_shim: bool = False
        """Whether ./configure ran with the foreign-CPU compiler stand-in."""
        self.configure_cpu_missing: list[str] = []
        """The target's CPU features this build machine lacks, which the
        stand-in kept out of ./configure's test programs."""
        self.build_compiler: tuple[str, ...] | None = None
        """The compiler command the build ran: the absolute path the build
        user resolved, then any wrapper arguments (``ccache gcc``)."""

        self._secrets_lock = threading.Lock()
        self._secrets: set[str] = set()
        self._account_ids: set[str] = set(account_ids(cfg))
        self._register_config_secrets(cfg)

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

    def _register_config_secrets(self, cfg: Config) -> None:
        """Register the whole redaction set: the config's secrets at any
        depth, MAXMIND_KEY, and every refusal secret."""
        with self._secrets_lock:
            self._secrets.update(withheld_secrets(cfg))

    def register_secret(self, secret: str) -> None:
        if secret:
            with self._secrets_lock:
                self._secrets.add(secret)

    def register_secrets(self, values: Iterable[str]) -> None:
        with self._secrets_lock:
            self._secrets.update(value for value in values if value)

    def register_account_ids(self, ids: Iterable[str]) -> None:
        with self._secrets_lock:
            self._account_ids.update(value for value in ids if value)

    @property
    def account_ids(self) -> tuple[str, ...]:
        """MaxMind account ids, hidden where given as an account key's value."""
        with self._secrets_lock:
            return tuple(sorted(self._account_ids))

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

    def _build_owned(self, path: Path) -> bool:
        """Whether path lies where the build user owns what is made: the
        workspace, or the install scratch directory."""
        resolved = path.resolve()
        roots = [self.workspace_root]
        if self.install_scratch is not None:
            roots.append(self.install_scratch)
        return any(resolved.is_relative_to(root) for root in roots)

    def ensure_build_dir_owned(self, path: Path) -> Path:
        """Create a workspace (or install scratch) directory owned by the build user."""
        missing: list[Path] = []
        cursor = path
        while not cursor.exists() and cursor != cursor.parent:
            missing.append(cursor)
            cursor = cursor.parent
        path.mkdir(parents=True, exist_ok=True)
        if os.geteuid() == 0:
            for created in reversed(missing):
                if self._build_owned(created):
                    self._chown_to_build_user_if_root(created)
            if self._build_owned(path):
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
            lambda: self.account_ids,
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

    async def run_in_thread(
        self,
        func: Callable[..., _T],
        *args: Any,
        **kwargs: Any,
    ) -> _T:
        """Use the context executor so shutdown can join blocking tasks."""
        loop = asyncio.get_running_loop()
        return await loop.run_in_executor(
            self._executor, partial(func, *args, **kwargs)
        )

    def register_process(self, proc: subprocess.Popen[Any]) -> None:
        """Track a command or plugin worker for cancellation."""
        with self._procs_lock:
            self._active_procs.add(proc)

    def unregister_process(self, proc: subprocess.Popen[Any]) -> None:
        with self._procs_lock:
            self._active_procs.discard(proc)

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
        """Stop active commands and wait for worker threads."""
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

    def _command_identity(
        self,
        argv: list[str],
        user: str | None,
        allow_root: bool,
        popen_kw: dict[str, Any],
        env: dict[str, str] | None,
    ) -> tuple[list[str], dict[str, str] | None]:
        current_euid = os.geteuid()
        try:
            current_user = pwd.getpwuid(current_euid).pw_name
        except KeyError:
            current_user = ""

        effective_user = user
        if effective_user is None and current_euid == 0 and not allow_root:
            effective_user = self.user
        if current_euid == 0 and not allow_root:
            env = _set_process_user(effective_user, False, popen_kw, env)
        elif effective_user is not None and effective_user != current_user:
            if current_euid == 0:
                env = _set_process_user(effective_user, True, popen_kw, env)
            else:
                argv = _sudo_argv(argv, effective_user, allow_root)
        return argv, env

    def _command_secrets(
        self, raw_argv: list[str], redact_secrets: Sequence[str]
    ) -> tuple[str, ...]:
        secrets_pool: list[str] = list(self.get_registered_secrets())
        secrets_pool.extend(redact_secrets)
        for part in raw_argv:
            if "://" in part or "@" in part:
                secrets_pool.extend(extract_url_secrets(part))
        return tuple(sorted({s for s in secrets_pool if s}, key=len, reverse=True))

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

        raw_argv = _command_argv(cmds, shell)
        all_secrets = self._command_secrets(raw_argv, redact_secrets)
        accounts = self.account_ids
        safe_display_argv = redact_argv(raw_argv, all_secrets, accounts)

        rendered = shlex.join(safe_display_argv)
        if (self.dry_run or self.verbose) and not self.quiet:
            print(f"Issue command: {rendered}")
        self.logger.debug("Command: %s (cwd=%s, user=%s)", rendered, cwd_str, user)

        if self.dry_run and not run_in_dry:
            return Result(
                0,
                None,
                None,
                safe_display_argv,
                redact_secrets=all_secrets,
                redact_accounts=accounts,
            )

        popen_kw: dict[str, Any] = dict(kw)
        proc_env: dict[str, str] | None = dict(env) if env is not None else None
        exec_argv, proc_env = self._command_identity(
            raw_argv, user, allow_root, popen_kw, proc_env
        )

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
        self.register_process(proc)

        try:
            mirror_stdout = self.verbose and not self.quiet and mirror_output
            out_io, err_io = _capture_output(
                proc, stdin_data, mirror_stdout, all_secrets, accounts
            )
        finally:
            self.unregister_process(proc)

        return Result(
            proc.returncode,
            out_io,
            err_io,
            safe_display_argv,
            redact_secrets=all_secrets,
            redact_accounts=accounts,
        )

    def probe_compiler(self, argv: Sequence[str]) -> str:
        """Run a read-only compiler probe the way the build runs the compiler:
        as the build user (sudo -u, or a dropped identity when root), in the
        nginx source tree, with the environment run_cmd gives the build.

        Returns its standard output; raises RuntimeError if it fails. Blocks:
        call it from a worker thread (run_in_thread) in async code.
        """
        rs = self.sync_run_cmd(
            list(argv), cwd=self.nginx_src_dir, user=self.build_user, mirror_output=False
        )
        if not rs.ok:
            error = redact_text(
                rs.get_error_str().strip(), self.get_registered_secrets(), self.account_ids
            )
            raise RuntimeError(
                f"Compiler probe {shlex.join(rs.cmds)} failed ({rs.returncode}): {error}"
            )
        return rs.get_output_str()

    async def extract_tar(self, archive_path: Path, dest_dir: Path) -> Path:
        """Safely extract a tar archive under the selected build user account."""
        if self.dry_run:
            return dest_dir

        self.ensure_build_dir_owned(dest_dir)
        if os.geteuid() != 0:
            return await self.run_in_thread(safe_extract_tar, archive_path, dest_dir)

        if self._build_owned(archive_path):
            self._chown_to_build_user_if_root(archive_path)

        sys_python = _system_python_executable()
        script_bytes = await self.run_in_thread(SOURCES_SCRIPT_PATH.read_bytes)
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
                            await self.run_in_thread(f.write, chunk)
                            self.progress.update(task, advance=len(chunk))
            except httpx.HTTPError as exc:
                self.logger.error(
                    "HTTP error downloading %s: %s", safe_url, type(exc).__name__
                )
                raise RuntimeError(
                    f"HTTP error downloading {safe_url}: {type(exc).__name__}"
                ) from None

            if expected_sha256 is not None:
                await self.run_in_thread(verify_sha256, tmp_path, expected_sha256)

            os.replace(tmp_path, dest)
            if self._build_owned(dest):
                self._chown_to_build_user_if_root(dest)
            return dest
        except Exception:
            tmp_path.unlink(missing_ok=True)
            raise
        finally:
            self.progress.remove_task(task)

    async def _resolve_explicit_ref(
        self, url: str, ref: str, url_secrets: Sequence[str]
    ) -> tuple[str, str]:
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
        for suffix in (
            f"refs/tags/{clean_ref}^{{}}",
            f"refs/tags/{clean_ref}",
            f"refs/heads/{clean_ref}",
        ):
            for sha, rname in lines:
                if rname == suffix and is_git_commit_sha(sha):
                    return clean_ref, sha.lower()
        for sha, _ in lines:
            if is_git_commit_sha(sha):
                return clean_ref, sha.lower()
        raise RuntimeError(
            f"Could not resolve Git ref {clean_ref!r} in {redact_url(url)}"
        )

    async def _resolve_git_target(
        self,
        url: str,
        *,
        ref: str | None = None,
        prefer_release_tag: bool = False,
    ) -> tuple[str, str]:
        """Resolve the remote Git ref and commit SHA."""
        self.register_url_secrets(url)
        url_secrets = extract_url_secrets(url)
        if ref is not None:
            return await self._resolve_explicit_ref(url, ref, url_secrets)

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
            [
                "git",
                "ls-remote",
                "--symref",
                "--",
                url,
                "HEAD",
                "refs/heads/main",
                "refs/heads/master",
            ],
            user=self.build_user,
            redact_secrets=url_secrets,
        )
        head_rs.raise_for_returncode()
        symref_branch = "HEAD"
        refs_map: dict[str, str] = {}
        for raw_line in head_rs.get_output_str().splitlines():
            line = raw_line.strip()
            if line.startswith("ref:") and "\tHEAD" in line:
                symref_branch = (
                    line.split("\t", 1)[0]
                    .removeprefix("ref:")
                    .strip()
                    .removeprefix("refs/heads/")
                )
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
                f"Existing checkout at {path} has origin "
                f"{redact_url(actual_origin)!r}, "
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
                        f"Existing checkout at {path} has uninitialized "
                        f"or modified submodule: {line}"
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
                else (
                    "latest release tag or default branch"
                    if prefer_release_tag
                    else "default branch"
                )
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
                    [
                        "git",
                        "-C",
                        str(path),
                        "fetch",
                        "--depth",
                        "1",
                        "origin",
                        resolved_commit,
                    ],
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
                    [
                        "git",
                        "-C",
                        str(path),
                        "submodule",
                        "update",
                        "--init",
                        "--recursive",
                    ],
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
        if self.apt_get_bin is not None:
            req.setdefault("apt_get_bin", self.apt_get_bin)
        if self.dpkg_query_bin is not None:
            req.setdefault("dpkg_query_bin", self.dpkg_query_bin)
        if self.dpkg_bin is not None:
            req.setdefault("dpkg_bin", self.dpkg_bin)
        if self.reload_bin is not None:
            req.setdefault("reload_bin", self.reload_bin)

        if self.dry_run:
            self.print(f"[dry-run] Host action: {action}")
            self.logger.debug("Dry-run skip host action %s", action)
            return {"status": "dry_run", "action": action}

        if os.geteuid() == 0 or self.root_dir != Path("/"):
            return await self.run_in_thread(host.handle_request, action, req)

        helper_path = resolve_privileged_host_helper()
        sys_python = _system_python_executable()
        rs = await self.run_cmd(
            [sys_python, "-I", "-S", str(helper_path), action],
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
        return await self.run_in_thread(
            lambda: (
                find_built_nginx_binary(self.nginx_src_dir, self.core.flavor)
                is not None
            )
        )
