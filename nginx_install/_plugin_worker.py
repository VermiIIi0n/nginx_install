"""Unprivileged worker subprocess for external Python installer plugins.

When ``nginx_install`` is invoked as root (for example via ``sudo``), enabled
external plugins must never be imported or executed in the root parent process.
This module runs plugin imports, Pydantic validation, and lifecycle hooks inside
a child process whose privileges have been dropped to the configured non-root
``build_user``.  Any host action requested by a plugin via
``ctx.run_host_action(...)`` is forwarded back to the parent over a private
Unix-domain socketpair so privileged mutations stay exclusively inside the
trusted host helper.
"""

from __future__ import annotations

import argparse
import asyncio
from collections.abc import Sequence
from importlib import import_module
import json
import logging
from logging.handlers import QueueHandler
import os
from pathlib import Path
import pwd
import socket
import subprocess
import sys
import threading
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from .context import Context


def _safe_getgrouplist(username: str, gid: int) -> list[int]:
    try:
        return os.getgrouplist(username, gid)
    except (OverflowError, OSError):
        return [gid]


def build_worker_popen_kwargs(build_user: str) -> dict[str, Any]:
    """Return subprocess.Popen keyword arguments dropping privileges to build_user."""
    if not build_user:
        raise PermissionError(
            "Refusing to run external plugin worker without a non-root build user"
        )
    try:
        pw = pwd.getpwnam(build_user)
    except KeyError as exc:
        raise PermissionError(
            f"Configured build user {build_user!r} does not exist"
        ) from exc
    if pw.pw_uid == 0:
        raise PermissionError(
            f"Refusing to run external plugin worker as root account {build_user!r}"
        )

    proc_env = dict(os.environ)
    for sudo_key in ("SUDO_USER", "SUDO_UID", "SUDO_GID", "SUDO_COMMAND"):
        proc_env.pop(sudo_key, None)
    proc_env["USER"] = pw.pw_name
    proc_env["LOGNAME"] = pw.pw_name
    proc_env["HOME"] = pw.pw_dir

    popen_kw: dict[str, Any] = {"env": proc_env}
    if os.geteuid() == 0:
        popen_kw["user"] = pw.pw_uid
        popen_kw["group"] = pw.pw_gid
        popen_kw["extra_groups"] = _safe_getgrouplist(pw.pw_name, pw.pw_gid)
    return popen_kw


def _send_json_line(sock: socket.socket, payload: dict[str, Any]) -> None:
    encoded = (json.dumps(payload) + "\n").encode("utf-8")
    sock.sendall(encoded)


def _snapshot_ctx(ctx: Any) -> dict[str, Any]:
    real_ctx = getattr(ctx, "_ctx", ctx)
    cfg = real_ctx.cfg
    cfg_data = cfg.model_dump(mode="json")
    # Avoid re-importing external plugins inside the worker when hydrating Config.
    from .installers.base import is_builtin_module

    cfg_data["installers"] = [
        item
        for item in (cfg_data.get("installers") or [])
        if isinstance(item, dict) and is_builtin_module(item.get("modulename"))
    ]
    cfg_data["pymodule_paths"] = []
    # Reflect current in-memory core lists (including any flags from prepare).
    cfg_data["core"]["configure_opts"] = list(ctx.core.configure_opts)
    cfg_data["core"]["cc_opts"] = list(ctx.core.cc_opts)
    cfg_data["core"]["ld_opts"] = list(ctx.core.ld_opts)

    return {
        "cfg_data": cfg_data,
        "build_dir": str(real_ctx.build_dir),
        "workspace_root": str(real_ctx.workspace_root),
        "stage_dir_override": (
            str(real_ctx.stage_dir_override)
            if real_ctx.stage_dir_override is not None
            else None
        ),
        "dry_run": bool(real_ctx.dry_run),
        "verbose": bool(real_ctx.verbose),
        "quiet": bool(real_ctx.quiet),
        "user": str(real_ctx.user),
        "root_dir": str(real_ctx.root_dir),
        "resolved_version": real_ctx.resolved_version,
        "needs_ldconfig": bool(ctx.needs_ldconfig),
        "active_owners": list(real_ctx.active_owners),
        "staged_inventory": real_ctx.staged_inventory,
        "required_shared_libs": list(real_ctx.required_shared_libs),
        "runtime_packages": list(real_ctx.runtime_packages),
    }


def _spawn_worker_process(
    build_user: str,
) -> tuple[subprocess.Popen[bytes], socket.socket]:
    parent_sock, child_sock = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        child_fd = child_sock.fileno()
        popen_kw = build_worker_popen_kwargs(build_user)
        proc = subprocess.Popen(
            [
                sys.executable,
                "-m",
                "nginx_install._plugin_worker",
                "--rpc-fd",
                str(child_fd),
            ],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            pass_fds=(child_fd,),
            **popen_kw,
        )
    except Exception:
        parent_sock.close()
        raise
    finally:
        child_sock.close()
    return proc, parent_sock


def _raise_worker_error(resp: dict[str, Any]) -> None:
    err_type = str(resp.get("error_type", "RuntimeError"))
    err_msg = str(resp.get("error", "External plugin worker failed"))
    if err_type == "TypeError":
        raise TypeError(err_msg)
    if err_type == "ValueError":
        raise ValueError(err_msg)
    if err_type == "PermissionError":
        raise PermissionError(err_msg)
    if err_type == "CalledProcessError":
        raise subprocess.CalledProcessError(
            int(resp.get("returncode", 1)),
            resp.get("cmd") or ["plugin_worker"],
            output=resp.get("output", ""),
            stderr=resp.get("stderr", err_msg),
        )
    raise RuntimeError(err_msg)


def validate_plugin_in_worker_sync(
    pymodule_paths: Sequence[str],
    plugin_data: dict[str, Any],
    build_user: str,
) -> dict[str, Any]:
    proc, parent_sock = _spawn_worker_process(build_user)
    try:
        _send_json_line(
            parent_sock,
            {
                "op": "validate",
                "pymodule_paths": [str(p) for p in pymodule_paths],
                "plugin_data": plugin_data,
            },
        )
        with parent_sock.makefile("rb") as reader:
            raw_line = reader.readline()
        _, stderr_bytes = proc.communicate()
    finally:
        parent_sock.close()

    if not raw_line:
        err_text = stderr_bytes.decode("utf-8", errors="replace").strip()
        raise RuntimeError(
            f"External plugin worker exited with code {proc.returncode}: {err_text}"
        )
    resp = json.loads(raw_line.decode("utf-8"))
    if not resp.get("ok"):
        _raise_worker_error(resp)
    return resp


async def run_plugin_validate_in_worker(
    pymodule_paths: Sequence[str],
    plugin_data: dict[str, Any],
    build_user: str,
) -> dict[str, Any]:
    return await asyncio.to_thread(
        validate_plugin_in_worker_sync,
        pymodule_paths,
        plugin_data,
        build_user,
    )


def run_plugin_runtime_packages_in_worker(
    pymodule_paths: Sequence[str],
    plugin_data: dict[str, Any],
    ctx: Context,
) -> list[str]:
    proc, parent_sock = _spawn_worker_process(ctx.build_user)
    try:
        _send_json_line(
            parent_sock,
            {
                "op": "runtime_apt_packages",
                "pymodule_paths": [str(p) for p in pymodule_paths],
                "plugin_data": plugin_data,
                "ctx_snapshot": _snapshot_ctx(ctx),
            },
        )
        with parent_sock.makefile("rb") as reader:
            raw_line = reader.readline()
        _, stderr_bytes = proc.communicate()
    finally:
        parent_sock.close()

    if not raw_line:
        err_text = stderr_bytes.decode("utf-8", errors="replace").strip()
        raise RuntimeError(
            f"External plugin worker exited with code {proc.returncode}: {err_text}"
        )
    resp = json.loads(raw_line.decode("utf-8"))
    if not resp.get("ok"):
        _raise_worker_error(resp)
    return [str(p) for p in (resp.get("packages") or [])]


async def _read_hook_messages(
    real_ctx: Context, parent_sock: socket.socket
) -> dict[str, Any] | None:
    with parent_sock.makefile("rb") as reader:
        while True:
            raw_line = await real_ctx.run_in_thread(reader.readline)
            if not raw_line:
                return None
            msg = json.loads(raw_line.decode("utf-8"))
            rpc = msg.get("rpc")
            if rpc == "run_host_action":
                try:
                    res = await real_ctx.run_host_action(
                        str(msg["action"]),
                        dict(msg.get("payload") or {}),
                    )
                    _send_json_line(parent_sock, {"ok": True, "result": res})
                except Exception as exc:
                    _send_json_line(
                        parent_sock,
                        {
                            "ok": False,
                            "error_type": type(exc).__name__,
                            "error": str(exc),
                        },
                    )
            elif rpc == "log":
                level = int(msg.get("level", logging.INFO))
                real_ctx.logger.log(level, "%s", str(msg.get("message", "")))
            elif rpc == "done":
                return msg


def _apply_hook_changes(ctx: Any, done_resp: dict[str, Any]) -> None:
    for opt in done_resp.get("configure_opts_added") or []:
        ctx.core.configure_opts.append(str(opt))
    for opt in done_resp.get("cc_opts_added") or []:
        ctx.core.cc_opts.append(str(opt))
    for opt in done_resp.get("ld_opts_added") or []:
        ctx.core.ld_opts.append(str(opt))
    if done_resp.get("needs_ldconfig"):
        ctx.needs_ldconfig = True


async def run_plugin_hook_in_worker(
    hook: str,
    pymodule_paths: Sequence[str],
    plugin_data: dict[str, Any],
    ctx: Any,
) -> None:
    real_ctx: Context = getattr(ctx, "_ctx", ctx)
    proc, parent_sock = _spawn_worker_process(real_ctx.build_user)
    real_ctx.register_process(proc)

    stderr_chunks: list[bytes] = []

    def _drain_stderr() -> None:
        if proc.stderr is None:
            return
        try:
            stderr_chunks.append(proc.stderr.read())
        finally:
            proc.stderr.close()

    def _drain_stdout() -> None:
        if proc.stdout is None:
            return
        try:
            proc.stdout.read()
        finally:
            proc.stdout.close()

    t_err = threading.Thread(target=_drain_stderr, daemon=True)
    t_out = threading.Thread(target=_drain_stdout, daemon=True)
    t_err.start()
    t_out.start()

    try:
        _send_json_line(
            parent_sock,
            {
                "op": "hook",
                "hook": hook,
                "pymodule_paths": [str(p) for p in pymodule_paths],
                "plugin_data": plugin_data,
                "ctx_snapshot": _snapshot_ctx(ctx),
            },
        )
        done_resp = await _read_hook_messages(real_ctx, parent_sock)
    except BaseException:
        try:
            if proc.poll() is None:
                proc.terminate()
        except OSError:
            pass
        raise
    finally:
        parent_sock.close()
        await real_ctx.run_in_thread(proc.wait)
        t_err.join()
        t_out.join()
        real_ctx.unregister_process(proc)

    if done_resp is None:
        err_text = b"".join(stderr_chunks).decode("utf-8", errors="replace").strip()
        raise RuntimeError(
            f"External plugin worker exited unexpectedly during {hook!r} "
            f"(code {proc.returncode}): {err_text}"
        )

    if not done_resp.get("ok"):
        _raise_worker_error(done_resp)

    _apply_hook_changes(ctx, done_resp)


# ---------------------------------------------------------------------------
# Worker-side implementation (runs under unprivileged build_user)
# ---------------------------------------------------------------------------


def _compute_list_additions(before: list[str], after: list[str]) -> list[str]:
    if len(after) >= len(before) and after[: len(before)] == before:
        return list(after[len(before) :])
    return [item for item in after if item not in before]


def _load_plugin_in_worker(
    pymodule_paths: Sequence[str],
    plugin_data: dict[str, Any],
) -> Any:
    from .installers.base import BaseInstaller

    for raw_path in pymodule_paths:
        path_str = str(Path(raw_path).resolve())
        if path_str not in sys.path:
            sys.path.append(path_str)

    modulename = plugin_data.get("modulename")
    classname = plugin_data.get("classname")
    if not isinstance(modulename, str) or not modulename:
        raise ValueError(f"Invalid installer modulename: {modulename!r}")
    if not isinstance(classname, str) or not classname:
        raise ValueError(f"Invalid installer classname: {classname!r}")

    mod = import_module(modulename)
    cls = getattr(mod, classname)
    if not isinstance(cls, type) or not issubclass(cls, BaseInstaller):
        raise TypeError(f"{modulename}.{classname} is not a BaseInstaller subclass")
    return cls.model_validate(plugin_data)


class _RpcLogQueue:
    """Relay only the level and formatted text over the private worker socket."""

    def __init__(self, rpc_sock: socket.socket, rpc_lock: threading.Lock):
        self._sock = rpc_sock
        self._lock = rpc_lock

    def get(self) -> logging.LogRecord:
        raise NotImplementedError("Only the parent process receives log records")

    def put_nowait(self, record: logging.LogRecord) -> None:
        message = record.getMessage()
        with self._lock:
            _send_json_line(
                self._sock,
                {"rpc": "log", "level": record.levelno, "message": message},
            )


def _build_worker_context(
    snapshot: dict[str, Any],
    rpc_sock: socket.socket,
    rpc_reader: Any,
    rpc_lock: threading.Lock,
) -> Any:
    from .config import Config
    from .context import Context

    cfg = Config.model_validate(
        snapshot["cfg_data"], context={"defer_external_plugins": True}
    )

    class _WorkerContext(Context):
        def _configure_logger(
            self, cfg_obj: Config, verbose: bool, quiet: bool
        ) -> logging.Logger:
            log_level_name = "DEBUG" if verbose else cfg_obj.logging.level.upper()
            log_level = getattr(logging, log_level_name, logging.INFO)
            logger = logging.getLogger(f"nginx_install.worker.{id(self)}")
            logger.setLevel(log_level)
            logger.propagate = False
            handler = QueueHandler(_RpcLogQueue(rpc_sock, rpc_lock))
            handler.setLevel(log_level)
            logger.addHandler(handler)
            self._log_handlers.append(handler)
            return logger

        async def run_host_action(
            self,
            action: str,
            payload: dict[str, Any],
        ) -> dict[str, Any]:
            def _rpc_call() -> dict[str, Any]:
                with rpc_lock:
                    _send_json_line(
                        rpc_sock,
                        {
                            "rpc": "run_host_action",
                            "action": action,
                            "payload": payload,
                        },
                    )
                    reply_raw = rpc_reader.readline()
                if not reply_raw:
                    raise RuntimeError("Parent process closed plugin RPC channel")
                reply = json.loads(reply_raw.decode("utf-8"))
                if not reply.get("ok"):
                    _raise_worker_error(reply)
                res = reply.get("result")
                if not isinstance(res, dict):
                    raise RuntimeError(f"Unexpected host action RPC response: {res!r}")
                return res

            return await self.run_in_thread(_rpc_call)

    worker_ctx = _WorkerContext(
        cfg,
        Path(snapshot["build_dir"]),
        bool(snapshot["dry_run"]),
        bool(snapshot["verbose"]),
        True,
        str(snapshot["user"]),
        workspace_root=Path(snapshot["workspace_root"]),
        root_dir=Path(snapshot["root_dir"]),
    )
    if snapshot.get("stage_dir_override"):
        worker_ctx.stage_dir_override = Path(str(snapshot["stage_dir_override"]))
    worker_ctx.resolved_version = snapshot.get("resolved_version")
    worker_ctx.needs_ldconfig = bool(snapshot.get("needs_ldconfig", False))
    worker_ctx.active_owners = list(snapshot.get("active_owners") or ["core"])
    worker_ctx.staged_inventory = snapshot.get("staged_inventory")
    worker_ctx.required_shared_libs = list(snapshot.get("required_shared_libs") or [])
    worker_ctx.runtime_packages = list(snapshot.get("runtime_packages") or [])
    return worker_ctx


def _validate_plugin_request(
    pymodule_paths: list[str], plugin_data: dict[str, Any], rpc_sock: socket.socket
) -> None:
    from .config import config_error_summary

    try:
        inst = _load_plugin_in_worker(pymodule_paths, plugin_data)
        dest_attr = getattr(inst, "module_dest", None)
        if dest_attr is None:
            dest_attr = getattr(inst, "git_dest", None)
        _send_json_line(
            rpc_sock,
            {
                "ok": True,
                "dumped": inst.model_dump(mode="json"),
                "module_dest": Path(dest_attr).as_posix()
                if dest_attr is not None
                else None,
                "classname": inst.classname,
                "modulename": inst.modulename,
            },
        )
    except Exception as exc:
        _send_json_line(
            rpc_sock,
            {
                "ok": False,
                "error_type": type(exc).__name__,
                "error": config_error_summary(exc),
            },
        )


async def _run_worker_hook(
    req: dict[str, Any],
    pymodule_paths: list[str],
    plugin_data: dict[str, Any],
    rpc_sock: socket.socket,
    rpc_reader: Any,
) -> None:
    rpc_lock = threading.Lock()
    hook = str(req.get("hook", ""))
    if hook not in ("prepare", "build", "install", "uninstall", "clean"):
        _send_json_line(
            rpc_sock,
            {
                "rpc": "done",
                "ok": False,
                "error_type": "ValueError",
                "error": f"Unknown plugin hook: {hook!r}",
            },
        )
        return

    worker_ctx = None
    try:
        inst = _load_plugin_in_worker(pymodule_paths, plugin_data)
        worker_ctx = _build_worker_context(
            dict(req.get("ctx_snapshot") or {}),
            rpc_sock,
            rpc_reader,
            rpc_lock,
        )
        orig_configure = list(worker_ctx.core.configure_opts)
        orig_cc = list(worker_ctx.core.cc_opts)
        orig_ld = list(worker_ctx.core.ld_opts)
        orig_ldconfig = bool(worker_ctx.needs_ldconfig)

        await getattr(inst, hook)(worker_ctx)

        with rpc_lock:
            _send_json_line(
                rpc_sock,
                {
                    "rpc": "done",
                    "ok": True,
                    "configure_opts_added": _compute_list_additions(
                        orig_configure, list(worker_ctx.core.configure_opts)
                    ),
                    "cc_opts_added": _compute_list_additions(
                        orig_cc, list(worker_ctx.core.cc_opts)
                    ),
                    "ld_opts_added": _compute_list_additions(
                        orig_ld, list(worker_ctx.core.ld_opts)
                    ),
                    "needs_ldconfig": bool(worker_ctx.needs_ldconfig)
                    and not orig_ldconfig,
                },
            )
    except subprocess.CalledProcessError as exc:
        with rpc_lock:
            _send_json_line(
                rpc_sock,
                {
                    "rpc": "done",
                    "ok": False,
                    "error_type": "CalledProcessError",
                    "error": str(exc),
                    "returncode": exc.returncode,
                    "cmd": list(exc.cmd)
                    if isinstance(exc.cmd, (list, tuple))
                    else [str(exc.cmd)],
                    "output": str(exc.output or ""),
                    "stderr": str(exc.stderr or ""),
                },
            )
    except Exception as exc:
        with rpc_lock:
            _send_json_line(
                rpc_sock,
                {
                    "rpc": "done",
                    "ok": False,
                    "error_type": type(exc).__name__,
                    "error": str(exc),
                },
            )
    finally:
        if worker_ctx is not None:
            await worker_ctx.aclose()


async def _handle_worker_request(
    req: dict[str, Any],
    rpc_sock: socket.socket,
    rpc_reader: Any,
) -> None:
    op = str(req.get("op", ""))
    pymodule_paths = [str(p) for p in (req.get("pymodule_paths") or [])]
    plugin_data = dict(req.get("plugin_data") or {})

    if op == "validate":
        _validate_plugin_request(pymodule_paths, plugin_data, rpc_sock)
        return

    if op == "runtime_apt_packages":
        worker_ctx = None
        try:
            inst = _load_plugin_in_worker(pymodule_paths, plugin_data)
            worker_ctx = _build_worker_context(
                dict(req.get("ctx_snapshot") or {}),
                rpc_sock,
                rpc_reader,
                threading.Lock(),
            )
            pkgs = list(inst.runtime_apt_packages(worker_ctx) or [])
            _send_json_line(rpc_sock, {"ok": True, "packages": [str(p) for p in pkgs]})
        except Exception as exc:
            _send_json_line(
                rpc_sock,
                {
                    "ok": False,
                    "error_type": type(exc).__name__,
                    "error": str(exc),
                },
            )
        finally:
            if worker_ctx is not None:
                await worker_ctx.aclose()
        return

    if op == "hook":
        await _run_worker_hook(req, pymodule_paths, plugin_data, rpc_sock, rpc_reader)
        return

    _send_json_line(
        rpc_sock,
        {
            "rpc": "done",
            "ok": False,
            "error_type": "ValueError",
            "error": f"Unknown plugin worker operation: {op!r}",
        },
    )


def _worker_main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser("nginx_install._plugin_worker")
    parser.add_argument("--rpc-fd", type=int, required=True)
    args = parser.parse_args(list(argv) if argv is not None else None)

    rpc_sock = socket.fromfd(args.rpc_fd, socket.AF_UNIX, socket.SOCK_STREAM)
    os.close(args.rpc_fd)
    try:
        rpc_reader = rpc_sock.makefile("rb")
        try:
            raw_line = rpc_reader.readline()
            if not raw_line:
                return 1
            req = json.loads(raw_line.decode("utf-8"))
            asyncio.run(_handle_worker_request(req, rpc_sock, rpc_reader))
            return 0
        finally:
            rpc_reader.close()
    finally:
        rpc_sock.close()


if __name__ == "__main__":
    raise SystemExit(_worker_main())
