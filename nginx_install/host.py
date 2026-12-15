#!/usr/bin/env python3
"""Isolated, stdlib-only privileged host deployment and uninstallation helper.

This module intentionally imports ONLY Python standard library modules so that it
can be executed under the system Python in isolated mode (`python3 -I -S`) during
privileged host deployment without inheriting caller site-packages or PYTHONPATH.
"""

from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager
from datetime import datetime, timezone
import fcntl
import glob
import grp
import hashlib
import hmac
import io
import json
import os
from pathlib import Path
import pwd
import re
import secrets
import shutil
import stat
import struct
import subprocess
import sys
import tempfile
import threading
from typing import Any, BinaryIO


STATE_DIR_HOST = "/var/lib/nginx_install"
LOCAL_LD_CONF_HOST = "/etc/ld.so.conf.d/local.conf"
MANIFEST_NAME = "manifest.json"
TRANSACTION_NAME = "transaction.json"
HOST_LOCK_NAME = ".host.lock"
RECOVERY_NAME = "recovery.json"
BACKUPS_DIR_NAME = "backups"
RECOVERY_BACKUPS_DIR_NAME = "recovery_backups"
FORMAT_VERSION = 1
_IO_CHUNK_SIZE = 65536

_HOST_LOCKS_GUARD = threading.Lock()
_HOST_THREAD_LOCKS: dict[Path, threading.Lock] = {}

# Never grant authority over a whole system directory, including /tmp.
_FORBIDDEN_PREFIX_ROOTS = frozenset(
    "/" + name
    for name in (
        "",
        "bin",
        "boot",
        "dev",
        "etc",
        "lib",
        "lib64",
        "proc",
        "root",
        "sbin",
        "sys",
        "tmp",
        "usr",
        "usr/bin",
        "usr/local",
        "usr/sbin",
        "var",
    )
)
_VDSO_NAMES = frozenset({"linux-vdso.so.1", "linux-gate.so.1", "vdso64.so.1"})
_DEBIAN_PKG_RE = re.compile(r"^[a-z0-9][a-z0-9+.-]*[a-z0-9+]$")
_MMDB_LIB_RE = re.compile(r"^lib(?:64|/[^/]+)?/libmaxminddb[^/]*$")
_MMDB_PC_RE = re.compile(r"^lib(?:64|/[^/]+)?/pkgconfig/libmaxminddb\.pc$")
_MMDB_MAN1_RE = re.compile(r"^share/man/man1/mmdblookup\.1[^/]*$")
_MMDB_MAN3_RE = re.compile(r"^share/man/man3/(?:libmaxminddb|MMDB_[^/]+)\.3[^/]*$")
_MMDB_DOC_RE = re.compile(r"^share/doc/libmaxminddb/.+$")
_PERL_LIB_PATH_RE = re.compile(
    r"^/usr(?:/local)?/lib(?:64)?/(?:[^/]+/)?perl(?:5)?/[^/]+/"
    r"(?:nginx\.pm|auto/nginx/(?:nginx\.so|\.packlist|nginx\.bs)|perllocal\.pod)$"
)
_PERL_MAN3_PATH_RE = re.compile(r"^/usr(?:/local)?/(?:share/)?man/man3/nginx\.3pm$")
_PERL_ALLOWED_REL = frozenset(
    {
        "nginx.pm",
        "auto/nginx/nginx.so",
        "auto/nginx/.packlist",
        "auto/nginx/nginx.bs",
        "perllocal.pod",
    }
)


class HostError(RuntimeError):
    """Raised when a host deployment, verification, or rollback operation fails."""


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _validate_abs_host_path(host_path: str) -> str:
    if not host_path or not host_path.startswith("/"):
        raise HostError(f"Host path must be absolute: {host_path!r}")
    if "\x00" in host_path or "\n" in host_path or "\r" in host_path:
        raise HostError(f"Host path contains invalid characters: {host_path!r}")
    parts = Path(host_path).parts
    if ".." in parts:
        raise HostError(f"Host path must not contain '..': {host_path!r}")
    return os.path.normpath(host_path)


def _validate_package_name(pkg: str) -> str:
    cleaned = pkg.strip()
    if (
        not cleaned
        or not _DEBIAN_PKG_RE.match(cleaned)
        or ".." in cleaned
        or cleaned.endswith(".deb")
        or "/" in cleaned
        or "\\" in cleaned
    ):
        raise HostError(f"Invalid package name: {pkg!r}")
    return cleaned


def _resolve_on_root(root_dir: Path, host_path: str) -> Path:
    norm = _validate_abs_host_path(host_path)
    if root_dir == Path("/"):
        return Path(norm)
    if root_dir.is_symlink():
        raise HostError(f"Refusing symlinked root_dir: {root_dir}")
    resolved_root = root_dir.resolve()
    rel = norm.lstrip("/")
    target = resolved_root / rel
    if target != resolved_root and not target.parent.resolve().is_relative_to(
        resolved_root
    ):
        check = target
        while not check.exists() and check != resolved_root:
            check = check.parent
        if check != resolved_root and not check.resolve().is_relative_to(resolved_root):
            raise HostError(f"Path {norm!r} escapes root {resolved_root}")
    return target


def _dir_open_flags() -> int:
    flags = os.O_RDONLY
    if hasattr(os, "O_DIRECTORY"):
        flags |= os.O_DIRECTORY
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    return flags


def _open_root_dir_fd(root_dir: Path, *, create_missing: bool) -> int:
    if root_dir == Path("/"):
        return os.open("/", os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
    if root_dir.is_symlink():
        raise HostError(f"Refusing symlinked root_dir: {root_dir}")
    if create_missing and not root_dir.exists():
        root_dir.mkdir(parents=True, exist_ok=True)
    resolved_root = root_dir.resolve()
    return os.open(resolved_root, _dir_open_flags())


def _trusted_fhs_symlink_uid(root_dir: Path) -> int:
    """Return the required owner of the Debian/Ubuntu /usr/local/man link.

    On live '/' or when running as root, the symlink MUST be owned by root (uid 0).
    For non-root temporary host roots used in tests, require ownership by the test uid.
    """
    if root_dir == Path("/") or os.geteuid() == 0:
        return 0
    return os.geteuid()


def _eligible_man_path(dest: str, policy: dict[str, Any] | None, legacy: bool) -> bool:
    return (
        policy is not None
        and bool(policy.get("allow_perl_module"))
        and dest.startswith("/usr/local/man/")
    ) or (legacy and dest in ("/usr/local/man/man3/nginx.3pm", "/usr/local/man/man3"))


def _trusted_man_link(root_dir: Path, local_fd: int, st: os.stat_result) -> bool:
    if not stat.S_ISLNK(st.st_mode) or st.st_uid != _trusted_fhs_symlink_uid(root_dir):
        return False
    target = os.readlink("man", dir_fd=local_fd)
    return (
        os.path.normpath(os.path.join("/usr/local", target)) == "/usr/local/share/man"
    )


def _open_share_man(local_fd: int) -> int:
    """Check both directories without following further symlinks."""
    flags = _dir_open_flags()
    share_fd = os.open("share", flags, dir_fd=local_fd)
    try:
        return os.open("man", flags, dir_fd=share_fd)
    finally:
        os.close(share_fd)


def _canonicalize_host_dest(
    root_dir: Path,
    host_path: str,
    *,
    staged_policy: dict[str, Any] | None = None,
    allow_legacy_perl_man: bool = False,
) -> str:
    """Map permitted Perl man pages through a trusted /usr/local/man link."""
    norm_dest = _validate_abs_host_path(host_path)
    if not _eligible_man_path(norm_dest, staged_policy, allow_legacy_perl_man):
        return norm_dest

    if root_dir != Path("/") and not root_dir.exists():
        return norm_dest

    try:
        local_fd, _ = _open_dest_dir_fd(root_dir, "/usr/local", create_missing=False)
    except (FileNotFoundError, HostError):
        return norm_dest

    try:
        st = os.lstat("man", dir_fd=local_fd)
        if not _trusted_man_link(root_dir, local_fd, st):
            return norm_dest
        try:
            man_fd = _open_share_man(local_fd)
        except FileNotFoundError:
            # The installer may still need to create these directories.
            pass
        else:
            os.close(man_fd)
    except OSError:
        return norm_dest
    finally:
        os.close(local_fd)

    canonical = "/usr/local/share/man" + norm_dest[len("/usr/local/man") :]
    if staged_policy is not None:
        _resolve_staged_entry_policy(canonical, "file", staged_policy)
    return canonical


def _create_dest_component(
    parent_fd: int, part: str, host_path: str, dest: str, created: list[str]
) -> int:
    try:
        os.mkdir(part, 0o755, dir_fd=parent_fd)
        created.append(host_path)
    except FileExistsError:
        pass
    try:
        return os.open(part, _dir_open_flags(), dir_fd=parent_fd)
    except OSError as exc:
        try:
            st = os.lstat(part, dir_fd=parent_fd)
            if stat.S_ISLNK(st.st_mode):
                raise HostError(
                    f"Refusing to traverse symlinked parent directory {host_path!r} "
                    f"for destination {dest!r}"
                ) from exc
        except OSError:
            pass
        raise HostError(
            f"Destination parent component {host_path!r} is not a directory: {exc}"
        ) from exc


def _open_man_exception(
    root_dir: Path,
    parent_fd: int,
    part: str,
    host_path: str,
    norm_dir: str,
    final_dest: str | None,
    policy: dict[str, Any] | None,
    exc: OSError,
) -> int:
    """Handle the one permitted symlink after a no-follow open fails."""
    try:
        st = os.lstat(part, dir_fd=parent_fd)
    except OSError:
        raise HostError(
            f"Cannot access destination parent directory {host_path!r}: {exc}"
        ) from exc
    if not stat.S_ISLNK(st.st_mode):
        raise HostError(
            f"Destination parent component {host_path!r} is not a directory: {exc}"
        ) from exc
    if (
        host_path != "/usr/local/man"
        or final_dest is None
        or not _eligible_man_path(final_dest, policy, policy is None)
        or not _trusted_man_link(root_dir, parent_fd, st)
    ):
        raise HostError(
            f"Refusing to traverse symlinked parent directory {host_path!r} "
            f"for destination {final_dest or norm_dir!r}"
        ) from exc
    if policy is not None:
        canonical = "/usr/local/share/man" + final_dest[len("/usr/local/man") :]
        _resolve_staged_entry_policy(canonical, "file", policy)
    return _open_share_man(parent_fd)


def _open_dest_dir_fd(
    root_dir: Path,
    host_dir: str,
    *,
    create_missing: bool = False,
    staged_policy: dict[str, Any] | None = None,
    final_dest: str | None = None,
) -> tuple[int, list[str]]:
    """Walk host_dir below root_dir using O_DIRECTORY|O_NOFOLLOW on every component.

    Refuses any symlinked parent directory component (except Debian/Ubuntu's trusted
    /usr/local/man -> share/man layout for Perl man3 paths).
    """
    norm_dir = _validate_abs_host_path(host_dir)
    dir_flags = _dir_open_flags()
    cur_fd = _open_root_dir_fd(root_dir, create_missing=create_missing)
    parts = [p for p in norm_dir.lstrip("/").split("/") if p]
    cur_host = ""
    newly_created: list[str] = []

    try:
        for part in parts:
            cur_host = f"{cur_host}/{part}"
            try:
                next_fd = os.open(part, dir_flags, dir_fd=cur_fd)
            except FileNotFoundError:
                if not create_missing:
                    raise
                next_fd = _create_dest_component(
                    cur_fd, part, cur_host, final_dest or norm_dir, newly_created
                )
            except OSError as exc:
                next_fd = _open_man_exception(
                    root_dir,
                    cur_fd,
                    part,
                    cur_host,
                    norm_dir,
                    final_dest,
                    staged_policy,
                    exc,
                )
                cur_host = "/usr/local/share/man"

            os.close(cur_fd)
            cur_fd = next_fd
    except Exception:
        os.close(cur_fd)
        raise

    return cur_fd, newly_created


def _validate_dest_parent_no_symlinks(
    root_dir: Path,
    host_path: str,
    *,
    is_dir: bool = False,
    staged_policy: dict[str, Any] | None = None,
) -> None:
    """Reject symlinks anywhere in the destination parent chain."""
    norm = _validate_abs_host_path(host_path)
    dir_to_check = norm if is_dir else os.path.dirname(norm)
    if root_dir != Path("/") and not root_dir.exists():
        return
    try:
        fd, _ = _open_dest_dir_fd(
            root_dir,
            dir_to_check,
            create_missing=False,
            staged_policy=staged_policy,
            final_dest=norm,
        )
    except FileNotFoundError:
        return
    os.close(fd)


def _get_host_thread_lock(state_dir: Path) -> threading.Lock:
    resolved = state_dir.resolve()
    with _HOST_LOCKS_GUARD:
        lock = _HOST_THREAD_LOCKS.get(resolved)
        if lock is None:
            lock = threading.Lock()
            _HOST_THREAD_LOCKS[resolved] = lock
        return lock


@contextmanager
def _host_state_lock(state_dir: Path) -> Iterator[None]:
    """Serialize host deploy/uninstall transactions across threads and processes."""
    resolved = state_dir.resolve()
    tlock = _get_host_thread_lock(resolved)
    with tlock:
        lock_path = resolved / HOST_LOCK_NAME
        if lock_path.is_symlink():
            raise HostError(f"Refusing symlinked host lock file: {lock_path}")
        flags = os.O_CREAT | os.O_RDWR
        if hasattr(os, "O_NOFOLLOW"):
            flags |= os.O_NOFOLLOW
        try:
            fd = os.open(lock_path, flags, 0o600)
        except OSError as exc:
            raise HostError(
                f"Unable to open host transaction lock {lock_path}: {exc}"
            ) from exc
        try:
            os.fchmod(fd, 0o600)
            fcntl.flock(fd, fcntl.LOCK_EX)
            yield
        finally:
            try:
                fcntl.flock(fd, fcntl.LOCK_UN)
            finally:
                os.close(fd)


def _ensure_state_dir(root_dir: Path) -> Path:
    fd, _ = _open_dest_dir_fd(root_dir, STATE_DIR_HOST, create_missing=True)
    try:
        os.fchmod(fd, 0o700)
    finally:
        os.close(fd)
    return _resolve_on_root(root_dir, STATE_DIR_HOST)


def _helper_directory_mode(mode: int) -> int:
    """Allow path traversal without granting new directory listing rights."""
    allowed_reads = mode & (stat.S_IRGRP | stat.S_IROTH)
    return stat.S_IRWXU | stat.S_IXGRP | stat.S_IXOTH | allowed_reads


def write_helper_file(root_dir: Path, dest: str, data: bytes) -> Path:
    """Install the helper atomically under a previously checked parent."""
    norm = _validate_abs_host_path(dest)
    parent_fd, created = _open_dest_dir_fd(
        root_dir, os.path.dirname(norm), create_missing=True, final_dest=norm
    )
    try:
        owner_id = None
        if root_dir == Path("/"):
            owner_id = 0
            # Non-root clients must be able to locate the helper even when
            # installed with a restrictive umask. Leave existing parents alone.
            for directory in created:
                fd, _ = _open_dest_dir_fd(root_dir, directory)
                try:
                    os.fchown(fd, 0, 0)
                    os.fchmod(fd, _helper_directory_mode(os.fstat(fd).st_mode))
                finally:
                    os.close(fd)
        _write_file_atomic_in_dir_fd(
            parent_fd, os.path.basename(norm), data, 0o644, uid=owner_id, gid=owner_id
        )
    finally:
        os.close(parent_fd)
    return _resolve_on_root(root_dir, norm)


def _write_file_atomic_in_dir_fd(
    parent_fd: int,
    filename: str,
    data: bytes,
    mode: int,
    *,
    uid: int | None = None,
    gid: int | None = None,
    allow_special_bits: bool = False,
) -> None:
    tmp_name = f".{filename}.{secrets.token_hex(6)}.tmp"
    clean_mode = (mode & 0o7777) if allow_special_bits else (mode & 0o777)
    fd = os.open(
        tmp_name,
        os.O_WRONLY | os.O_CREAT | os.O_EXCL,
        clean_mode & 0o777,
        dir_fd=parent_fd,
    )
    try:
        os.fchmod(fd, clean_mode)
        if uid is not None and gid is not None and os.geteuid() == 0:
            os.fchown(fd, uid, gid)
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp_name, filename, src_dir_fd=parent_fd, dst_dir_fd=parent_fd)
    except Exception:
        try:
            os.unlink(tmp_name, dir_fd=parent_fd)
        except OSError:
            pass
        raise


def _write_file_from_path_atomic_in_dir_fd(
    parent_fd: int,
    filename: str,
    src_path: Path,
    mode: int,
    *,
    uid: int | None = None,
    gid: int | None = None,
    allow_special_bits: bool = False,
) -> None:
    tmp_name = f".{filename}.{secrets.token_hex(6)}.tmp"
    clean_mode = (mode & 0o7777) if allow_special_bits else (mode & 0o777)
    fd = os.open(
        tmp_name,
        os.O_WRONLY | os.O_CREAT | os.O_EXCL,
        clean_mode & 0o777,
        dir_fd=parent_fd,
    )
    try:
        os.fchmod(fd, clean_mode)
        if uid is not None and gid is not None and os.geteuid() == 0:
            os.fchown(fd, uid, gid)
        with os.fdopen(fd, "wb") as dst_f, src_path.open("rb") as src_f:
            while True:
                chunk = src_f.read(_IO_CHUNK_SIZE)
                if not chunk:
                    break
                dst_f.write(chunk)
            dst_f.flush()
            os.fsync(dst_f.fileno())
        os.replace(tmp_name, filename, src_dir_fd=parent_fd, dst_dir_fd=parent_fd)
    except Exception:
        try:
            os.unlink(tmp_name, dir_fd=parent_fd)
        except OSError:
            pass
        raise


def _write_symlink_atomic_in_dir_fd(
    parent_fd: int,
    filename: str,
    link_target: str,
) -> None:
    tmp_name = f".{filename}.{secrets.token_hex(6)}.tmp"
    try:
        os.symlink(link_target, tmp_name, dir_fd=parent_fd)
        os.replace(tmp_name, filename, src_dir_fd=parent_fd, dst_dir_fd=parent_fd)
    except Exception:
        try:
            os.unlink(tmp_name, dir_fd=parent_fd)
        except OSError:
            pass
        raise


def _write_file_atomic(
    dest: Path,
    data: bytes,
    mode: int,
    *,
    uid: int | None = None,
    gid: int | None = None,
    allow_special_bits: bool = False,
) -> None:
    dest.parent.mkdir(parents=True, exist_ok=True)
    parent_fd = os.open(dest.parent, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
    try:
        _write_file_atomic_in_dir_fd(
            parent_fd,
            dest.name,
            data,
            mode,
            uid=uid,
            gid=gid,
            allow_special_bits=allow_special_bits,
        )
    finally:
        os.close(parent_fd)


def _write_dest_file_atomic(
    root_dir: Path,
    host_path: str,
    data: bytes,
    mode: int,
    *,
    uid: int | None = None,
    gid: int | None = None,
    allow_special_bits: bool = False,
    staged_policy: dict[str, Any] | None = None,
    created_dirs: list[str] | None = None,
) -> None:
    norm = _validate_abs_host_path(host_path)
    parent_fd, newly_created = _open_dest_dir_fd(
        root_dir,
        os.path.dirname(norm),
        create_missing=True,
        staged_policy=staged_policy,
        final_dest=norm,
    )
    try:
        if created_dirs is not None:
            seen = set(created_dirs)
            for d in newly_created:
                if d not in seen:
                    created_dirs.append(d)
                    seen.add(d)
        _write_file_atomic_in_dir_fd(
            parent_fd,
            os.path.basename(norm),
            data,
            mode,
            uid=uid,
            gid=gid,
            allow_special_bits=allow_special_bits,
        )
    finally:
        os.close(parent_fd)


def _write_dest_file_from_path_atomic(
    root_dir: Path,
    host_path: str,
    src_path: Path,
    mode: int,
    *,
    uid: int | None = None,
    gid: int | None = None,
    allow_special_bits: bool = False,
    staged_policy: dict[str, Any] | None = None,
    created_dirs: list[str] | None = None,
) -> None:
    norm = _validate_abs_host_path(host_path)
    parent_fd, newly_created = _open_dest_dir_fd(
        root_dir,
        os.path.dirname(norm),
        create_missing=True,
        staged_policy=staged_policy,
        final_dest=norm,
    )
    try:
        if created_dirs is not None:
            seen = set(created_dirs)
            for d in newly_created:
                if d not in seen:
                    created_dirs.append(d)
                    seen.add(d)
        _write_file_from_path_atomic_in_dir_fd(
            parent_fd,
            os.path.basename(norm),
            src_path,
            mode,
            uid=uid,
            gid=gid,
            allow_special_bits=allow_special_bits,
        )
    finally:
        os.close(parent_fd)


def _write_dest_symlink_atomic(
    root_dir: Path,
    host_path: str,
    link_target: str,
    *,
    staged_policy: dict[str, Any] | None = None,
    created_dirs: list[str] | None = None,
) -> None:
    norm = _validate_abs_host_path(host_path)
    parent_fd, newly_created = _open_dest_dir_fd(
        root_dir,
        os.path.dirname(norm),
        create_missing=True,
        staged_policy=staged_policy,
        final_dest=norm,
    )
    try:
        if created_dirs is not None:
            seen = set(created_dirs)
            for d in newly_created:
                if d not in seen:
                    created_dirs.append(d)
                    seen.add(d)
        _write_symlink_atomic_in_dir_fd(
            parent_fd,
            os.path.basename(norm),
            link_target,
        )
    finally:
        os.close(parent_fd)


def _unlink_dest_path(root_dir: Path, host_path: str) -> bool:
    norm = _canonicalize_host_dest(
        root_dir, _validate_abs_host_path(host_path), allow_legacy_perl_man=True
    )
    try:
        parent_fd, _ = _open_dest_dir_fd(
            root_dir,
            os.path.dirname(norm),
            create_missing=False,
            final_dest=norm,
        )
    except FileNotFoundError:
        return False
    try:
        try:
            os.unlink(os.path.basename(norm), dir_fd=parent_fd)
            return True
        except FileNotFoundError:
            return False
    finally:
        os.close(parent_fd)


def _rmdir_dest_dir_if_empty(root_dir: Path, host_dir: str) -> None:
    norm = _canonicalize_host_dest(
        root_dir, _validate_abs_host_path(host_dir), allow_legacy_perl_man=True
    )
    if norm == "/":
        return
    try:
        parent_fd, _ = _open_dest_dir_fd(
            root_dir,
            os.path.dirname(norm),
            create_missing=False,
            final_dest=norm,
        )
    except (FileNotFoundError, HostError):
        return
    try:
        name = os.path.basename(norm)
        try:
            st = os.lstat(name, dir_fd=parent_fd)
        except OSError:
            return
        if stat.S_ISDIR(st.st_mode):
            try:
                os.rmdir(name, dir_fd=parent_fd)
            except OSError:
                pass
    finally:
        os.close(parent_fd)


def _write_private_json(path: Path, payload: dict[str, Any]) -> None:
    encoded = (json.dumps(payload, indent=2, sort_keys=True) + "\n").encode("utf-8")
    _write_file_atomic(path, encoded, 0o600)


def _read_json_if_exists(path: Path) -> dict[str, Any] | None:
    if path.is_symlink():
        raise HostError(f"Refusing symlinked JSON state file: {path}")
    if not path.is_file():
        return None
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise HostError(f"Malformed JSON state file: {path}")
    return data


def _collect_missing_dirs(root_dir: Path, host_dirs: list[str]) -> list[str]:
    missing: list[str] = []
    seen: set[str] = set()
    for raw_dir in host_dirs:
        norm = _validate_abs_host_path(raw_dir)
        parts_to_create: list[str] = []
        cursor = norm
        while cursor and cursor != "/":
            fs_path = _resolve_on_root(root_dir, cursor)
            if fs_path.exists() or fs_path.is_symlink():
                break
            parts_to_create.append(cursor)
            parent = os.path.dirname(cursor)
            if parent == cursor:
                break
            cursor = parent
        for d in reversed(parts_to_create):
            if d not in seen:
                missing.append(d)
                seen.add(d)
    return missing


def _ensure_dirs_tracked(
    root_dir: Path,
    host_dirs: list[str],
    created_dirs: list[str],
    *,
    staged_policy: dict[str, Any] | None = None,
) -> None:
    seen = set(created_dirs)
    for raw_dir in host_dirs:
        fd, newly_created = _open_dest_dir_fd(
            root_dir,
            raw_dir,
            create_missing=True,
            staged_policy=staged_policy,
        )
        os.close(fd)
        for d in newly_created:
            if d not in seen:
                created_dirs.append(d)
                seen.add(d)


def _backup_existing_path(
    fs_target: Path,
    host_path: str,
    backups_dir: Path,
    install_id: str,
) -> tuple[str, dict[str, Any]]:
    st = os.lstat(fs_target)
    key_hash = hashlib.sha256(host_path.encode("utf-8")).hexdigest()[:24]
    rel = f"{install_id}/{key_hash}"
    backup_file = backups_dir / rel
    backup_file.parent.mkdir(parents=True, exist_ok=True)
    os.chmod(backup_file.parent, 0o700)

    if stat.S_ISLNK(st.st_mode):
        link_target = os.readlink(fs_target)
        meta: dict[str, Any] = {
            "kind": "symlink",
            "link_target": link_target,
            "mode": stat.S_IMODE(st.st_mode),
            "uid": st.st_uid,
            "gid": st.st_gid,
        }
        return rel, meta

    if stat.S_ISREG(st.st_mode):
        h = hashlib.sha256()
        tmp_name = f".{backup_file.name}.{secrets.token_hex(6)}.tmp"
        parent_fd = os.open(
            backup_file.parent, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0)
        )
        try:
            dst_fd = os.open(
                tmp_name,
                os.O_WRONLY | os.O_CREAT | os.O_EXCL,
                0o600,
                dir_fd=parent_fd,
            )
            try:
                os.fchmod(dst_fd, 0o600)
                with os.fdopen(dst_fd, "wb") as dst_f, fs_target.open("rb") as src_f:
                    while True:
                        chunk = src_f.read(_IO_CHUNK_SIZE)
                        if not chunk:
                            break
                        h.update(chunk)
                        dst_f.write(chunk)
                    dst_f.flush()
                    os.fsync(dst_f.fileno())
                os.replace(
                    tmp_name,
                    backup_file.name,
                    src_dir_fd=parent_fd,
                    dst_dir_fd=parent_fd,
                )
            except Exception:
                try:
                    os.unlink(tmp_name, dir_fd=parent_fd)
                except OSError:
                    pass
                raise
        finally:
            os.close(parent_fd)
        meta = {
            "kind": "file",
            "sha256": h.hexdigest(),
            "mode": stat.S_IMODE(st.st_mode),
            "uid": st.st_uid,
            "gid": st.st_gid,
        }
        return rel, meta

    raise HostError(f"Cannot back up non-regular path {host_path}")


def _restore_from_backup(
    root_dir: Path,
    host_path: str,
    backups_dir: Path,
    backup_rel: str,
    backup_meta: dict[str, Any],
) -> None:
    eff_path = _canonicalize_host_dest(
        root_dir, _validate_abs_host_path(host_path), allow_legacy_perl_man=True
    )
    kind = backup_meta.get("kind")
    if kind == "symlink":
        link_target = str(backup_meta["link_target"])
        _write_dest_symlink_atomic(root_dir, eff_path, link_target)
        return
    if kind == "file":
        backup_file = backups_dir / backup_rel
        if not backup_file.is_file():
            raise HostError(f"Backup file missing: {backup_file}")
        expected_sha = backup_meta.get("sha256")
        if expected_sha and not hmac.compare_digest(
            _sha256_file(backup_file), str(expected_sha)
        ):
            raise HostError(f"Backup digest mismatch for {backup_file}")
        mode = int(backup_meta.get("mode", 0o644))
        uid = int(backup_meta["uid"]) if "uid" in backup_meta else None
        gid = int(backup_meta["gid"]) if "gid" in backup_meta else None
        _write_dest_file_from_path_atomic(
            root_dir,
            eff_path,
            backup_file,
            mode,
            uid=uid,
            gid=gid,
            allow_special_bits=True,
        )
        return
    raise HostError(f"Unknown backup kind {kind!r}")


def _matches_installed(
    fs_target: Path,
    entry: dict[str, Any],
    *,
    check_owner: bool = False,
) -> bool:
    if not fs_target.exists() and not fs_target.is_symlink():
        return True
    kind = entry.get("kind")
    if kind == "symlink":
        return fs_target.is_symlink() and os.readlink(fs_target) == entry.get(
            "link_target"
        )
    if kind == "file":
        try:
            st = os.lstat(fs_target)
        except OSError:
            return False
        if not stat.S_ISREG(st.st_mode):
            return False
        if "mode" in entry and stat.S_IMODE(st.st_mode) != (
            int(entry["mode"]) & 0o7777
        ):
            return False
        if check_owner:
            if "uid" in entry and st.st_uid != int(entry["uid"]):
                return False
            if "gid" in entry and st.st_gid != int(entry["gid"]):
                return False
        actual = _sha256_file(fs_target)
        expected = str(entry.get("sha256", ""))
        return hmac.compare_digest(actual, expected)
    return False


def _matches_existing_backup(
    fs_target: Path,
    backup_meta: dict[str, Any],
    *,
    check_owner: bool = False,
) -> bool:
    if not fs_target.exists() and not fs_target.is_symlink():
        return False
    return _matches_installed(fs_target, backup_meta, check_owner=check_owner)


def _record_recovery_entry(
    state_dir: Path,
    backups_dir: Path,
    host_path: str,
    backup_rel: str,
    backup_meta: dict[str, Any],
    reason: str,
) -> str:
    recovery_path = state_dir / RECOVERY_NAME
    recovery = _read_json_if_exists(recovery_path) or {
        "format_version": FORMAT_VERSION,
        "entries": [],
    }
    rec_backups = state_dir / RECOVERY_BACKUPS_DIR_NAME
    rec_backups.mkdir(parents=True, exist_ok=True)
    os.chmod(rec_backups, 0o700)

    timestamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    rec_id = f"{timestamp}-{secrets.token_hex(4)}"
    preserved_backup_path = ""
    if backup_meta.get("kind") == "file":
        src_backup = backups_dir / backup_rel
        dst_backup = rec_backups / rec_id
        if src_backup.is_file():
            parent_fd = os.open(
                dst_backup.parent, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0)
            )
            try:
                _write_file_from_path_atomic_in_dir_fd(
                    parent_fd, dst_backup.name, src_backup, 0o600
                )
            finally:
                os.close(parent_fd)
            preserved_backup_path = str(dst_backup)
    entry = {
        "id": rec_id,
        "host_path": host_path,
        "backup_path": preserved_backup_path,
        "backup_meta": backup_meta,
        "reason": reason,
        "recorded_at": datetime.now(timezone.utc).isoformat(),
    }
    entries = recovery.setdefault("entries", [])
    if isinstance(entries, list):
        entries.append(entry)
    _write_private_json(recovery_path, recovery)
    return preserved_backup_path


# ---------------------------------------------------------------------------
# Staged destination policy & zero-TOCTOU readers
# ---------------------------------------------------------------------------


def _policy_dirs(paths: list[str] | None) -> list[str]:
    normalized = (_validate_abs_host_path(str(path)) for path in paths or [])
    return [path for path in normalized if path not in _FORBIDDEN_PREFIX_ROOTS]


def _policy_prefix(key: str, value: str) -> str:
    path = _validate_abs_host_path(str(value))
    if path in _FORBIDDEN_PREFIX_ROOTS:
        raise HostError(f"Refusing overly broad {key} {path!r}")
    return path


def _build_staged_policy(payload: dict[str, Any]) -> dict[str, Any]:
    core_meta = payload.get("core_meta") or {}
    raw_policy = payload.get("staged_policy") or {}

    def setting(key: str, default: str) -> str:
        return str(raw_policy.get(key) or core_meta.get(key) or default)

    sbin_path = _validate_abs_host_path(setting("sbin_path", "/usr/sbin/nginx"))
    config_prefix = _policy_prefix(
        "config_prefix", setting("config_prefix", "/etc/nginx")
    )
    modules_path = _policy_prefix(
        "modules_path", setting("modules_path", "/usr/lib/nginx/modules")
    )
    flavor = setting("flavor", "vanilla")
    allow_libmaxminddb = bool(raw_policy.get("allow_libmaxminddb", False))
    mmdb_prefix = _validate_abs_host_path(
        str(raw_policy.get("libmaxminddb_prefix") or "/usr/local")
    )
    if mmdb_prefix == "/":
        raise HostError("Refusing '/' as libmaxminddb_prefix")

    allow_perl_module = bool(raw_policy.get("allow_perl_module", False))
    perl_modules_path_raw = raw_policy.get("perl_modules_path")
    perl_modules_path: str | None = None
    if perl_modules_path_raw:
        perl_modules_path = _policy_prefix("perl_modules_path", perl_modules_path_raw)
    perl_dirs = _policy_dirs(raw_policy.get("perl_dirs"))
    perl_man_dirs = _policy_dirs(raw_policy.get("perl_man_dirs"))

    return {
        "sbin_path": sbin_path,
        "config_prefix": config_prefix,
        "modules_path": modules_path,
        "flavor": flavor,
        "allow_libmaxminddb": allow_libmaxminddb,
        "libmaxminddb_prefix": mmdb_prefix,
        "allow_perl_module": allow_perl_module,
        "perl_modules_path": perl_modules_path,
        "perl_dirs": perl_dirs,
        "perl_man_dirs": perl_man_dirs,
    }


def _mmdb_file_mode(norm_dest: str, kind: str, mmdb_prefix: str) -> int | None:
    if norm_dest.startswith(f"{mmdb_prefix}/"):
        rel = norm_dest[len(mmdb_prefix) + 1 :]
        if rel == "bin/mmdblookup":
            if kind != "file":
                raise HostError(f"Staged binary {norm_dest!r} must be a regular file")
            return 0o755
        if _MMDB_LIB_RE.match(rel) or _MMDB_PC_RE.match(rel):
            return 0o644
        if rel in ("include/maxminddb.h", "include/maxminddb_config.h"):
            if kind != "file":
                raise HostError(f"Staged header {norm_dest!r} must be a regular file")
            return 0o644
        if (
            _MMDB_MAN1_RE.match(rel)
            or _MMDB_MAN3_RE.match(rel)
            or _MMDB_DOC_RE.match(rel)
        ):
            return 0o644
    return None


def _perl_file_mode(norm_dest: str, kind: str, policy: dict[str, Any]) -> int | None:
    if kind != "file":
        raise HostError(
            f"Staged Perl module artifact {norm_dest!r} must be a regular file"
        )
    perl_modules_path: str | None = policy["perl_modules_path"]
    if perl_modules_path and norm_dest.startswith(f"{perl_modules_path}/"):
        rel = norm_dest[len(perl_modules_path) + 1 :]
        if rel in _PERL_ALLOWED_REL:
            return 0o644
    for pdir in policy["perl_dirs"]:
        if norm_dest.startswith(f"{pdir}/"):
            rel = norm_dest[len(pdir) + 1 :]
            if rel in _PERL_ALLOWED_REL:
                return 0o644
    for mdir in policy["perl_man_dirs"]:
        if norm_dest == f"{mdir}/nginx.3pm":
            return 0o644
    if _PERL_LIB_PATH_RE.match(norm_dest) or _PERL_MAN3_PATH_RE.match(norm_dest):
        return 0o644
    return None


def _resolve_staged_entry_policy(
    norm_dest: str, kind: str, policy: dict[str, Any]
) -> int:
    """Validate the staged destination and derive its POSIX mode."""
    sbin_path: str = policy["sbin_path"]
    config_prefix: str = policy["config_prefix"]
    modules_path: str = policy["modules_path"]
    flavor: str = policy["flavor"]

    if norm_dest == sbin_path:
        if kind != "file":
            raise HostError(f"Staged nginx binary {norm_dest!r} must be a regular file")
        return 0o755

    if norm_dest.startswith(f"{config_prefix}/"):
        rel = norm_dest[len(config_prefix) + 1 :]
        if flavor == "openresty" and os.path.dirname(rel) in (
            "bin",
            "luajit/bin",
            "nginx/sbin",
        ):
            return 0o755
        return 0o644

    if norm_dest.startswith(f"{modules_path}/"):
        basename = os.path.basename(norm_dest)
        if basename.endswith(".so") or ".so." in basename:
            return 0o644
        raise HostError(
            f"Staged file {norm_dest!r} under modules_path must be a "
            "shared module (.so)"
        )

    if policy["allow_libmaxminddb"]:
        mode = _mmdb_file_mode(norm_dest, kind, policy["libmaxminddb_prefix"])
        if mode is not None:
            return mode
    if policy["allow_perl_module"]:
        mode = _perl_file_mode(norm_dest, kind, policy)
        if mode is not None:
            return mode

    raise HostError(
        f"Staged destination {norm_dest!r} is outside permitted installation paths"
    )


def _validate_staged_symlink_target(
    norm_dest: str, link_target: str, policy: dict[str, Any]
) -> None:
    if not link_target or any(c in link_target for c in ("\x00", "\n", "\r")):
        raise HostError(f"Invalid symlink target for {norm_dest!r}: {link_target!r}")
    if link_target.startswith("/"):
        resolved_target = _validate_abs_host_path(link_target)
    else:
        resolved_target = _validate_abs_host_path(
            os.path.normpath(os.path.join(os.path.dirname(norm_dest), link_target))
        )
    try:
        _resolve_staged_entry_policy(resolved_target, "file", policy)
    except HostError as exc:
        raise HostError(
            f"Staged symlink {norm_dest!r} -> {link_target!r} "
            "resolves outside permitted installation paths"
        ) from exc


def _open_stage_parent_dir_fd(
    stage_root: Path, rel_parts: tuple[str, ...]
) -> tuple[int, str]:
    if not rel_parts:
        raise HostError("Staged relative path must not be empty")
    if stage_root.is_symlink():
        raise HostError(f"Refusing to read from symlinked stage_dir: {stage_root}")
    dir_flags = _dir_open_flags()

    try:
        cur_fd = os.open(stage_root, dir_flags)
    except OSError as exc:
        raise HostError(f"Cannot open stage directory {stage_root}: {exc}") from exc

    try:
        for part in rel_parts[:-1]:
            if part in ("", ".", ".."):
                raise HostError(f"Unsafe staged path component: {part!r}")
            try:
                next_fd = os.open(part, dir_flags, dir_fd=cur_fd)
            except OSError as exc:
                raise HostError(
                    f"Unsafe or missing staged directory component {part!r}: {exc}"
                ) from exc
            os.close(cur_fd)
            cur_fd = next_fd
    except Exception:
        os.close(cur_fd)
        raise
    return cur_fd, rel_parts[-1]


def _stream_fd_to_private_file(
    src_fd: int,
    verified_dir: Path,
) -> tuple[Path, str, int]:
    """Stream an open file descriptor into a private 0600 file under verified_dir.

    Always closes src_fd. Returns (private_path, sha256_hex, size_bytes).
    """
    dst_path = verified_dir / f"blob-{secrets.token_hex(8)}"
    dst_fd = os.open(dst_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    h = hashlib.sha256()
    total = 0
    try:
        os.fchmod(dst_fd, 0o600)
        with os.fdopen(src_fd, "rb") as src_f, os.fdopen(dst_fd, "wb") as dst_f:
            src_fd = -1
            dst_fd = -1
            while True:
                chunk = src_f.read(_IO_CHUNK_SIZE)
                if not chunk:
                    break
                h.update(chunk)
                dst_f.write(chunk)
                total += len(chunk)
            dst_f.flush()
    except Exception:
        if src_fd >= 0:
            try:
                os.close(src_fd)
            except OSError:
                pass
        if dst_fd >= 0:
            try:
                os.close(dst_fd)
            except OSError:
                pass
        dst_path.unlink(missing_ok=True)
        raise
    return dst_path, h.hexdigest(), total


def _stage_file_verified(
    stage_root: Path,
    norm_host_path: str,
    expected_sha256: str,
    verified_dir: Path,
) -> tuple[Path, str, int]:
    rel_parts = tuple(p for p in norm_host_path.lstrip("/").split("/") if p)
    parent_fd, filename = _open_stage_parent_dir_fd(stage_root, rel_parts)
    file_flags = os.O_RDONLY
    if hasattr(os, "O_NOFOLLOW"):
        file_flags |= os.O_NOFOLLOW
    try:
        try:
            file_fd = os.open(filename, file_flags, dir_fd=parent_fd)
        except OSError as exc:
            raise HostError(
                f"Staged file missing or symlinked ({norm_host_path}): {exc}"
            ) from exc
    finally:
        os.close(parent_fd)

    try:
        st = os.fstat(file_fd)
        if not stat.S_ISREG(st.st_mode):
            os.close(file_fd)
            raise HostError(f"Staged path is not a regular file: {norm_host_path}")
    except HostError:
        raise
    except Exception:
        try:
            os.close(file_fd)
        except OSError:
            pass
        raise

    private_path, actual_sha, size = _stream_fd_to_private_file(file_fd, verified_dir)
    if not expected_sha256 or not hmac.compare_digest(actual_sha, expected_sha256):
        private_path.unlink(missing_ok=True)
        raise HostError(f"Staged file checksum mismatch: {norm_host_path}")
    return private_path, actual_sha, size


def _read_staged_symlink_verified(
    stage_root: Path, norm_host_path: str, expected_target: str
) -> str:
    rel_parts = tuple(p for p in norm_host_path.lstrip("/").split("/") if p)
    parent_fd, filename = _open_stage_parent_dir_fd(stage_root, rel_parts)
    try:
        try:
            actual_target = os.readlink(filename, dir_fd=parent_fd)
        except OSError as exc:
            raise HostError(
                f"Staged symlink missing ({norm_host_path}): {exc}"
            ) from exc
    finally:
        os.close(parent_fd)
    if actual_target != expected_target:
        raise HostError(f"Staged symlink target mismatch: {norm_host_path}")
    return actual_target


def _stage_extra_file_verified(
    src_path: Path,
    expected_sha256: str | None,
    verified_dir: Path,
) -> tuple[Path, str, int]:
    flags = os.O_RDONLY
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    try:
        fd = os.open(src_path, flags)
    except OSError as exc:
        raise HostError(
            f"Extra source file missing or inaccessible ({src_path}): {exc}"
        ) from exc
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            os.close(fd)
            raise HostError(f"Extra source path is not a regular file: {src_path}")
    except HostError:
        raise
    except Exception:
        try:
            os.close(fd)
        except OSError:
            pass
        raise

    private_path, actual_sha, size = _stream_fd_to_private_file(fd, verified_dir)
    if expected_sha256 and not hmac.compare_digest(actual_sha, expected_sha256):
        private_path.unlink(missing_ok=True)
        raise HostError(f"Extra file checksum mismatch: {src_path}")
    return private_path, actual_sha, size


def _stage_inline_bytes(raw_bytes: bytes, verified_dir: Path) -> tuple[Path, str, int]:
    dst_path = verified_dir / f"inline-{secrets.token_hex(8)}"
    dst_fd = os.open(dst_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        os.fchmod(dst_fd, 0o600)
        with os.fdopen(dst_fd, "wb") as dst_f:
            dst_fd = -1
            dst_f.write(raw_bytes)
            dst_f.flush()
    except Exception:
        if dst_fd >= 0:
            try:
                os.close(dst_fd)
            except OSError:
                pass
        dst_path.unlink(missing_ok=True)
        raise
    return dst_path, hashlib.sha256(raw_bytes).hexdigest(), len(raw_bytes)


# ---------------------------------------------------------------------------
# Pure-Python ELF DT_NEEDED inspection & host runtime library verification
# ---------------------------------------------------------------------------


def _read_c_string(buf: bytes, offset: int) -> str:
    if offset < 0 or offset >= len(buf):
        return ""
    end = buf.find(b"\x00", offset)
    if end == -1:
        end = len(buf)
    return buf[offset:end].decode("utf-8", errors="replace")


class _ElfReader:
    """Read dynamic library metadata from a seekable ELF file or memory buffer."""

    def __init__(self, stream: BinaryIO, size: int, endian: str, is_64: bool):
        self.stream = stream
        self.size = size
        # Keep only type, file offset, size and string table link.
        self.section = struct.Struct(
            endian + ("4xI16xQQI20x" if is_64 else "4xI8xIII12x")
        )
        # Program headers supply type, file offset, virtual address and file size.
        self.program = struct.Struct(endian + ("I4xQQ8xQ16x" if is_64 else "III4xI12x"))
        self.dynamic = struct.Struct(endian + ("qQ" if is_64 else "iI"))

    def read_at(self, offset: int, size: int) -> bytes:
        if offset < 0 or size <= 0 or offset + size > self.size:
            return b""
        self.stream.seek(offset)
        return self.stream.read(size)

    def headers(
        self, layout: struct.Struct, offset: int, stride: int, count: int
    ) -> Iterator[tuple[int, int, int, int]]:
        if not offset or stride < layout.size:
            return
        for index in range(count):
            data = self.read_at(offset + index * stride, layout.size)
            if len(data) != layout.size:
                break
            kind, start, third, fourth = layout.unpack(data)
            yield kind, start, third, fourth

    def dynamic_entries(self, offset: int, size: int) -> list[tuple[int, int]]:
        entries: list[tuple[int, int]] = []
        stride = self.dynamic.size
        end = min(self.size, offset + size)
        for pos in range(offset, end - stride + 1, stride):
            data = self.read_at(pos, stride)
            if len(data) != stride:
                break
            tag, value = self.dynamic.unpack(data)
            if tag == 0:  # DT_NULL
                break
            entries.append((tag, value))
        return entries

    def from_sections(
        self, offset: int, stride: int, count: int
    ) -> tuple[list[tuple[int, int]], bytes]:
        sections = list(self.headers(self.section, offset, stride, count))
        for kind, start, size, link in sections:
            if kind != 6:  # SHT_DYNAMIC
                continue
            strings = b""
            if link < len(sections):
                _, str_offset, str_size, _ = sections[link]
                strings = self.read_at(str_offset, str_size)
            return self.dynamic_entries(start, size), strings
        return [], b""

    def from_segments(
        self, offset: int, stride: int, count: int
    ) -> tuple[list[tuple[int, int]], bytes]:
        """Locate the string table via PT_LOAD when section headers are absent."""
        loads: list[tuple[int, int, int]] = []
        dynamic = None
        for kind, start, address, size in self.headers(
            self.program, offset, stride, count
        ):
            if kind == 1:  # PT_LOAD
                loads.append((address, start, size))
            elif kind == 2:  # PT_DYNAMIC
                dynamic = start, size
        if dynamic is None:
            return [], b""
        entries = self.dynamic_entries(*dynamic)
        tags = dict(entries)
        str_addr = tags.get(5)  # DT_STRTAB
        str_size = tags.get(10)  # DT_STRSZ
        if str_addr is not None and str_size is not None:
            for address, start, size in loads:
                if address <= str_addr < address + size:
                    return entries, self.read_at(start + str_addr - address, str_size)
        return entries, b""


def _elf_dependencies(stream: BinaryIO, size: int) -> tuple[list[str], list[str]]:
    hdr = stream.read(64)
    if len(hdr) < 52 or hdr[:4] != b"\x7fELF":
        return [], []
    if hdr[4] not in (1, 2) or hdr[5] not in (1, 2):
        return [], []
    endian = "<" if hdr[5] == 1 else ">"
    is_64 = hdr[4] == 2
    if is_64 and len(hdr) < 64:
        return [], []
    offsets = "QQ" if is_64 else "II"
    phoff, shoff = struct.unpack_from(endian + offsets, hdr, 32 if is_64 else 28)
    phstride, phnum, shstride, shnum = struct.unpack_from(
        endian + "HHHH", hdr, 54 if is_64 else 42
    )
    reader = _ElfReader(stream, size, endian, is_64)
    entries, strings = reader.from_sections(shoff, shstride, shnum)
    if not entries:
        entries, strings = reader.from_segments(phoff, phstride, phnum)
    return _elf_names(entries, strings)


def _elf_names(
    dyn_entries: list[tuple[int, int]], strtab_bytes: bytes
) -> tuple[list[str], list[str]]:
    needed: list[str] = []
    rpaths: list[str] = []
    for d_tag, d_val in dyn_entries:
        if d_tag == 1:
            name = _read_c_string(strtab_bytes, d_val)
            if name and name not in needed:
                needed.append(name)
        elif d_tag in (15, 29):
            raw_rp = _read_c_string(strtab_bytes, d_val)
            for part in raw_rp.split(":"):
                cleaned = part.strip()
                if cleaned and cleaned not in rpaths:
                    rpaths.append(cleaned)
    return needed, rpaths


def _parse_elf_needed_libraries(data: bytes) -> tuple[list[str], list[str]]:
    return _elf_dependencies(io.BytesIO(data), len(data))


def _parse_elf_needed_libraries_from_file(path: Path) -> tuple[list[str], list[str]]:
    """Parse ELF DT_NEEDED and DT_RPATH/DT_RUNPATH entries via bounded file seeks."""
    try:
        file_size = path.stat().st_size
    except OSError:
        return [], []
    if file_size < 52:
        return [], []

    with path.open("rb") as f:
        return _elf_dependencies(f, file_size)


def _ld_conf_includes(root_dir: Path, host_conf: str, pattern: str) -> Iterator[str]:
    if not pattern.startswith("/"):
        pattern = os.path.join(os.path.dirname(host_conf), pattern)
    norm_pat = os.path.normpath(pattern)
    if ".." in Path(norm_pat).parts:
        return
    fs_pat = (
        norm_pat
        if root_dir == Path("/")
        else str(root_dir.resolve() / norm_pat.lstrip("/"))
    )
    for match in sorted(glob.glob(fs_pat)):
        if root_dir == Path("/"):
            yield match
        else:
            try:
                rel = Path(match).resolve().relative_to(root_dir.resolve())
                yield "/" + rel.as_posix()
            except ValueError:
                continue


def _parse_ld_so_conf_dirs(root_dir: Path) -> list[str]:
    dirs: list[str] = []
    visited: set[str] = set()

    def _walk_conf(host_conf: str) -> None:
        if host_conf in visited:
            return
        visited.add(host_conf)
        try:
            fs_conf = _resolve_on_root(root_dir, host_conf)
        except HostError:
            return
        if not fs_conf.is_file():
            return
        try:
            lines = fs_conf.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            return
        for raw_line in lines:
            line = raw_line.split("#", 1)[0].strip()
            if not line:
                continue
            if line.startswith("include "):
                pattern = line[len("include ") :].strip()
                for include in _ld_conf_includes(root_dir, host_conf, pattern):
                    _walk_conf(include)
            elif line.startswith("/") and ".." not in Path(line).parts:
                norm_dir = os.path.normpath(line)
                if norm_dir not in dirs:
                    dirs.append(norm_dir)

    _walk_conf("/etc/ld.so.conf")
    conf_d_fs = _resolve_on_root(root_dir, "/etc/ld.so.conf.d")
    if conf_d_fs.is_dir():
        for entry in sorted(conf_d_fs.glob("*.conf")):
            _walk_conf(f"/etc/ld.so.conf.d/{entry.name}")
    return dirs


def _library_link_target(root_dir: Path, norm_cur: str, target: str) -> str | None:
    if not target or "\x00" in target:
        return None
    if target.startswith("/"):
        if ".." in Path(target).parts:
            return None
        return os.path.normpath(target)
    parent_parts = [p for p in os.path.dirname(norm_cur).lstrip("/").split("/") if p]
    for seg in target.split("/"):
        if seg in ("", "."):
            continue
        if seg == "..":
            if not parent_parts:
                if root_dir != Path("/"):
                    return None
                continue
            parent_parts.pop()
        else:
            parent_parts.append(seg)
    return "/" + "/".join(parent_parts)


def _is_usable_library_entry(root_dir: Path, norm_dir: str, name: str) -> bool:
    """Accept only library entries resolving to regular files under root_dir."""
    cur_host = f"{norm_dir.rstrip('/')}/{name}"
    for _ in range(16):
        try:
            norm_cur = _validate_abs_host_path(cur_host)
            fs_cur = _resolve_on_root(root_dir, norm_cur)
        except HostError:
            return False
        try:
            st = os.lstat(fs_cur)
        except OSError:
            return False
        if stat.S_ISREG(st.st_mode):
            return True
        if not stat.S_ISLNK(st.st_mode):
            return False
        try:
            target = os.readlink(fs_cur)
        except OSError:
            return False
        resolved = _library_link_target(root_dir, norm_cur, target)
        if resolved is None:
            return False
        cur_host = resolved
    return False


def _cached_sonames(payload: dict[str, Any]) -> set[str]:
    available: set[str] = set()
    ldconfig_bin = payload.get("ldconfig_bin") or shutil.which("ldconfig")
    if ldconfig_bin:
        proc = _run_argv([str(ldconfig_bin), "-p"], check=False)
        if proc.returncode == 0:
            for line in proc.stdout.splitlines():
                if " => " not in line:
                    continue
                left, right = line.split(" => ", 1)
                soname = left.strip().split(" ", 1)[0].strip()
                lib_path = right.strip()
                if soname and lib_path and os.path.isfile(lib_path):
                    available.add(soname)
    return available


def _library_search_dirs(root_dir: Path, extra_rpath_dirs: list[str]) -> list[str]:
    search_dirs: list[str] = [
        "/lib",
        "/usr/lib",
        "/usr/local/lib",
        "/lib64",
        "/usr/lib64",
        *_parse_ld_so_conf_dirs(root_dir),
        *extra_rpath_dirs,
    ]
    for base in ("/lib", "/usr/lib"):
        fs_base = _resolve_on_root(root_dir, base)
        if fs_base.is_dir():
            try:
                for child in fs_base.iterdir():
                    if child.is_dir() and "-linux-" in child.name:
                        search_dirs.append(f"{base}/{child.name}")
            except OSError:
                pass
    return search_dirs


def _collect_available_sonames(
    root_dir: Path,
    payload: dict[str, Any],
    extra_rpath_dirs: list[str],
) -> set[str]:
    available = _cached_sonames(payload) if root_dir == Path("/") else set()
    search_dirs = _library_search_dirs(root_dir, extra_rpath_dirs)
    seen_dirs: set[str] = set()
    for host_dir in search_dirs:
        try:
            norm_dir = _validate_abs_host_path(host_dir)
        except HostError:
            continue
        if norm_dir in seen_dirs:
            continue
        seen_dirs.add(norm_dir)
        fs_dir = _resolve_on_root(root_dir, norm_dir)
        if not fs_dir.is_dir():
            continue
        try:
            for entry in fs_dir.iterdir():
                name = entry.name
                if ".so" in name and _is_usable_library_entry(root_dir, norm_dir, name):
                    available.add(name)
        except OSError:
            pass

    return available


def _inspect_dependencies(norm_dest: str, policy: dict[str, Any]) -> bool:
    return (
        norm_dest == policy["sbin_path"]
        or norm_dest.startswith(f"{policy['modules_path']}/")
        or norm_dest == f"{policy['config_prefix']}/nginx/sbin/nginx"
        or norm_dest.endswith("/auto/nginx/nginx.so")
    )


def _verify_runtime_shared_libraries(
    root_dir: Path,
    verified_staged: dict[str, dict[str, Any]],
    payload: dict[str, Any],
    policy: dict[str, Any],
) -> None:
    required_libs: set[str] = {
        str(lib).strip()
        for lib in (payload.get("required_shared_libs") or [])
        if str(lib).strip()
    }
    rpath_dirs: list[str] = []

    for norm_dest, item in verified_staged.items():
        if item["kind"] != "file" or not _inspect_dependencies(norm_dest, policy):
            continue
        verified_path = item.get("verified_path")
        if isinstance(verified_path, Path):
            elf_libs, elf_rpaths = _parse_elf_needed_libraries_from_file(verified_path)
        else:
            elf_libs, elf_rpaths = _parse_elf_needed_libraries(item["data"])
        required_libs.update(elf_libs)
        origin_dir = os.path.dirname(norm_dest)
        for rp in elf_rpaths:
            expanded = rp.replace("$ORIGIN", origin_dir).replace(
                "${ORIGIN}", origin_dir
            )
            if expanded.startswith("/") and ".." not in Path(expanded).parts:
                rpath_dirs.append(os.path.normpath(expanded))

    provided_sonames = {os.path.basename(p) for p in verified_staged}
    required_libs -= provided_sonames
    required_libs -= _VDSO_NAMES
    if not required_libs:
        return

    available = _collect_available_sonames(root_dir, payload, rpath_dirs)
    missing = sorted(required_libs - available)
    if missing:
        raise HostError(
            "Target host is missing required runtime shared libraries for NGINX: "
            + ", ".join(missing)
        )


# ---------------------------------------------------------------------------
# Transactional recovery helpers
# ---------------------------------------------------------------------------


def _cleanup_unreferenced_tx_backups(
    backups_dir: Path,
    tx_install_id: str | None,
    manifest: dict[str, Any] | None,
) -> None:
    if not tx_install_id:
        return
    tx_dir = backups_dir / tx_install_id
    if not tx_dir.is_dir():
        return
    referenced: set[str] = set()
    if manifest and isinstance(manifest.get("files"), dict):
        for entry in manifest["files"].values():
            if isinstance(entry, dict) and entry.get("backup_rel"):
                referenced.add(str(entry["backup_rel"]))
    for child in list(tx_dir.iterdir()):
        rel = f"{tx_install_id}/{child.name}"
        if rel not in referenced:
            child.unlink(missing_ok=True)
    try:
        tx_dir.rmdir()
    except OSError:
        pass


def _remove_transaction_paths(root_dir: Path, tx: dict[str, Any]) -> None:
    for log_path in tx.get("planned_created_logs") or []:
        norm_log = _validate_abs_host_path(str(log_path))
        fs_log = _resolve_on_root(root_dir, norm_log)
        if fs_log.is_file() and not fs_log.is_symlink():
            try:
                if fs_log.stat().st_size == 0:
                    _unlink_dest_path(root_dir, norm_log)
            except OSError:
                pass

    planned_dirs = [str(d) for d in (tx.get("planned_created_dirs") or [])]
    for host_dir in sorted(
        set(planned_dirs), key=lambda p: len(Path(p).parts), reverse=True
    ):
        _rmdir_dest_dir_if_empty(root_dir, host_dir)


def _rollback_transaction(
    root_dir: Path,
    backups_dir: Path,
    tx: dict[str, Any],
) -> tuple[list[str], list[str]]:
    restored: list[str] = []
    removed: list[str] = []
    check_owner = root_dir == Path("/") and os.geteuid() == 0

    targets = tx.get("targets") or {}
    if isinstance(targets, dict):
        for host_path, tinfo in sorted(targets.items()):
            if not isinstance(tinfo, dict):
                continue
            norm_path = _validate_abs_host_path(str(host_path))
            eff_path = _canonicalize_host_dest(
                root_dir, norm_path, allow_legacy_perl_man=True
            )
            fs_target = _resolve_on_root(root_dir, eff_path)
            if tinfo.get("existed_before"):
                backup_rel = tinfo.get("tx_backup_rel")
                backup_meta = tinfo.get("tx_backup_meta")
                if not backup_rel or not isinstance(backup_meta, dict):
                    raise HostError(
                        f"Transaction recovery record for {norm_path} is missing "
                        "backup metadata"
                    )
                if not _matches_existing_backup(
                    fs_target, backup_meta, check_owner=check_owner
                ):
                    _restore_from_backup(
                        root_dir, eff_path, backups_dir, str(backup_rel), backup_meta
                    )
                    restored.append(eff_path)
            else:
                if _unlink_dest_path(root_dir, eff_path):
                    removed.append(eff_path)

    _remove_transaction_paths(root_dir, tx)
    return restored, removed


def _recover_pending_transaction(
    root_dir: Path,
    state_dir: Path,
    manifest_path: Path,
    backups_dir: Path,
    *,
    systemctl: str | None,
) -> dict[str, Any] | None:
    tx_path = state_dir / TRANSACTION_NAME
    tx = _read_json_if_exists(tx_path)
    if tx is None:
        return None

    manifest = _read_json_if_exists(manifest_path)
    tx_install_id = str(tx.get("install_id", ""))
    if manifest is not None and str(manifest.get("install_id", "")) == tx_install_id:
        _cleanup_unreferenced_tx_backups(backups_dir, tx_install_id, manifest)
        tx_path.unlink(missing_ok=True)
        return None

    service_before = tx.get("service_before")
    try:
        if service_before and systemctl:
            # Undo new enablement while the unit and its [Install] section still exist.
            # An unsuccessful enable can already have created the wants symlink.
            name = service_before["unit_name"]
            prior = service_before["prior_was_enabled"]
            if prior != "enabled" and _unit_enablement(systemctl, name) == "enabled":
                _change_enablement(systemctl, "disable", name)
    finally:
        # A systemd failure must never prevent file restoration. Keep the journal
        # until both file and systemd recovery have succeeded.
        restored, removed = _rollback_transaction(root_dir, backups_dir, tx)
        if service_before:
            if not systemctl:
                raise HostError("Service recovery requires systemctl")
            _reload_systemd(systemctl)
    if service_before and systemctl:
        name = service_before["unit_name"]
        prior = service_before["prior_was_enabled"]
        if (
            prior in ("enabled", "enabled-runtime")
            and _unit_enablement(systemctl, name) != prior
        ):
            _change_enablement(
                systemctl, "enable", name, runtime=prior == "enabled-runtime"
            )
    _cleanup_unreferenced_tx_backups(backups_dir, tx_install_id, manifest)
    tx_path.unlink(missing_ok=True)
    return {
        "rolled_back": True,
        "install_id": tx_install_id,
        "restored": restored,
        "removed": removed,
    }


def _run_argv(
    argv: list[str],
    *,
    env: dict[str, str] | None = None,
    check: bool = True,
) -> subprocess.CompletedProcess[str]:
    proc = subprocess.run(
        argv,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        stdin=subprocess.DEVNULL,
        env=env,
        check=False,
    )
    if check and proc.returncode != 0:
        raise HostError(
            f"Command {argv!r} failed with exit code {proc.returncode}: "
            f"{proc.stderr.strip() or proc.stdout.strip()}"
        )
    return proc


def _is_non_systemd_error(stderr: str) -> bool:
    lowered = stderr.lower()
    return (
        "system has not been booted with systemd" in lowered
        or "failed to connect to bus" in lowered
        or "running in chroot, ignoring command" in lowered
    )


def _systemctl_bin(payload: dict[str, Any], root_dir: Path) -> str | None:
    if "systemctl_bin" in payload:
        custom = payload.get("systemctl_bin")
        return str(custom) if custom else None
    if root_dir != Path("/"):
        return None
    return shutil.which("systemctl")


def _unit_enablement(systemctl: str, unit_name: str) -> str:
    result = _run_argv([systemctl, "is-enabled", unit_name], check=False)
    output = result.stdout.strip()
    if output:
        return output.splitlines()[0].strip()
    return "enabled" if result.returncode == 0 else "not-found"


def _reload_systemd(systemctl: str) -> None:
    result = _run_argv([systemctl, "daemon-reload"], check=False)
    if result.returncode != 0 and not _is_non_systemd_error(result.stderr):
        raise HostError(f"systemctl daemon-reload failed: {result.stderr.strip()}")


def _change_enablement(
    systemctl: str, action: str, unit_name: str, *, runtime: bool = False
) -> None:
    flags = ["--runtime"] if runtime else []
    result = _run_argv([systemctl, action, *flags, unit_name], check=False)
    if result.returncode != 0 and not _is_non_systemd_error(result.stderr):
        raise HostError(
            f"systemctl {action} {unit_name} failed: {result.stderr.strip()}"
        )


def _probe_service_state(
    root_dir: Path,
    unit_name: str,
    unit_path: str,
    systemctl: str | None,
) -> dict[str, Any]:
    fs_unit = _resolve_on_root(root_dir, unit_path)
    prior_unit_existed = fs_unit.exists() or fs_unit.is_symlink()
    was_enabled = "not-found"
    was_active = False

    if systemctl:
        was_enabled = _unit_enablement(systemctl, unit_name)
        act_proc = _run_argv(
            [systemctl, "is-active", "--quiet", unit_name], check=False
        )
        was_active = act_proc.returncode == 0

    return {
        "unit_name": unit_name,
        "unit_path": unit_path,
        "prior_unit_existed": prior_unit_existed,
        "prior_was_enabled": was_enabled,
        "prior_was_active": was_active,
    }


def _any_unit_exists(root_dir: Path, unit_name: str, unit_path: str) -> bool:
    candidates = [
        unit_path,
        f"/lib/systemd/system/{unit_name}",
        f"/usr/lib/systemd/system/{unit_name}",
    ]
    for cand in candidates:
        p = _resolve_on_root(root_dir, cand)
        if p.exists() or p.is_symlink():
            return True
    return False


def _ensure_service_account(user: str, group: str, root_dir: Path) -> None:
    if root_dir != Path("/") or os.geteuid() != 0:
        return

    if _run_argv(["getent", "group", group], check=False).returncode != 0:
        _run_argv(["addgroup", "--system", group])
    if _run_argv(["getent", "passwd", user], check=False).returncode != 0:
        _run_argv(["adduser", "--system", "--no-create-home", "--ingroup", group, user])
    else:
        _run_argv(["usermod", "-aG", group, user])


def _resolve_uid_gid(
    user: str | None, group: str | None, root_dir: Path
) -> tuple[int | None, int | None]:
    if root_dir != Path("/") or os.geteuid() != 0:
        return None, None
    if user is None and group is None:
        return None, None
    if user:
        pw = pwd.getpwnam(user)
        uid = pw.pw_uid
        gid = grp.getgrnam(group).gr_gid if group else pw.pw_gid
    else:
        uid = 0
        gid = grp.getgrnam(group).gr_gid if group else 0
    return uid, gid


def _run_ldconfig_with_recovery(
    root_dir: Path,
    ldconfig_bin: str | None,
    manifest_files: dict[str, dict[str, Any]],
    prev_files: dict[str, dict[str, Any]],
    tx_targets: dict[str, dict[str, Any]],
    backups_dir: Path,
    install_id: str,
    created_dirs: list[str],
) -> None:
    if not ldconfig_bin:
        return
    proc = _run_argv([ldconfig_bin], check=False)
    if proc.returncode == 0:
        return

    local_conf_host = LOCAL_LD_CONF_HOST
    _validate_dest_parent_no_symlinks(root_dir, local_conf_host)
    fs_conf = _resolve_on_root(root_dir, local_conf_host)
    existing_text = fs_conf.read_text(encoding="utf-8") if fs_conf.is_file() else ""
    lines = [line.strip() for line in existing_text.splitlines()]
    if "/usr/local/lib" not in lines:
        backup_rel: str | None = None
        backup_meta: dict[str, Any] | None = None
        if local_conf_host in prev_files:
            backup_rel = prev_files[local_conf_host].get("backup_rel")
            backup_meta = prev_files[local_conf_host].get("backup_meta")
        elif local_conf_host in tx_targets and tx_targets[local_conf_host].get(
            "existed_before"
        ):
            backup_rel = tx_targets[local_conf_host].get("tx_backup_rel")
            backup_meta = tx_targets[local_conf_host].get("tx_backup_meta")
        elif fs_conf.exists() or fs_conf.is_symlink():
            backup_rel, backup_meta = _backup_existing_path(
                fs_conf, local_conf_host, backups_dir, install_id
            )
        new_text = existing_text
        if new_text and not new_text.endswith("\n"):
            new_text += "\n"
        new_text += "/usr/local/lib\n"
        new_bytes = new_text.encode("utf-8")
        _write_dest_file_atomic(
            root_dir,
            local_conf_host,
            new_bytes,
            0o644,
            created_dirs=created_dirs,
        )
        manifest_files[local_conf_host] = {
            "kind": "file",
            "sha256": hashlib.sha256(new_bytes).hexdigest(),
            "mode": 0o644,
            "owner": "core",
            "backup_rel": backup_rel,
            "backup_meta": backup_meta,
        }

    _run_argv([ldconfig_bin], check=True)


def handle_deploy(payload: dict[str, Any]) -> dict[str, Any]:
    root_dir = Path(payload.get("root_dir", "/"))
    state_dir = _ensure_state_dir(root_dir)
    manifest_path = state_dir / MANIFEST_NAME
    backups_dir = state_dir / BACKUPS_DIR_NAME

    with _host_state_lock(state_dir):
        backups_dir.mkdir(parents=True, exist_ok=True)
        os.chmod(backups_dir, 0o700)
        return _handle_deploy_locked(
            payload, root_dir, state_dir, manifest_path, backups_dir
        )


def _handle_deploy_locked(
    payload: dict[str, Any],
    root_dir: Path,
    state_dir: Path,
    manifest_path: Path,
    backups_dir: Path,
) -> dict[str, Any]:
    # Finish interrupted transactions before reading the last installation.
    _recover_pending_transaction(
        root_dir,
        state_dir,
        manifest_path,
        backups_dir,
        systemctl=_systemctl_bin(payload, root_dir),
    )

    timestamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    install_id = f"{timestamp}-{secrets.token_hex(4)}"
    # Only install bytes copied once into this private verification directory.
    verified_dir = Path(
        tempfile.mkdtemp(prefix=f"verified-{install_id}-", dir=str(state_dir))
    )
    os.chmod(verified_dir, 0o700)
    try:
        plan = _DeploymentPlan(payload, root_dir, state_dir, verified_dir, install_id)
        if plan.empty_merge():
            return plan.unchanged_result()
        return _Deployment(plan).run()
    finally:
        shutil.rmtree(verified_dir, ignore_errors=True)


def _verify_staged_files(
    payload: dict[str, Any],
    root_dir: Path,
    verified_dir: Path,
    staged_policy: dict[str, Any],
) -> dict[str, dict[str, Any]]:
    stage_dir_raw = payload.get("stage_dir")
    staged_inventory: dict[str, dict[str, Any]] = payload.get("staged_files") or {}
    stage_raw_path: Path | None = Path(stage_dir_raw) if stage_dir_raw else None
    stage_root: Path | None = stage_raw_path.resolve() if stage_raw_path else None

    verified_staged: dict[str, dict[str, Any]] = {}
    if staged_inventory:
        if stage_raw_path is None or stage_root is None:
            raise HostError("staged_files provided without stage_dir")
        if stage_raw_path.is_symlink() or not stage_root.is_dir():
            raise HostError(f"Invalid stage_dir: {stage_raw_path}")
        for host_path, item in sorted(staged_inventory.items()):
            norm = _validate_abs_host_path(host_path)
            kind = str(item.get("kind", ""))
            if kind not in ("file", "symlink"):
                raise HostError(f"Unknown staged item kind {kind!r} for {host_path}")
            derived_mode = _resolve_staged_entry_policy(norm, kind, staged_policy)
            canon_dest = _canonicalize_host_dest(
                root_dir, norm, staged_policy=staged_policy
            )
            if canon_dest != norm:
                derived_mode = _resolve_staged_entry_policy(
                    canon_dest, kind, staged_policy
                )
            _validate_dest_parent_no_symlinks(
                root_dir, canon_dest, staged_policy=staged_policy
            )
            if canon_dest in verified_staged:
                raise HostError(
                    f"Duplicate canonical staged destination {canon_dest!r}"
                )
            if kind == "file":
                verified_path, actual_sha, size = _stage_file_verified(
                    stage_root, norm, str(item.get("sha256", "")), verified_dir
                )
                verified_staged[canon_dest] = {
                    "kind": "file",
                    "verified_path": verified_path,
                    "sha256": actual_sha,
                    "size": size,
                    "mode": derived_mode,
                }
            else:
                expected_target = str(item.get("link_target", ""))
                actual_target = _read_staged_symlink_verified(
                    stage_root, norm, expected_target
                )
                _validate_staged_symlink_target(
                    canon_dest, actual_target, staged_policy
                )
                verified_staged[canon_dest] = {
                    "kind": "symlink",
                    "link_target": actual_target,
                    "mode": 0o777,
                }
    return verified_staged


def _verify_extra_files(
    payload: dict[str, Any], root_dir: Path, verified_dir: Path
) -> list[dict[str, Any]]:
    extra_files: list[dict[str, Any]] = list(payload.get("extra_files") or [])
    verified_extras: list[dict[str, Any]] = []
    for ef in extra_files:
        dest = _validate_abs_host_path(str(ef["dest"]))
        _validate_dest_parent_no_symlinks(root_dir, dest)
        mode = int(ef.get("mode", 0o644))
        if mode & 0o7002:
            raise HostError(
                f"Refusing unsafe permission bits {oct(mode)} for extra file {dest!r}"
            )
        if "src_path" in ef and ef["src_path"]:
            verified_path, actual_sha, size = _stage_extra_file_verified(
                Path(str(ef["src_path"])),
                str(ef["sha256"]) if ef.get("sha256") else None,
                verified_dir,
            )
        else:
            raw_extra = str(ef.get("content", "")).encode("utf-8")
            verified_path, actual_sha, size = _stage_inline_bytes(
                raw_extra, verified_dir
            )
        verified_extras.append(
            {
                "dest": dest,
                "verified_path": verified_path,
                "sha256": actual_sha,
                "size": size,
                "mode": mode & 0o777,
                "owner": str(ef["owner"]) if ef.get("owner") else None,
                "group": str(ef["group"]) if ef.get("group") else None,
            }
        )
    return verified_extras


def _directory_permissions(
    payload: dict[str, Any], root_dir: Path
) -> list[dict[str, Any]]:
    dir_permissions: list[dict[str, Any]] = []
    for dp in payload.get("dir_permissions") or []:
        if not isinstance(dp, dict) or not dp.get("path"):
            raise HostError(f"Invalid dir_permissions entry: {dp!r}")
        norm_dp = _validate_abs_host_path(str(dp["path"]))
        _validate_dest_parent_no_symlinks(root_dir, norm_dp, is_dir=True)
        dp_mode = int(dp.get("mode", 0o755))
        if dp_mode & 0o7002:
            raise HostError(
                f"Refusing unsafe permission bits {oct(dp_mode)} for "
                f"directory {norm_dp!r}"
            )
        dir_permissions.append(
            {
                "path": norm_dp,
                "mode": dp_mode & 0o777,
                "owner": str(dp["owner"]) if dp.get("owner") else None,
                "group": str(dp["group"]) if dp.get("group") else None,
            }
        )
    return dir_permissions


class _DeploymentPlan:
    """Verify incoming files and destinations before any host changes."""

    def __init__(
        self,
        payload: dict[str, Any],
        root_dir: Path,
        state_dir: Path,
        verified_dir: Path,
        install_id: str,
    ) -> None:
        self.payload = payload
        self.root_dir = root_dir
        self.state_dir = state_dir
        self.manifest_path = state_dir / MANIFEST_NAME
        self.install_id = install_id
        self.prev_manifest = _read_json_if_exists(self.manifest_path)
        self.prev_files: dict[str, dict[str, Any]] = (
            dict(self.prev_manifest.get("files", {})) if self.prev_manifest else {}
        )
        self.merge_mode = bool(self.payload.get("merge", False))
        self.owner_tag = str(self.payload.get("owner", "core"))
        self.staged_policy = _build_staged_policy(self.payload)
        self.verified_staged = _verify_staged_files(
            self.payload, self.root_dir, verified_dir, self.staged_policy
        )
        self._verify_core_binary()
        _verify_runtime_shared_libraries(
            self.root_dir, self.verified_staged, self.payload, self.staged_policy
        )
        self.verified_extras = _verify_extra_files(
            self.payload, self.root_dir, verified_dir
        )
        self.ensure_dirs: list[str] = [
            str(d) for d in (self.payload.get("ensure_dirs") or [])
        ]
        self.dir_permissions = _directory_permissions(self.payload, self.root_dir)
        self.log_files_norm: list[str] = [
            _validate_abs_host_path(str(raw_log))
            for raw_log in (self.payload.get("log_files") or [])
        ]
        self._validate_destinations()

    def _validate_destinations(self) -> None:
        for d in self.ensure_dirs:
            _validate_dest_parent_no_symlinks(self.root_dir, d, is_dir=True)
        for norm_log in self.log_files_norm:
            _validate_dest_parent_no_symlinks(self.root_dir, norm_log)

        if self.payload.get("run_ldconfig"):
            _validate_dest_parent_no_symlinks(self.root_dir, LOCAL_LD_CONF_HOST)

    def _verify_core_binary(self) -> None:
        requires_core_bin = (
            not self.merge_mode
            and self.owner_tag == "core"
            and (
                bool(self.verified_staged)
                or bool(self.payload.get("require_core_binary"))
                or (
                    "stage_dir" in self.payload
                    and self.payload.get("stage_dir") is not None
                )
            )
        )
        if requires_core_bin:
            sbin_path = self.staged_policy["sbin_path"]
            sbin_item = self.verified_staged.get(sbin_path)
            if (
                sbin_item is None
                or sbin_item.get("kind") != "file"
                or int(sbin_item.get("size", 0)) <= 0
            ):
                raise HostError(
                    "Core deployment requires a nonempty regular "
                    f"NGINX executable at {sbin_path!r}"
                )

    def empty_merge(self) -> bool:
        if not self.merge_mode or any(
            (
                self.verified_staged,
                self.verified_extras,
                self.ensure_dirs,
                self.dir_permissions,
                self.log_files_norm,
                self.payload.get("run_ldconfig"),
            )
        ):
            return False
        return not any(
            str(entry.get("owner", "core")) == self.owner_tag
            for entry in self.prev_files.values()
        )

    def unchanged_result(self) -> dict[str, Any]:
        return {
            "status": "ok",
            "install_id": self.install_id,
            "installed_count": len(self.prev_files),
            "preserved_existing": (
                list(self.prev_manifest.get("preserved_existing", []))
                if self.prev_manifest
                else []
            ),
            "recovery_records": [],
        }


class _Deployment:
    """Track the backups and manifest for one verified deployment."""

    def __init__(self, plan: _DeploymentPlan):
        self.plan = plan
        self.root_dir = plan.root_dir
        self.state_dir = plan.state_dir
        self.manifest_path = plan.manifest_path
        self.tx_path = self.state_dir / TRANSACTION_NAME
        self.backups_dir = self.state_dir / BACKUPS_DIR_NAME
        self.install_id = plan.install_id
        self.payload = plan.payload
        self.prev_manifest = plan.prev_manifest
        self.prev_files = plan.prev_files
        self.tx_targets: dict[str, dict[str, Any]] = {}
        self.created_dirs: list[str] = (
            list(self.prev_manifest.get("created_dirs", []))
            if self.prev_manifest
            else []
        )

        active_owners_raw = self.payload.get("active_owners")
        self.active_owners: set[str] | None = (
            {str(o) for o in active_owners_raw}
            if active_owners_raw is not None
            else None
        )

        self.unit_name = str(self.payload.get("unit_name", "nginx.service"))
        self.unit_path = _validate_abs_host_path(
            str(self.payload.get("unit_path", "/etc/systemd/system/nginx.service"))
        )
        self.systemctl = _systemctl_bin(self.payload, self.root_dir)
        self.enable_service = not self.plan.merge_mode and self.payload.get(
            "enable_service", True
        )
        self.service_state, self.service_before = self._service_snapshot()
        self.service_user = str(self.payload.get("service_user", "www-data"))
        self.service_group = str(self.payload.get("service_group", "www-data"))

        self.preserve_existing_set = self._preserved_paths()
        self.run_ldconfig_flag = bool(
            self.payload.get("run_ldconfig", False)
            or (
                self.plan.merge_mode
                and self.prev_manifest
                and self.prev_manifest.get("run_ldconfig", False)
            )
        )

        self.new_files = self._carried_files()
        self.preserved_existing: list[str] = (
            list(self.prev_manifest.get("preserved_existing", []))
            if self.plan.merge_mode and self.prev_manifest
            else []
        )

    def _service_snapshot(self) -> tuple[dict[str, Any], dict[str, Any] | None]:
        # Rollback needs the current state. Uninstall needs the original state.
        if self.prev_manifest and isinstance(self.prev_manifest.get("service"), dict):
            original = dict(self.prev_manifest["service"])
            current = (
                _probe_service_state(
                    self.root_dir, self.unit_name, self.unit_path, self.systemctl
                )
                if self.enable_service and self.systemctl
                else None
            )
        else:
            original = _probe_service_state(
                self.root_dir, self.unit_name, self.unit_path, self.systemctl
            )
            current = original
        return original, current

    def _preserved_paths(self) -> set[str]:
        paths = {
            _canonicalize_host_dest(
                self.root_dir,
                _validate_abs_host_path(str(p)),
                staged_policy=self.plan.staged_policy,
            )
            for p in (self.payload.get("preserve_existing") or [])
        }
        # Displace and back up a pre-existing unit on first install, but preserve
        # subsequent local edits to the managed unit just like nginx.conf edits.
        if self.unit_path in self.prev_files:
            paths.add(self.unit_path)
        return paths

    def _carried_files(self) -> dict[str, dict[str, Any]]:
        """Keep other active owners' files and the original linker config."""
        files: dict[str, dict[str, Any]] = {}
        if self.plan.merge_mode:
            for k, v in self.prev_files.items():
                if v.get("owner", "core") != self.plan.owner_tag:
                    files[k] = v
        elif self.active_owners is not None:
            for k, v in self.prev_files.items():
                entry_owner = str(v.get("owner", "core"))
                if (
                    entry_owner != self.plan.owner_tag
                    and entry_owner in self.active_owners
                ):
                    files[k] = v

        # Carry forward our managed linker-config record and its original backup across
        # reinstalls that continue requiring ldconfig, so uninstall still restores it.
        if (
            self.run_ldconfig_flag
            and LOCAL_LD_CONF_HOST in self.prev_files
            and LOCAL_LD_CONF_HOST not in files
        ):
            carried = dict(self.prev_files[LOCAL_LD_CONF_HOST])
            carried.setdefault("owner", "core")
            files[LOCAL_LD_CONF_HOST] = carried

        return files

    def _should_preserve(self, norm: str, fs_target: Path) -> bool:
        if norm not in self.preserve_existing_set:
            return False
        if not (fs_target.exists() or fs_target.is_symlink()):
            return False
        if norm not in self.prev_files:
            return True
        # Compare managed config content AND mode against previous installed record.
        return not _matches_installed(
            fs_target, self.prev_files[norm], check_owner=True
        )

    def _planned_changes(self) -> tuple[set[str], set[str]]:
        destinations = set(self.plan.verified_staged)
        destinations.update(str(item["dest"]) for item in self.plan.verified_extras)
        planned_write_paths = {
            norm
            for norm in destinations
            if not self._should_preserve(norm, _resolve_on_root(self.root_dir, norm))
        }
        # Preserved files from the last installation remain managed as well.
        planned_final_keys = set(self.new_files) | destinations
        planned_obsolete_paths: set[str] = set()
        for old_path, old_entry in self.prev_files.items():
            if old_path in planned_final_keys:
                continue
            eff_old = _canonicalize_host_dest(
                self.root_dir,
                _validate_abs_host_path(old_path),
                allow_legacy_perl_man=True,
            )
            fs_old = _resolve_on_root(self.root_dir, eff_old)
            if _matches_installed(fs_old, old_entry):
                planned_obsolete_paths.add(eff_old)

        planned_all_paths = set(planned_write_paths) | planned_obsolete_paths
        if self.payload.get("run_ldconfig"):
            planned_all_paths.add(LOCAL_LD_CONF_HOST)
        return planned_write_paths, planned_all_paths

    def _backup_targets(self, planned_all_paths: set[str]) -> None:
        for norm in sorted(planned_all_paths):
            fs_target = _resolve_on_root(self.root_dir, norm)
            if fs_target.exists() or fs_target.is_symlink():
                tx_b_rel, tx_b_meta = _backup_existing_path(
                    fs_target, norm, self.backups_dir, self.install_id
                )
                self.tx_targets[norm] = {
                    "existed_before": True,
                    "tx_backup_rel": tx_b_rel,
                    "tx_backup_meta": tx_b_meta,
                }
            else:
                self.tx_targets[norm] = {
                    "existed_before": False,
                }

    def _begin_transaction(self) -> dict[str, Any]:
        """Persist recovery information before making the first host change."""
        planned_write_paths, planned_all_paths = self._planned_changes()
        self._backup_targets(planned_all_paths)
        dir_candidates: list[str] = list(self.plan.ensure_dirs) + [
            dp["path"] for dp in self.plan.dir_permissions
        ]
        for norm in sorted(planned_write_paths):
            dir_candidates.append(os.path.dirname(norm))
        for norm_log in self.plan.log_files_norm:
            dir_candidates.append(os.path.dirname(norm_log))
        if self.payload.get("run_ldconfig"):
            dir_candidates.append("/etc/ld.so.conf.d")
        planned_created_dirs = _collect_missing_dirs(self.root_dir, dir_candidates)
        planned_created_logs = [
            norm_log
            for norm_log in self.plan.log_files_norm
            if not _resolve_on_root(self.root_dir, norm_log).exists()
        ]

        tx_payload = {
            "format_version": FORMAT_VERSION,
            "install_id": self.install_id,
            "started_at": datetime.now(timezone.utc).isoformat(),
            "prev_manifest_existed": self.prev_manifest is not None,
            "targets": self.tx_targets,
            "planned_created_dirs": planned_created_dirs,
            "planned_created_logs": planned_created_logs,
        }
        _write_private_json(self.tx_path, tx_payload)
        return tx_payload

    def _create_directories(self) -> None:
        # Directory mode/owner requests apply only to directories we actually
        # created this time, never to existing paths or earlier generations.
        fresh_dirs: list[str] = []
        _ensure_dirs_tracked(
            self.root_dir,
            self.plan.ensure_dirs,
            fresh_dirs,
            staged_policy=self.plan.staged_policy,
        )
        for dp in self.plan.dir_permissions:
            dp_path = str(dp["path"])
            dp_fd, newly_created = _open_dest_dir_fd(
                self.root_dir, dp_path, create_missing=True, final_dest=dp_path
            )
            try:
                fresh_dirs.extend(newly_created)
                if dp_path not in fresh_dirs:
                    continue
                os.fchmod(dp_fd, int(dp["mode"]) & 0o777)
                dp_uid, dp_gid = _resolve_uid_gid(
                    dp["owner"], dp["group"], self.root_dir
                )
                if dp_uid is not None and dp_gid is not None and os.geteuid() == 0:
                    os.fchown(dp_fd, dp_uid, dp_gid)
            finally:
                os.close(dp_fd)
        self.created_dirs = list(dict.fromkeys([*self.created_dirs, *fresh_dirs]))

    def _original_backup(
        self, norm: str, fs_target: Path
    ) -> tuple[str | None, dict[str, Any] | None]:
        backup_rel: str | None = None
        backup_meta: dict[str, Any] | None = None
        if norm in self.prev_files:
            backup_rel = self.prev_files[norm].get("backup_rel")
            backup_meta = self.prev_files[norm].get("backup_meta")
        elif norm in self.tx_targets and self.tx_targets[norm].get("existed_before"):
            backup_rel = self.tx_targets[norm].get("tx_backup_rel")
            backup_meta = self.tx_targets[norm].get("tx_backup_meta")
        elif fs_target.exists() or fs_target.is_symlink():
            backup_rel, backup_meta = _backup_existing_path(
                fs_target, norm, self.backups_dir, self.install_id
            )
        return backup_rel, backup_meta

    def _install_one(
        self, host_path: str, item: dict[str, Any], *, staged: bool
    ) -> None:
        norm = _validate_abs_host_path(host_path)
        fs_target = _resolve_on_root(self.root_dir, norm)

        if self._should_preserve(norm, fs_target):
            self.preserved_existing.append(norm)
            if norm in self.prev_files:
                self.new_files[norm] = dict(self.prev_files[norm])
            return
        backup_rel, backup_meta = self._original_backup(norm, fs_target)
        policy_arg = self.plan.staged_policy if staged else None
        if item.get("kind") == "symlink":
            link_target = item.get("link_target")
            if not link_target:
                raise HostError(f"Missing verified symlink target for {norm!r}")
            _write_dest_symlink_atomic(
                self.root_dir,
                norm,
                link_target,
                staged_policy=policy_arg,
                created_dirs=self.created_dirs,
            )
            self.new_files[norm] = {
                "kind": "symlink",
                "link_target": link_target,
                "mode": 0o777,
                "owner": self.plan.owner_tag,
                "backup_rel": backup_rel,
                "backup_meta": backup_meta,
            }
        else:
            verified_path = item.get("verified_path")
            sha256 = item.get("sha256")
            if verified_path is None or not sha256:
                raise HostError(f"Missing verified content or digest for {norm!r}")
            mode = int(item["mode"])
            uid, gid = _resolve_uid_gid(
                item.get("owner"), item.get("group"), self.root_dir
            )
            _write_dest_file_from_path_atomic(
                self.root_dir,
                norm,
                verified_path,
                mode & 0o777,
                uid=uid,
                gid=gid,
                staged_policy=policy_arg,
                created_dirs=self.created_dirs,
            )
            file_rec: dict[str, Any] = {
                "kind": "file",
                "sha256": sha256,
                "mode": mode & 0o777,
                "owner": self.plan.owner_tag,
                "backup_rel": backup_rel,
                "backup_meta": backup_meta,
            }
            if uid is not None and gid is not None:
                file_rec["uid"] = uid
                file_rec["gid"] = gid
            self.new_files[norm] = file_rec

    def _remove_obsolete_files(self) -> list[str]:
        recovery_records: list[str] = []
        for old_path, old_entry in sorted(self.prev_files.items()):
            if old_path in self.new_files:
                continue
            eff_old = _canonicalize_host_dest(
                self.root_dir,
                _validate_abs_host_path(old_path),
                allow_legacy_perl_man=True,
            )
            if eff_old in self.new_files:
                continue
            fs_old = _resolve_on_root(self.root_dir, eff_old)
            backup_rel = old_entry.get("backup_rel")
            backup_meta = old_entry.get("backup_meta")
            if _matches_installed(fs_old, old_entry):
                if backup_rel and backup_meta:
                    _restore_from_backup(
                        self.root_dir,
                        eff_old,
                        self.backups_dir,
                        backup_rel,
                        backup_meta,
                    )
                else:
                    _unlink_dest_path(self.root_dir, eff_old)
            elif backup_rel and backup_meta:
                rec = _record_recovery_entry(
                    self.state_dir,
                    self.backups_dir,
                    eff_old,
                    backup_rel,
                    backup_meta,
                    "preserved admin-modified obsolete file during reinstall",
                )
                recovery_records.append(rec)
        return recovery_records

    def _create_logs(self) -> None:
        """Create missing logs without truncating files or following symlinks."""
        log_uid, log_gid = _resolve_uid_gid(
            self.service_user, self.service_group, self.root_dir
        )
        for norm_log in self.plan.log_files_norm:
            parent_fd, newly_created = _open_dest_dir_fd(
                self.root_dir,
                os.path.dirname(norm_log),
                create_missing=True,
                final_dest=norm_log,
            )
            try:
                seen_dirs = set(self.created_dirs)
                for d in newly_created:
                    if d not in seen_dirs:
                        self.created_dirs.append(d)
                        seen_dirs.add(d)
                log_name = os.path.basename(norm_log)
                open_flags = os.O_WRONLY | os.O_CREAT
                if hasattr(os, "O_NOFOLLOW"):
                    open_flags |= os.O_NOFOLLOW
                try:
                    log_fd = os.open(log_name, open_flags, 0o640, dir_fd=parent_fd)
                except OSError as exc:
                    raise HostError(
                        "Refusing to open unsafe or symlinked log "
                        f"file {norm_log!r}: {exc}"
                    ) from exc
                try:
                    if (
                        log_uid is not None
                        and log_gid is not None
                        and os.geteuid() == 0
                    ):
                        os.fchown(log_fd, log_uid, log_gid)
                finally:
                    os.close(log_fd)
            finally:
                os.close(parent_fd)

    def _update_linker(self) -> None:
        if self.payload.get("run_ldconfig"):
            ldconfig_bin = self.payload.get("ldconfig_bin") or (
                shutil.which("ldconfig") if self.root_dir == Path("/") else None
            )
            _run_ldconfig_with_recovery(
                self.root_dir,
                str(ldconfig_bin) if ldconfig_bin else None,
                self.new_files,
                self.prev_files,
                self.tx_targets,
                self.backups_dir,
                self.install_id,
                self.created_dirs,
            )

    def _commit(self, tx_payload: dict[str, Any]) -> dict[str, Any]:
        # Journal the service change before interacting with systemd so a
        # failed enable or interrupted manifest write can still be rolled back.
        if self.enable_service and self.systemctl:
            tx_payload["service_before"] = self.service_before
            _write_private_json(self.tx_path, tx_payload)
            _reload_systemd(self.systemctl)
            _change_enablement(self.systemctl, "enable", self.unit_name)

        # Save manifest atomically with mode 0600 (commit point).
        core_meta = (
            self.prev_manifest.get("core") or {}
            if self.plan.merge_mode and self.prev_manifest
            else (self.payload.get("core_meta") or {})
        )
        manifest = {
            "format_version": FORMAT_VERSION,
            "install_id": self.install_id,
            "installed_at": datetime.now(timezone.utc).isoformat(),
            "core": core_meta,
            "service": self.service_state,
            "files": self.new_files,
            "created_dirs": self.created_dirs,
            "preserved_existing": sorted(set(self.preserved_existing)),
            "run_ldconfig": self.run_ldconfig_flag,
        }
        _write_private_json(self.manifest_path, manifest)
        return manifest

    def _apply(self) -> list[str]:
        if not self.plan.merge_mode:
            _ensure_service_account(
                self.service_user, self.service_group, self.root_dir
            )
        self._create_directories()
        for norm, item in sorted(self.plan.verified_staged.items()):
            self._install_one(norm, item, staged=True)
        for item in self.plan.verified_extras:
            self._install_one(str(item["dest"]), item, staged=False)
        records = self._remove_obsolete_files()
        self._create_logs()
        self._update_linker()
        return records

    def run(self) -> dict[str, Any]:
        tx_payload = self._begin_transaction()
        try:
            recovery_records = self._apply()
            manifest = self._commit(tx_payload)
        except BaseException as exc:
            try:
                _recover_pending_transaction(
                    self.root_dir,
                    self.state_dir,
                    self.manifest_path,
                    self.backups_dir,
                    systemctl=self.systemctl,
                )
            except Exception as recovery_error:
                raise HostError(
                    f"{exc}. Rollback incomplete: {recovery_error}. "
                    f"Recovery journal retained at {self.tx_path}"
                ) from exc
            raise

        _cleanup_unreferenced_tx_backups(self.backups_dir, self.install_id, manifest)
        self.tx_path.unlink(missing_ok=True)

        return {
            "status": "ok",
            "install_id": self.install_id,
            "installed_count": len(self.new_files),
            "preserved_existing": sorted(set(self.preserved_existing)),
            "recovery_records": recovery_records,
        }


def handle_uninstall(payload: dict[str, Any]) -> dict[str, Any]:
    root_dir = Path(payload.get("root_dir", "/"))
    _validate_dest_parent_no_symlinks(root_dir, STATE_DIR_HOST, is_dir=True)
    state_dir = _resolve_on_root(root_dir, STATE_DIR_HOST)
    if state_dir.is_symlink():
        raise HostError(f"Refusing symlinked host state directory: {state_dir}")
    if not state_dir.is_dir():
        return {
            "status": "no_manifest",
            "removed": [],
            "restored": [],
            "preserved_modified": [],
            "recovery_records": [],
        }

    with _host_state_lock(state_dir):
        return _handle_uninstall_locked(payload, root_dir, state_dir)


def _plan_uninstall(
    root_dir: Path, backups_dir: Path, files: dict[str, dict[str, Any]]
) -> list[tuple[str, str, dict[str, Any]]]:
    """Validate every path and required backup before stopping the service."""
    planned_entries: list[tuple[str, str, dict[str, Any]]] = []
    for host_path, entry in sorted(files.items()):
        norm_path = _validate_abs_host_path(host_path)
        eff_path = _canonicalize_host_dest(
            root_dir, norm_path, allow_legacy_perl_man=True
        )
        _validate_dest_parent_no_symlinks(root_dir, eff_path)
        fs_target = _resolve_on_root(root_dir, eff_path)
        backup_rel = entry.get("backup_rel")
        backup_meta = entry.get("backup_meta")
        if (
            backup_rel
            and isinstance(backup_meta, dict)
            and backup_meta.get("kind") == "file"
            and _matches_installed(fs_target, entry)
        ):
            backup_file = backups_dir / str(backup_rel)
            if not backup_file.is_file():
                raise HostError(f"Backup file missing: {backup_file}")
            expected_sha = backup_meta.get("sha256")
            if expected_sha and not hmac.compare_digest(
                _sha256_file(backup_file), str(expected_sha)
            ):
                raise HostError(f"Backup digest mismatch for {backup_file}")
        planned_entries.append((host_path, eff_path, entry))
    return planned_entries


def _stop_managed_service(systemctl: str, unit_name: str) -> None:
    stop_proc = _run_argv([systemctl, "stop", unit_name], check=False)
    if (
        stop_proc.returncode != 0
        and not _is_non_systemd_error(stop_proc.stderr)
        and "not loaded" not in stop_proc.stderr.lower()
    ):
        raise HostError(
            f"systemctl stop {unit_name} failed: {stop_proc.stderr.strip()}"
        )

    dis_proc = _run_argv([systemctl, "disable", unit_name], check=False)
    if (
        dis_proc.returncode != 0
        and not _is_non_systemd_error(dis_proc.stderr)
        and "does not exist" not in dis_proc.stderr.lower()
        and "not loaded" not in dis_proc.stderr.lower()
    ):
        raise HostError(
            f"systemctl disable {unit_name} failed: {dis_proc.stderr.strip()}"
        )


def _uninstall_files(
    root_dir: Path,
    state_dir: Path,
    backups_dir: Path,
    planned_entries: list[tuple[str, str, dict[str, Any]]],
) -> dict[str, Any]:
    removed: list[str] = []
    restored: list[str] = []
    preserved_modified: list[str] = []
    recovery_records: list[str] = []

    for host_path, eff_path, entry in planned_entries:
        fs_target = _resolve_on_root(root_dir, eff_path)
        backup_rel = entry.get("backup_rel")
        backup_meta = entry.get("backup_meta")

        if _matches_installed(fs_target, entry):
            if backup_rel and backup_meta:
                _restore_from_backup(
                    root_dir, eff_path, backups_dir, str(backup_rel), backup_meta
                )
                restored.append(host_path)
            else:
                _unlink_dest_path(root_dir, eff_path)
                removed.append(host_path)
        else:
            preserved_modified.append(host_path)
            if backup_rel and backup_meta:
                rec_path = _record_recovery_entry(
                    state_dir,
                    backups_dir,
                    eff_path,
                    str(backup_rel),
                    backup_meta,
                    "administrator modified file; original backup "
                    "preserved in recovery index",
                )
                recovery_records.append(rec_path)

    return {
        "status": "ok",
        "removed": removed,
        "restored": restored,
        "preserved_modified": preserved_modified,
        "recovery_records": recovery_records,
    }


def _clean_install_dirs(
    root_dir: Path, manifest: dict[str, Any], payload: dict[str, Any]
) -> None:
    # Remove empty directories created by nginx_install (reverse depth order).
    created_dirs = [str(d) for d in (manifest.get("created_dirs") or [])]
    for host_dir in sorted(
        set(created_dirs), key=lambda p: len(Path(p).parts), reverse=True
    ):
        _rmdir_dest_dir_if_empty(root_dir, host_dir)

    # Refresh dynamic linker cache if we managed shared libraries.
    if manifest.get("run_ldconfig"):
        ldconfig_bin = payload.get("ldconfig_bin") or (
            shutil.which("ldconfig") if root_dir == Path("/") else None
        )
        if ldconfig_bin:
            _run_argv([str(ldconfig_bin)], check=False)


def _restore_service(
    root_dir: Path,
    systemctl: str,
    service: dict[str, Any],
    unit_name: str,
    unit_path: str,
) -> None:
    _reload_systemd(systemctl)

    unit_now_exists = _any_unit_exists(root_dir, unit_name, unit_path)
    prior_enabled = str(service.get("prior_was_enabled", "not-found"))
    prior_active = bool(service.get("prior_was_active", False))

    if unit_now_exists and prior_enabled == "enabled":
        en_proc = _run_argv([systemctl, "enable", unit_name], check=False)
        if en_proc.returncode != 0 and not _is_non_systemd_error(en_proc.stderr):
            raise HostError(
                f"Failed to re-enable prior {unit_name}: {en_proc.stderr.strip()}"
            )
    if unit_now_exists and prior_active:
        st_proc = _run_argv([systemctl, "start", unit_name], check=False)
        if st_proc.returncode != 0 and not _is_non_systemd_error(st_proc.stderr):
            raise HostError(
                f"Failed to restart prior {unit_name}: {st_proc.stderr.strip()}"
            )


def _clear_installation(manifest_path: Path, backups_dir: Path) -> None:
    """Keep the recovery index and backups of locally modified files."""
    manifest_path.unlink(missing_ok=True)
    if backups_dir.is_dir():
        for child in list(backups_dir.iterdir()):
            if child.is_dir():
                shutil.rmtree(child, ignore_errors=True)
            else:
                child.unlink(missing_ok=True)
        try:
            backups_dir.rmdir()
        except OSError:
            pass


def _handle_uninstall_locked(
    payload: dict[str, Any],
    root_dir: Path,
    state_dir: Path,
) -> dict[str, Any]:
    manifest_path = state_dir / MANIFEST_NAME
    backups_dir = state_dir / BACKUPS_DIR_NAME

    systemctl = _systemctl_bin(payload, root_dir)
    tx_recovery = _recover_pending_transaction(
        root_dir, state_dir, manifest_path, backups_dir, systemctl=systemctl
    )

    manifest = _read_json_if_exists(manifest_path)
    if manifest is None:
        if tx_recovery is not None:
            return {
                "status": "ok",
                "rolled_back_transaction": True,
                "removed": list(tx_recovery.get("removed") or []),
                "restored": list(tx_recovery.get("restored") or []),
                "preserved_modified": [],
                "recovery_records": [],
            }
        return {
            "status": "no_manifest",
            "removed": [],
            "restored": [],
            "preserved_modified": [],
            "recovery_records": [],
        }

    service = manifest.get("service") or {}
    unit_name = str(service.get("unit_name", "nginx.service"))
    unit_path = str(service.get("unit_path", "/etc/systemd/system/nginx.service"))

    files: dict[str, dict[str, Any]] = dict(manifest.get("files") or {})

    planned_entries = _plan_uninstall(root_dir, backups_dir, files)
    if systemctl:
        _stop_managed_service(systemctl, unit_name)
    result = _uninstall_files(root_dir, state_dir, backups_dir, planned_entries)
    _clean_install_dirs(root_dir, manifest, payload)
    if systemctl:
        _restore_service(root_dir, systemctl, service, unit_name, unit_path)
    _clear_installation(manifest_path, backups_dir)
    if tx_recovery is not None:
        result["rolled_back_transaction"] = True
    return result


def handle_reload(payload: dict[str, Any]) -> dict[str, Any]:
    root_dir = Path(payload.get("root_dir", "/"))
    sbin_path = _validate_abs_host_path(str(payload["sbin_path"]))
    if root_dir != Path("/"):
        reload_bin_raw = payload.get("reload_bin") or payload.get("nginx_bin")
        if not reload_bin_raw:
            raise HostError(
                "Refusing to run live host nginx reload for alternate root_dir "
                "without explicit reload_bin"
            )
        exec_sbin = _validate_abs_host_path(str(reload_bin_raw))
    else:
        exec_sbin = _validate_abs_host_path(str(payload.get("reload_bin") or sbin_path))

    config_path = payload.get("config_path")
    base_cmd = [exec_sbin]
    if config_path:
        base_cmd.extend(["-c", _validate_abs_host_path(str(config_path))])

    test_proc = _run_argv([*base_cmd, "-t"], check=False)
    if test_proc.returncode != 0:
        return {
            "status": "test_failed",
            "returncode": test_proc.returncode,
            "stdout": test_proc.stdout,
            "stderr": test_proc.stderr,
        }

    reload_proc = _run_argv([*base_cmd, "-s", "reload"], check=False)
    if reload_proc.returncode != 0:
        return {
            "status": "reload_failed",
            "returncode": reload_proc.returncode,
            "stdout": reload_proc.stdout,
            "stderr": reload_proc.stderr,
        }

    return {"status": "ok", "stdout": reload_proc.stdout, "stderr": reload_proc.stderr}


def handle_install_packages(payload: dict[str, Any]) -> dict[str, Any]:
    root_dir = Path(payload.get("root_dir", "/"))
    raw_packages = payload.get("packages") or []
    packages: list[str] = []
    for raw_pkg in raw_packages:
        pkg_str = str(raw_pkg).strip()
        if not pkg_str:
            continue
        packages.append(_validate_package_name(pkg_str))

    if root_dir != Path("/"):
        apt_get_raw = payload.get("apt_get_bin")
        if not apt_get_raw:
            raise HostError(
                "Refusing to run live host apt-get for alternate root_dir "
                "without explicit apt_get_bin"
            )
        apt_get_bin = str(apt_get_raw)
        dpkg_query_raw = payload.get("dpkg_query_bin")
        dpkg_query: str | None = str(dpkg_query_raw) if dpkg_query_raw else None
    else:
        apt_get_bin = str(payload.get("apt_get_bin") or "apt-get")
        dpkg_query_raw = payload.get("dpkg_query_bin")
        dpkg_query = (
            str(dpkg_query_raw) if dpkg_query_raw else shutil.which("dpkg-query")
        )

    if not packages:
        return {"status": "ok", "installed": [], "skipped": []}

    missing: list[str] = []
    already: list[str] = []
    if dpkg_query:
        for pkg in packages:
            q = _run_argv([dpkg_query, "-W", "-f=${Status}", pkg], check=False)
            if q.returncode == 0 and "install ok installed" in q.stdout:
                already.append(pkg)
            else:
                missing.append(pkg)
    else:
        missing = list(packages)

    if not missing:
        return {"status": "ok", "installed": [], "skipped": already}

    env = dict(os.environ)
    env["DEBIAN_FRONTEND"] = "noninteractive"
    _run_argv([apt_get_bin, "update"], env=env, check=True)
    _run_argv([apt_get_bin, "install", "-y", "--", *missing], env=env, check=True)
    return {"status": "ok", "installed": missing, "skipped": already}


def handle_install_deb(payload: dict[str, Any]) -> dict[str, Any]:
    root_dir = Path(payload.get("root_dir", "/"))
    if root_dir != Path("/"):
        dpkg_bin_raw = payload.get("dpkg_bin")
        if not dpkg_bin_raw:
            raise HostError(
                "Refusing to run live host dpkg for alternate root_dir "
                "without explicit dpkg_bin"
            )
        dpkg_bin = str(dpkg_bin_raw)
    else:
        dpkg_bin = str(payload.get("dpkg_bin") or "dpkg")

    deb_path = Path(str(payload["deb_path"]))
    expected_sha256 = str(payload["expected_sha256"]).strip().lower()
    if not expected_sha256:
        raise HostError("Missing expected_sha256 for install_deb")

    # Copy the package once under O_NOFOLLOW into root-owned private 0700 storage,
    # Give dpkg the same private copy we hashed.
    state_dir = _ensure_state_dir(root_dir)
    tmp_dir = Path(tempfile.mkdtemp(prefix="deb-verify-", dir=str(state_dir)))
    os.chmod(tmp_dir, 0o700)
    try:
        open_flags = os.O_RDONLY
        if hasattr(os, "O_NOFOLLOW"):
            open_flags |= os.O_NOFOLLOW
        try:
            src_fd = os.open(deb_path, open_flags)
        except OSError as exc:
            raise HostError(
                f"Package file missing or symlinked ({deb_path}): {exc}"
            ) from exc
        try:
            st = os.fstat(src_fd)
            if not stat.S_ISREG(st.st_mode):
                os.close(src_fd)
                raise HostError(f"Package path is not a regular file: {deb_path}")
        except HostError:
            raise
        except Exception:
            try:
                os.close(src_fd)
            except OSError:
                pass
            raise

        private_deb, actual_sha256, _ = _stream_fd_to_private_file(src_fd, tmp_dir)
        if not hmac.compare_digest(actual_sha256, expected_sha256):
            raise HostError(
                f"SHA-256 verification failed for {deb_path.name}: "
                f"expected {expected_sha256}, got {actual_sha256}"
            )
        env = dict(os.environ)
        env["DEBIAN_FRONTEND"] = "noninteractive"
        _run_argv([dpkg_bin, "-i", "--", str(private_deb)], env=env, check=True)
        return {"status": "ok", "deb_path": str(deb_path), "sha256": actual_sha256}
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)


def handle_request(action: str, payload: dict[str, Any]) -> dict[str, Any]:
    if action == "deploy":
        return handle_deploy(payload)
    if action == "uninstall":
        return handle_uninstall(payload)
    if action == "reload":
        return handle_reload(payload)
    if action == "install_packages":
        return handle_install_packages(payload)
    if action == "install_deb":
        return handle_install_deb(payload)
    raise HostError(f"Unknown host action: {action!r}")


def _cli_main(argv: list[str]) -> int:
    if len(argv) != 2:
        sys.stderr.write(
            "Usage: host.py <deploy|uninstall|reload|install_packages|install_deb>\n"
        )
        return 2
    action = argv[1]
    try:
        raw_input = sys.stdin.read()
        payload = json.loads(raw_input) if raw_input.strip() else {}
        if not isinstance(payload, dict):
            raise HostError("Host request payload must be a JSON object")
        result = handle_request(action, payload)
        sys.stdout.write(json.dumps(result) + "\n")
        return 0
    except Exception as exc:
        sys.stderr.write(f"{exc}\n")
        return 1


if __name__ == "__main__":
    raise SystemExit(_cli_main(sys.argv))
