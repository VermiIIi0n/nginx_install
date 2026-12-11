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
import threading
from typing import Any


STATE_DIR_HOST = "/var/lib/nginx_install"
MANIFEST_NAME = "manifest.json"
TRANSACTION_NAME = "transaction.json"
HOST_LOCK_NAME = ".host.lock"
RECOVERY_NAME = "recovery.json"
BACKUPS_DIR_NAME = "backups"
RECOVERY_BACKUPS_DIR_NAME = "recovery_backups"
FORMAT_VERSION = 1

_HOST_LOCKS_GUARD = threading.Lock()
_HOST_THREAD_LOCKS: dict[Path, threading.Lock] = {}

_FORBIDDEN_PREFIX_ROOTS = frozenset({
    "/",
    "/bin",
    "/boot",
    "/dev",
    "/etc",
    "/lib",
    "/lib64",
    "/proc",
    "/root",
    "/sbin",
    "/sys",
    "/tmp",
    "/usr",
    "/usr/bin",
    "/usr/local",
    "/usr/sbin",
    "/var",
})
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
_PERL_ALLOWED_REL = frozenset({
    "nginx.pm",
    "auto/nginx/nginx.so",
    "auto/nginx/.packlist",
    "auto/nginx/nginx.bs",
    "perllocal.pod",
})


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
    if target != resolved_root and not target.parent.resolve().is_relative_to(resolved_root):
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


def _open_dest_dir_fd(
    root_dir: Path,
    host_dir: str,
    *,
    create_missing: bool = False,
    staged_policy: dict[str, Any] | None = None,
    final_dest: str | None = None,
) -> tuple[int, list[str]]:
    """Walk host_dir below root_dir using O_DIRECTORY|O_NOFOLLOW on every component.

    Refuses any symlinked parent directory component (except Debian/Ubuntu's root-owned
    /usr/local/man -> share/man on live '/' when Perl man3 installation is permitted).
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
                try:
                    os.mkdir(part, 0o755, dir_fd=cur_fd)
                    newly_created.append(cur_host)
                except FileExistsError:
                    pass
                try:
                    next_fd = os.open(part, dir_flags, dir_fd=cur_fd)
                except OSError as exc:
                    try:
                        st = os.lstat(part, dir_fd=cur_fd)
                        if stat.S_ISLNK(st.st_mode):
                            raise HostError(
                                f"Refusing to traverse symlinked parent directory {cur_host!r} "
                                f"for destination {final_dest or norm_dir!r}"
                            ) from exc
                    except OSError:
                        pass
                    raise HostError(
                        f"Destination parent component {cur_host!r} is not a directory: {exc}"
                    ) from exc
            except OSError as exc:
                try:
                    st = os.lstat(part, dir_fd=cur_fd)
                except OSError:
                    raise HostError(
                        f"Cannot access destination parent directory {cur_host!r}: {exc}"
                    ) from exc

                if stat.S_ISLNK(st.st_mode):
                    # Narrow FHS exception on live Debian/Ubuntu: root-owned /usr/local/man -> share/man
                    if (
                        root_dir == Path("/")
                        and cur_host == "/usr/local/man"
                        and st.st_uid == 0
                        and final_dest is not None
                        and (
                            (
                                staged_policy is not None
                                and staged_policy.get("allow_perl_module")
                                and final_dest.startswith("/usr/local/man/")
                            )
                            or (
                                staged_policy is None
                                and final_dest in (
                                    "/usr/local/man/man3/nginx.3pm",
                                    "/usr/local/man/man3",
                                )
                            )
                        )
                    ):
                        link_target = os.readlink(part, dir_fd=cur_fd)
                        resolved_man = os.path.normpath(
                            os.path.join("/usr/local", link_target)
                        )
                        if resolved_man == "/usr/local/share/man":
                            if staged_policy is not None:
                                rem_dest = final_dest[len("/usr/local/man/") :]
                                _resolve_staged_entry_policy(
                                    f"/usr/local/share/man/{rem_dest}",
                                    "file",
                                    staged_policy,
                                )
                            share_fd = os.open("share", dir_flags, dir_fd=cur_fd)
                            try:
                                next_fd = os.open("man", dir_flags, dir_fd=share_fd)
                            finally:
                                os.close(share_fd)
                            os.close(cur_fd)
                            cur_fd = next_fd
                            cur_host = "/usr/local/share/man"
                            continue

                    raise HostError(
                        f"Refusing to traverse symlinked parent directory {cur_host!r} "
                        f"for destination {final_dest or norm_dir!r}"
                    ) from exc

                raise HostError(
                    f"Destination parent component {cur_host!r} is not a directory: {exc}"
                ) from exc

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
    """Validate that no existing parent directory component along host_path is a symlink."""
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
            raise HostError(f"Unable to open host transaction lock {lock_path}: {exc}") from exc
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
    norm = _validate_abs_host_path(host_path)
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
    norm = _validate_abs_host_path(host_dir)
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
        raw = fs_target.read_bytes()
        _write_file_atomic(backup_file, raw, 0o600)
        meta = {
            "kind": "file",
            "sha256": hashlib.sha256(raw).hexdigest(),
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
    kind = backup_meta.get("kind")
    if kind == "symlink":
        link_target = str(backup_meta["link_target"])
        _write_dest_symlink_atomic(root_dir, host_path, link_target)
        return
    if kind == "file":
        backup_file = backups_dir / backup_rel
        if not backup_file.is_file():
            raise HostError(f"Backup file missing: {backup_file}")
        raw = backup_file.read_bytes()
        expected_sha = backup_meta.get("sha256")
        if expected_sha and hashlib.sha256(raw).hexdigest() != expected_sha:
            raise HostError(f"Backup digest mismatch for {backup_file}")
        mode = int(backup_meta.get("mode", 0o644))
        uid = int(backup_meta["uid"]) if "uid" in backup_meta else None
        gid = int(backup_meta["gid"]) if "gid" in backup_meta else None
        _write_dest_file_atomic(
            root_dir,
            host_path,
            raw,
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
        return fs_target.is_symlink() and os.readlink(fs_target) == entry.get("link_target")
    if kind == "file":
        try:
            st = os.lstat(fs_target)
        except OSError:
            return False
        if not stat.S_ISREG(st.st_mode):
            return False
        if "mode" in entry and stat.S_IMODE(st.st_mode) != (int(entry["mode"]) & 0o7777):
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

    rec_id = f"{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')}-{secrets.token_hex(4)}"
    preserved_backup_path = ""
    if backup_meta.get("kind") == "file":
        src_backup = backups_dir / backup_rel
        dst_backup = rec_backups / rec_id
        if src_backup.is_file():
            _write_file_atomic(dst_backup, src_backup.read_bytes(), 0o600)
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


def _build_staged_policy(payload: dict[str, Any]) -> dict[str, Any]:
    core_meta = payload.get("core_meta") or {}
    raw_policy = payload.get("staged_policy") or {}

    sbin_path = _validate_abs_host_path(
        str(raw_policy.get("sbin_path") or core_meta.get("sbin_path") or "/usr/sbin/nginx")
    )
    config_prefix = _validate_abs_host_path(
        str(raw_policy.get("config_prefix") or core_meta.get("config_prefix") or "/etc/nginx")
    )
    modules_path = _validate_abs_host_path(
        str(raw_policy.get("modules_path") or core_meta.get("modules_path") or "/usr/lib/nginx/modules")
    )
    if config_prefix in _FORBIDDEN_PREFIX_ROOTS:
        raise HostError(f"Refusing overly broad config_prefix {config_prefix!r}")
    if modules_path in _FORBIDDEN_PREFIX_ROOTS:
        raise HostError(f"Refusing overly broad modules_path {modules_path!r}")

    flavor = str(raw_policy.get("flavor") or core_meta.get("flavor") or "vanilla")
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
        perl_modules_path = _validate_abs_host_path(str(perl_modules_path_raw))
        if perl_modules_path in _FORBIDDEN_PREFIX_ROOTS:
            raise HostError(f"Refusing overly broad perl_modules_path {perl_modules_path!r}")

    perl_dirs: list[str] = []
    for d in raw_policy.get("perl_dirs") or []:
        nd = _validate_abs_host_path(str(d))
        if nd not in _FORBIDDEN_PREFIX_ROOTS:
            perl_dirs.append(nd)

    perl_man_dirs: list[str] = []
    for d in raw_policy.get("perl_man_dirs") or []:
        nd = _validate_abs_host_path(str(d))
        if nd not in _FORBIDDEN_PREFIX_ROOTS:
            perl_man_dirs.append(nd)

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


def _resolve_staged_entry_policy(
    norm_dest: str, kind: str, policy: dict[str, Any]
) -> int:
    """Validate that a staged host destination is permitted and return its derived POSIX mode."""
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
        if flavor == "openresty":
            rel_parts = rel.split("/")
            if (
                (len(rel_parts) == 2 and rel_parts[0] == "bin")
                or (len(rel_parts) == 3 and rel_parts[:2] == ["luajit", "bin"])
                or (len(rel_parts) == 3 and rel_parts[:2] == ["nginx", "sbin"])
            ):
                return 0o755
        return 0o644

    if norm_dest.startswith(f"{modules_path}/"):
        basename = os.path.basename(norm_dest)
        if basename.endswith(".so") or ".so." in basename:
            return 0o644
        raise HostError(
            f"Staged file {norm_dest!r} under modules_path must be a shared module (.so)"
        )

    if policy["allow_libmaxminddb"]:
        mmdb_prefix: str = policy["libmaxminddb_prefix"]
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
            if _MMDB_MAN1_RE.match(rel) or _MMDB_MAN3_RE.match(rel) or _MMDB_DOC_RE.match(rel):
                return 0o644

    if policy["allow_perl_module"]:
        if kind != "file":
            raise HostError(f"Staged Perl module artifact {norm_dest!r} must be a regular file")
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
            f"Staged symlink {norm_dest!r} -> {link_target!r} resolves outside permitted installation paths"
        ) from exc


def _open_stage_parent_dir_fd(stage_root: Path, rel_parts: tuple[str, ...]) -> tuple[int, str]:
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


def _read_staged_file_verified(
    stage_root: Path, norm_host_path: str, expected_sha256: str
) -> bytes:
    rel_parts = tuple(p for p in norm_host_path.lstrip("/").split("/") if p)
    parent_fd, filename = _open_stage_parent_dir_fd(stage_root, rel_parts)
    file_flags = os.O_RDONLY
    if hasattr(os, "O_NOFOLLOW"):
        file_flags |= os.O_NOFOLLOW
    try:
        try:
            file_fd = os.open(filename, file_flags, dir_fd=parent_fd)
        except OSError as exc:
            raise HostError(f"Staged file missing or symlinked ({norm_host_path}): {exc}") from exc
    finally:
        os.close(parent_fd)

    try:
        st = os.fstat(file_fd)
        if not stat.S_ISREG(st.st_mode):
            raise HostError(f"Staged path is not a regular file: {norm_host_path}")
        with os.fdopen(file_fd, "rb") as f:
            raw = f.read()
    except Exception:
        try:
            os.close(file_fd)
        except OSError:
            pass
        raise

    actual_sha = hashlib.sha256(raw).hexdigest()
    if not expected_sha256 or not hmac.compare_digest(actual_sha, expected_sha256):
        raise HostError(f"Staged file checksum mismatch: {norm_host_path}")
    return raw


def _read_staged_symlink_verified(
    stage_root: Path, norm_host_path: str, expected_target: str
) -> str:
    rel_parts = tuple(p for p in norm_host_path.lstrip("/").split("/") if p)
    parent_fd, filename = _open_stage_parent_dir_fd(stage_root, rel_parts)
    try:
        try:
            actual_target = os.readlink(filename, dir_fd=parent_fd)
        except OSError as exc:
            raise HostError(f"Staged symlink missing ({norm_host_path}): {exc}") from exc
    finally:
        os.close(parent_fd)
    if actual_target != expected_target:
        raise HostError(f"Staged symlink target mismatch: {norm_host_path}")
    return actual_target


def _read_extra_file_verified(src_path: Path, expected_sha256: str | None) -> bytes:
    flags = os.O_RDONLY
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    try:
        fd = os.open(src_path, flags)
    except OSError as exc:
        raise HostError(f"Extra source file missing or inaccessible ({src_path}): {exc}") from exc
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise HostError(f"Extra source path is not a regular file: {src_path}")
        with os.fdopen(fd, "rb") as f:
            raw = f.read()
    except Exception:
        try:
            os.close(fd)
        except OSError:
            pass
        raise

    if expected_sha256:
        actual = hashlib.sha256(raw).hexdigest()
        if not hmac.compare_digest(actual, expected_sha256):
            raise HostError(f"Extra file checksum mismatch: {src_path}")
    return raw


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


def _parse_elf_needed_libraries(data: bytes) -> tuple[list[str], list[str]]:
    if len(data) < 52 or data[:4] != b"\x7fELF":
        return [], []
    ei_class = data[4]
    ei_data = data[5]
    if ei_class not in (1, 2) or ei_data not in (1, 2):
        return [], []
    endian = "<" if ei_data == 1 else ">"
    is_64 = ei_class == 2
    if is_64 and len(data) < 64:
        return [], []

    if is_64:
        e_phoff = struct.unpack_from(f"{endian}Q", data, 32)[0]
        e_shoff = struct.unpack_from(f"{endian}Q", data, 40)[0]
        e_phentsize, e_phnum, e_shentsize, e_shnum = struct.unpack_from(
            f"{endian}HHHH", data, 54
        )
    else:
        e_phoff = struct.unpack_from(f"{endian}I", data, 28)[0]
        e_shoff = struct.unpack_from(f"{endian}I", data, 32)[0]
        e_phentsize, e_phnum, e_shentsize, e_shnum = struct.unpack_from(
            f"{endian}HHHH", data, 42
        )

    dyn_entries: list[tuple[int, int]] = []
    strtab_bytes: bytes | None = None

    min_shent = 64 if is_64 else 40
    if e_shoff and e_shnum and e_shentsize >= min_shent:
        sections: list[tuple[int, int, int, int]] = []
        for idx in range(e_shnum):
            off = e_shoff + idx * e_shentsize
            if off + min_shent > len(data):
                break
            if is_64:
                sh_type = struct.unpack_from(f"{endian}I", data, off + 4)[0]
                sh_offset, sh_size = struct.unpack_from(f"{endian}QQ", data, off + 24)
                sh_link = struct.unpack_from(f"{endian}I", data, off + 40)[0]
            else:
                sh_type = struct.unpack_from(f"{endian}I", data, off + 4)[0]
                sh_offset, sh_size, sh_link = struct.unpack_from(
                    f"{endian}III", data, off + 16
                )
            sections.append((sh_type, sh_offset, sh_size, sh_link))

        for sh_type, sh_offset, sh_size, sh_link in sections:
            if sh_type != 6:
                continue
            if sh_link < len(sections):
                _, str_off, str_size, _ = sections[sh_link]
                if str_off + str_size <= len(data):
                    strtab_bytes = data[str_off : str_off + str_size]
            entry_size = 16 if is_64 else 8
            entry_fmt = f"{endian}qQ" if is_64 else f"{endian}iI"
            end = min(sh_offset + sh_size, len(data))
            pos = sh_offset
            while pos + entry_size <= end:
                d_tag, d_val = struct.unpack_from(entry_fmt, data, pos)
                pos += entry_size
                if d_tag == 0:
                    break
                dyn_entries.append((d_tag, d_val))
            break

    min_phent = 56 if is_64 else 32
    if not dyn_entries and e_phoff and e_phnum and e_phentsize >= min_phent:
        loads: list[tuple[int, int, int]] = []
        dyn_seg: tuple[int, int] | None = None
        for idx in range(e_phnum):
            off = e_phoff + idx * e_phentsize
            if off + min_phent > len(data):
                break
            if is_64:
                p_type = struct.unpack_from(f"{endian}I", data, off)[0]
                p_offset, p_vaddr = struct.unpack_from(f"{endian}QQ", data, off + 8)
                p_filesz = struct.unpack_from(f"{endian}Q", data, off + 32)[0]
            else:
                p_type, p_offset, p_vaddr = struct.unpack_from(f"{endian}III", data, off)
                p_filesz = struct.unpack_from(f"{endian}I", data, off + 16)[0]
            if p_type == 1:
                loads.append((p_vaddr, p_offset, p_filesz))
            elif p_type == 2:
                dyn_seg = (p_offset, p_filesz)

        if dyn_seg is not None:
            d_off, d_size = dyn_seg
            entry_size = 16 if is_64 else 8
            entry_fmt = f"{endian}qQ" if is_64 else f"{endian}iI"
            end = min(d_off + d_size, len(data))
            pos = d_off
            dt_strtab_va: int | None = None
            dt_strsz: int | None = None
            while pos + entry_size <= end:
                d_tag, d_val = struct.unpack_from(entry_fmt, data, pos)
                pos += entry_size
                if d_tag == 0:
                    break
                if d_tag == 5:
                    dt_strtab_va = d_val
                elif d_tag == 10:
                    dt_strsz = d_val
                dyn_entries.append((d_tag, d_val))
            if dt_strtab_va is not None and dt_strsz is not None:
                for p_vaddr, p_offset, p_filesz in loads:
                    if p_vaddr <= dt_strtab_va < p_vaddr + p_filesz:
                        file_off = p_offset + (dt_strtab_va - p_vaddr)
                        if file_off + dt_strsz <= len(data):
                            strtab_bytes = data[file_off : file_off + dt_strsz]
                        break

    if not dyn_entries or strtab_bytes is None:
        return [], []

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
                if not pattern.startswith("/"):
                    pattern = os.path.join(os.path.dirname(host_conf), pattern)
                norm_pat = os.path.normpath(pattern)
                if ".." in Path(norm_pat).parts:
                    continue
                fs_pat = (
                    norm_pat
                    if root_dir == Path("/")
                    else str(root_dir.resolve() / norm_pat.lstrip("/"))
                )
                for match in sorted(glob.glob(fs_pat)):
                    if root_dir == Path("/"):
                        _walk_conf(match)
                    else:
                        try:
                            rel = Path(match).resolve().relative_to(root_dir.resolve())
                            _walk_conf("/" + rel.as_posix())
                        except ValueError:
                            continue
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


def _collect_available_sonames(
    root_dir: Path,
    payload: dict[str, Any],
    extra_rpath_dirs: list[str],
) -> set[str]:
    available: set[str] = set()

    if root_dir == Path("/"):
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
                    if soname and lib_path and os.path.exists(lib_path):
                        available.add(soname)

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
                if ".so" in name:
                    available.add(name)
        except OSError:
            pass

    return available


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

    sbin_path = policy["sbin_path"]
    modules_path = policy["modules_path"]
    config_prefix = policy["config_prefix"]
    for norm_dest, item in verified_staged.items():
        if item["kind"] != "file":
            continue
        is_inspected = (
            norm_dest == sbin_path
            or norm_dest.startswith(f"{modules_path}/")
            or norm_dest == f"{config_prefix}/nginx/sbin/nginx"
            or norm_dest.endswith("/auto/nginx/nginx.so")
        )
        if not is_inspected:
            continue
        elf_libs, elf_rpaths = _parse_elf_needed_libraries(item["data"])
        required_libs.update(elf_libs)
        origin_dir = os.path.dirname(norm_dest)
        for rp in elf_rpaths:
            expanded = rp.replace("$ORIGIN", origin_dir).replace("${ORIGIN}", origin_dir)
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
            fs_target = _resolve_on_root(root_dir, norm_path)
            if tinfo.get("existed_before"):
                backup_rel = tinfo.get("tx_backup_rel")
                backup_meta = tinfo.get("tx_backup_meta")
                if not backup_rel or not isinstance(backup_meta, dict):
                    raise HostError(
                        f"Transaction recovery record for {norm_path} is missing backup metadata"
                    )
                if not _matches_existing_backup(
                    fs_target, backup_meta, check_owner=check_owner
                ):
                    _restore_from_backup(
                        root_dir, norm_path, backups_dir, str(backup_rel), backup_meta
                    )
                    restored.append(norm_path)
            else:
                if _unlink_dest_path(root_dir, norm_path):
                    removed.append(norm_path)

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
    for host_dir in sorted(set(planned_dirs), key=lambda p: len(Path(p).parts), reverse=True):
        _rmdir_dest_dir_if_empty(root_dir, host_dir)

    return restored, removed


def _recover_pending_transaction(
    root_dir: Path,
    state_dir: Path,
    manifest_path: Path,
    backups_dir: Path,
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

    restored, removed = _rollback_transaction(root_dir, backups_dir, tx)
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
        en_proc = _run_argv([systemctl, "is-enabled", unit_name], check=False)
        out = en_proc.stdout.strip()
        if out:
            was_enabled = out.splitlines()[0].strip()
        elif en_proc.returncode == 0:
            was_enabled = "enabled"

        act_proc = _run_argv([systemctl, "is-active", "--quiet", unit_name], check=False)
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


def _resolve_uid_gid(user: str | None, group: str | None, root_dir: Path) -> tuple[int | None, int | None]:
    if root_dir != Path("/") or os.geteuid() != 0:
        return None, None
    if user is None and group is None:
        return None, None
    uid = pwd.getpwnam(user).pw_uid if user else 0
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

    local_conf_host = "/etc/ld.so.conf.d/local.conf"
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
        elif local_conf_host in tx_targets and tx_targets[local_conf_host].get("existed_before"):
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
            "backup_rel": backup_rel,
            "backup_meta": backup_meta,
        }

    _run_argv([ldconfig_bin], check=True)


def handle_deploy(payload: dict[str, Any]) -> dict[str, Any]:
    root_dir = Path(payload.get("root_dir", "/"))
    state_dir = _ensure_state_dir(root_dir)
    manifest_path = state_dir / MANIFEST_NAME
    tx_path = state_dir / TRANSACTION_NAME
    backups_dir = state_dir / BACKUPS_DIR_NAME

    with _host_state_lock(state_dir):
        backups_dir.mkdir(parents=True, exist_ok=True)
        os.chmod(backups_dir, 0o700)
        return _handle_deploy_locked(
            payload, root_dir, state_dir, manifest_path, tx_path, backups_dir
        )


def _handle_deploy_locked(
    payload: dict[str, Any],
    root_dir: Path,
    state_dir: Path,
    manifest_path: Path,
    tx_path: Path,
    backups_dir: Path,
) -> dict[str, Any]:
    # 0. Roll back or finalize any previously interrupted transaction BEFORE accepting a new deploy.
    _recover_pending_transaction(root_dir, state_dir, manifest_path, backups_dir)

    prev_manifest = _read_json_if_exists(manifest_path)
    prev_files: dict[str, dict[str, Any]] = (
        dict(prev_manifest.get("files", {})) if prev_manifest else {}
    )
    created_dirs: list[str] = (
        list(prev_manifest.get("created_dirs", [])) if prev_manifest else []
    )

    install_id = f"{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')}-{secrets.token_hex(4)}"
    merge_mode = bool(payload.get("merge", False))
    owner_tag = str(payload.get("owner", "core"))
    active_owners_raw = payload.get("active_owners")
    active_owners: set[str] | None = (
        {str(o) for o in active_owners_raw} if active_owners_raw is not None else None
    )

    # 1. Verify ALL staged artifacts & extra files BEFORE modifying any host files.
    #    Read bytes ONCE under O_NOFOLLOW so the exact verified bytes are deployed (no TOCTOU).
    staged_policy = _build_staged_policy(payload)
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
            _validate_dest_parent_no_symlinks(
                root_dir, norm, staged_policy=staged_policy
            )
            if kind == "file":
                raw_bytes = _read_staged_file_verified(
                    stage_root, norm, str(item.get("sha256", ""))
                )
                verified_staged[norm] = {
                    "kind": "file",
                    "data": raw_bytes,
                    "mode": derived_mode,
                }
            else:
                expected_target = str(item.get("link_target", ""))
                actual_target = _read_staged_symlink_verified(
                    stage_root, norm, expected_target
                )
                _validate_staged_symlink_target(norm, actual_target, staged_policy)
                verified_staged[norm] = {
                    "kind": "symlink",
                    "link_target": actual_target,
                    "mode": 0o777,
                }

    # Verify target host satisfies required shared libraries before touching any host file.
    _verify_runtime_shared_libraries(root_dir, verified_staged, payload, staged_policy)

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
            raw_extra = _read_extra_file_verified(
                Path(str(ef["src_path"])),
                str(ef["sha256"]) if ef.get("sha256") else None,
            )
        else:
            raw_extra = str(ef.get("content", "")).encode("utf-8")
        verified_extras.append(
            {
                "dest": dest,
                "data": raw_extra,
                "mode": mode & 0o777,
                "owner": str(ef["owner"]) if ef.get("owner") else None,
                "group": str(ef["group"]) if ef.get("group") else None,
            }
        )

    ensure_dirs: list[str] = [str(d) for d in (payload.get("ensure_dirs") or [])]
    for d in ensure_dirs:
        _validate_dest_parent_no_symlinks(root_dir, d, is_dir=True)

    log_files_norm: list[str] = [
        _validate_abs_host_path(str(raw_log)) for raw_log in (payload.get("log_files") or [])
    ]
    for norm_log in log_files_norm:
        _validate_dest_parent_no_symlinks(root_dir, norm_log)

    if payload.get("run_ldconfig"):
        _validate_dest_parent_no_symlinks(root_dir, "/etc/ld.so.conf.d/local.conf")

    # 2. Capture prior service state only on initial installation.
    unit_name = str(payload.get("unit_name", "nginx.service"))
    unit_path = _validate_abs_host_path(
        str(payload.get("unit_path", "/etc/systemd/system/nginx.service"))
    )
    systemctl = _systemctl_bin(payload, root_dir)
    if prev_manifest and isinstance(prev_manifest.get("service"), dict):
        service_state = dict(prev_manifest["service"])
    else:
        service_state = _probe_service_state(root_dir, unit_name, unit_path, systemctl)

    service_user = str(payload.get("service_user", "www-data"))
    service_group = str(payload.get("service_group", "www-data"))
    preserve_existing_set = {
        _validate_abs_host_path(str(p)) for p in (payload.get("preserve_existing") or [])
    }

    new_files: dict[str, dict[str, Any]] = {}
    if merge_mode:
        for k, v in prev_files.items():
            if v.get("owner", "core") != owner_tag:
                new_files[k] = v
    elif active_owners is not None:
        for k, v in prev_files.items():
            entry_owner = str(v.get("owner", "core"))
            if entry_owner != owner_tag and entry_owner in active_owners:
                new_files[k] = v

    preserved_existing: list[str] = (
        list(prev_manifest.get("preserved_existing", []))
        if merge_mode and prev_manifest
        else []
    )

    def _should_preserve(norm: str, fs_target: Path) -> bool:
        if norm not in preserve_existing_set:
            return False
        if not (fs_target.exists() or fs_target.is_symlink()):
            return False
        if norm not in prev_files:
            return True
        # Compare managed config content AND mode against previous installed record.
        return not _matches_installed(fs_target, prev_files[norm])

    # 3. Plan all host mutations, create pre-transaction backups, and persist recovery journal
    #    BEFORE making the first host change.
    planned_write_paths: set[str] = set()
    for norm in verified_staged:
        fs_t = _resolve_on_root(root_dir, norm)
        if not _should_preserve(norm, fs_t):
            planned_write_paths.add(norm)
    for ef_item in verified_extras:
        norm = str(ef_item["dest"])
        fs_t = _resolve_on_root(root_dir, norm)
        if not _should_preserve(norm, fs_t):
            planned_write_paths.add(norm)

    planned_final_keys = set(new_files.keys()) | planned_write_paths
    for norm in verified_staged:
        fs_t = _resolve_on_root(root_dir, norm)
        if norm in prev_files and _should_preserve(norm, fs_t):
            planned_final_keys.add(norm)
    for ef_item in verified_extras:
        norm = str(ef_item["dest"])
        fs_t = _resolve_on_root(root_dir, norm)
        if norm in prev_files and _should_preserve(norm, fs_t):
            planned_final_keys.add(norm)

    planned_obsolete_paths: set[str] = set()
    for old_path, old_entry in prev_files.items():
        if old_path in planned_final_keys or old_path == "/etc/ld.so.conf.d/local.conf":
            continue
        fs_old = _resolve_on_root(root_dir, old_path)
        if _matches_installed(fs_old, old_entry):
            planned_obsolete_paths.add(old_path)

    planned_all_paths = set(planned_write_paths) | planned_obsolete_paths
    if payload.get("run_ldconfig"):
        planned_all_paths.add("/etc/ld.so.conf.d/local.conf")

    tx_targets: dict[str, dict[str, Any]] = {}
    for norm in sorted(planned_all_paths):
        fs_target = _resolve_on_root(root_dir, norm)
        if fs_target.exists() or fs_target.is_symlink():
            tx_b_rel, tx_b_meta = _backup_existing_path(
                fs_target, norm, backups_dir, install_id
            )
            tx_targets[norm] = {
                "existed_before": True,
                "tx_backup_rel": tx_b_rel,
                "tx_backup_meta": tx_b_meta,
            }
        else:
            tx_targets[norm] = {
                "existed_before": False,
            }

    dir_candidates: list[str] = list(ensure_dirs)
    for norm in sorted(planned_write_paths):
        dir_candidates.append(os.path.dirname(norm))
    for norm_log in log_files_norm:
        dir_candidates.append(os.path.dirname(norm_log))
    if payload.get("run_ldconfig"):
        dir_candidates.append("/etc/ld.so.conf.d")
    planned_created_dirs = _collect_missing_dirs(root_dir, dir_candidates)
    planned_created_logs = [
        norm_log
        for norm_log in log_files_norm
        if not _resolve_on_root(root_dir, norm_log).exists()
    ]

    tx_payload = {
        "format_version": FORMAT_VERSION,
        "install_id": install_id,
        "started_at": datetime.now(timezone.utc).isoformat(),
        "prev_manifest_existed": prev_manifest is not None,
        "targets": tx_targets,
        "planned_created_dirs": planned_created_dirs,
        "planned_created_logs": planned_created_logs,
    }
    _write_private_json(tx_path, tx_payload)

    tx_committed = False
    try:
        # 4. Ensure service account exists before chowning logs.
        if not merge_mode:
            _ensure_service_account(service_user, service_group, root_dir)

        # 5. Ensure directories exist and track newly created ones.
        _ensure_dirs_tracked(root_dir, ensure_dirs, created_dirs, staged_policy=staged_policy)

        def _install_one(
            host_path: str,
            *,
            kind: str,
            data: bytes | None,
            link_target: str | None,
            mode: int,
            owner: str | None = None,
            group: str | None = None,
            use_staged_policy: bool = False,
        ) -> None:
            norm = _validate_abs_host_path(host_path)
            fs_target = _resolve_on_root(root_dir, norm)

            if _should_preserve(norm, fs_target):
                preserved_existing.append(norm)
                if norm in prev_files:
                    new_files[norm] = dict(prev_files[norm])
                return

            backup_rel: str | None = None
            backup_meta: dict[str, Any] | None = None
            if norm in prev_files:
                backup_rel = prev_files[norm].get("backup_rel")
                backup_meta = prev_files[norm].get("backup_meta")
            elif norm in tx_targets and tx_targets[norm].get("existed_before"):
                backup_rel = tx_targets[norm].get("tx_backup_rel")
                backup_meta = tx_targets[norm].get("tx_backup_meta")
            elif fs_target.exists() or fs_target.is_symlink():
                backup_rel, backup_meta = _backup_existing_path(
                    fs_target, norm, backups_dir, install_id
                )

            policy_arg = staged_policy if use_staged_policy else None
            if kind == "symlink":
                assert link_target is not None
                _write_dest_symlink_atomic(
                    root_dir,
                    norm,
                    link_target,
                    staged_policy=policy_arg,
                    created_dirs=created_dirs,
                )
                new_files[norm] = {
                    "kind": "symlink",
                    "link_target": link_target,
                    "mode": 0o777,
                    "owner": owner_tag,
                    "backup_rel": backup_rel,
                    "backup_meta": backup_meta,
                }
            else:
                assert data is not None
                uid, gid = _resolve_uid_gid(owner, group, root_dir)
                _write_dest_file_atomic(
                    root_dir,
                    norm,
                    data,
                    mode & 0o777,
                    uid=uid,
                    gid=gid,
                    staged_policy=policy_arg,
                    created_dirs=created_dirs,
                )
                new_files[norm] = {
                    "kind": "file",
                    "sha256": hashlib.sha256(data).hexdigest(),
                    "mode": mode & 0o777,
                    "owner": owner_tag,
                    "backup_rel": backup_rel,
                    "backup_meta": backup_meta,
                }

        # 6. Deploy verified staged files (using the exact bytes verified in Step 1).
        for norm, item in sorted(verified_staged.items()):
            if item["kind"] == "symlink":
                _install_one(
                    norm,
                    kind="symlink",
                    data=None,
                    link_target=str(item["link_target"]),
                    mode=0o777,
                    use_staged_policy=True,
                )
            else:
                _install_one(
                    norm,
                    kind="file",
                    data=item["data"],
                    link_target=None,
                    mode=int(item["mode"]),
                    use_staged_policy=True,
                )

        # 7. Deploy verified extra files (unit file, GeoIP.conf, cron, databases, etc.).
        for ef_item in verified_extras:
            _install_one(
                str(ef_item["dest"]),
                kind="file",
                data=ef_item["data"],
                link_target=None,
                mode=int(ef_item["mode"]),
                owner=ef_item["owner"],
                group=ef_item["group"],
                use_staged_policy=False,
            )

        # 8. Clean up obsolete managed files from previous install (reinstall case).
        recovery_records: list[str] = []
        for old_path, old_entry in sorted(prev_files.items()):
            if old_path in new_files or old_path == "/etc/ld.so.conf.d/local.conf":
                continue
            fs_old = _resolve_on_root(root_dir, old_path)
            backup_rel = old_entry.get("backup_rel")
            backup_meta = old_entry.get("backup_meta")
            if _matches_installed(fs_old, old_entry):
                if backup_rel and backup_meta:
                    _restore_from_backup(
                        root_dir, old_path, backups_dir, backup_rel, backup_meta
                    )
                else:
                    _unlink_dest_path(root_dir, old_path)
            elif backup_rel and backup_meta:
                rec = _record_recovery_entry(
                    state_dir,
                    backups_dir,
                    old_path,
                    backup_rel,
                    backup_meta,
                    "preserved admin-modified obsolete file during reinstall",
                )
                recovery_records.append(rec)

        # 9. Ensure log files exist without truncating existing logs (and never follow symlinks).
        log_uid, log_gid = _resolve_uid_gid(service_user, service_group, root_dir)
        for norm_log in log_files_norm:
            parent_fd, newly_created = _open_dest_dir_fd(
                root_dir, os.path.dirname(norm_log), create_missing=True, final_dest=norm_log
            )
            try:
                seen_dirs = set(created_dirs)
                for d in newly_created:
                    if d not in seen_dirs:
                        created_dirs.append(d)
                        seen_dirs.add(d)
                log_name = os.path.basename(norm_log)
                open_flags = os.O_WRONLY | os.O_CREAT
                if hasattr(os, "O_NOFOLLOW"):
                    open_flags |= os.O_NOFOLLOW
                try:
                    log_fd = os.open(log_name, open_flags, 0o640, dir_fd=parent_fd)
                except OSError as exc:
                    raise HostError(
                        f"Refusing to open unsafe or symlinked log file {norm_log!r}: {exc}"
                    ) from exc
                try:
                    if log_uid is not None and log_gid is not None and os.geteuid() == 0:
                        os.fchown(log_fd, log_uid, log_gid)
                finally:
                    os.close(log_fd)
            finally:
                os.close(parent_fd)

        # 10. Run ldconfig if needed (with recovery adding /usr/local/lib cleanly).
        if payload.get("run_ldconfig"):
            ldconfig_bin = payload.get("ldconfig_bin") or (
                shutil.which("ldconfig") if root_dir == Path("/") else None
            )
            _run_ldconfig_with_recovery(
                root_dir,
                str(ldconfig_bin) if ldconfig_bin else None,
                new_files,
                prev_files,
                tx_targets,
                backups_dir,
                install_id,
                created_dirs,
            )

        # 11. Save manifest atomically with mode 0600 (commit point).
        core_meta = (
            prev_manifest.get("core") or {}
            if merge_mode and prev_manifest
            else (payload.get("core_meta") or {})
        )
        run_ldconfig_flag = bool(
            payload.get("run_ldconfig", False)
            or (merge_mode and prev_manifest and prev_manifest.get("run_ldconfig", False))
        )
        manifest = {
            "format_version": FORMAT_VERSION,
            "install_id": install_id,
            "installed_at": datetime.now(timezone.utc).isoformat(),
            "core": core_meta,
            "service": service_state,
            "files": new_files,
            "created_dirs": created_dirs,
            "preserved_existing": sorted(set(preserved_existing)),
            "run_ldconfig": run_ldconfig_flag,
        }
        _write_private_json(manifest_path, manifest)
        tx_committed = True
    except BaseException:
        if not tx_committed:
            try:
                _recover_pending_transaction(root_dir, state_dir, manifest_path, backups_dir)
            except Exception:
                # Preserve transaction.json on disk for subsequent recovery if rollback fails.
                pass
        raise

    # Clean up transaction journal and any tx-only backups not referenced by committed manifest.
    _cleanup_unreferenced_tx_backups(backups_dir, install_id, manifest)
    tx_path.unlink(missing_ok=True)

    # 12. Reload systemd and enable service if requested.
    if not merge_mode and payload.get("enable_service", True) and systemctl:
        reload_proc = _run_argv([systemctl, "daemon-reload"], check=False)
        if reload_proc.returncode != 0 and not _is_non_systemd_error(reload_proc.stderr):
            raise HostError(f"systemctl daemon-reload failed: {reload_proc.stderr.strip()}")
        en_proc = _run_argv([systemctl, "enable", unit_name], check=False)
        if en_proc.returncode != 0 and not _is_non_systemd_error(en_proc.stderr):
            raise HostError(
                f"systemctl enable {unit_name} failed: {en_proc.stderr.strip()}"
            )

    return {
        "status": "ok",
        "install_id": install_id,
        "installed_count": len(new_files),
        "preserved_existing": sorted(set(preserved_existing)),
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


def _handle_uninstall_locked(
    payload: dict[str, Any],
    root_dir: Path,
    state_dir: Path,
) -> dict[str, Any]:
    manifest_path = state_dir / MANIFEST_NAME
    backups_dir = state_dir / BACKUPS_DIR_NAME

    tx_recovery = _recover_pending_transaction(
        root_dir, state_dir, manifest_path, backups_dir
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

    systemctl = _systemctl_bin(payload, root_dir)
    service = manifest.get("service") or {}
    unit_name = str(service.get("unit_name", "nginx.service"))
    unit_path = str(service.get("unit_path", "/etc/systemd/system/nginx.service"))

    # 1. Stop and disable managed service BEFORE removing binary or unit.
    if systemctl:
        stop_proc = _run_argv([systemctl, "stop", unit_name], check=False)
        if (
            stop_proc.returncode != 0
            and not _is_non_systemd_error(stop_proc.stderr)
            and "not loaded" not in stop_proc.stderr.lower()
        ):
            raise HostError(f"systemctl stop {unit_name} failed: {stop_proc.stderr.strip()}")

        dis_proc = _run_argv([systemctl, "disable", unit_name], check=False)
        if (
            dis_proc.returncode != 0
            and not _is_non_systemd_error(dis_proc.stderr)
            and "does not exist" not in dis_proc.stderr.lower()
            and "not loaded" not in dis_proc.stderr.lower()
        ):
            raise HostError(f"systemctl disable {unit_name} failed: {dis_proc.stderr.strip()}")

    removed: list[str] = []
    restored: list[str] = []
    preserved_modified: list[str] = []
    recovery_records: list[str] = []

    files: dict[str, dict[str, Any]] = dict(manifest.get("files") or {})
    for host_path, entry in sorted(files.items()):
        fs_target = _resolve_on_root(root_dir, host_path)
        backup_rel = entry.get("backup_rel")
        backup_meta = entry.get("backup_meta")

        if _matches_installed(fs_target, entry):
            if backup_rel and backup_meta:
                _restore_from_backup(
                    root_dir, host_path, backups_dir, str(backup_rel), backup_meta
                )
                restored.append(host_path)
            else:
                _unlink_dest_path(root_dir, host_path)
                removed.append(host_path)
        else:
            preserved_modified.append(host_path)
            if backup_rel and backup_meta:
                rec_path = _record_recovery_entry(
                    state_dir,
                    backups_dir,
                    host_path,
                    str(backup_rel),
                    backup_meta,
                    "administrator modified file; original backup preserved in recovery index",
                )
                recovery_records.append(rec_path)

    # 2. Remove empty directories created by nginx_install (reverse depth order).
    created_dirs = [str(d) for d in (manifest.get("created_dirs") or [])]
    for host_dir in sorted(set(created_dirs), key=lambda p: len(Path(p).parts), reverse=True):
        _rmdir_dest_dir_if_empty(root_dir, host_dir)

    # 3. Refresh dynamic linker cache if we managed shared libraries.
    if manifest.get("run_ldconfig"):
        ldconfig_bin = payload.get("ldconfig_bin") or (
            shutil.which("ldconfig") if root_dir == Path("/") else None
        )
        if ldconfig_bin:
            _run_argv([str(ldconfig_bin)], check=False)

    # 4. Reload systemd and restore prior service enablement & active state.
    if systemctl:
        reload_proc = _run_argv([systemctl, "daemon-reload"], check=False)
        if reload_proc.returncode != 0 and not _is_non_systemd_error(reload_proc.stderr):
            raise HostError(f"systemctl daemon-reload failed: {reload_proc.stderr.strip()}")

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

    # 5. Clean up active manifest and consumed backups (preserving recovery index/backups).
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

    result: dict[str, Any] = {
        "status": "ok",
        "removed": removed,
        "restored": restored,
        "preserved_modified": preserved_modified,
        "recovery_records": recovery_records,
    }
    if tx_recovery is not None:
        result["rolled_back_transaction"] = True
    return result


def handle_reload(payload: dict[str, Any]) -> dict[str, Any]:
    sbin_path = _validate_abs_host_path(str(payload["sbin_path"]))
    config_path = payload.get("config_path")
    base_cmd = [sbin_path]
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
    raw_packages = payload.get("packages") or []
    packages: list[str] = []
    for raw_pkg in raw_packages:
        pkg_str = str(raw_pkg).strip()
        if not pkg_str:
            continue
        packages.append(_validate_package_name(pkg_str))

    if not packages:
        return {"status": "ok", "installed": [], "skipped": []}

    missing: list[str] = []
    already: list[str] = []
    dpkg_query = shutil.which("dpkg-query")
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
    _run_argv(["apt-get", "update"], env=env, check=True)
    _run_argv(["apt-get", "install", "-y", "--", *missing], env=env, check=True)
    return {"status": "ok", "installed": missing, "skipped": already}


def handle_install_deb(payload: dict[str, Any]) -> dict[str, Any]:
    deb_path = Path(str(payload["deb_path"])).resolve()
    expected_sha256 = str(payload["expected_sha256"]).strip().lower()
    if not deb_path.is_file():
        raise HostError(f"Package file does not exist: {deb_path}")
    actual_sha256 = _sha256_file(deb_path)
    if not hmac.compare_digest(actual_sha256, expected_sha256):
        raise HostError(
            f"SHA-256 verification failed for {deb_path.name}: "
            f"expected {expected_sha256}, got {actual_sha256}"
        )
    env = dict(os.environ)
    env["DEBIAN_FRONTEND"] = "noninteractive"
    _run_argv(["dpkg", "-i", "--", str(deb_path)], env=env, check=True)
    return {"status": "ok", "deb_path": str(deb_path)}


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
        sys.stderr.write("Usage: host.py <deploy|uninstall|reload|install_packages|install_deb>\n")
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
