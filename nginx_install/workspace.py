from __future__ import annotations

from collections.abc import Iterator
from contextlib import AbstractContextManager, contextmanager, nullcontext, suppress
from dataclasses import dataclass
from datetime import datetime, timezone
import errno
import fcntl
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import stat
import subprocess
import threading
from typing import Any

from .sources import parse_elf_needed_libraries, sha256_file


WORKSPACE_MARKER = ".nginx_install_workspace.json"
WORKSPACE_LOCK = ".nginx_install_workspace.lock"
WORKSPACE_OP_LOCK = ".nginx_install_workspace.op.lock"
GENERATIONS_DIR = "generations"
# The logs of failed builds, one directory per generation (see preserve_failed_logs).
FAILED_LOGS_DIR = "failed-logs"
META_FILENAME = "meta.json"
FORMAT_VERSION = 1

_LOCK_FILES = frozenset({WORKSPACE_LOCK, WORKSPACE_OP_LOCK})
_VDSO_NAMES = frozenset({"linux-vdso.so.1", "linux-gate.so.1", "vdso64.so.1"})
_NGINX_H_VERSION_RE = re.compile(r'#define\s+NGINX_VERSION\s+"(\d+\.\d+\.\d+)"')
_OPENRESTY_VER_DOT_RE = re.compile(r"(\d+\.\d+\.\d+)\.(\d+)")
_OPENRESTY_VER_DASH_RE = re.compile(r"^(\d+\.\d+\.\d+)-(\d+)$")
_OPENRESTY_CONF_VER_RE = re.compile(
    r"(?:openresty[- ]|\$version\s*=\s*['\"]|VERSION\s*=\s*['\"]?)(\d+\.\d+\.\d+)\.(\d+)",
    re.IGNORECASE,
)
_RUNTIME_LIB_PKG_RE = re.compile(
    r"^(?:lib[a-z0-9][a-z0-9+.-]*[a-z0-9+]|zlib1g|perl|perl-base|ca-certificates)$"
)

_THREAD_LOCKS_GUARD = threading.Lock()
_THREAD_LOCKS: dict[Path, threading.RLock] = {}
_OP_LOCKS_GUARD = threading.Lock()
_ACTIVE_OP_LOCKS: set[Path] = set()


class WorkspaceError(RuntimeError):
    """Raised when a build directory fails ownership, integrity, or compatibility checks."""


class WorkspaceReadError(WorkspaceError):
    """Permission to read a workspace path that passed its checks was denied,
    so it was not verified."""


class WorkspaceMissingError(WorkspaceError):
    """A workspace file (the marker or a generation's meta.json) does not exist."""


def _get_thread_lock(ws_root: Path) -> threading.RLock:
    resolved = ws_root.resolve()
    with _THREAD_LOCKS_GUARD:
        lock = _THREAD_LOCKS.get(resolved)
        if lock is None:
            lock = threading.RLock()
            _THREAD_LOCKS[resolved] = lock
        return lock


def _open_lock_fd(lock_path: Path, *, create: bool = True) -> int:
    """Open a lock file; with create=False a missing one is a WorkspaceError."""
    if lock_path.is_symlink():
        raise WorkspaceError(f"Refusing to follow symlinked workspace lock file: {lock_path}")
    flags = os.O_RDWR | (os.O_CREAT if create else 0)
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    try:
        return os.open(lock_path, flags, 0o600)
    except FileNotFoundError as exc:
        if not create:
            raise WorkspaceError(
                f"Workspace lock file {lock_path} does not exist, and this "
                "operation does not create one"
            ) from exc
        raise WorkspaceError(f"Unable to open workspace lock file {lock_path}: {exc}") from exc
    except OSError as exc:
        raise WorkspaceError(f"Unable to open workspace lock file {lock_path}: {exc}") from exc


@contextmanager
def _workspace_marker_lock(ws_root: Path, *, create: bool = True) -> Iterator[None]:
    resolved = ws_root.resolve()
    tlock = _get_thread_lock(resolved)
    with tlock:
        fd = _open_lock_fd(resolved / WORKSPACE_LOCK, create=create)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX)
            yield
        finally:
            try:
                fcntl.flock(fd, fcntl.LOCK_UN)
            finally:
                os.close(fd)


class WorkspaceLock:
    """Exclusive non-blocking operation lock for a managed workspace directory."""

    def __init__(self, ws_root: Path, fd: int):
        self.root = ws_root.resolve()
        self._fd: int | None = fd

    @classmethod
    def acquire(cls, ws_root: Path, *, create: bool = True) -> WorkspaceLock:
        """Take the operation lock; with create=False a missing lock file refuses."""
        resolved = ws_root.resolve()
        with _OP_LOCKS_GUARD:
            if resolved in _ACTIVE_OP_LOCKS:
                raise WorkspaceError(
                    f"Workspace {resolved} is already in use by another nginx_install operation"
                )
            fd = _open_lock_fd(resolved / WORKSPACE_OP_LOCK, create=create)
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError as exc:
                os.close(fd)
                raise WorkspaceError(
                    f"Workspace {resolved} is already in use by another nginx_install operation"
                ) from exc
            except Exception:
                os.close(fd)
                raise
            _ACTIVE_OP_LOCKS.add(resolved)
            return cls(resolved, fd)

    def release(self) -> None:
        if self._fd is None:
            return
        fd = self._fd
        self._fd = None
        try:
            try:
                fcntl.flock(fd, fcntl.LOCK_UN)
            finally:
                os.close(fd)
        finally:
            with _OP_LOCKS_GUARD:
                _ACTIVE_OP_LOCKS.discard(self.root)

    def __enter__(self) -> WorkspaceLock:
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.release()


def _atomic_write_json(path: Path, payload: dict[str, Any], mode: int = 0o644) -> None:
    if path.is_symlink():
        raise WorkspaceError(f"Refusing to overwrite symlinked metadata file: {path}")
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = path.parent / f".{path.name}.{secrets.token_hex(6)}.tmp"
    fd = os.open(tmp_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(payload, f, indent=2, sort_keys=True)
            f.write("\n")
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp_path, path)
    except Exception:
        if tmp_path.exists():
            tmp_path.unlink(missing_ok=True)
        raise


def _read_workspace_json(
    path: Path,
    what: str,
    *,
    missing: tuple[type[OSError], ...] = (FileNotFoundError,),
) -> Any:
    """Parse a workspace JSON file found and read through a single open.

    There is no separate lookup that could hide an error, and the outcome is
    classified here, with the OSError kept as __cause__:
    - missing (one of the missing errors): WorkspaceMissingError;
    - permission denied: WorkspaceReadError;
    - a symlink: WorkspaceError ("Refusing to read symlinked ...");
    - a directory, another non-regular file or any other OSError: WorkspaceError;
    - contents that are not JSON: WorkspaceError, with no OSError cause.
    """
    # O_NOFOLLOW refuses a symlink; O_NONBLOCK stops a FIFO from hanging the open.
    flags = os.O_RDONLY | os.O_NONBLOCK | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(path, flags)
        try:
            mode = os.fstat(fd).st_mode
            if stat.S_ISDIR(mode):
                raise IsADirectoryError(errno.EISDIR, os.strerror(errno.EISDIR), str(path))
            if not stat.S_ISREG(mode):
                raise OSError(errno.EINVAL, "Not a regular file", str(path))
            chunks: list[bytes] = []
            while chunk := os.read(fd, 1 << 16):
                chunks.append(chunk)
        finally:
            os.close(fd)
    except missing as exc:
        raise WorkspaceMissingError(f"{what.capitalize()} missing at {path}") from exc
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise WorkspaceError(f"Refusing to read symlinked {what}: {path}") from exc
        raise _checked_path_error(f"{what} {path}", exc) from exc
    try:
        return json.loads(b"".join(chunks).decode("utf-8"))
    except ValueError as exc:
        raise WorkspaceError(f"Invalid {what} at {path}: {exc}") from exc


def _read_marker_json(root: Path) -> dict[str, Any]:
    marker = root / WORKSPACE_MARKER
    # ENOTDIR too: a regular file given as the build directory has no marker.
    data = _read_workspace_json(
        marker, "workspace marker", missing=(FileNotFoundError, NotADirectoryError)
    )
    if (
        not isinstance(data, dict)
        or data.get("owner") != "nginx_install"
        or data.get("format_version") != FORMAT_VERSION
        or not isinstance(data.get("generations"), list)
        # Absent in a marker written before failed logs were recorded: none.
        or not _is_string_list(data.get("failed_logs", []))
    ):
        raise WorkspaceError(f"Invalid workspace marker format at {marker}")
    return data


def _is_string_list(value: Any) -> bool:
    return isinstance(value, list) and all(isinstance(item, str) for item in value)


def is_managed_workspace(root: Path) -> bool:
    marker = root / WORKSPACE_MARKER
    if marker.is_symlink() or not marker.is_file():
        return False
    try:
        _read_marker_json(root)
    except WorkspaceError:
        return False
    return True


def _validate_gen_id(gen_id: str) -> str:
    if (
        not gen_id
        or "/" in gen_id
        or "\\" in gen_id
        or gen_id in (".", "..")
        or ".." in gen_id
    ):
        raise WorkspaceError(f"Invalid generation identifier: {gen_id!r}")
    return gen_id


def _safe_generations_dir(workspace_root: Path) -> Path:
    ws_root = workspace_root.resolve()
    gens_dir = ws_root / GENERATIONS_DIR
    if gens_dir.is_symlink():
        raise WorkspaceError(
            f"Refusing to traverse symlinked generations directory: {gens_dir}"
        )
    if gens_dir.exists():
        if not gens_dir.is_dir():
            raise WorkspaceError(
                f"Managed generations path is not a directory: {gens_dir}"
            )
        resolved_gens = gens_dir.resolve()
        if resolved_gens != gens_dir or not resolved_gens.is_relative_to(ws_root):
            raise WorkspaceError(
                f"Managed generations directory escapes workspace: {gens_dir}"
            )
    return gens_dir


def _safe_generation_path(workspace_root: Path, gen_id: str) -> Path:
    clean_id = _validate_gen_id(gen_id)
    ws_root = workspace_root.resolve()
    gens_dir = _safe_generations_dir(ws_root)
    gen_dir = gens_dir / clean_id
    if gen_dir.is_symlink():
        raise WorkspaceError(
            f"Refusing to traverse symlinked generation directory: {gen_dir}"
        )
    if gen_dir.exists():
        if not gen_dir.is_dir():
            raise WorkspaceError(f"Generation path is not a directory: {gen_dir}")
        resolved_gen = gen_dir.resolve()
        if (
            resolved_gen != gen_dir
            or resolved_gen.parent != gens_dir
            or not resolved_gen.is_relative_to(ws_root)
        ):
            raise WorkspaceError(f"Generation path escapes workspace: {gen_dir}")
    return gen_dir


def _checked_path_error(what: object, exc: OSError) -> WorkspaceError:
    """Only a permission problem is a read failure; any other error refuses."""
    cls = WorkspaceReadError if isinstance(exc, PermissionError) else WorkspaceError
    return cls(f"Cannot read {what}: {exc}")


def _lstat_checked(path: Path) -> os.stat_result | None:
    """lstat a path whose parents passed their checks; None if it is missing."""
    try:
        return os.lstat(path)
    except (FileNotFoundError, NotADirectoryError):
        return None
    except OSError as exc:
        raise _checked_path_error(path, exc) from exc


def _assert_no_symlink_components(base: Path, target: Path) -> None:
    # Top-down, so a component is only examined once every parent is known
    # not to be a symlink.
    rel = target.relative_to(base)
    cursor = base
    for part in rel.parts:
        cursor = cursor / part
        st = _lstat_checked(cursor)
        if st is None:
            return
        if stat.S_ISLNK(st.st_mode):
            raise WorkspaceError(f"Refusing to follow symlinked managed path: {cursor}")


@dataclass
class Generation:
    workspace_root: Path
    gen_id: str

    @property
    def root(self) -> Path:
        return self.workspace_root / GENERATIONS_DIR / self.gen_id

    @property
    def nginx_src_dir(self) -> Path:
        return self.root / "nginx"

    @property
    def modules_dir(self) -> Path:
        return self.root / "modules"

    @property
    def deps_dir(self) -> Path:
        return self.root / "deps"

    @property
    def stage_dir(self) -> Path:
        return self.root / "stage"

    @property
    def logs_dir(self) -> Path:
        return self.root / "logs"

    @property
    def meta_path(self) -> Path:
        return self.root / META_FILENAME

    def ensure_layout(self) -> None:
        ws_root = self.workspace_root.resolve()
        gens_dir = _safe_generations_dir(ws_root)
        gens_dir.mkdir(exist_ok=True)
        gen_dir = _safe_generation_path(ws_root, self.gen_id)
        gen_dir.mkdir(exist_ok=True)
        for sub in (self.modules_dir, self.deps_dir, self.stage_dir, self.logs_dir):
            if sub.is_symlink():
                raise WorkspaceError(f"Refusing to use symlinked directory: {sub}")
            sub.mkdir(exist_ok=True)

    def load_meta(self) -> dict[str, Any]:
        data = _read_workspace_json(self.meta_path, "generation metadata")
        if not isinstance(data, dict):
            raise WorkspaceError(f"Invalid generation metadata format at {self.meta_path}")
        return data

    def save_meta(self, meta: dict[str, Any]) -> None:
        _atomic_write_json(self.meta_path, meta)


def collect_staged_inventory(stage_dir: Path) -> dict[str, dict[str, Any]]:
    """Walk a DESTDIR staging tree and compute SHA-256 and metadata for every entry."""
    if stage_dir.is_symlink():
        raise WorkspaceError(f"Refusing to collect inventory from symlinked stage_dir: {stage_dir}")
    stage_root = stage_dir.resolve()
    inventory: dict[str, dict[str, Any]] = {}
    if not stage_root.exists():
        return inventory

    for dirpath, dirnames, filenames in os.walk(stage_root, followlinks=False):
        current_dir = Path(dirpath)
        for dname in sorted(dirnames):
            sub_dir = current_dir / dname
            if sub_dir.is_symlink():
                raise WorkspaceError(f"Symlinked directory inside staging tree is not allowed: {sub_dir}")
        for name in sorted(filenames):
            full_path = current_dir / name
            rel = full_path.relative_to(stage_root)
            if ".." in rel.parts:
                raise WorkspaceError(f"Unsafe staged path: {full_path}")
            host_path = "/" + rel.as_posix()
            st = os.lstat(full_path)
            if stat.S_ISLNK(st.st_mode):
                inventory[host_path] = {
                    "kind": "symlink",
                    "link_target": os.readlink(full_path),
                }
            elif stat.S_ISREG(st.st_mode):
                inventory[host_path] = {
                    "kind": "file",
                    "sha256": sha256_file(full_path),
                    "size": st.st_size,
                }
            else:
                raise WorkspaceError(f"Unsupported staged entry type at {full_path}")
    return inventory


def verify_staged_inventory(stage_dir: Path, expected_inventory: dict[str, dict[str, Any]]) -> None:
    """Verify every recorded staged file exists under stage_dir and matches its recorded hash."""
    if stage_dir.is_symlink():
        raise WorkspaceError(f"Refusing to verify symlinked stage_dir: {stage_dir}")
    stage_root = stage_dir.resolve()
    if not expected_inventory:
        raise WorkspaceError("Staged build inventory is empty")

    for host_path, entry in expected_inventory.items():
        if not isinstance(entry, dict):
            raise WorkspaceError(
                f"Invalid staged inventory entry for {host_path}: expected a "
                f"mapping, got {type(entry).__name__}"
            )
        if not host_path.startswith("/") or ".." in Path(host_path).parts:
            raise WorkspaceError(f"Invalid host path in staged inventory: {host_path!r}")
        staged_path = stage_root / host_path.lstrip("/")
        _assert_no_symlink_components(stage_root, staged_path.parent)
        if not staged_path.parent.resolve().is_relative_to(stage_root):
            raise WorkspaceError(f"Staged path escapes stage directory: {host_path!r}")

        kind = entry.get("kind")
        if kind not in ("symlink", "file"):
            raise WorkspaceError(f"Unknown staged entry kind {kind!r} for {host_path}")
        # The path and its parents are checked; failing to read it from here
        # on is a read failure, not a verdict on its contents.
        st = _lstat_checked(staged_path)
        if kind == "symlink":
            if st is None or not stat.S_ISLNK(st.st_mode):
                raise WorkspaceError(f"Expected staged symlink missing: {host_path}")
            try:
                actual_target = os.readlink(staged_path)
            except OSError as exc:
                raise _checked_path_error(f"staged {host_path}", exc) from exc
            if actual_target != entry.get("link_target"):
                raise WorkspaceError(
                    f"Staged symlink target mismatch for {host_path}: "
                    f"expected {entry.get('link_target')!r}, got {actual_target!r}"
                )
        else:
            if st is None or not stat.S_ISREG(st.st_mode):
                raise WorkspaceError(f"Expected staged file missing: {host_path}")
            try:
                actual_sha = sha256_file(staged_path)
            except OSError as exc:
                raise _checked_path_error(f"staged {host_path}", exc) from exc
            if actual_sha != entry.get("sha256"):
                raise WorkspaceError(
                    f"Staged file digest mismatch for {host_path}: "
                    f"expected {entry.get('sha256')}, got {actual_sha}"
                )


def _resolve_soname_paths_via_ldconfig() -> dict[str, list[str]]:
    ldconfig_bin = shutil.which("ldconfig")
    if not ldconfig_bin:
        return {}
    proc = subprocess.run(
        [ldconfig_bin, "-p"],
        capture_output=True,
        text=True,
        stdin=subprocess.DEVNULL,
        check=False,
    )
    if proc.returncode != 0:
        return {}
    mapping: dict[str, list[str]] = {}
    for line in proc.stdout.splitlines():
        if " => " not in line:
            continue
        left, right = line.split(" => ", 1)
        soname = left.strip().split(" ", 1)[0].strip()
        lib_path = right.strip()
        if soname and lib_path:
            mapping.setdefault(soname, []).append(lib_path)
    return mapping


def validate_runtime_package_name(pkg: str) -> str:
    """Validate that a workspace-recorded runtime package is a safe Debian library package name."""
    cleaned = pkg.strip()
    if (
        not cleaned
        or not _RUNTIME_LIB_PKG_RE.match(cleaned)
        or ".." in cleaned
        or cleaned.endswith(".deb")
        or "/" in cleaned
        or "\\" in cleaned
    ):
        raise WorkspaceError(
            f"Invalid runtime package name in workspace metadata: {pkg!r}"
        )
    return cleaned


def _resolve_dpkg_packages_for_libs(sonames: list[str]) -> list[str]:
    dpkg_query = shutil.which("dpkg-query")
    if not dpkg_query or not sonames:
        return []
    ld_map = _resolve_soname_paths_via_ldconfig()
    packages: set[str] = set()
    for soname in sonames:
        candidates = ld_map.get(soname, [])
        found_pkg: str | None = None
        for lib_path in candidates:
            probe_paths = [lib_path]
            try:
                real = str(Path(lib_path).resolve())
                if real not in probe_paths:
                    probe_paths.append(real)
            except OSError:
                pass
            if lib_path.startswith("/lib/"):
                probe_paths.append("/usr" + lib_path)
            elif lib_path.startswith("/usr/lib/"):
                probe_paths.append(lib_path.removeprefix("/usr"))

            for p in probe_paths:
                q = subprocess.run(
                    [dpkg_query, "-S", p],
                    capture_output=True,
                    text=True,
                    stdin=subprocess.DEVNULL,
                    check=False,
                )
                if q.returncode == 0 and ":" in q.stdout:
                    pkg_raw = q.stdout.splitlines()[0].split(":", 1)[0].strip()
                    if pkg_raw and "," not in pkg_raw:
                        try:
                            found_pkg = validate_runtime_package_name(pkg_raw)
                        except WorkspaceError:
                            found_pkg = None
                        if found_pkg is not None:
                            break
            if found_pkg is not None:
                break
        if found_pkg is not None:
            packages.add(found_pkg)
    return sorted(packages)


def collect_runtime_requirements(
    stage_dir: Path,
    staged_inventory: dict[str, dict[str, Any]],
    *,
    sbin_path: str,
    modules_path: str,
    config_prefix: str = "/etc/nginx",
) -> dict[str, list[str]]:
    """Inspect built ELF binaries and modules in stage_dir to record runtime library needs."""
    stage_root = stage_dir.resolve()
    norm_sbin = os.path.normpath(sbin_path)
    norm_modules = os.path.normpath(modules_path)
    norm_prefix = os.path.normpath(config_prefix)

    provided_sonames: set[str] = {
        os.path.basename(hp) for hp in staged_inventory
    }

    inspect_targets: list[Path] = []
    for host_path, entry in sorted(staged_inventory.items()):
        if entry.get("kind") != "file":
            continue
        norm_hp = os.path.normpath(host_path)
        is_sbin = norm_hp == norm_sbin
        is_mod = (
            norm_hp.startswith(f"{norm_modules}/")
            and (".so" in os.path.basename(norm_hp))
        )
        is_openresty_bin = norm_hp == f"{norm_prefix}/nginx/sbin/nginx"
        is_perl_so = (
            norm_hp.endswith("/auto/nginx/nginx.so")
            or norm_hp.endswith("/nginx.so")
        )
        if is_sbin or is_mod or is_openresty_bin or is_perl_so:
            inspect_targets.append(stage_root / norm_hp.lstrip("/"))

    needed: set[str] = set()
    for target in inspect_targets:
        if not target.is_file() or target.is_symlink():
            continue
        libs, _ = parse_elf_needed_libraries(target)
        for lib in libs:
            if lib not in provided_sonames and lib not in _VDSO_NAMES:
                needed.add(lib)

    sorted_libs = sorted(needed)
    runtime_packages = _resolve_dpkg_packages_for_libs(sorted_libs)
    return {
        "shared_libraries": sorted_libs,
        "runtime_packages": runtime_packages,
    }


def find_built_nginx_binary(nginx_src_dir: Path, flavor: str) -> Path | None:
    """Return the compiled nginx binary inside a source tree, or None if not genuinely built."""
    if not nginx_src_dir.is_dir():
        return None

    if flavor == "vanilla":
        candidate = nginx_src_dir / "objs" / "nginx"
        if (
            candidate.is_file()
            and not candidate.is_symlink()
            and candidate.stat().st_size > 0
            and os.access(candidate, os.X_OK)
        ):
            return candidate
        return None

    if flavor == "openresty":
        build_subdir = nginx_src_dir / "build"
        if not build_subdir.is_dir():
            return None
        candidates = sorted(build_subdir.glob("nginx-*/objs/nginx"), reverse=True)
        for candidate in candidates:
            if (
                candidate.is_file()
                and not candidate.is_symlink()
                and candidate.stat().st_size > 0
                and os.access(candidate, os.X_OK)
            ):
                return candidate
        return None

    raise ValueError(f"Unknown nginx flavor: {flavor!r}")


def detect_legacy_nginx_version(nginx_src_dir: Path, flavor: str) -> str | None:
    """Inspect build source provenance files to detect a legacy tree's NGINX/OpenResty version."""
    if not nginx_src_dir.is_dir():
        return None

    if flavor == "vanilla":
        nginx_h = nginx_src_dir / "src" / "core" / "nginx.h"
        if nginx_h.is_file() and not nginx_h.is_symlink():
            try:
                text = nginx_h.read_text(encoding="utf-8", errors="replace")
            except OSError:
                return None
            m = _NGINX_H_VERSION_RE.search(text)
            if m:
                return m.group(1)
        return None

    if flavor == "openresty":
        ver_file = nginx_src_dir / "VERSION"
        if ver_file.is_file() and not ver_file.is_symlink():
            try:
                raw = ver_file.read_text(encoding="utf-8", errors="replace").strip()
            except OSError:
                raw = ""
            m_dash = _OPENRESTY_VER_DASH_RE.match(raw)
            if m_dash:
                return f"{m_dash.group(1)}-{m_dash.group(2)}"
            m_dot = _OPENRESTY_VER_DOT_RE.fullmatch(raw)
            if m_dot:
                return f"{m_dot.group(1)}-{m_dot.group(2)}"

        for fname in ("configure", "README.markdown", "README.md"):
            cand = nginx_src_dir / fname
            if cand.is_file() and not cand.is_symlink():
                try:
                    text = cand.read_text(encoding="utf-8", errors="replace")[:65536]
                except OSError:
                    continue
                m = _OPENRESTY_CONF_VER_RE.search(text)
                if m:
                    return f"{m.group(1)}-{m.group(2)}"
        return None

    raise ValueError(f"Unknown nginx flavor: {flavor!r}")


def validate_legacy_build_dir(build_dir: Path, flavor: str) -> Path:
    """Validate an older pre-manifest source tree and return its nginx source directory."""
    nginx_src = build_dir / "nginx"
    if not nginx_src.is_dir():
        raise WorkspaceError(
            f"Prebuilt directory {build_dir} has no managed workspace or nginx source directory"
        )
    if not (nginx_src / "Makefile").is_file():
        raise WorkspaceError(
            f"Prebuilt source directory {nginx_src} is missing Makefile"
        )
    if flavor == "vanilla" and not (nginx_src / "objs" / "Makefile").is_file():
        raise WorkspaceError(
            f"Prebuilt vanilla source directory {nginx_src} is missing objs/Makefile"
        )
    binary = find_built_nginx_binary(nginx_src, flavor)
    if binary is None:
        raise WorkspaceError(
            f"Prebuilt source directory {nginx_src} does not contain a compiled "
            f"{flavor} nginx executable"
        )
    return nginx_src


def _current_generation_id(marker_data: dict[str, Any]) -> str | None:
    val = marker_data.get("current")
    if val is None:
        return None
    cid = _validate_gen_id(str(val))
    if cid not in [str(g) for g in marker_data.get("generations", [])]:
        raise WorkspaceError(
            f"Workspace current generation {cid!r} is not in recorded generations"
        )
    return cid


def _current_generation(root: Path, marker_data: dict[str, Any]) -> Generation | None:
    cid = _current_generation_id(marker_data)
    if cid is None:
        return None
    gen_dir = _safe_generation_path(root, cid)
    if not gen_dir.is_dir():
        return None
    return Generation(root, cid)


def _failed_log_ids(marker_data: dict[str, Any]) -> list[str]:
    """The recorded failed-log ids, each validated, without repeats.

    Only strings are ids: anything else, like an invalid id, is a
    WorkspaceError (_read_marker_json already refuses such a marker).
    """
    raw_ids = marker_data.get("failed_logs", [])
    if not _is_string_list(raw_ids):
        raise WorkspaceError("Invalid failed_logs in the workspace marker")
    return list(dict.fromkeys(_validate_gen_id(gen_id) for gen_id in raw_ids))


def _open_dir_nofollow(
    path: str | Path, what: object, dir_fd: int | None = None
) -> int | None:
    """Open a directory, never through a symlink as its last component.

    None if it is missing, a symlink or not a directory; any other error is a
    WorkspaceError.
    """
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    try:
        return os.open(path, flags, dir_fd=dir_fd)
    except (FileNotFoundError, NotADirectoryError):
        return None
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            return None
        raise _checked_path_error(what, exc) from exc


class _FailedLogsDir:
    """<root>/failed-logs, opened once, and acted on only through that handle.

    Every step after the open is relative to the descriptors opened then,
    never by path: entries are looked up with lstat, removed with
    shutil.rmtree(dir_fd=...) and walked with os.fwalk, none of which follows
    a symlink. A failed-logs/ swapped for a symlink after the open is never
    followed, and neither is anything swapped inside it.
    """

    def __init__(self, root_fd: int, fd: int) -> None:
        self._root_fd = root_fd
        self._fd = fd

    @classmethod
    @contextmanager
    def open(cls, root: Path) -> Iterator[_FailedLogsDir | None]:
        """Yield the opened directory, or None if failed-logs is missing, a
        symlink or not a directory: then there is nothing to act on. Both
        descriptors are closed on exit."""
        root_fd = _open_dir_nofollow(root, root)
        if root_fd is None:
            yield None
            return
        try:
            fd = _open_dir_nofollow(FAILED_LOGS_DIR, root / FAILED_LOGS_DIR, root_fd)
            try:
                yield None if fd is None else cls(root_fd, fd)
            finally:
                if fd is not None:
                    os.close(fd)
        finally:
            os.close(root_fd)

    def real_dirs(self, gen_ids: list[str]) -> list[str]:
        """Those of gen_ids whose entries are real directories (lstat): a
        symlink or another file under a recorded name is left out."""
        found: list[str] = []
        for gen_id in gen_ids:
            try:
                st = os.lstat(gen_id, dir_fd=self._fd)
            except FileNotFoundError:
                continue
            except OSError as exc:
                raise _checked_path_error(f"{FAILED_LOGS_DIR}/{gen_id}", exc) from exc
            if stat.S_ISDIR(st.st_mode):
                found.append(gen_id)
        return found

    def remove(self, gen_id: str) -> None:
        shutil.rmtree(gen_id, dir_fd=self._fd)

    def remove_if_empty(self) -> None:
        """Remove failed-logs/ if nothing is left in it, while its name still
        refers to the directory opened (rmdir never follows a symlink)."""
        try:
            opened = os.fstat(self._fd)
            st = os.lstat(FAILED_LOGS_DIR, dir_fd=self._root_fd)
            if (st.st_dev, st.st_ino) == (opened.st_dev, opened.st_ino):
                os.rmdir(FAILED_LOGS_DIR, dir_fd=self._root_fd)
        except OSError:
            pass

    def chown(self, gen_ids: list[str], uid: int, gid: int) -> None:
        """Give failed-logs/ itself, and each of gen_ids' directories with
        everything in it, to uid:gid without following a symlink. A change
        that fails is skipped, as the other ownership changes skip it."""
        with suppress(OSError):
            os.fchown(self._fd, uid, gid)
        for gen_id in self.real_dirs(gen_ids):
            walk = os.fwalk(gen_id, dir_fd=self._fd, follow_symlinks=False)
            for _, dirnames, filenames, dirfd in walk:
                with suppress(OSError):
                    os.fchown(dirfd, uid, gid)
                for name in (*dirnames, *filenames):
                    with suppress(OSError):
                        os.chown(name, uid, gid, dir_fd=dirfd, follow_symlinks=False)


def _lookup_managed_dir(path: Path, what: str) -> bool:
    """lstat a managed directory once and classify that one result.

    False means it does not exist. A permission problem raises
    WorkspaceReadError. A symlink, anything else that is not a directory, or
    any other OSError raises WorkspaceError chained from an OSError, so the
    dry run refuses it as a real run does.
    """
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        return False
    except OSError as exc:
        raise _checked_path_error(f"{what} {path}", exc) from exc
    if stat.S_ISDIR(st.st_mode):
        return True
    if stat.S_ISLNK(st.st_mode):
        message = f"Refusing to traverse symlinked {what}: {path}"
    else:
        message = f"{what.capitalize()} is not a directory: {path}"
    raise WorkspaceError(message) from NotADirectoryError(
        errno.ENOTDIR, os.strerror(errno.ENOTDIR), str(path)
    )


def read_current_generation(root: Path) -> Generation | None:
    """Return the published generation without locking, creating or writing anything.

    None means nothing is published. A missing marker raises
    WorkspaceMissingError, the only one this raises. The generations
    directory and the generation's own directory are each looked up once
    (_lookup_managed_dir): if either is gone, the generation is dangling
    and a WorkspaceError with no OSError cause is raised.
    """
    resolved = root.resolve()
    marker_data = _read_marker_json(resolved)
    cid = _current_generation_id(marker_data)
    if cid is None:
        return None
    generation = Generation(resolved, cid)
    gen_dir = generation.root
    if not (
        _lookup_managed_dir(gen_dir.parent, "generations directory")
        and _lookup_managed_dir(gen_dir, "generation directory")
    ):
        raise WorkspaceError(
            f"Workspace {resolved} current generation {cid!r} has no directory"
        )
    return generation


class Workspace:
    """Manages an installer-owned workspace with atomic generations and safe cleanup."""

    def __init__(
        self, root: Path, marker_data: dict[str, Any], *, create_locks: bool = True
    ):
        self.root = root.resolve()
        self._data = marker_data
        self._create_locks = create_locks

    def _marker_lock(self) -> AbstractContextManager[None]:
        return _workspace_marker_lock(self.root, create=self._create_locks)

    @property
    def marker_path(self) -> Path:
        return self.root / WORKSPACE_MARKER

    @property
    def generations_dir(self) -> Path:
        return self.root / GENERATIONS_DIR

    @property
    def current_id(self) -> str | None:
        val = self._data.get("current")
        return str(val) if val is not None else None

    @property
    def generation_ids(self) -> list[str]:
        return [str(g) for g in self._data.get("generations", [])]

    @property
    def failed_log_ids(self) -> list[str]:
        """The generations whose logs preserve_failed_logs kept in failed-logs/
        (strings: _read_marker_json refuses a marker with anything else)."""
        return list(self._data.get("failed_logs", []))

    def _reload_marker_locked(self) -> None:
        self._data = _read_marker_json(self.root)

    def _save_marker_locked(self) -> None:
        _atomic_write_json(self.marker_path, self._data)

    def reload(self) -> None:
        with self._marker_lock():
            self._reload_marker_locked()

    def acquire_operation_lock(self) -> WorkspaceLock:
        return WorkspaceLock.acquire(self.root, create=self._create_locks)

    def iter_recorded_generation_dirs(self) -> list[Path]:
        """Return validated directories for all recorded generations in this workspace."""
        with self._marker_lock():
            self._reload_marker_locked()
            dirs: list[Path] = []
            for gen_id in self.generation_ids:
                gen_dir = _safe_generation_path(self.root, gen_id)
                if gen_dir.is_dir() and not gen_dir.is_symlink():
                    dirs.append(gen_dir)
            return dirs

    def chown_failed_logs(self, uid: int, gid: int) -> None:
        """Give failed-logs/ and the recorded directories in it to uid:gid,
        through its directory handle (_FailedLogsDir); nothing unrecorded in
        it is touched. With no failed logs recorded, failed-logs/ is not
        opened or changed at all."""
        with self._marker_lock():
            self._reload_marker_locked()
            gen_ids = _failed_log_ids(self._data)
            if not gen_ids:
                return
            with _FailedLogsDir.open(self.root) as failed_logs:
                if failed_logs is not None:
                    failed_logs.chown(gen_ids, uid, gid)

    @classmethod
    def open_without_creating(cls, root: Path) -> Workspace:
        """Open an existing managed workspace without creating anything in it.

        Neither this nor any lock the workspace takes later creates a lock
        file: a missing one is a WorkspaceError, and the workspace is left
        exactly as it was.
        """
        resolved = root.resolve()
        with _workspace_marker_lock(resolved, create=False):
            data = _read_marker_json(resolved)
        return cls(resolved, data, create_locks=False)

    @classmethod
    def open_or_create(cls, root: Path, *, allow_create: bool = True) -> Workspace:
        resolved = root.resolve()
        if resolved.exists():
            if not resolved.is_dir():
                raise WorkspaceError(f"Build path {resolved} exists and is not a directory")
            marker = resolved / WORKSPACE_MARKER
            if marker.is_symlink():
                raise WorkspaceError(f"Refusing to read symlinked workspace marker: {marker}")
            if not is_managed_workspace(resolved):
                if any(resolved.iterdir()):
                    raise WorkspaceError(
                        f"Directory {resolved} already exists and is not an nginx_install workspace; "
                        "refusing to erase existing files"
                    )
                if not allow_create:
                    raise WorkspaceError(f"Directory {resolved} is not an initialized workspace")
        else:
            if not allow_create:
                raise WorkspaceError(f"Workspace {resolved} does not exist")
            resolved.mkdir(parents=True, exist_ok=True)

        with _workspace_marker_lock(resolved):
            if is_managed_workspace(resolved):
                data = _read_marker_json(resolved)
                return cls(resolved, data)

            non_lock_entries = [
                p for p in resolved.iterdir() if p.name not in _LOCK_FILES
            ]
            if non_lock_entries:
                raise WorkspaceError(
                    f"Directory {resolved} already exists and is not an nginx_install workspace; "
                    "refusing to erase existing files"
                )
            if not allow_create:
                raise WorkspaceError(f"Directory {resolved} is not an initialized workspace")

            data = {
                "owner": "nginx_install",
                "format_version": FORMAT_VERSION,
                "created_at": datetime.now(timezone.utc).isoformat(),
                "current": None,
                "generations": [],
            }
            ws = cls(resolved, data)
            ws._save_marker_locked()
            return ws

    def create_generation(self, initial_meta: dict[str, Any] | None = None) -> Generation:
        with self._marker_lock():
            self._reload_marker_locked()
            stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
            gen_id = f"gen-{stamp}-{secrets.token_hex(4)}"
            gen = Generation(self.root, gen_id)
            gen.ensure_layout()
            gens = self.generation_ids
            if gen_id not in gens:
                gens.append(gen_id)
            self._data["generations"] = gens
            self._save_marker_locked()

            meta = {
                "gen_id": gen_id,
                "state": "preparing",
                "created_at": datetime.now(timezone.utc).isoformat(),
            }
            if initial_meta:
                meta.update(initial_meta)
            gen.save_meta(meta)
            return gen

    def get_current_generation(self) -> Generation | None:
        with self._marker_lock():
            self._reload_marker_locked()
            return _current_generation(self.root, self._data)

    def publish_generation(self, gen_id: str, *, prune_previous: bool = True) -> None:
        _validate_gen_id(gen_id)
        with self._marker_lock():
            self._reload_marker_locked()
            if gen_id not in self.generation_ids:
                raise WorkspaceError(f"Cannot publish unrecorded generation {gen_id!r}")
            target_dir = _safe_generation_path(self.root, gen_id)
            if not target_dir.is_dir():
                raise WorkspaceError(f"Cannot publish missing generation directory {target_dir}")

            previous = [g for g in self.generation_ids if g != gen_id]
            self._data["current"] = gen_id
            self._save_marker_locked()

            if prune_previous and previous:
                validated_old: list[Path] = []
                for old_id in previous:
                    validated_old.append(_safe_generation_path(self.root, old_id))
                for old_dir in validated_old:
                    if old_dir.exists():
                        shutil.rmtree(old_dir)
                self._data["generations"] = [gen_id]
                self._save_marker_locked()

    @property
    def failed_logs_dir(self) -> Path:
        return self.root / FAILED_LOGS_DIR

    def preserve_failed_logs(self, gen_id: str) -> Path | None:
        """Move a failed generation's logs/ to <root>/failed-logs/<gen_id>/,
        before the generation is removed; return where they went, or None if
        it has no logs directory. Only the logs move: never sources or
        build products. A symlinked failed-logs directory is refused, and so
        is an existing failed-logs/<gen_id> of any kind, which is left as it
        is. The id is then recorded in the marker's "failed_logs": clean
        removes, and a root build gives its build user, only recorded entries."""
        src = _safe_generation_path(self.root, gen_id) / "logs"
        try:
            st = os.lstat(src)
        except FileNotFoundError:
            return None
        if not stat.S_ISDIR(st.st_mode):
            return None  # a symlink or another file is not a logs directory
        base = self.failed_logs_dir
        if base.is_symlink():
            raise WorkspaceError(f"Refusing to use symlinked directory: {base}")
        base.mkdir(mode=0o700, exist_ok=True)
        dest = base / _validate_gen_id(gen_id)
        if os.path.lexists(dest):
            raise WorkspaceError(f"Refusing to replace {dest}: it already exists")
        os.rename(src, dest)
        with self._marker_lock():
            self._reload_marker_locked()
            kept = self.failed_log_ids
            if gen_id not in kept:
                kept.append(gen_id)
            self._data["failed_logs"] = kept
            self._save_marker_locked()
        return dest

    def remove_generation(self, gen_id: str) -> None:
        _validate_gen_id(gen_id)
        with self._marker_lock():
            self._reload_marker_locked()
            if gen_id == self.current_id:
                return
            target = _safe_generation_path(self.root, gen_id)
            if target.exists():
                shutil.rmtree(target)
            self._data["generations"] = [g for g in self.generation_ids if g != gen_id]
            self._save_marker_locked()

    @classmethod
    def clean(cls, root: Path, *, lock_token: WorkspaceLock | None = None) -> bool:
        """Remove recorded generations, recorded failed logs and the workspace
        marker without touching unowned files.

        Every recorded id is validated before anything is deleted. Of
        failed-logs/, only the recorded entries that are real directories are
        removed, and the directory itself only once that leaves it empty, all
        through the directory handle opened before anything is deleted
        (_FailedLogsDir); one that cannot be opened or looked into refuses the
        clean. With no failed logs recorded, failed-logs/ is not opened at all:
        only an empty one is removed, by a plain rmdir.
        """
        resolved = root.resolve()
        if not resolved.exists():
            return False
        if not is_managed_workspace(resolved):
            raise WorkspaceError(
                f"Refusing to delete {resolved}: not a managed nginx_install workspace"
            )

        owns_op_lock = lock_token is None or lock_token.root != resolved
        op_lock = WorkspaceLock.acquire(resolved) if owns_op_lock else lock_token
        assert op_lock is not None
        try:
            with _workspace_marker_lock(resolved):
                data = _read_marker_json(resolved)
                gens_dir = _safe_generations_dir(resolved)
                validated_dirs: list[Path] = []
                for raw_id in data.get("generations", []):
                    validated_dirs.append(_safe_generation_path(resolved, str(raw_id)))
                failed_log_ids = _failed_log_ids(data)

                # With nothing recorded, failed-logs/ is never opened, so an
                # unreadable one cannot hold up the removal of generations.
                opened: AbstractContextManager[_FailedLogsDir | None] = (
                    _FailedLogsDir.open(resolved) if failed_log_ids else nullcontext(None)
                )
                with opened as failed_logs:
                    kept = []
                    if failed_logs is not None:  # looked up before anything is deleted
                        kept = failed_logs.real_dirs(failed_log_ids)
                    for gen_dir in validated_dirs:
                        if gen_dir.exists():
                            shutil.rmtree(gen_dir)
                    if failed_logs is not None:
                        for gen_id in kept:
                            failed_logs.remove(gen_id)
                        failed_logs.remove_if_empty()
                if not failed_log_ids:
                    with suppress(OSError):
                        # Removes only an empty directory, never through a symlink.
                        (resolved / FAILED_LOGS_DIR).rmdir()

                if gens_dir.exists() and gens_dir.is_dir() and not gens_dir.is_symlink():
                    try:
                        gens_dir.rmdir()
                    except OSError:
                        pass

                marker = resolved / WORKSPACE_MARKER
                marker.unlink(missing_ok=True)
        finally:
            op_lock.release()

        for lock_name in _LOCK_FILES:
            lp = resolved / lock_name
            if not lp.is_symlink():
                lp.unlink(missing_ok=True)

        try:
            resolved.rmdir()
        except OSError:
            # Preserve any unrelated user files inside root
            pass
        return True
