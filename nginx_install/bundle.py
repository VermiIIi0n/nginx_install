"""Self-describing build bundles: one gzip tarball that carries a built generation.

A bundle is written on the build machine (write_bundle) and extracted on the
server (extract_bundle) before the usual prebuilt validation. Its members, all
relative:

- bundle.json: format, package_version, created_at, generation, and the
  SHA-256 of the packed meta.json and marker;
- workspace/<marker>: rewritten to publish only that generation;
- workspace/generations/<id>/meta.json, stage/... and logs/...

Nothing else goes in: no lock files, no config and no secrets.
"""

from __future__ import annotations

from collections.abc import Iterable, Iterator
from contextlib import contextmanager, suppress
from datetime import datetime, timezone
import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import re
import stat
import tarfile
from typing import IO, Any
import zlib

from . import __version__
from .workspace import (
    FORMAT_VERSION,
    GENERATIONS_DIR,
    META_FILENAME,
    WORKSPACE_MARKER,
    Generation,
    Workspace,
    WorkspaceError,
    _safe_generation_path,
    _validate_gen_id,
)


BUNDLE_FORMAT = 1
MANIFEST_NAME = "bundle.json"
WORKSPACE_DIR = "workspace"

_STAGE = "stage"
_LOGS = "logs"
_FILE_TYPES = (tarfile.REGTYPE, tarfile.AREGTYPE)
_ALLOWED_TYPES = (*_FILE_TYPES, tarfile.DIRTYPE, tarfile.SYMTYPE)
_TYPE_NAMES = {
    tarfile.LNKTYPE: "hard link",
    tarfile.CHRTYPE: "character device",
    tarfile.BLKTYPE: "block device",
    tarfile.FIFOTYPE: "FIFO",
    tarfile.CONTTYPE: "contiguous file",
}
_ONLY_PLAIN = "only regular files, directories and symlinks can be in a bundle"
_SHA256_RE = re.compile(r"[0-9a-f]{64}")
_CHUNK = 1 << 20
# bundle.json, the marker and meta.json are read whole; a real meta.json is
# well under a megabyte.
_MAX_JSON_BYTES = 64 << 20

Parts = tuple[str, ...]


class BundleError(WorkspaceError):
    """A bundle cannot be written, or is malformed, corrupt or unsafe to extract."""


def _gen_parts(gen_id: str) -> Parts:
    return (WORKSPACE_DIR, GENERATIONS_DIR, gen_id)


def _marker_name() -> str:
    return f"{WORKSPACE_DIR}/{WORKSPACE_MARKER}"


def _meta_name(gen_id: str) -> str:
    return "/".join((*_gen_parts(gen_id), META_FILENAME))


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _json_bytes(payload: dict[str, Any]) -> bytes:
    return (json.dumps(payload, indent=2, sort_keys=True) + "\n").encode("utf-8")


def _symlink_in_inventory(
    staged_files: dict[str, Any], host_path: str, link_target: str
) -> bool:
    entry = staged_files.get(host_path)
    return (
        isinstance(entry, dict)
        and entry.get("kind") == "symlink"
        and entry.get("link_target") == link_target
    )


def _staged_files(meta: Any) -> dict[str, Any]:
    staged = meta.get("staged_files") if isinstance(meta, dict) else None
    if not isinstance(staged, dict):
        raise BundleError("meta.json has no staged_files inventory")
    return staged


# --- writing -----------------------------------------------------------------

# The keys an account id is given under (lower case); see AccountMatcher.
_ACCOUNT_KEY_RE = re.compile(rb"account_?id|maxmind_id", re.IGNORECASE)
_ACCOUNT_KEY_LONGEST = len(b"account_id")
# What may stand between a key and its value, besides one ":" or "=".
_ACCOUNT_GAP_RE = re.compile(rb"[ \t\r\n\f\v'\"]*")
_DIGITS_RE = re.compile(rb"[0-9]*")


def _run_end(buf: bytes, pos: int) -> int:
    """Where the run of digits at pos in buf ends."""
    digits = _DIGITS_RE.match(buf, pos)
    return digits.end() if digits else pos


class AccountMatcher:
    """Finds a MaxMind account id given as an account key's value, in a stream.

    A key (accountid, account_id or maxmind_id, in any case), then any run of
    whitespace and quotes, newlines included, with at most one ":" or "=",
    then digits that equal one of the ids and are followed by a non-digit or
    the end. A bare number never matches. State carries from one feed() to
    the next, so a match split between them is found; digits at the end of a
    feed are decided by the next byte, or by close(), unless there are
    already more of them than in the longest id: the rest of that run is
    skipped. Ids that are not all digits are ignored.
    """

    _IDLE, _GAP, _DIGITS, _SKIP = range(4)

    def __init__(self, account_ids: Iterable[str]) -> None:
        self._ids = frozenset(
            i.encode("ascii") for i in account_ids if i and i.isascii() and i.isdigit()
        )
        self._longest = max((len(i) for i in self._ids), default=0)
        self._offset = 0  # stream offset of the next byte fed
        self._state = self._IDLE
        self._tail = b""  # unconsumed end of the last feed, which may begin a key
        self._separator = False
        self._digits = b""
        self._digits_at = 0

    def __bool__(self) -> bool:
        return bool(self._ids)

    @property
    def pending(self) -> int | None:
        """The stream offset of digits that may yet prove to be an id, if any."""
        return self._digits_at if self._state == self._DIGITS else None

    def feed(self, data: bytes) -> list[tuple[int, int]]:
        """The (start, end) stream offsets of each id decided by data."""
        found: list[tuple[int, int]] = []
        if not self._ids:
            return found
        if self._state == self._IDLE:
            buf, base = self._tail + data, self._offset - len(self._tail)
        else:
            buf, base = data, self._offset
        self._offset += len(data)
        pos, end = 0, len(buf)
        while pos < end:
            if self._state == self._IDLE:
                key = _ACCOUNT_KEY_RE.search(buf, pos)
                if key is None:
                    break
                pos = key.end()
                self._state, self._separator = self._GAP, False
            elif self._state == self._GAP:
                gap = _ACCOUNT_GAP_RE.match(buf, pos)
                pos = gap.end() if gap else pos
                if pos == end:
                    break
                byte = buf[pos]
                if byte in b":=" and not self._separator:
                    self._separator = True
                    pos += 1
                elif 0x30 <= byte <= 0x39:
                    self._state, self._digits, self._digits_at = self._DIGITS, b"", base + pos
                else:
                    self._state = self._IDLE  # that byte may begin a key
            elif self._state == self._DIGITS:
                run_end = _run_end(buf, pos)
                if len(self._digits) + run_end - pos > self._longest:
                    # Too long for any id: no longer pending, whatever follows.
                    self._state, self._digits = self._SKIP, b""
                    continue
                self._digits += buf[pos:run_end]
                pos = run_end
                if pos == end:
                    break
                if self._digits in self._ids:
                    found.append((self._digits_at, self._digits_at + len(self._digits)))
                self._state = self._IDLE
            else:  # the rest of a run too long for any id
                pos = _run_end(buf, pos)
                if pos == end:
                    break
                self._state = self._IDLE
        if self._state == self._IDLE:
            self._tail = buf[max(pos, end - (_ACCOUNT_KEY_LONGEST - 1)) :]
        else:
            self._tail = b""
        return found

    def close(self) -> list[tuple[int, int]]:
        """End of the stream: digits waiting there count if they are an id."""
        found: list[tuple[int, int]] = []
        if self._state == self._DIGITS and self._digits in self._ids:
            found.append((self._digits_at, self._digits_at + len(self._digits)))
        self._state, self._tail = self._IDLE, b""
        return found


def account_ids_in(data: bytes, account_ids: Iterable[str]) -> list[tuple[int, int]]:
    """The offsets of each account id given as an account key's value in data."""
    matcher = AccountMatcher(account_ids)
    return matcher.feed(data) + matcher.close()


def secret_pattern(values: Iterable[str]) -> re.Pattern[bytes] | None:
    """A pattern that matches, empty, at each offset where one of values (as
    UTF-8) starts, with the longest one there as group 1; so values that
    overlap one another are all found. None without any value."""
    needles = sorted({value.encode("utf-8") for value in values if value}, key=len, reverse=True)
    if not needles:
        return None
    return re.compile(b"(?=(" + b"|".join(re.escape(needle) for needle in needles) + b"))")


def merge_spans(spans: Iterable[tuple[int, int]]) -> list[tuple[int, int]]:
    """spans sorted, with each run of overlapping ones made one."""
    merged: list[list[int]] = []
    for start, end in sorted(spans):
        if merged and start < merged[-1][1]:
            merged[-1][1] = max(merged[-1][1], end)
        else:
            merged.append([start, end])
    return [(start, end) for start, end in merged]


def _byte_offsets(text: str, offsets: Iterable[int]) -> dict[int, int]:
    """Each of offsets into text, as an offset into its UTF-8 bytes."""
    found: dict[int, int] = {}
    char = byte = 0
    for offset in sorted(set(offsets)):
        byte += len(text[char:offset].encode("utf-8", "surrogateescape"))
        char = offset
        found[offset] = byte
    return found


def _redact(
    text: str,
    pattern: re.Pattern[bytes] | None,
    account_ids: Iterable[str],
    extra_spans: Iterable[tuple[int, int]] = (),
) -> str:
    data = text.encode("utf-8", "surrogateescape")
    # Every kind is found in the original, so that none can hide another.
    spans = account_ids_in(data, account_ids)
    if pattern is not None:
        spans += [match.span(1) for match in pattern.finditer(data)]
    extra = list(extra_spans)
    if extra:
        at = _byte_offsets(text, (offset for span in extra for offset in span))
        spans += [(at[start], at[end]) for start, end in extra]
    if not spans:
        return text
    parts, pos = [], 0
    for start, end in merge_spans(spans):
        parts += [data[pos:start], b"***"]
        pos = end
    parts.append(data[pos:])
    return b"".join(parts).decode("utf-8", "surrogateescape")


def redact_secrets(
    text: str,
    values: Iterable[str],
    account_ids: Iterable[str],
    *,
    extra_spans: Iterable[tuple[int, int]] = (),
) -> str:
    """text with *** for each stretch that holds one of values, an account id
    given as an account key's value (see AccountMatcher), or one of
    extra_spans: (start, end) offsets of characters in text, found in it as it
    is here. All are found in the original text, and replaced in one pass."""
    return _redact(text, secret_pattern(values), account_ids, extra_spans)


def redact_account_ids(text: str, account_ids: Iterable[str]) -> str:
    """text with each account id given as an account key's value replaced by ***."""
    return _redact(text, None, account_ids)


class _SecretScanner:
    """Find any forbidden value, as UTF-8 bytes, in data that may arrive in pieces,
    and any account id given as an account key's value (see AccountMatcher).

    action names what a refusal refuses: "Refusing to <action> <member>: ...".
    """

    def __init__(
        self, values: Iterable[str], *, action: str = "pack", account_ids: Iterable[str] = ()
    ) -> None:
        self._values = tuple(dict.fromkeys(value for value in values if value))
        self._needles = tuple(value.encode("utf-8") for value in self._values)
        self._pattern = secret_pattern(self._values)
        self._action = action
        self._account_ids = tuple(account_ids)
        self._accounts = bool(AccountMatcher(self._account_ids))
        # A value split across two reads starts in the last len - 1 bytes of the first.
        self.overlap = max((len(needle) for needle in self._needles), default=1) - 1

    def __bool__(self) -> bool:
        return bool(self._needles) or self._accounts

    def account_matcher(self) -> AccountMatcher | None:
        """A new matcher for one stream, or None without any account id."""
        return AccountMatcher(self._account_ids) if self._accounts else None

    def found(self, data: bytes) -> bool:
        """Whether data holds a forbidden value (account ids are matched as a stream)."""
        return any(needle in data for needle in self._needles)

    def found_in_text(self, text: str) -> bool:
        data = text.encode("utf-8", "surrogateescape")
        return self.found(data) or bool(
            self._accounts and account_ids_in(data, self._account_ids)
        )

    def redact(self, text: str) -> str:
        return _redact(text, self._pattern, self._account_ids if self._accounts else ())

    def refusal(self, name: str, what: str) -> BundleError:
        """The error for a member holding a value; it never contains the value."""
        return BundleError(
            f"Refusing to {self._action} {self.redact(name)}: {what} a value that "
            "must not leave this machine (a secret from the config)"
        )

    def _shows_value(self, exc: BaseException) -> bool:
        try:
            texts = (str(exc), repr(exc))
        except Exception:
            return True
        return any(self.found_in_text(text) for text in texts)

    def scrub(self, exc: BaseException) -> None:
        """Replace every value with *** in the args of each BundleError in exc's
        chain, and cut the chain at any other exception that still shows one."""
        if not self:
            return
        todo, seen = [exc], set()
        while todo:
            link = todo.pop()
            if id(link) in seen:
                continue
            seen.add(id(link))
            if isinstance(link, BundleError):
                link.args = tuple(
                    self.redact(arg) if isinstance(arg, str) else arg for arg in link.args
                )
            for attr in ("__cause__", "__context__"):
                chained = getattr(link, attr)
                if chained is None:
                    continue
                if not isinstance(chained, BundleError) and self._shows_value(chained):
                    setattr(link, attr, None)
                else:
                    todo.append(chained)


class _ScanningReader:
    """Pass a file's bytes to tarfile, refusing a forbidden value even across reads."""

    def __init__(self, raw: IO[bytes], scanner: _SecretScanner, name: str) -> None:
        self._raw = raw
        self._scanner = scanner
        self._name = name
        self._tail = b""
        self._accounts = scanner.account_matcher()

    def read(self, size: int = -1, /) -> bytes:
        data = self._raw.read(size)
        window = self._tail + data
        if self._scanner.found(window):
            raise self._scanner.refusal(self._name, "it contains")
        if self._accounts is not None:
            # An empty read is the end, which decides digits left waiting.
            at_end = not data and size != 0
            if self._accounts.close() if at_end else self._accounts.feed(data):
                raise self._scanner.refusal(self._name, "it contains")
        keep = self._scanner.overlap
        self._tail = window[-keep:] if keep else b""
        return data


def _read_regular(path: Path) -> bytes:
    """Read a file through one open that refuses a symlink or a non-regular file."""
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as fh:
        if not stat.S_ISREG(os.fstat(fh.fileno()).st_mode):
            raise BundleError(f"Cannot pack {path}: not a regular file")
        return fh.read()


def _collect_tree(top: Path, name: str, out: list[tuple[str, Path, os.stat_result]]) -> None:
    """Append top and everything under it, never following a symlink."""
    todo = [(top, name)]
    while todo:
        path, arcname = todo.pop()
        st = os.lstat(path)
        out.append((arcname, path, st))
        if stat.S_ISDIR(st.st_mode):
            with os.scandir(path) as it:
                todo.extend((Path(entry.path), f"{arcname}/{entry.name}") for entry in it)


def _tarinfo(
    name: str,
    kind: bytes,
    mode: int,
    mtime: float,
    *,
    size: int = 0,
    linkname: str = "",
) -> tarfile.TarInfo:
    info = tarfile.TarInfo(name)
    info.type = kind
    info.mode = mode
    info.mtime = int(mtime)
    info.size = size
    info.linkname = linkname
    info.uid = info.gid = 0
    info.uname = info.gname = ""
    return info


# A member to write: its TarInfo, plus the bytes or the file that holds its data.
_Pending = tuple[tarfile.TarInfo, bytes | Path | None]


# An entry under stage/ or logs/: member name, path, lstat and symlink target.
_Found = tuple[str, Path, os.stat_result, str | None]


def _collect_generation(gen: Generation) -> list[_Found]:
    """lstat stage/ and logs/ and everything under them, and read symlink targets.

    Nothing here quotes a file's contents or a symlink target in an error.
    """
    prefix = "/".join(_gen_parts(gen.gen_id))
    found: list[tuple[str, Path, os.stat_result]] = []
    for sub, required in ((_STAGE, True), (_LOGS, False)):
        top = gen.root / sub
        try:
            st = os.lstat(top)
        except FileNotFoundError:
            if required:
                raise BundleError(f"Generation {gen.gen_id} has no {sub} directory") from None
            continue
        if not stat.S_ISDIR(st.st_mode):
            raise BundleError(f"Generation {sub} path is not a directory: {top}")
        _collect_tree(top, f"{prefix}/{sub}", found)
    return [
        (name, path, st, os.readlink(path) if stat.S_ISLNK(st.st_mode) else None)
        for name, path, st in found
    ]


def _scan_file(scanner: _SecretScanner, name: str, path: Path) -> None:
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as fh:
        if not stat.S_ISREG(os.fstat(fh.fileno()).st_mode):
            return  # no longer a regular file: the write refuses it
        reader = _ScanningReader(fh, scanner, name)
        while reader.read(_CHUNK):
            pass


def _scan_all(
    scanner: _SecretScanner, found: list[_Found], in_memory: list[tuple[str, bytes]]
) -> None:
    """One complete pass over everything that will be packed: every member path,
    symlink target and in-memory member (bundle.json, the marker, meta.json),
    then every regular file's bytes. It refuses a forbidden value before any
    other check, so no error can quote one.
    """
    if not scanner:
        return
    for name in (*(entry[0] for entry in found), *(name for name, _ in in_memory)):
        if scanner.found_in_text(name):
            raise scanner.refusal(name, "its path contains")
    for name, _, _, target in found:
        if target is not None and scanner.found_in_text(target):
            raise scanner.refusal(name, "its symlink target contains")
    for name, data in in_memory:
        if scanner.found(data):
            raise scanner.refusal(name, "it contains")
    for name, path, st, _ in found:
        if stat.S_ISREG(st.st_mode):
            _scan_file(scanner, name, path)


def _pending_tree(
    gen: Generation, found: list[_Found], staged_files: dict[str, Any]
) -> list[_Pending]:
    prefix = "/".join(_gen_parts(gen.gen_id))
    pending: list[_Pending] = []
    stage_prefix = f"{prefix}/{_STAGE}/"
    for name, path, st, target in found:
        if stat.S_ISDIR(st.st_mode):
            pending.append((_tarinfo(name, tarfile.DIRTYPE, 0o755, st.st_mtime), None))
        elif stat.S_ISREG(st.st_mode):
            # The size is taken from the open file when it is added.
            info = _tarinfo(name, tarfile.REGTYPE, st.st_mode & 0o777, st.st_mtime)
            pending.append((info, path))
        elif stat.S_ISLNK(st.st_mode) and target is not None:
            if not name.startswith(stage_prefix):
                raise BundleError(
                    f"Cannot pack symlink {path}: it is outside stage/, "
                    "the only place a bundle may hold symlinks"
                )
            host_path = "/" + name[len(stage_prefix):]
            if not _symlink_in_inventory(staged_files, host_path, target):
                raise BundleError(
                    f"Cannot pack symlink {path} -> {target}: it is not in staged_files"
                )
            info = _tarinfo(name, tarfile.SYMTYPE, 0o777, st.st_mtime, linkname=target)
            pending.append((info, None))
        else:
            raise BundleError(f"Cannot pack {path}: {_ONLY_PLAIN}")
    return pending


def _check_before_writing(pending: list[_Pending], scanner: _SecretScanner) -> None:
    """Refuse forbidden values in every member's path, symlink target and
    in-memory bytes (the collected ones were scanned already; this adds the
    generated members), and JSON members a reader would refuse as too large.
    Files are scanned as they are written."""
    for info, _ in pending:
        if scanner.found_in_text(info.name):
            raise scanner.refusal(info.name, "its path contains")
    for info, _ in pending:
        if info.issym() and scanner.found_in_text(info.linkname):
            raise scanner.refusal(info.name, "its symlink target contains")
    for info, source in pending:
        if not isinstance(source, bytes):
            continue
        if len(source) > _MAX_JSON_BYTES:
            raise BundleError(
                f"Cannot pack {info.name}: it is too large ({len(source)} bytes; "
                f"a bundle may hold at most {_MAX_JSON_BYTES})"
            )
        if scanner.found(source):
            raise scanner.refusal(info.name, "it contains")


def _add_member(
    tf: tarfile.TarFile,
    info: tarfile.TarInfo,
    source: bytes | Path | None,
    scanner: _SecretScanner,
) -> None:
    if source is None:
        tf.addfile(info)
    elif isinstance(source, bytes):
        info.size = len(source)
        tf.addfile(info, io.BytesIO(source))
    else:
        fd = os.open(source, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, "rb") as fh:
            st = os.fstat(fh.fileno())
            if not stat.S_ISREG(st.st_mode):
                raise BundleError(f"Cannot pack {source}: not a regular file")
            info.size = st.st_size
            tf.addfile(info, _ScanningReader(fh, scanner, info.name))


def _unlink_if_same(path: Path, created: os.stat_result) -> None:
    """Remove path only while it is still the file this call created."""
    try:
        st = os.lstat(path)
    except OSError:
        return
    if (st.st_dev, st.st_ino) == (created.st_dev, created.st_ino):
        with suppress(OSError):
            os.unlink(path)


def write_bundle(
    workspace: Workspace,
    generation: Generation,
    out_path: Path,
    *,
    forbidden_values: Iterable[str] = (),
) -> Path:
    """Pack generation into a gzip tarball at out_path (mode 0644) and return out_path.

    The bundle holds bundle.json, a marker that publishes only this
    generation, and the generation's meta.json, stage/ and logs/. Members are
    added in sorted order and owned by 0:0.

    forbidden_values are secrets (empty strings are ignored). If any member's
    bytes, path or symlink target contain one as UTF-8, BundleError names the
    member, never the value, and nothing is published.

    Everything that will be packed (paths, symlink targets, file contents,
    meta.json, the marker and bundle.json) is scanned in one pass before any
    other check, so no error quotes a value; files are scanned again as they
    are written. As a second layer, every value is replaced with *** in each
    BundleError this raises, and its chain is cut at any other exception that
    still shows one.

    The file is written to "<out_path>.part", created exclusively (an
    existing one is a BundleError) and private until it is complete, then
    renamed into place. On failure only the .part file this call created is
    removed.
    """
    scanner = _SecretScanner(forbidden_values)
    try:
        return _write_bundle(workspace, generation, Path(out_path), scanner)
    except BundleError as exc:
        scanner.scrub(exc)
        raise


def _write_bundle(
    workspace: Workspace, generation: Generation, out_path: Path, scanner: _SecretScanner
) -> Path:
    gen_id = _validate_gen_id(generation.gen_id)
    if Path(generation.workspace_root).resolve() != workspace.root:
        raise BundleError(
            f"Generation {gen_id} does not belong to workspace {workspace.root}"
        )
    gen = Generation(workspace.root, gen_id)
    gen_dir = _safe_generation_path(workspace.root, gen_id)
    if out_path.resolve().is_relative_to(gen_dir.resolve()):
        raise BundleError(
            f"Refusing to write the bundle inside the generation it packs: {out_path}"
        )

    meta_bytes = _read_regular(gen.meta_path)
    found = _collect_generation(gen)

    now_utc = datetime.now(timezone.utc)
    now, created_at = now_utc.timestamp(), now_utc.isoformat()
    marker_bytes = _json_bytes(
        {
            "owner": "nginx_install",
            "format_version": FORMAT_VERSION,
            "created_at": created_at,
            "current": gen_id,
            "generations": [gen_id],
        }
    )
    manifest_bytes = _json_bytes(
        {
            "format": BUNDLE_FORMAT,
            "package_version": __version__,
            "created_at": created_at,
            "generation": gen_id,
            "meta_sha256": _sha256(meta_bytes),
            "marker_sha256": _sha256(marker_bytes),
        }
    )
    in_memory = [
        (MANIFEST_NAME, manifest_bytes),
        (_marker_name(), marker_bytes),
        (_meta_name(gen_id), meta_bytes),
    ]
    _scan_all(scanner, found, in_memory)

    try:
        meta = json.loads(meta_bytes.decode("utf-8"))
    except (ValueError, RecursionError) as exc:
        raise BundleError(f"Invalid generation metadata at {gen.meta_path}: {exc}") from exc
    pending = _pending_tree(gen, found, _staged_files(meta))
    for parts in (_gen_parts(gen_id)[:n] for n in (1, 2, 3)):
        pending.append((_tarinfo("/".join(parts), tarfile.DIRTYPE, 0o755, now), None))
    for name, data in in_memory:
        pending.append((_tarinfo(name, tarfile.REGTYPE, 0o644, now), data))
    pending.sort(key=lambda item: item[0].name)
    _check_before_writing(pending, scanner)

    part = out_path.with_name(out_path.name + ".part")
    try:
        fd = os.open(part, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    except FileExistsError as exc:
        raise BundleError(
            f"Temporary bundle file {part} already exists: another pack may be "
            "writing it; remove it if none is"
        ) from exc
    # The exclusive create makes part this call's own. Until its identity is
    # recorded, any failure closes the descriptor and removes the path; after
    # that, only a path that is still this file is removed.
    try:
        created = os.fstat(fd)
    except BaseException:
        with suppress(OSError):
            os.close(fd)
        with suppress(OSError):
            os.unlink(part)
        raise
    raw: IO[bytes] | None = None
    try:
        raw = os.fdopen(fd, "wb")
        with raw:
            with tarfile.open(fileobj=raw, mode="w:gz") as tf:
                for info, source in pending:
                    _add_member(tf, info, source, scanner)
            raw.flush()
            os.fsync(raw.fileno())
            os.fchmod(raw.fileno(), 0o644)
        os.replace(part, out_path)
    except BaseException:
        if raw is None:  # fdopen failed, so the descriptor is still open
            with suppress(OSError):
                os.close(fd)
        _unlink_if_same(part, created)
        raise
    return out_path


# --- reading -----------------------------------------------------------------


@contextmanager
def _open_bundle(
    bundle_path: Path,
) -> Iterator[tuple[tarfile.TarFile, dict[str, tarfile.TarInfo]]]:
    """Open the bundle and index every member by name, refusing duplicates.

    The whole gzip stream is read up front, through its trailer, so a
    truncated or damaged bundle fails here, before anything is extracted.
    Corruption found later, while a member's data is read inside the with
    block, is reported the same way, and any other error reading the bundle
    is a BundleError too; each keeps the original error as its cause.
    """
    try:
        with tarfile.open(bundle_path, "r:gz") as tf:
            index: dict[str, tarfile.TarInfo] = {}
            for member in tf.getmembers():
                # tarfile has already dropped a directory's trailing slash.
                if member.name in index:
                    raise BundleError(f"Bundle has a duplicate member: {member.name!r}")
                index[member.name] = member
            # getmembers() stops at the tar end-of-archive blocks, before the
            # gzip trailer; reading on to EOF checks the CRC and length too.
            while tf.fileobj.read(_CHUNK):
                pass
            yield tf, index
    except (tarfile.TarError, EOFError, zlib.error, gzip.BadGzipFile) as exc:
        raise BundleError(f"bundle is corrupt or truncated: {bundle_path}: {exc}") from exc
    except OSError as exc:
        raise BundleError(f"Cannot read bundle {bundle_path}: {exc}") from exc


def _read_member(
    tf: tarfile.TarFile, index: dict[str, tarfile.TarInfo], name: str, what: str
) -> bytes:
    member = index.get(name)
    if member is None:
        raise BundleError(f"Bundle has no {what} ({name})")
    if member.type not in _FILE_TYPES:
        raise BundleError(f"Bundle {what} is not a regular file: {name}")
    if member.size > _MAX_JSON_BYTES:
        raise BundleError(f"Bundle {what} is too large: {member.size} bytes")
    fileobj = tf.extractfile(member)
    if fileobj is None:  # pragma: no cover - regular members always have data
        raise BundleError(f"Bundle {what} has no data: {name}")
    return fileobj.read()


def _load_json(data: bytes, what: str) -> Any:
    try:
        return json.loads(data.decode("utf-8"))
    except (ValueError, RecursionError) as exc:
        raise BundleError(f"Bundle {what} is not valid JSON: {exc}") from exc


def _load_manifest(tf: tarfile.TarFile, index: dict[str, tarfile.TarInfo]) -> dict[str, Any]:
    manifest = _load_json(_read_member(tf, index, MANIFEST_NAME, MANIFEST_NAME), MANIFEST_NAME)
    if not isinstance(manifest, dict):
        raise BundleError(f"Bundle {MANIFEST_NAME} is not a JSON object")
    fmt = manifest.get("format")
    if type(fmt) is not int or fmt != BUNDLE_FORMAT:
        raise BundleError(
            f"unsupported bundle format {fmt!r}; this nginx_install reads format {BUNDLE_FORMAT}"
        )
    gen_id = manifest.get("generation")
    try:
        if not isinstance(gen_id, str) or "\x00" in gen_id:
            raise WorkspaceError(f"Invalid generation identifier: {gen_id!r}")
        _validate_gen_id(gen_id)
    except WorkspaceError as exc:
        raise BundleError(f"Bundle {MANIFEST_NAME} names an invalid generation: {exc}") from exc
    for key in ("meta_sha256", "marker_sha256"):
        value = manifest.get(key)
        if not isinstance(value, str) or not _SHA256_RE.fullmatch(value):
            raise BundleError(f"Bundle {MANIFEST_NAME} has an invalid {key}: {value!r}")
    return manifest


def _load_checked(
    tf: tarfile.TarFile,
    index: dict[str, tarfile.TarInfo],
    manifest: dict[str, Any],
    name: str,
    what: str,
    key: str,
) -> Any:
    data = _read_member(tf, index, name, what)
    if _sha256(data) != manifest[key]:
        raise BundleError(f"Bundle {what} does not match {key} in {MANIFEST_NAME}")
    return _load_json(data, what)


def _load_meta(
    tf: tarfile.TarFile, index: dict[str, tarfile.TarInfo], manifest: dict[str, Any]
) -> dict[str, Any]:
    meta_name = _meta_name(manifest["generation"])
    meta = _load_checked(tf, index, manifest, meta_name, "meta.json", "meta_sha256")
    if not isinstance(meta, dict):
        raise BundleError("Bundle meta.json is not a JSON object")
    return meta


def _check_marker(
    tf: tarfile.TarFile, index: dict[str, tarfile.TarInfo], manifest: dict[str, Any]
) -> None:
    gen_id = manifest["generation"]
    marker = _load_checked(
        tf, index, manifest, _marker_name(), "workspace marker", "marker_sha256"
    )
    if not (
        isinstance(marker, dict)
        and marker.get("owner") == "nginx_install"
        and marker.get("format_version") == FORMAT_VERSION
        and marker.get("current") == gen_id
        and marker.get("generations") == [gen_id]
    ):
        raise BundleError(
            f"Bundle workspace marker is invalid or does not publish only generation {gen_id!r}"
        )


def read_bundle_manifest(bundle_path: Path) -> dict[str, Any]:
    """Return the parsed bundle.json after checking its format and fields."""
    with _open_bundle(bundle_path) as (tf, index):
        return _load_manifest(tf, index)


def read_bundle_meta(bundle_path: Path) -> dict[str, Any]:
    """Return the generation's meta.json after checking it against meta_sha256."""
    with _open_bundle(bundle_path) as (tf, index):
        return _load_meta(tf, index, _load_manifest(tf, index))


def scan_bundle_for_secrets(
    bundle_path: Path, *, forbidden_values: Iterable[str], account_ids: Iterable[str] = ()
) -> None:
    """Refuse a bundle written elsewhere (in a container, say) that holds a forbidden value.

    Each member's path, link target, header text (owner names and pax
    records) and bytes are searched for every non-empty value as UTF-8, and
    for an account key whose value is one of account_ids (see
    AccountMatcher), in archive order. BundleError names the member,
    never the value. The scan comes before any other check, so call it before
    read_bundle_meta: no error can then quote a value. It checks nothing
    else, and with nothing to find it reads nothing.
    """
    scanner = _SecretScanner(forbidden_values, action="accept", account_ids=account_ids)
    if not scanner:
        return
    try:
        _scan_bundle(Path(bundle_path), scanner)
    except BundleError as exc:
        scanner.scrub(exc)
        raise


def scan_tree_for_secrets(
    root: Path, *, forbidden_values: Iterable[str], account_ids: Iterable[str] = ()
) -> None:
    """Refuse a directory (build files copied out of a container, say) holding a forbidden value.

    The path of everything under root, each symlink's target and each regular
    file's bytes are searched as scan_bundle_for_secrets searches a bundle.
    Nothing is followed through a symlink, and other special files are not
    read. BundleError names the file, never the value; with nothing to find
    it reads nothing.
    """
    scanner = _SecretScanner(forbidden_values, action="keep", account_ids=account_ids)
    if not scanner:
        return
    try:
        _scan_tree(Path(root), scanner)
    except BundleError as exc:
        scanner.scrub(exc)
        raise


def _scan_tree(root: Path, scanner: _SecretScanner) -> None:
    todo = [root]
    while todo:
        path = todo.pop()
        label = str(path)
        try:
            st = os.lstat(path)
            if path != root and scanner.found_in_text(str(path.relative_to(root))):
                raise scanner.refusal(label, "its path contains")
            if stat.S_ISLNK(st.st_mode):
                if scanner.found_in_text(os.readlink(path)):
                    raise scanner.refusal(label, "its link target contains")
            elif stat.S_ISDIR(st.st_mode):
                todo.extend(sorted(path.iterdir(), reverse=True))
            elif stat.S_ISREG(st.st_mode):
                fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
                with os.fdopen(fd, "rb") as fh:
                    if not stat.S_ISREG(os.fstat(fh.fileno()).st_mode):
                        raise BundleError(f"Cannot read {label}: it was replaced while read")
                    reader = _ScanningReader(fh, scanner, label)
                    while reader.read(_CHUNK):
                        pass
        except OSError as exc:
            raise BundleError(f"Cannot read {label}: {exc}") from exc


def _scan_bundle(bundle_path: Path, scanner: _SecretScanner) -> None:
    try:
        with tarfile.open(bundle_path, "r:gz") as tf:
            for member in tf:
                _scan_member(tf, member, scanner)
            global_header = (text for pair in tf.pax_headers.items() for text in pair)
            if any(scanner.found_in_text(text) for text in global_header):
                raise scanner.refusal("the bundle's global pax header", "it contains")
    except (tarfile.TarError, EOFError, zlib.error, gzip.BadGzipFile) as exc:
        raise BundleError(f"bundle is corrupt or truncated: {bundle_path}: {exc}") from exc
    except OSError as exc:
        raise BundleError(f"Cannot read bundle {bundle_path}: {exc}") from exc


def _scan_member(tf: tarfile.TarFile, member: tarfile.TarInfo, scanner: _SecretScanner) -> None:
    label = f"bundle member {member.name}"
    if scanner.found_in_text(member.name):
        raise scanner.refusal(label, "its path contains")
    if scanner.found_in_text(member.linkname):
        raise scanner.refusal(label, "its link target contains")
    pax = (text for pair in member.pax_headers.items() for text in pair)
    header = (member.uname, member.gname, *pax)
    if any(scanner.found_in_text(text) for text in header):
        raise scanner.refusal(label, "its header contains")
    if member.isreg():
        data = tf.extractfile(member)
        if data is not None:
            reader = _ScanningReader(data, scanner, label)
            while reader.read(_CHUNK):
                pass


# --- extracting --------------------------------------------------------------


def _member_parts(name: str) -> Parts:
    if name.startswith("/"):
        raise BundleError(f"absolute member path in bundle: {name!r}")
    parts = tuple(name.split("/"))
    if "\x00" in name or any(part in ("", ".", "..") for part in parts):
        raise BundleError(f"unsafe member path in bundle: {name!r}")
    return parts


def _check_location(parts: Parts, member: tarfile.TarInfo, gen_id: str) -> None:
    """Allow only the manifest, the marker and this generation's meta.json, stage/ and logs/."""
    name = member.name
    gen = _gen_parts(gen_id)
    if parts[:2] == gen[:2] and len(parts) >= 3 and parts[2] != gen_id:
        raise BundleError(
            f"Bundle member {name!r} belongs to generation {parts[2]!r}, "
            f"not to the bundled generation {gen_id!r}"
        )
    fixed_dirs = {gen[:1], gen[:2], gen, (*gen, _STAGE), (*gen, _LOGS)}
    fixed_files = {(MANIFEST_NAME,), (WORKSPACE_DIR, WORKSPACE_MARKER), (*gen, META_FILENAME)}
    if parts in fixed_dirs:
        if not member.isdir():
            raise BundleError(f"Bundle member {name!r} must be a directory")
    elif parts in fixed_files:
        if member.type not in _FILE_TYPES:
            raise BundleError(f"Bundle member {name!r} must be a regular file")
    else:
        inside = parts[: len(gen) + 1] in ((*gen, _STAGE), (*gen, _LOGS))
        if not inside or len(parts) == len(gen) + 1:
            raise BundleError(f"unexpected bundle member {name!r}")


def _plan(
    members: Iterable[tarfile.TarInfo], gen_id: str, staged_files: dict[str, Any]
) -> list[tuple[Parts, tarfile.TarInfo]]:
    """Check every member before anything is written, and return those to extract.

    A member's parents must all be directories: directory members, or
    directories implied by an earlier member's path. A later member may not
    turn one of those directories into a file or a symlink.
    """
    stage = (*_gen_parts(gen_id), _STAGE)
    is_dir: dict[Parts, bool] = {}
    plan: list[tuple[Parts, tarfile.TarInfo]] = []
    for member in members:
        name = member.name
        parts = _member_parts(name)
        if member.type not in _ALLOWED_TYPES:
            kind = _TYPE_NAMES.get(member.type, f"member of type {member.type!r}")
            raise BundleError(f"Bundle member {name!r} is a {kind}; {_ONLY_PLAIN}")
        if member.issym():
            if len(parts) <= len(stage) or parts[: len(stage)] != stage:
                raise BundleError(f"Bundle symlink {name!r} is outside stage/")
            host_path = "/" + "/".join(parts[len(stage):])
            if (
                not member.linkname
                or "\x00" in member.linkname
                or not _symlink_in_inventory(staged_files, host_path, member.linkname)
            ):
                raise BundleError(
                    f"Bundle symlink {name!r} -> {member.linkname!r} "
                    "does not match staged_files"
                )
        _check_location(parts, member, gen_id)

        for n in range(1, len(parts)):
            if not is_dir.setdefault(parts[:n], True):
                raise BundleError(
                    f"Bundle member {name!r} is under {'/'.join(parts[:n])!r}, "
                    "which is not a directory"
                )
        if is_dir.get(parts) and not member.isdir():
            raise BundleError(
                f"Bundle member {name!r} would replace the directory that holds earlier members"
            )
        is_dir[parts] = member.isdir()
        if parts != (MANIFEST_NAME,):
            plan.append((parts, member))
    return plan


def _write_error(parts: Parts, exc: OSError) -> BundleError:
    return BundleError(f"Cannot extract bundle member {'/'.join(parts)!r}: {exc}")


def _make_dir(dest_root: Path, parts: Parts, created: set[Parts]) -> None:
    """Create one directory, whose parent this extraction made, without following symlinks."""
    path = dest_root.joinpath(*parts)
    try:
        os.mkdir(path, 0o755)  # fails on anything already there, a symlink included
        if not stat.S_ISDIR(os.lstat(path).st_mode):
            raise BundleError(f"Extracted directory is not a directory: {path}")
        os.chmod(path, 0o755)  # undo the umask
    except OSError as exc:
        raise _write_error(parts, exc) from exc
    created.add(parts)


def _write_all(fd: int, data: bytes, parts: Parts) -> None:
    view = memoryview(data)
    while view:
        try:
            written = os.write(fd, view)
        except OSError as exc:
            raise _write_error(parts, exc) from exc
        view = view[written:]


def _write_file(dest_root: Path, parts: Parts, src: IO[bytes], mode: int) -> None:
    path = dest_root.joinpath(*parts)
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
    try:
        fd = os.open(path, flags, mode)
    except OSError as exc:
        raise _write_error(parts, exc) from exc
    try:
        # A read error here is a bundle error; _open_bundle reports it.
        while chunk := src.read(_CHUNK):
            _write_all(fd, chunk, parts)
        try:
            os.fchmod(fd, mode)  # undo the umask
        except OSError as exc:
            raise _write_error(parts, exc) from exc
    except BaseException:
        with suppress(OSError):
            os.close(fd)
        raise
    try:
        os.close(fd)  # can report a deferred write error
    except OSError as exc:
        raise _write_error(parts, exc) from exc


def extract_bundle(bundle_path: Path, dest_dir: Path) -> Path:
    """Extract a bundle into dest_dir and return the workspace root, dest_dir / "workspace".

    dest_dir must be an existing, private directory, such as a fresh temp
    dir. The caller owns it and its cleanup: when this raises, a partly
    extracted dest_dir may remain.

    Every member is treated as hostile. Every refusal raises BundleError, and
    nothing is ever written outside dest_dir. These checks cover the whole
    archive before the first write:
    - bundle.json must be format 1, and the marker and meta.json must match
      its hashes; the marker must publish only the bundled generation;
    - names must be relative, with no "..", "." or empty component;
    - only the marker and the bundled generation's meta.json, stage/ and
      logs/ may appear under workspace/, and no member may appear twice;
    - only regular files, directories and symlinks are allowed, and a symlink
      only under stage/, exactly as meta.json's staged_files lists it;
    - every parent of a member must be a directory: a directory member, or
      one implied by an earlier member's path, never a file or a symlink.
    While writing, each directory is made with os.mkdir under a parent this
    extraction made, and each file with O_EXCL and O_NOFOLLOW, so anything
    already in the way (in dest_dir from before, say) is refused, never
    followed or overwritten. Files lose setuid, setgid and sticky bits;
    directories are 0755. Ownership in the archive is ignored.
    """
    dest_root = Path(dest_dir)
    with _open_bundle(bundle_path) as (tf, index):
        manifest = _load_manifest(tf, index)
        meta = _load_meta(tf, index, manifest)
        _check_marker(tf, index, manifest)
        plan = _plan(index.values(), manifest["generation"], _staged_files(meta))

        created: set[Parts] = set()
        for parts, member in plan:
            for n in range(1, len(parts)):
                if parts[:n] not in created:
                    _make_dir(dest_root, parts[:n], created)
            if member.isdir():
                if parts not in created:
                    _make_dir(dest_root, parts, created)
            elif member.issym():
                try:
                    os.symlink(member.linkname, dest_root.joinpath(*parts))
                except OSError as exc:
                    raise _write_error(parts, exc) from exc
            else:
                src = tf.extractfile(member)
                if src is None:  # pragma: no cover - regular members always have data
                    raise BundleError(f"Bundle member {member.name!r} has no data")
                # 0o777 drops the setuid, setgid and sticky bits.
                _write_file(dest_root, parts, src, member.mode & 0o777)
    return dest_root / WORKSPACE_DIR
