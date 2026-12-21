"""Container builds: config sanitising, refusals, the builder image context, and
the run itself, which builds in a throwaway Docker or Podman container and
writes a bundle on the host."""

from __future__ import annotations

import codecs
from collections.abc import Callable, Iterable, Iterator, Sequence
from contextlib import contextmanager
from datetime import datetime, timezone
import errno
import fnmatch
import hashlib
from importlib import metadata
import os
from pathlib import Path
import queue
import re
import secrets
import select
import selectors
import shlex
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import threading
import time
from types import FrameType, TracebackType
from typing import Any, TextIO

from pydantic import BaseModel

import nginx_install

from .buildenv import SUPPORTED_OS, parse_os_release
from .bundle import (
    AccountMatcher,
    BundleError,
    merge_spans,
    read_bundle_manifest,
    read_bundle_meta,
    scan_bundle_for_secrets,
    scan_tree_for_secrets,
    secret_pattern,
)
from .config import GEOIP2_RUNTIME_ONLY_FIELDS, Config
from .context import account_ids, refusal_secrets, withheld_secrets
from .fingerprint import config_fingerprint
from .installers import ExternalPluginInstaller, GeoIP2Installer
from .installers.base import is_builtin_module
from .installers.core import BUILD_APT_PACKAGES
from .sensitive import is_sensitive_key
from .sources import redact_text
from .utils import write_private_yaml
from .workspace import FAILED_LOGS_DIR

BUILDER_PACKAGES: tuple[str, ...] = (
    *BUILD_APT_PACKAGES,
    "pkg-config",
    "python3",
    "python3-venv",
)

VENV = "/opt/nginx-install"
CONFIG_IN = "/opt/nginx-install-input/config.yaml"
WORK = "/work/build"
OUT_DIR = "/out"
BUILD_USER = "builder"

_STAGING = "/opt/nginx-install-src"
_REQ_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*")
_EXTRA_MARKER_RE = re.compile(r"""extra\s*==\s*(?:"[^"]+"|'[^']+')""")
_SAFE_VERSION_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._+!-]*$")
_SAFE_REQ_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*==[A-Za-z0-9._+!-]+$")
_SAFE_IMAGE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/@-]*$")


class ContainerConfigError(ValueError):
    """The config cannot be built reproducibly inside a container."""


# The servers' CPU compatibility is learned and checked for x86-64 only.
CONTAINER_PLATFORM = "linux/amd64"


def check_container_platform(platform: str) -> None:
    if platform != CONTAINER_PLATFORM:
        raise ContainerConfigError(
            f"--platform {platform!r} is not supported: ISA compatibility can be "
            f"checked for x86-64 only, so a container build is for {CONTAINER_PLATFORM}"
        )


def check_container_config(config: Config) -> None:
    if config.core.effective_target_cpu == "native":
        raise ContainerConfigError(
            "A container build needs an explicit target_cpu (for example "
            "x86-64-v2): 'native' would tune the binary for the build machine, "
            "not the deployment host."
        )
    for where, word in config.core.march_words():
        if word.partition("=")[2] == "native":
            raise ContainerConfigError(
                f"A container build cannot use {word.partition('=')[0]}=native "
                f"(in {where}): it would tune that code for the build machine, "
                "not the deployment host; remove it and set target_cpu."
            )
    for inst in config.installers:
        if not inst.enabled:
            continue
        if isinstance(inst, ExternalPluginInstaller) or not is_builtin_module(
            inst.modulename
        ):
            raise ContainerConfigError(
                f"External plugin {inst.classname!r} (module {inst.modulename!r}) "
                "is enabled; container builds support only built-in modules."
            )


def _is_secret_key(key: Any) -> bool:
    return is_sensitive_key(key)


def _scrub(obj: Any) -> Any:
    """Remove or reset sensitive settings (see sensitive.py) at every depth;
    returns the (possibly rebuilt) value.

    Mappings, lists and models are changed in place; tuples are rebuilt.
    """
    if isinstance(obj, BaseModel):
        is_geo = isinstance(obj, GeoIP2Installer)
        for name, field in type(obj).model_fields.items():
            if _is_secret_key(name) or (
                is_geo and name in GEOIP2_RUNTIME_ONLY_FIELDS
            ):
                if field.is_required():
                    raise ContainerConfigError(
                        f"Cannot sanitise required secret field {name!r} "
                        f"of {type(obj).__name__}"
                    )
                setattr(obj, name, field.get_default(call_default_factory=True))
            else:
                old = getattr(obj, name, None)
                new = _scrub(old)
                if new is not old:
                    setattr(obj, name, new)
        if obj.model_extra:
            _scrub(obj.model_extra)
    elif isinstance(obj, dict):
        for key in [k for k in obj if _is_secret_key(k)]:
            del obj[key]
        for key in list(obj):
            obj[key] = _scrub(obj[key])
    elif isinstance(obj, list):
        for i, val in enumerate(obj):
            obj[i] = _scrub(val)
    elif isinstance(obj, tuple):
        return tuple(_scrub(v) for v in obj)
    return obj


def sanitize_config(config: Config) -> Config:
    """Return a deep copy with every credential key removed or reset to its default.

    Proxy and source URLs are kept: the build needs them.
    """
    clean = config.model_copy(deep=True)
    _scrub(clean)
    return clean


def pinned_requirements() -> list[str]:
    """Pin each runtime dependency to the version installed here.

    A requirement without a marker must be installed. A marker of exactly
    ``extra == "<name>"`` skips it; any other marker is refused rather than guessed.
    """
    pins: list[str] = []
    try:
        requires = metadata.requires("nginx_install")
    except metadata.PackageNotFoundError:
        raise ContainerConfigError(
            "nginx-install is not installed in this Python environment, so the "
            "versions of its dependencies to pin in the builder image are unknown; "
            "run `poetry install` (or `pip install .`) in the checkout, then run "
            "`nginx-install` or `python -m nginx_install` from this environment"
        ) from None
    for raw in requires or []:
        spec, _, marker = raw.partition(";")
        name = _REQ_NAME_RE.match(spec.strip())
        if name is None:
            raise ContainerConfigError(f"Cannot parse requirement {raw!r}")
        marker = marker.strip()
        if marker:
            if _EXTRA_MARKER_RE.fullmatch(marker):
                continue
            raise ContainerConfigError(
                f"Requirement {raw!r} has an environment marker that cannot be "
                "evaluated without the packaging library"
            )
        try:
            version = metadata.version(name.group(0))
        except metadata.PackageNotFoundError as exc:
            raise ContainerConfigError(
                f"Dependency {name.group(0)!r} is not installed"
            ) from exc
        pin = f"{name.group(0)}=={version}"
        if pin not in pins:
            pins.append(pin)
    return pins


def render_dockerfile(base_image: str, version: str, requirements: Sequence[str]) -> str:
    if not _SAFE_IMAGE_RE.fullmatch(base_image):
        raise ValueError(f"Unsafe base image reference: {base_image!r}")
    if not _SAFE_VERSION_RE.fullmatch(version):
        raise ValueError(f"Unsafe version string: {version!r}")
    for req in requirements:
        if not _SAFE_REQ_RE.fullmatch(req):
            raise ValueError(f"Unsafe requirement pin: {req!r}")
    pkgs = " ".join(BUILDER_PACKAGES)
    pins = " ".join(f"'{r}'" for r in requirements)
    py = f"{VENV}/bin/python"
    purelib = "import sysconfig; print(sysconfig.get_paths()[\"purelib\"])"
    dist = f"nginx_install-{version}.dist-info"
    return f"""FROM {base_image}
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update \\
    && apt-get install -y --no-install-recommends {pkgs} \\
    && rm -rf /var/lib/apt/lists/*
RUN useradd --create-home {BUILD_USER} \\
    && mkdir -p /opt/nginx-install-input /work {OUT_DIR} \\
    && chown {BUILD_USER}: /opt/nginx-install-input /work {OUT_DIR}
RUN python3 -m venv {VENV} \\
    && {VENV}/bin/pip install --no-cache-dir {pins}
COPY src/nginx_install {_STAGING}/nginx_install
COPY src/{dist} {_STAGING}/{dist}
RUN purelib="$({py} -c '{purelib}')" \\
    && cp -R {_STAGING}/nginx_install {_STAGING}/{dist} "$purelib/" \\
    && rm -rf {_STAGING}
WORKDIR {WORK}
"""


# What the package ships besides its modules: pyproject.toml's include
# setting (its packages setting is the nginx_install directory, whose *.py
# files are the modules). Patterns are "<directory>/<file glob>".
PACKAGE_DATA = ("keys/*.asc",)


def _is_package_data(rel: Path) -> bool:
    return any(
        rel.parent.as_posix() == folder and fnmatch.fnmatchcase(rel.name, glob)
        for folder, _, glob in (pattern.rpartition("/") for pattern in PACKAGE_DATA)
    )


def package_files(pkg_dir: Path) -> list[Path]:
    """The package's own files, relative to pkg_dir: every *.py module and
    the declared package data (PACKAGE_DATA), nothing else, so that no
    config, .env or other file kept beside the code enters an image.

    Raises ContainerConfigError for a symbolic link anywhere in the package
    (none is followed or copied), or for a file to copy that is not a
    regular file. __pycache__ directories are skipped.
    """
    found: list[Path] = []
    for root, dirs, files in os.walk(pkg_dir):
        here = Path(root)
        dirs[:] = sorted(d for d in dirs if d != "__pycache__")
        for name in (*dirs, *files):
            if (here / name).is_symlink():
                raise ContainerConfigError(
                    f"Refusing to copy the nginx_install package into the image: "
                    f"{here / name} is a symbolic link; replace it with the file "
                    "it points to, or reinstall the package"
                )
        for name in sorted(files):
            rel = (here / name).relative_to(pkg_dir)
            if not (name.endswith(".py") or _is_package_data(rel)):
                continue
            if not stat.S_ISREG(os.lstat(here / name).st_mode):
                raise ContainerConfigError(
                    f"Refusing to copy the nginx_install package into the image: "
                    f"{here / name} is not a regular file"
                )
            found.append(rel)
    return found


def prepare_build_context(
    ctx_dir: Path,
    base_image: str,
    requirements: Sequence[str],
    *,
    pkg_dir: Path | None = None,
) -> Path:
    """Write the image's build context: the Dockerfile, the package's own
    files (see package_files) and a minimal dist-info, nothing else."""
    if pkg_dir is None:
        pkg_dir = Path(nginx_install.__file__).resolve().parent
    files = package_files(pkg_dir)
    ctx_dir.mkdir(parents=True, exist_ok=True)
    dockerfile = render_dockerfile(base_image, nginx_install.__version__, requirements)
    dest = ctx_dir / "src" / "nginx_install"
    for rel in files:
        target = dest / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(pkg_dir / rel, target, follow_symlinks=False)
        os.chmod(target, 0o644)
    version = nginx_install.__version__
    dist = ctx_dir / "src" / f"nginx_install-{version}.dist-info"
    dist.mkdir(parents=True)
    (dist / "METADATA").write_text(
        f"Metadata-Version: 2.1\nName: nginx_install\nVersion: {version}\n",
        encoding="utf-8",
    )
    (ctx_dir / "Dockerfile").write_text(dockerfile, encoding="utf-8")
    return ctx_dir


def image_tag(
    base_image: str, platform: str, version: str, requirements: Sequence[str]
) -> str:
    """The builder image's tag: the base image and architecture, then a short
    hash of the package version and the pinned requirements, so a new
    version or pin never reuses an image made for another. Builds use the
    image ID their own build wrote (--iidfile), never this tag."""
    base = re.sub(r"[^a-z0-9_.-]", "-", base_image.lower())
    arch = re.sub(r"[^a-z0-9_.-]", "-", platform.lower().rsplit("/", 1)[-1])
    digest = hashlib.sha256("\n".join([version, *requirements]).encode()).hexdigest()
    return f"nginx-install-builder:{base}-{arch}-{digest[:12]}"


_IMAGE_ID_RE = re.compile(r"(?:sha256:)?[0-9a-f]{64}")


def _read_image_id(iidfile: Path) -> str:
    """The image ID the engine's build wrote to iidfile."""
    try:
        text = iidfile.read_text(encoding="ascii").strip()
    except (OSError, UnicodeDecodeError):
        text = ""
    if not _IMAGE_ID_RE.fullmatch(text):
        raise _StepFailed("The builder image build wrote no valid image ID")
    return text


# --- running a container build -------------------------------------------------

_BUNDLE_IN = f"{OUT_DIR}/bundle.tar.gz"
# No engine process gets these, so no engine setting (podman's env_host, say)
# can hand the MaxMind credentials to a container.
_ENGINE_ENV_DROP = frozenset({"MAXMIND_KEY", "MAXMIND_ID"})
_START_HINTS = {
    "docker": "start Colima or Docker Desktop",
    "podman": "start it with podman machine start",
}
# What os.link fails with where it cannot link: no hard links, or another device.
_NO_HARD_LINKS = frozenset(
    {errno.EPERM, errno.ENOTSUP, errno.EOPNOTSUPP, errno.EXDEV, errno.EMLINK, errno.ENOSYS}
)
_READ_SIZE = 1 << 16
# How often a running engine command is checked on while it is silent, and
# how long one that was sent a signal has to exit before it is killed (see
# _Signals).
_POLL_SECONDS = 0.1
_SIGNAL_GRACE_SECONDS = 2.0
# Reads of engine output that may wait for a slow terminal (see _Output).
_QUEUED_READS = 16


class _StepFailed(Exception):
    """A step of a container build failed; the message says which and why."""


class _Redactor:
    """Replaces this machine's secrets, and an account id given as an account
    key's value (see AccountMatcher), with ***: in messages (where
    credentials in URLs are hidden too), and in engine output as it streams
    (see writer). All are found in the original text, so that none can hide
    another."""

    def __init__(self, secrets: Iterable[str], account_ids: Iterable[str]) -> None:
        self._secrets = sorted({value for value in secrets if value}, key=len, reverse=True)
        self.account_ids = tuple(account_ids)
        self.literals = secret_pattern(self._secrets)
        # Output waits until a secret that starts in it would be complete.
        self.holdback = max((len(value.encode("utf-8")) for value in self._secrets), default=0)

    def text(self, message: str) -> str:
        """message with *** for each secret, account id and credential in a
        URL, all found in the original message, so that none can hide
        another, and replaced in one pass (see sources.redact_text, the one
        implementation every output path uses)."""
        return redact_text(message, self._secrets, self.account_ids)

    def writer(self, sink: TextIO) -> _RedactingWriter:
        return _RedactingWriter(self, sink)


def _fileno(stream: TextIO) -> int | None:
    """stream's file descriptor, if it has one."""
    try:
        return stream.fileno()
    except (AttributeError, OSError, ValueError):  # io.UnsupportedOperation is both
        return None


def _write_fd(fd: int, data: bytes) -> None:
    """Write all of data to fd by os.write. A write blocked on a full pipe
    then holds no lock of a Python stream object, which CPython must take
    to shut down: a daemon thread holding one would abort it."""
    view = memoryview(data)
    while view:
        try:
            view = view[os.write(fd, view) :]
        except BlockingIOError:  # a non-blocking descriptor, full for now
            select.select([], [fd], [])


class _RedactingWriter:
    """Passes one stream of engine output on to sink, with the secrets
    replaced: as bytes to its file descriptor (see _write_fd), or as text
    through the object if it has none. What may still be part of a secret
    waits for the next feed, or for close(): the last holdback bytes, and
    digits after an account key, no more of them than the longest id has."""

    def __init__(self, redactor: _Redactor, sink: TextIO) -> None:
        self._literals = redactor.literals
        self._holdback = redactor.holdback
        self._accounts = AccountMatcher(redactor.account_ids)
        self._sink = sink
        self._fd = _fileno(sink)
        self._pending = b""
        self._start = 0  # the stream offset of _pending[0]
        self._ids: list[tuple[int, int]] = []  # account ids found and not yet passed on
        # Up to this stream offset, bytes belong to a secret whose *** is written.
        self._hidden_to = 0
        self._decoder = codecs.getincrementaldecoder("utf-8")(errors="replace")

    def feed(self, data: bytes) -> None:
        self._ids += self._accounts.feed(data)
        self._pending += data
        self._write(final=False)

    def close(self) -> None:
        self._ids += self._accounts.close()
        self._write(final=True)

    def _write(self, *, final: bool) -> None:
        data, base = self._pending, self._start
        limit = len(data)
        if not final:
            # Every secret that covers a byte before limit starts before it,
            # so it is complete in data and found here.
            limit -= self._holdback
            waiting = self._accounts.pending
            if waiting is not None:
                limit = min(limit, waiting - base)
            limit = max(limit, 0)
        hidden = self._hidden_to - base
        cuts = [(start - base, end - base) for start, end in self._ids if start - base < limit]
        if hidden > 0:
            cuts.append((0, hidden))
        if self._literals is not None:
            for match in self._literals.finditer(data):
                if match.start() >= limit:
                    break
                cuts.append(match.span(1))
        parts: list[bytes] = []
        pos = 0
        for start, end in merge_spans(cuts):
            parts.append(data[pos:start])
            if not (start == 0 and hidden > 0):  # else its *** is already written
                parts.append(b"***")
            pos = end
        if pos > limit:
            # The last secret runs on past limit: the rest of it is hidden in
            # turn, with whatever joins it from bytes still to come.
            self._hidden_to = base + pos
        else:
            parts.append(data[pos:limit])
        self._pending, self._start = data[limit:], base + limit
        self._ids = [(start, end) for start, end in self._ids if start >= self._start]
        out = b"".join(parts)
        if self._fd is not None:
            _write_fd(self._fd, out)
            return
        text = self._decoder.decode(out, final=final)
        if text:
            self._sink.write(text)
            self._sink.flush()


def _engine_env() -> dict[str, str]:
    return {key: value for key, value in os.environ.items() if key not in _ENGINE_ENV_DROP}


def _run(
    argv: list[str],
    *,
    signals: _Signals | None,
    capture: bool = False,
    redactor: _Redactor | None = None,
) -> subprocess.CompletedProcess[str]:
    """Run one engine command with stdin closed and without the MaxMind
    credentials in its environment. capture keeps its output; a redactor
    passes it on to this process's stdout and stderr with this machine's
    secrets replaced (see _forward); with neither, it goes straight to the
    terminal.

    signals is the build's own (see _Signals). The command is sent each
    signal that comes to it as it runs, and a signal that has come is raised
    before it starts, as soon as it exits, and, while it runs, after each
    read of its output, or once it has had _SIGNAL_GRACE_SECONDS to exit; a
    command still running then is killed. With signals None (clean-up's
    rm), it is neither sent a signal nor cut short by one, and runs in a
    process group of its own, which a Ctrl-C typed at the terminal does not
    reach either.
    """
    group = None if signals is not None else 0
    if signals is not None:
        signals.check()
    result: subprocess.CompletedProcess[str]
    if redactor is not None:
        with subprocess.Popen(
            argv,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=_engine_env(),
            process_group=group,
        ) as piped:
            with _running(piped, signals):
                _forward(piped, redactor, signals)
                status = _wait(piped, signals)
        result = subprocess.CompletedProcess(argv, status, None, None)
    else:
        output = subprocess.PIPE if capture else None
        with subprocess.Popen(
            argv,
            stdin=subprocess.DEVNULL,
            stdout=output,
            stderr=output,
            encoding="utf-8",
            errors="replace",
            env=_engine_env(),
            process_group=group,
        ) as proc:
            with _running(proc, signals):
                stdout, stderr = _communicate(proc, signals)
        result = subprocess.CompletedProcess(argv, proc.returncode, stdout, stderr)
    if signals is not None:
        signals.check()
    return result


@contextmanager
def _running(proc: subprocess.Popen[Any], signals: _Signals | None) -> Iterator[None]:
    """While proc runs, signals are sent on to it; it is killed if we stop early."""
    if signals is not None:
        signals.child = proc
        if signals.pending is not None:  # one came as it started
            signals.send(signals.pending)
    try:
        yield
    except BaseException:
        proc.kill()
        raise
    finally:
        if signals is not None:
            signals.child = None


def _communicate(
    proc: subprocess.Popen[str], signals: _Signals | None
) -> tuple[str | None, str | None]:
    if signals is None:
        return proc.communicate()
    while True:
        try:
            return proc.communicate(timeout=_POLL_SECONDS)
        except subprocess.TimeoutExpired:  # no output is lost
            signals.overdue()


def _wait(proc: subprocess.Popen[bytes], signals: _Signals | None) -> int:
    if signals is None:
        return proc.wait()
    while True:
        try:
            return proc.wait(timeout=_POLL_SECONDS)
        except subprocess.TimeoutExpired:
            signals.overdue()


class _Output:
    """Writes engine output in a daemon thread of its own, so that a terminal
    that is slow, or blocked, never holds up the reads or a signal (see
    _forward). Once a signal has come, what is still queued is dropped, and
    nothing more is written."""

    def __init__(self, signals: _Signals | None) -> None:
        self._signals = signals
        self._queue: queue.Queue[tuple[_RedactingWriter, bytes] | None] = queue.Queue(
            _QUEUED_READS
        )
        self._error: Exception | None = None
        self._stopped = False
        self._thread = threading.Thread(
            target=self._write_all, name="nginx-install-output", daemon=True
        )
        self._thread.start()

    def put(self, writer: _RedactingWriter, data: bytes) -> None:
        """Queue data for writer (b"" for the end of its stream), waiting for
        room; a signal that comes meanwhile is raised."""
        self._put((writer, data))

    def finish(self) -> None:
        """Wait until all that was queued is written, raising a signal that
        comes meanwhile, or what writing it raised."""
        self._put(None)
        while self._thread.is_alive():
            self._check()
            self._thread.join(_POLL_SECONDS)
        self._check()

    def stop(self) -> None:
        """Write nothing more. The thread ends once it is free to: a write to
        a blocked terminal may hold it for good, but it is a daemon."""
        self._stopped = True

    def _put(self, item: tuple[_RedactingWriter, bytes] | None) -> None:
        while True:
            self._check()
            try:
                self._queue.put(item, timeout=_POLL_SECONDS)
                return
            except queue.Full:
                pass

    def raise_error(self) -> None:
        """Raise what writing raised, if anything: then nothing more is written."""
        if self._error is not None:
            raise self._error

    def _check(self) -> None:
        if self._signals is not None:
            self._signals.check()
        self.raise_error()

    def _dropping(self) -> bool:
        signalled = self._signals is not None and self._signals.pending is not None
        return signalled or self._stopped or self._error is not None

    def _write_all(self) -> None:
        while True:
            try:
                item = self._queue.get(timeout=_POLL_SECONDS)
            except queue.Empty:
                if self._stopped:
                    return
                continue
            if item is None:
                return
            if self._dropping():
                continue
            writer, data = item
            try:
                if data:
                    writer.feed(data)
                else:
                    writer.close()
            except Exception as exc:  # raised by the reading thread instead
                self._error = exc


def _forward(
    proc: subprocess.Popen[bytes], redactor: _Redactor, signals: _Signals | None
) -> None:
    """Pass proc's stdout and stderr on through redactor until both close.

    A thread of its own does the writing (see _Output), so a signal is
    raised right after each read, and while the output waits for a slow or
    blocked terminal, never later; the output still to come is dropped. A
    failed write is raised within _POLL_SECONDS, even while proc is silent.
    The output goes to the file descriptors behind sys.stdout and
    sys.stderr (see _RedactingWriter). They are not flushed here: a flush
    waiting on a full pipe would hold off a signal. Every message before
    this was flushed as it was written (see run_container_build's tell and
    warn), so the output still keeps its place after them.
    """
    assert proc.stdout is not None and proc.stderr is not None
    writers = {
        proc.stdout.fileno(): redactor.writer(sys.stdout),
        proc.stderr.fileno(): redactor.writer(sys.stderr),
    }
    output = _Output(signals)
    try:
        with selectors.DefaultSelector() as selector:
            for fd in writers:
                selector.register(fd, selectors.EVENT_READ)
            while selector.get_map():
                ready = selector.select(_POLL_SECONDS)
                output.raise_error()  # on every turn, idle ones too
                for key, _ in ready:
                    data = os.read(key.fd, _READ_SIZE)
                    if signals is not None:
                        signals.check()
                    if not data:
                        selector.unregister(key.fd)
                    output.put(writers[key.fd], data)
                if signals is not None and not ready:
                    signals.overdue()
        output.finish()
    finally:
        output.stop()


def _step(
    argv: list[str],
    what: str,
    *,
    signals: _Signals | None,
    redactor: _Redactor | None = None,
) -> subprocess.CompletedProcess[str]:
    """Run an engine command that must succeed. Its output is captured, and
    shown with an error, or passed on as it comes through redactor."""
    proc = _run(argv, signals=signals, capture=redactor is None, redactor=redactor)
    if proc.returncode != 0:
        output = "\n".join(s.strip() for s in (proc.stdout, proc.stderr) if s and s.strip())
        raise _StepFailed(
            f"{what} failed (exit status {proc.returncode})" + (f":\n{output}" if output else "")
        )
    return proc


def _engine_is_running(engine: str, signals: _Signals) -> bool:
    try:
        return _run([engine, "version"], signals=signals, capture=True).returncode == 0
    except OSError:  # not installed
        return False


def _default_output(config_path: Path) -> Path:
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    return Path.cwd() / f"{config_path.stem}-{stamp}.tar.gz"


def _output_refusal(out: Path, beside: Sequence[Path]) -> str | None:
    """Why nothing should be built for out: its directory must exist and be
    writable, and neither out nor the files written beside it may exist."""
    if not os.path.isdir(out.parent) or not os.access(out.parent, os.W_OK):
        return f"The output directory {out.parent} does not exist or is not writable"
    for path in (out, *beside):
        if os.path.lexists(path):
            return f"{path} already exists; refusing to overwrite it"
    return None


def _check_image_os(
    engine: str, options: Sequence[str], tag: str, image: str, signals: _Signals
) -> None:
    proc = _step(
        [engine, "run", "--rm", *options, "--entrypoint", "cat", tag, "/etc/os-release"],
        f"Reading /etc/os-release from {image}",
        signals=signals,
    )
    osr = parse_os_release(proc.stdout)
    found = (osr.get("ID", ""), osr.get("VERSION_ID", ""))
    if found not in SUPPORTED_OS:
        supported = ", ".join(f"{os_id} {version}" for os_id, version in sorted(SUPPORTED_OS))
        raise _StepFailed(
            f"Image {image} runs {' '.join(filter(None, found)) or 'an unknown OS'}; "
            f"container builds support {supported}"
        )


def _build_command(jobs: int | None, quiet: bool) -> list[str]:
    """build, then pack, run as root by sh -c in the container, every argument quoted."""
    python = [f"{VENV}/bin/python", "-I", "-m", "nginx_install"]
    build = [*python, "build", WORK, "--user", BUILD_USER, "-c", CONFIG_IN]
    if jobs is not None:
        build += ["--jobs", str(jobs)]
    pack = [*python, "pack", WORK, "-c", CONFIG_IN, "-o", _BUNDLE_IN]
    if quiet:
        build.append("-q")
        pack.append("-q")
    return ["sh", "-c", " && ".join(shlex.join(cmd) for cmd in (build, pack))]


def _identity(path: Path) -> tuple[int, int]:
    """path's (st_dev, st_ino), by which a file made here is known again."""
    st = os.lstat(path)
    return (st.st_dev, st.st_ino)


def _remove_tree(path: Path, made: tuple[int, int] | None) -> str | None:
    """Remove path if it is still the directory made here (see _identity);
    without made, only if it is empty. None once os.lstat finds it gone,
    else why it is still there. Never raises OSError: a failure to look at
    it, as well as to remove it, is a reason. A reason never names a file in
    it, which may not have been checked for secrets."""
    try:
        st = os.lstat(path)  # the one look at it before removing it
    except FileNotFoundError:
        return None
    except OSError as exc:
        return _reason(exc)
    if made is not None and (st.st_dev, st.st_ino) != made:
        return "another file has taken its place, and was left alone"
    problem: str | None = None
    try:
        if made is None:
            os.rmdir(path)
        else:
            shutil.rmtree(path)
    except OSError as exc:
        problem = _reason(exc)
    try:
        os.lstat(path)
    except FileNotFoundError:
        return None
    except OSError as exc:
        return problem or _reason(exc)
    return problem or "it is still there"


def _reason(exc: OSError) -> str:
    """Why exc came, without the file it names."""
    return exc.strerror or type(exc).__name__


def _has_a_file(path: Path) -> bool:
    """Whether the tree at path holds at least one file."""
    for _, _, files in os.walk(path):
        if files:
            return True
    return False


def _keep_failed_logs(
    engine: str,
    name: str,
    logs: Path,
    scan: Callable[[Path], None],
    signals: _Signals,
    warn: Callable[[str], None],
) -> None:
    """Copy a failed build's logs out into logs, a directory made here for
    them, keep them only if scan passes and they hold a file, and say what
    happened by warn.

    Only the logs the build kept (the workspace's failed-logs directory, see
    Workspace.preserve_failed_logs) are copied, never sources or build
    products. Once the directory is made, it is removed on every other way
    out, an exception included, even if it is still empty. A rejection is
    reported only once the copy is gone. A copy that could not be deleted is
    always reported, and before any exception (an interruption, say) goes on.
    """
    try:
        os.mkdir(logs, 0o700)
    except FileExistsError:
        warn(f"Not copying the build logs: {logs} already exists")
        return
    except OSError as exc:
        warn(f"Could not copy the build logs out of the container: {exc}")
        return
    made: tuple[int, int] | None = None
    kept = rejected = False
    outcome: str | None = None  # set on every way out but an exception
    failure: str | None = None
    try:
        made = _identity(logs)
        proc = _run(
            [engine, "cp", f"{name}:{WORK}/{FAILED_LOGS_DIR}/.", str(logs)],
            signals=signals,
            capture=True,
        )
        if proc.returncode == 0:
            scan(logs)
            if _has_a_file(logs):
                kept = True
                outcome = f"Copied the build logs to {logs}"
            else:
                outcome = "The failed build left no logs to copy"
        else:
            outcome = (
                "Could not copy the build logs out of the container (the build may "
                f"have failed before it kept any): {proc.stderr.strip()}"
            )
    except BundleError as exc:  # the scan found a secret
        outcome, rejected = str(exc), True
    except OSError as exc:
        outcome = f"Could not copy the build logs out of the container: {exc}"
    finally:
        if not kept:
            failure = _remove_tree(logs, made)  # never leave an unchecked copy
            if failure is not None and outcome is None:
                # An exception is on its way out: report this first.
                warn(
                    f"Could not delete {logs}, which holds build logs not checked "
                    f"for secrets: {failure}"
                )
    if outcome is None:  # not reached: only an exception leaves it unset
        return
    if failure is not None:
        warn(f"{outcome}. Could not delete {logs}: {failure}")
    elif rejected:
        warn(f"{outcome}. Deleted the copied build logs.")
    else:
        warn(outcome)


def _accept_bundle(
    staged: Path, withheld: Sequence[str], accounts: Sequence[str], *, request: Config
) -> tuple[dict[str, Any], int]:
    """Check what the container wrote before it is published; return its meta.json and size.

    The container saw only the sanitised config, so its own pack could not
    refuse this machine's secrets. They are searched for first, so no later
    error can quote one; then the bundle is validated, and must be the build
    this request asked for (see _check_returned_build).
    """
    st = os.lstat(staged)
    if not stat.S_ISREG(st.st_mode):
        raise BundleError(f"The container did not write a regular file: {staged}")
    scan_bundle_for_secrets(staged, forbidden_values=withheld, account_ids=accounts)
    meta = read_bundle_meta(staged)
    _check_returned_build(read_bundle_manifest(staged), meta, request)
    os.chmod(staged, 0o644)
    return meta, st.st_size


def _shown(value: Any, unknown: str) -> str:
    """value, if it is a plain word that may be shown; else unknown."""
    return value if isinstance(value, str) and _SAFE_VERSION_RE.fullmatch(value) else unknown


def _check_returned_build(
    manifest: dict[str, Any], meta: dict[str, Any], request: Config
) -> None:
    """Refuse a bundle that is not the build requested: made by another
    nginx-install version, from another config (its fingerprint is not the
    sanitised request's) or for another target CPU. No setting's value is
    shown: only which check failed."""
    version = nginx_install.__version__
    made_by = manifest.get("package_version")
    if made_by != version:
        raise BundleError(
            "The container's bundle was made by nginx-install "
            f"{_shown(made_by, 'of an unknown version')}; this is nginx-install {version}"
        )
    if meta.get("config_fingerprint") != config_fingerprint(sanitize_config(request)):
        raise BundleError(
            "The container's bundle was not built from this config: its build "
            "fingerprint differs from the sanitised config's"
        )
    env = meta.get("build_env")
    built_for = env.get("target_cpu") if isinstance(env, dict) else None
    wanted = request.core.effective_target_cpu
    if built_for != wanted:
        raise BundleError(
            "The container's bundle was built for target_cpu "
            f"{_shown(built_for, 'unknown')}, not the requested {wanted}"
        )


def _publish(staged: Path, out: Path) -> None:
    """Give the checked file the output's name. os.link never replaces a file,
    so an output that appeared in the meantime refuses the build."""
    try:
        os.link(staged, out, follow_symlinks=False)
    except FileExistsError:
        raise _StepFailed(f"{out} already exists; refusing to overwrite it") from None
    except OSError as exc:
        if exc.errno not in _NO_HARD_LINKS:
            raise
        raise _StepFailed(
            f"Cannot write {out}: {out.parent} does not allow hard links "
            f"({exc.strerror}), which put the bundle in place without ever "
            "replacing a file. Pass -o with a path in another directory."
        ) from None


def _clean_up(
    engine: str,
    tmp: tempfile.TemporaryDirectory[str] | None,
    stage: Path | None,
    stage_made: tuple[int, int] | None,
    container: str | None,
    warn: Callable[[str], None],
) -> bool:
    """Remove the temp directory, the staging directory beside the output
    (stage_made: its identity, see _remove_tree), and the container; True
    when all are gone. The container is removed even if removing the
    directories fails, and a signal cuts none of it short."""
    ok = True
    try:
        if tmp is not None:
            try:
                tmp.cleanup()  # a no-op if the run already removed it
            except OSError as exc:
                warn(f"Could not remove the temporary directory {tmp.name}: {exc}")
                ok = False
        if stage is not None:
            failure = _remove_tree(stage, stage_made)
            if failure is not None:
                warn(f"Could not remove the staging directory {stage}: {failure}")
                ok = False
    finally:
        if container is not None:
            try:
                removed = (
                    _run([engine, "rm", "-f", container], signals=None, capture=True)
                    .returncode
                    == 0
                )
            except OSError:
                removed = False
            if not removed:
                warn(
                    "Could not remove the build container; remove it with: "
                    f"{engine} rm -f {container}"
                )
                ok = False
    return ok


def _summary(out: Path, meta: dict[str, Any], size: int, config_path: Path) -> str:
    raw_env = meta.get("build_env")
    env: dict[str, Any] = raw_env if isinstance(raw_env, dict) else {}
    target = env.get("target_cpu")
    features = env.get("required_cpu_features")
    if isinstance(features, list):
        features_text = " ".join(str(feature) for feature in features) or "none"
    else:
        features_text = "unknown"
    os_parts = (env.get("os_id"), env.get("os_version_id"))
    os_text = " ".join(p for p in os_parts if isinstance(p, str) and p) or "unknown"
    stand_in: list[str] = []
    if env.get("configure_cpu_shim") is True:
        lacked = env.get("configure_cpu_missing")
        names = (
            " ".join(str(f) for f in lacked)
            if isinstance(lacked, list) and lacked
            else "features it did not record"
        )
        stand_in.append(f"  configure stand-in: used; the build machine lacks {names}")
    command = (
        f"nginx-install install {shlex.quote(out.name)} --no-build "
        f"-c {shlex.quote(config_path.name)}"
    )
    return "\n".join(
        [
            f"Wrote bundle {out} ({size / 1_000_000:.1f} MB)",
            f"  target_cpu: {target if isinstance(target, str) and target else 'unknown'}",
            f"  required CPU features: {features_text}",
            *stand_in,
            f"  OS: {os_text}",
            "Install it on the server with:",
            f"  {command}",
        ]
    )


def _signal_exception(signum: int) -> BaseException:
    # 143 is 128 + SIGTERM, as a shell reports it.
    return SystemExit(143) if signum == signal.SIGTERM else KeyboardInterrupt()


class _Signals:
    """How one container build stops on SIGINT or SIGTERM.

    Each run_container_build makes its own and passes it to every engine
    command it runs (see _run): nothing about it is shared, so no build can
    touch another's. In the main thread, its handlers are set for the build.
    They never raise: each signal is sent on to the build's engine command
    running at the time, if any (child), and the first one is noted.

    The first signal decides how the build stops: KeyboardInterrupt for
    SIGINT, SystemExit(143) for SIGTERM. A later one is sent on all the
    same, but changes nothing. The build stops only where check() or
    overdue() is called: around each engine command and as it runs (see
    _run), before publishing, and on the way out, once the build has cleaned
    up. So clean-up, the removal of rejected files and publication always
    run whole, by the code's own try and finally; once publication has
    begun, the published bundle stays. (Under asyncio.run, a first Ctrl-C
    would otherwise only cancel the main task, which this synchronous build
    never awaits.)

    On the way out, the first signal's exception replaces any other one
    leaving the build. In any other thread no handler is set, and no signal
    ever comes to the build's _Signals. The previous handlers are always
    restored.
    """

    _SIGNALS = (signal.SIGTERM, signal.SIGINT)

    def __init__(self) -> None:
        self.pending: int | None = None  # the first signal that came
        self.child: subprocess.Popen[Any] | None = None
        self._since: float | None = None  # when it came
        self._previous: dict[int, Any] = {}

    def __enter__(self) -> _Signals:
        if threading.current_thread() is threading.main_thread():
            try:
                for signum in self._SIGNALS:
                    self._previous[signum] = signal.signal(signum, self._handle)
            except BaseException:
                self._restore()
                raise
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        self._restore()
        if self.pending is None:
            return
        # The first signal decides what the build stops with, whatever else
        # (a failure as it cleaned up, say) is on its way out.
        signalled = _signal_exception(self.pending)
        if type(exc) is not type(signalled):
            raise signalled from exc

    def check(self) -> None:
        """Raise the signal that has come, if one has."""
        if self.pending is not None:
            raise _signal_exception(self.pending)

    def overdue(self) -> None:
        """check(), once the command sent the signal has had its time to exit."""
        if self._since is not None and time.monotonic() - self._since >= _SIGNAL_GRACE_SECONDS:
            self.check()

    def send(self, signum: int) -> None:
        """Send signum to the engine command running, if any."""
        child = self.child
        if child is not None:
            try:
                child.send_signal(signum)
            except OSError:  # it has gone
                pass

    def _restore(self) -> None:
        previous, self._previous = self._previous, {}
        for signum, handler in previous.items():
            # None: the previous handler was not set from Python.
            signal.signal(signum, signal.SIG_DFL if handler is None else handler)

    def _handle(self, signum: int, frame: FrameType | None) -> None:
        if self.pending is None:  # the first signal decides
            self.pending = signum
            self._since = time.monotonic()
        self.send(signum)


def run_container_build(
    *,
    config: Config,
    config_path: Path,
    image: str,
    output: Path | None,
    platform: str,
    engine: str,
    jobs: int | None,
    keep_failed_logs: bool,
    quiet: bool,
) -> int:
    """Build config in a throwaway container from image, and write the bundle to output.

    Returns the exit status. Only a sanitised copy of the config enters the
    container, by "<engine> cp" from a private temp directory that is removed
    once it is copied in: no bind mount and no environment variable, and on
    podman no proxy variable either. The container's output reaches the
    terminal with this machine's secrets replaced. The bundle comes back into
    a private staging directory beside the output, is checked there (it must
    read as a bundle and hold none of those secrets), and is then linked to
    the output's name, which never replaces a file. On every path the temp
    directory, the staging directory and the container are removed. SIGINT
    and SIGTERM are sent on to the engine command running, and stop the
    build once it is safe to (see _Signals). The first one decides how:
    SIGTERM exits with status 143, and SIGINT raises KeyboardInterrupt. A
    signal that comes once publication has begun leaves the bundle published.
    output defaults to "<config stem>-<UTC time>.tar.gz" in the current
    directory.
    """
    withheld = sorted(withheld_secrets(config))  # redacted from all output
    refused = sorted(refusal_secrets(config))  # refuses a bundle or kept logs
    accounts = sorted(account_ids(config))
    redactor = _Redactor(withheld, accounts)

    def tell(message: str) -> None:
        if not quiet:
            print(redactor.text(message), flush=True)

    def warn(message: str) -> None:
        sys.stderr.write(f"{redactor.text(message)}\n")
        sys.stderr.flush()

    try:
        check_container_platform(platform)
        check_container_config(config)
        out = (_default_output(config_path) if output is None else output).absolute()
    except (ContainerConfigError, OSError) as exc:
        warn(f"Cannot build in a container: {exc}")
        return 1
    logs = Path(f"{out}.logs")
    refusal = _output_refusal(out, [logs])
    if refusal is not None:
        warn(refusal)
        return 1

    def scan_logs(path: Path) -> None:
        scan_tree_for_secrets(path, forbidden_values=refused, account_ids=accounts)

    # Podman passes the host's proxy variables into builds and containers
    # unless told not to. (Docker may add proxy settings of its own, from
    # ~/.docker/config.json.)
    options = ["--platform", platform, *(["--http-proxy=false"] if engine == "podman" else [])]
    name = f"nginx-install-{secrets.token_hex(4)}"
    tmp: tempfile.TemporaryDirectory[str] | None = None
    stage: Path | None = None
    stage_made: tuple[int, int] | None = None
    created: str | None = None  # the container to remove, once one may exist
    published: tuple[dict[str, Any], int] | None = None
    cleaned = False
    notes: list[str] = []  # warnings, written once the clean-up has run
    with _Signals() as signals:
        if not _engine_is_running(engine, signals):
            hint = _START_HINTS.get(engine, _START_HINTS["docker"])
            warn(f"{engine} is not running or not installed ({hint})")
            return 1
        tell(f"Building in a {platform} container from {image} with {engine}")
        try:
            tmp = tempfile.TemporaryDirectory(prefix="nginx-install-")
            pins = pinned_requirements()
            tag = image_tag(image, platform, nginx_install.__version__, pins)
            context = prepare_build_context(Path(tmp.name) / "context", image, pins)
            iidfile = Path(tmp.name) / "image-id"
            _step(
                [engine, "build", *options, "--iidfile", str(iidfile), "-t", tag, str(context)],
                f"Building the builder image from {image}",
                signals=signals,
                redactor=None if quiet else redactor,
            )
            # The image this build made, by ID: the tag may be moved by
            # another build at any time.
            image_id = _read_image_id(iidfile)
            _check_image_os(engine, options, image_id, image, signals)
            config_copy = Path(tmp.name) / "config.yaml"
            write_private_yaml(config_copy, sanitize_config(config))
            # No TTY: the output is piped through the redactor, and a TTY
            # would merge the container's stderr into its stdout.
            create = [engine, "create", "--name", name, *options, image_id]
            created = name  # a create cut short may still leave a container
            try:
                _step(
                    [*create, *_build_command(jobs, quiet)],
                    "Creating the build container",
                    signals=signals,
                )
            except _StepFailed:
                created = None
                raise
            _step(
                [engine, "cp", str(config_copy), f"{name}:{CONFIG_IN}"],
                "Copying the config into the container",
                signals=signals,
            )
            tmp.cleanup()  # the config copy now exists only in the container
            status = _run(
                [engine, "start", "-a", name], signals=signals, redactor=redactor
            ).returncode
            if status != 0:
                if keep_failed_logs:
                    _keep_failed_logs(engine, name, logs, scan_logs, signals, notes.append)
                raise _StepFailed(f"The build in the container failed (exit status {status})")
            stage = Path(tempfile.mkdtemp(prefix=".nginx-install-", dir=out.parent))
            stage_made = _identity(stage)
            staged = stage / "bundle.tar.gz"
            _step(
                [engine, "cp", f"{name}:{_BUNDLE_IN}", str(staged)],
                "Copying the bundle out of the container",
                signals=signals,
            )
            meta, size = _accept_bundle(staged, refused, accounts, request=config)
            # No publication begins once a signal has come; one that comes
            # as it runs lets it finish, and the bundle stays.
            signals.check()
            _publish(staged, out)
            published = (meta, size)
        except _StepFailed as exc:
            notes.append(str(exc))
        except (BundleError, ValueError, OSError) as exc:
            notes.append(f"An error occurred: {exc}")
        finally:
            try:
                cleaned = _clean_up(engine, tmp, stage, stage_made, created, notes.append)
            finally:
                # Only now, with the container and the staging directory
                # gone, can a write waiting on a full pipe do no harm.
                for note in notes:
                    warn(note)
    if published is None:
        return 1
    tell(_summary(out, *published, config_path))
    # A container that could not be removed fails the build, bundle or not.
    return 0 if cleaned else 1
