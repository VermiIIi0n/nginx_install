"""Container builds: config sanitising, refusals, the builder image context, and
the run itself, which builds in a throwaway Docker or Podman container and
writes a bundle on the host."""

from __future__ import annotations

import codecs
from collections.abc import Callable, Iterable, Sequence
from contextlib import suppress
from datetime import datetime, timezone
import errno
from importlib import metadata
import os
from pathlib import Path
import re
import secrets
import selectors
import shlex
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import threading
from types import FrameType, TracebackType
from typing import Any, TextIO

from pydantic import BaseModel

import nginx_install

from .buildenv import SUPPORTED_OS, parse_os_release
from .bundle import (
    BundleError,
    account_value_regex,
    read_bundle_meta,
    scan_bundle_for_secrets,
    scan_tree_for_secrets,
)
from .config import (
    GEOIP2_RUNTIME_ONLY_FIELDS,
    SENSITIVE_FIELD_NAMES,
    Config,
)
from .context import account_ids, withheld_secrets
from .installers import ExternalPluginInstaller, GeoIP2Installer
from .installers.base import is_builtin_module
from .installers.core import BUILD_APT_PACKAGES
from .sources import redact_text
from .utils import write_private_yaml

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


def check_container_config(config: Config) -> None:
    if config.core.effective_target_cpu == "native":
        raise ContainerConfigError(
            "A container build needs an explicit target_cpu (for example "
            "x86-64-v2): 'native' would tune the binary for the build machine, "
            "not the deployment host."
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


_SCRUBBED_KEYS = SENSITIVE_FIELD_NAMES | {"account_id"}


def _is_secret_key(key: Any) -> bool:
    return str(key).lower() in _SCRUBBED_KEYS


def _scrub(obj: Any) -> Any:
    """Remove or reset secret-named keys at every depth; returns the (possibly rebuilt) value.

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
    for raw in metadata.requires("nginx_install") or []:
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


def prepare_build_context(ctx_dir: Path, base_image: str) -> Path:
    pkg_dir = Path(nginx_install.__file__).resolve().parent
    ctx_dir.mkdir(parents=True, exist_ok=True)
    dockerfile = render_dockerfile(
        base_image, nginx_install.__version__, pinned_requirements()
    )
    dest = ctx_dir / "src" / "nginx_install"
    shutil.copytree(
        pkg_dir, dest, ignore=shutil.ignore_patterns("__pycache__", "*.pyc")
    )
    version = nginx_install.__version__
    dist = ctx_dir / "src" / f"nginx_install-{version}.dist-info"
    dist.mkdir(parents=True)
    (dist / "METADATA").write_text(
        f"Metadata-Version: 2.1\nName: nginx_install\nVersion: {version}\n",
        encoding="utf-8",
    )
    (ctx_dir / "Dockerfile").write_text(dockerfile, encoding="utf-8")
    return ctx_dir


def image_tag(base_image: str, platform: str) -> str:
    base = re.sub(r"[^a-z0-9_.-]", "-", base_image.lower())
    arch = re.sub(r"[^a-z0-9_.-]", "-", platform.lower().rsplit("/", 1)[-1])
    return f"nginx-install-builder:{base}-{arch}"


# --- running a container build -------------------------------------------------

_BUNDLE_IN = f"{OUT_DIR}/bundle.tar.gz"
# No engine process gets these, so no engine setting (podman's env_host, say)
# can hand the MaxMind credentials to a container.
_ENGINE_ENV_DROP = frozenset({"MAXMIND_KEY", "MAXMIND_ID"})
_START_HINTS = {
    "docker": "start Colima or Docker Desktop",
    "podman": "start it with podman machine start",
}
# What os.link fails with on a filesystem without hard links.
_NO_HARD_LINKS = frozenset(
    {errno.EPERM, errno.ENOTSUP, errno.EOPNOTSUPP, errno.EMLINK, errno.ENOSYS}
)
_READ_SIZE = 1 << 16


class _StepFailed(Exception):
    """A step of a container build failed; the message says which and why."""


class _Redactor:
    """Replaces this machine's secrets, and an account id given as an account
    key's value, with ***: in messages, and in engine output as it streams."""

    def __init__(self, secrets: Iterable[str], account_ids: Iterable[str]) -> None:
        self._secrets = sorted({value for value in secrets if value}, key=len, reverse=True)
        alternatives = [re.escape(value.encode("utf-8")) for value in self._secrets]
        # Output waits until any value that starts in it would be complete.
        self.holdback = max((len(value.encode("utf-8")) for value in self._secrets), default=0)
        self._account: re.Pattern[str] | None = None
        account = account_value_regex(account_ids)
        if account is not None:
            source, longest = account
            alternatives.append(source.encode("utf-8"))
            self._account = re.compile(source)
            # One byte more: whether an id ends there depends on the next byte.
            self.holdback = max(self.holdback, longest + 1)
        self._pattern = re.compile(b"|".join(alternatives)) if alternatives else None

    def text(self, message: str) -> str:
        message = redact_text(message, self._secrets)
        if self._account is not None:
            message = self._account.sub(lambda match: match.group("key") + "***", message)
        return message

    def split(self, data: bytes, *, final: bool) -> tuple[bytes, bytes]:
        """Redact the part of data that can be passed on; return it and the rest.

        Without final, the last holdback bytes are kept back: a value that
        starts in them may not have arrived in full.
        """
        limit = len(data) if final else len(data) - self.holdback
        if limit <= 0:
            return b"", data
        if self._pattern is None:
            return data[:limit], data[limit:]
        parts: list[bytes] = []
        pos = 0
        for match in self._pattern.finditer(data):
            if match.start() >= limit:
                break
            key = match.groupdict().get("key")
            parts += [data[pos : match.start()], b"***" if key is None else key + b"***"]
            pos = match.end()
        end = max(pos, limit)
        parts.append(data[pos:end])
        return b"".join(parts), data[end:]

    def writer(self, sink: TextIO) -> _RedactingWriter:
        return _RedactingWriter(self, sink)


class _RedactingWriter:
    """Passes bytes of engine output on to sink as text, with the secrets
    replaced. A value split between two feeds is still caught: the last
    bytes wait for the next feed, or for close()."""

    def __init__(self, redactor: _Redactor, sink: TextIO) -> None:
        self._redactor = redactor
        self._sink = sink
        self._pending = b""
        self._decoder = codecs.getincrementaldecoder("utf-8")(errors="replace")

    def feed(self, data: bytes) -> None:
        self._write(self._pending + data, final=False)

    def close(self) -> None:
        self._write(self._pending, final=True)

    def _write(self, data: bytes, *, final: bool) -> None:
        ready, self._pending = self._redactor.split(data, final=final)
        text = self._decoder.decode(ready, final=final)
        if text:
            self._sink.write(text)
            self._sink.flush()


def _engine_env() -> dict[str, str]:
    return {key: value for key, value in os.environ.items() if key not in _ENGINE_ENV_DROP}


def _run(
    argv: list[str], *, capture: bool = False, redactor: _Redactor | None = None
) -> subprocess.CompletedProcess[str]:
    """Run one engine command with stdin closed and without the MaxMind
    credentials in its environment. capture keeps its output; a redactor
    passes it on to this process's stdout and stderr with this machine's
    secrets replaced; with neither, it goes straight to the terminal."""
    if redactor is None:
        return subprocess.run(
            argv,
            stdin=subprocess.DEVNULL,
            capture_output=capture,
            encoding="utf-8",
            errors="replace",
            env=_engine_env(),
            check=False,
        )
    with subprocess.Popen(
        argv,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=_engine_env(),
    ) as proc:
        try:
            _forward(proc, redactor)
        except BaseException:
            proc.kill()
            raise
        status = proc.wait()
    return subprocess.CompletedProcess(argv, status, None, None)


def _forward(proc: subprocess.Popen[bytes], redactor: _Redactor) -> None:
    """Pass proc's stdout and stderr on through redactor until both close."""
    assert proc.stdout is not None and proc.stderr is not None
    writers = {
        proc.stdout.fileno(): redactor.writer(sys.stdout),
        proc.stderr.fileno(): redactor.writer(sys.stderr),
    }
    with selectors.DefaultSelector() as selector:
        for fd in writers:
            selector.register(fd, selectors.EVENT_READ)
        while selector.get_map():
            for key, _ in selector.select():
                data = os.read(key.fd, _READ_SIZE)
                if data:
                    writers[key.fd].feed(data)
                else:
                    selector.unregister(key.fd)
                    writers[key.fd].close()


def _step(
    argv: list[str], what: str, *, redactor: _Redactor | None = None
) -> subprocess.CompletedProcess[str]:
    """Run an engine command that must succeed. Its output is captured, and
    shown with an error, or passed on as it comes through redactor."""
    proc = _run(argv, capture=redactor is None, redactor=redactor)
    if proc.returncode != 0:
        output = "\n".join(s.strip() for s in (proc.stdout, proc.stderr) if s and s.strip())
        raise _StepFailed(
            f"{what} failed (exit status {proc.returncode})" + (f":\n{output}" if output else "")
        )
    return proc


def _engine_is_running(engine: str) -> bool:
    try:
        return _run([engine, "version"], capture=True).returncode == 0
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


def _check_image_os(engine: str, options: Sequence[str], tag: str, image: str) -> None:
    proc = _step(
        [engine, "run", "--rm", *options, "--entrypoint", "cat", tag, "/etc/os-release"],
        f"Reading /etc/os-release from {image}",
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


def _same_file(path: Path, made: tuple[int, int] | None) -> bool:
    """Whether path is still the file or directory made here, as (st_dev, st_ino)."""
    if made is None:
        return False
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        return False
    return (st.st_dev, st.st_ino) == made


def _keep_failed_logs(
    engine: str, name: str, logs: Path, scan: Callable[[Path], None]
) -> str:
    """Copy a failed build's generations out into logs, a directory made here
    for them, and keep them only if scan passes; returns what happened."""
    try:
        os.mkdir(logs, 0o700)
        st = os.lstat(logs)
    except FileExistsError:
        return f"Not copying the build files: {logs} already exists"
    except OSError as exc:
        return f"Could not copy the build files out of the container: {exc}"
    made = (st.st_dev, st.st_ino)
    try:
        proc = _run([engine, "cp", f"{name}:{WORK}/generations/.", str(logs)], capture=True)
        if proc.returncode == 0:
            scan(logs)
            return f"Copied the build files to {logs}"
        problem = f"Could not copy the build files out of the container: {proc.stderr.strip()}"
    except BundleError as exc:  # the scan found a secret
        problem = f"{exc}. Deleted the copied build files."
    except OSError as exc:
        problem = f"Could not copy the build files out of the container: {exc}"
    except BaseException:
        with suppress(OSError):
            if _same_file(logs, made):
                shutil.rmtree(logs)
        raise
    try:
        if _same_file(logs, made):
            shutil.rmtree(logs)
    except OSError as exc:
        return f"{problem} Could not delete {logs}: {exc}"
    return problem


def _accept_bundle(
    staged: Path, withheld: Sequence[str], accounts: Sequence[str]
) -> tuple[dict[str, Any], int]:
    """Check what the container wrote before it is published; return its meta.json and size.

    The container saw only the sanitised config, so its own pack could not
    refuse this machine's secrets. They are searched for first, so no later
    error can quote one; then the bundle is validated.
    """
    st = os.lstat(staged)
    if not stat.S_ISREG(st.st_mode):
        raise BundleError(f"The container did not write a regular file: {staged}")
    scan_bundle_for_secrets(staged, forbidden_values=withheld, account_ids=accounts)
    meta = read_bundle_meta(staged)
    os.chmod(staged, 0o644)
    return meta, st.st_size


class _Output:
    """The output file and what is written beside it: "<output>.part", made
    here just before the bundle is copied out, and a private directory beside
    it that the engine copies the bundle into (an engine replaces a file it
    copies onto, so it never writes the .part file itself). Only what this
    call made is removed: a .part file made by anything else is left alone."""

    def __init__(self, out: Path) -> None:
        self.out = out
        self.part = Path(f"{out}.part")
        self.logs = Path(f"{out}.logs")
        self._part: tuple[int, int] | None = None  # the .part file made here
        self._stage: Path | None = None

    def reserve(self) -> Path:
        """Make the .part file, refusing one that exists, and the private
        directory; return the path in it to copy the bundle to."""
        try:
            fd = os.open(self.part, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        except FileExistsError:
            raise _StepFailed(f"{self.part} already exists; refusing to overwrite it") from None
        try:
            st = os.fstat(fd)
        except BaseException:
            with suppress(OSError):
                os.close(fd)
            with suppress(OSError):
                os.unlink(self.part)
            raise
        self._part = (st.st_dev, st.st_ino)
        os.close(fd)
        self._stage = Path(tempfile.mkdtemp(prefix=f".{self.out.name}.", dir=self.out.parent))
        return self._stage / "bundle.tar.gz"

    def fill(self, staged: Path) -> None:
        """Move the checked bundle onto the .part file, while that is still the one made here."""
        st = os.lstat(staged)
        if not _same_file(self.part, self._part):
            raise _StepFailed(f"{self.part} was replaced during the build; leaving it alone")
        os.replace(staged, self.part)
        self._part = (st.st_dev, st.st_ino)

    def publish(self) -> None:
        """Link the .part file to the output's name, refusing an output that exists."""
        exists = f"{self.out} already exists; refusing to overwrite it"
        try:
            os.link(self.part, self.out, follow_symlinks=False)
        except FileExistsError:
            raise _StepFailed(exists) from None
        except OSError as exc:
            if exc.errno not in _NO_HARD_LINKS:
                raise
            # A filesystem without hard links: check, then rename.
            if os.path.lexists(self.out):
                raise _StepFailed(exists) from None
            os.replace(self.part, self.out)
            self._part = None

    def clean_up(self, warn: Callable[[str], None]) -> bool:
        """Remove the private directory, and the .part file if it is still the
        one made here (once published, it is a second name for the output)."""
        ok = True
        if self._stage is not None:
            try:
                shutil.rmtree(self._stage)
            except FileNotFoundError:
                pass
            except OSError as exc:
                warn(f"Could not remove the temporary directory {self._stage}: {exc}")
                ok = False
        try:
            if _same_file(self.part, self._part):
                os.unlink(self.part)
        except OSError as exc:
            warn(f"Could not remove {self.part}: {exc.strerror}")
            ok = False
        return ok


def _clean_up(
    engine: str,
    tmp: tempfile.TemporaryDirectory[str] | None,
    output: _Output,
    container: str | None,
    warn: Callable[[str], None],
) -> bool:
    """Remove the temp directory, what was written beside the output, and the
    container; True when all are gone. The container is removed even if
    removing the files is interrupted."""
    ok = True
    try:
        if tmp is not None:
            try:
                tmp.cleanup()  # a no-op if the run already removed it
            except OSError as exc:
                warn(f"Could not remove the temporary directory {tmp.name}: {exc}")
                ok = False
        ok = output.clean_up(warn) and ok
    finally:
        if container is not None:
            try:
                removed = _run([engine, "rm", "-f", container], capture=True).returncode == 0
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
    command = (
        f"nginx-install install {shlex.quote(out.name)} --no-build "
        f"-c {shlex.quote(config_path.name)}"
    )
    return "\n".join(
        [
            f"Wrote bundle {out} ({size / 1_000_000:.1f} MB)",
            f"  target_cpu: {target if isinstance(target, str) and target else 'unknown'}",
            f"  required CPU features: {features_text}",
            f"  OS: {os_text}",
            "Install it on the server with:",
            f"  {command}",
        ]
    )


def _signal_exception(signum: int) -> BaseException:
    # 143 is 128 + SIGTERM, as a shell reports it.
    return SystemExit(143) if signum == signal.SIGTERM else KeyboardInterrupt()


class _Signals:
    """While a container build runs, SIGTERM raises SystemExit(143) and SIGINT
    KeyboardInterrupt at once, so the clean-up runs. (Under asyncio.run, a
    first Ctrl-C would only cancel the main task, which this synchronous
    build never awaits.) From hold() on, during that clean-up, either signal
    is only noted, and raised once the clean-up is done.

    Only the main thread may set signal handlers; in any other thread this
    does nothing. The previous handlers are always restored.
    """

    _SIGNALS = (signal.SIGTERM, signal.SIGINT)

    def __init__(self) -> None:
        self._main = threading.current_thread() is threading.main_thread()
        self._previous: dict[int, Any] = {}
        self._noted: int | None = None

    def __enter__(self) -> _Signals:
        if self._main:
            try:
                for signum in self._SIGNALS:
                    self._previous[signum] = signal.signal(signum, self._raise)
            except BaseException:
                self._restore()
                raise
        return self

    def hold(self) -> None:
        if self._main:
            for signum in self._previous:
                signal.signal(signum, self._note)

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        if not self._main:
            return
        self._restore()
        if self._noted is not None and exc_type is None:
            raise _signal_exception(self._noted)

    def _restore(self) -> None:
        for signum, previous in self._previous.items():
            # None: the previous handler was not set from Python.
            signal.signal(signum, signal.SIG_DFL if previous is None else previous)

    def _note(self, signum: int, frame: FrameType | None) -> None:
        if self._noted is None:
            self._noted = signum

    def _raise(self, signum: int, frame: FrameType | None) -> None:
        self._note(signum, frame)
        self.hold()  # a second signal must not cut the clean-up short
        raise _signal_exception(signum)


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
    terminal with this machine's secrets replaced. The bundle comes back the
    same way, and is published only once it reads as a bundle and holds none
    of those secrets. On every path the temp directory, what this call wrote
    beside the output and the container are removed; SIGTERM then exits with
    status 143, and SIGINT raises KeyboardInterrupt. output defaults to
    "<config stem>-<UTC time>.tar.gz" in the current directory, and nothing
    is overwritten.
    """
    withheld = sorted(withheld_secrets(config))
    accounts = sorted(account_ids(config))
    redactor = _Redactor(withheld, accounts)

    def tell(message: str) -> None:
        if not quiet:
            print(redactor.text(message), flush=True)

    def warn(message: str) -> None:
        sys.stderr.write(f"{redactor.text(message)}\n")
        sys.stderr.flush()

    try:
        check_container_config(config)
        out = (_default_output(config_path) if output is None else output).absolute()
    except (ContainerConfigError, OSError) as exc:
        warn(f"Cannot build in a container: {exc}")
        return 1
    files = _Output(out)
    refusal = _output_refusal(out, [files.part, files.logs])
    if refusal is not None:
        warn(refusal)
        return 1
    if not _engine_is_running(engine):
        hint = _START_HINTS.get(engine, _START_HINTS["docker"])
        warn(f"{engine} is not running or not installed ({hint})")
        return 1
    tell(f"Building in a {platform} container from {image} with {engine}")

    def scan_logs(path: Path) -> None:
        scan_tree_for_secrets(path, forbidden_values=withheld, account_ids=accounts)

    # Podman passes the host's proxy variables into builds and containers
    # unless told not to. (Docker may add proxy settings of its own, from
    # ~/.docker/config.json.)
    options = ["--platform", platform, *(["--http-proxy=false"] if engine == "podman" else [])]
    name = f"nginx-install-{secrets.token_hex(4)}"
    tmp: tempfile.TemporaryDirectory[str] | None = None
    created: str | None = None  # the container to remove, once one may exist
    published: tuple[dict[str, Any], int] | None = None
    cleaned = False
    with _Signals() as signals:
        try:
            tmp = tempfile.TemporaryDirectory(prefix="nginx-install-")
            tag = image_tag(image, platform)
            context = prepare_build_context(Path(tmp.name) / "context", image)
            _step(
                [engine, "build", *options, "-t", tag, str(context)],
                f"Building the builder image from {image}",
                redactor=None if quiet else redactor,
            )
            _check_image_os(engine, options, tag, image)
            config_copy = Path(tmp.name) / "config.yaml"
            write_private_yaml(config_copy, sanitize_config(config))
            # No TTY: the output is piped through the redactor, and a TTY
            # would merge the container's stderr into its stdout.
            create = [engine, "create", "--name", name, *options, tag]
            created = name  # a create cut short may still leave a container
            try:
                _step([*create, *_build_command(jobs, quiet)], "Creating the build container")
            except _StepFailed:
                created = None
                raise
            _step(
                [engine, "cp", str(config_copy), f"{name}:{CONFIG_IN}"],
                "Copying the config into the container",
            )
            tmp.cleanup()  # the config copy now exists only in the container
            status = _run([engine, "start", "-a", name], redactor=redactor).returncode
            if status != 0:
                if keep_failed_logs:
                    warn(_keep_failed_logs(engine, name, files.logs, scan_logs))
                raise _StepFailed(f"The build in the container failed (exit status {status})")
            staged = files.reserve()
            _step(
                [engine, "cp", f"{name}:{_BUNDLE_IN}", str(staged)],
                "Copying the bundle out of the container",
            )
            meta, size = _accept_bundle(staged, withheld, accounts)
            files.fill(staged)
            files.publish()
            published = (meta, size)
        except _StepFailed as exc:
            warn(str(exc))
        except (BundleError, ValueError, OSError) as exc:
            warn(f"An error occurred: {exc}")
        finally:
            signals.hold()
            cleaned = _clean_up(engine, tmp, files, created, warn)
    if published is None:
        return 1
    tell(_summary(out, *published, config_path))
    # A container that could not be removed fails the build, bundle or not.
    return 0 if cleaned else 1
