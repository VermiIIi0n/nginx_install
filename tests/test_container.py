from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from importlib import metadata
import asyncio
import errno
import fcntl
import io
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import signal
import stat
import struct
import subprocess
import sys
import tarfile
import tempfile
import termios
import threading
import time
from types import SimpleNamespace
from typing import Any

import pytest
import yaml

from nginx_install import __version__, cli, container
from nginx_install import bundle as bundle_module
from nginx_install.bundle import BundleError, read_bundle_meta, write_bundle
from nginx_install.config import Config
from nginx_install.container import (
    BUILD_USER,
    BUILDER_PACKAGES,
    CONFIG_IN,
    OUT_DIR,
    VENV,
    WORK,
    ContainerConfigError,
    check_container_config,
    image_tag,
    pinned_requirements,
    prepare_build_context,
    render_dockerfile,
    run_container_build,
    sanitize_config,
)
from nginx_install.installers import ExternalPluginInstaller, GeoIP2Installer, NginxInstaller
from nginx_install.sources import redact_text
from nginx_install.utils import model_dump_yaml
from nginx_install.workspace import collect_staged_inventory

from tests.conftest import synthetic_build_env
from tests.test_bundle import _published_workspace


def _cfg(**core: object) -> Config:
    cfg = Config()
    for k, v in core.items():
        setattr(cfg.core, k, v)
    return cfg


def test_native_target_refused() -> None:
    for cfg in (
        _cfg(),
        _cfg(target_cpu="native"),
        _cfg(cc_opts=["-O2", "-march=native"]),
    ):
        with pytest.raises(ContainerConfigError, match="target_cpu"):
            check_container_config(cfg)
    check_container_config(_cfg(target_cpu="x86-64-v2"))


def test_enabled_external_plugin_refused() -> None:
    cfg = _cfg(target_cpu="x86-64-v2")
    cfg.installers.append(
        ExternalPluginInstaller(
            enabled=True,
            plugin_classname="Plug",
            plugin_modulename="some_plugin",
        )
    )
    with pytest.raises(ContainerConfigError, match="plugin|module"):
        check_container_config(cfg)


def test_sanitized_config_has_no_maxmind_secrets_and_same_fingerprint() -> None:
    cfg = _cfg(target_cpu="x86-64-v2")
    cfg.installers = [
        i for i in cfg.installers if not isinstance(i, GeoIP2Installer)
    ] + [GeoIP2Installer(enabled=True, account_id="123456", license_key="sekrit-key")]
    clean = sanitize_config(cfg)
    dumped = model_dump_yaml(clean)
    assert "sekrit-key" not in dumped
    assert "123456" not in dumped
    assert cli._config_fingerprint(clean) == cli._config_fingerprint(cfg)
    geo = next(i for i in cfg.installers if isinstance(i, GeoIP2Installer))
    assert geo.license_key == "sekrit-key"
    assert geo.account_id == "123456"


def test_pinned_requirements_cover_runtime_deps() -> None:
    pins = pinned_requirements()
    names = set()
    for req in metadata.requires("nginx_install") or []:
        if "extra ==" in req:
            continue
        names.add(re.split(r"[ ;<>=!~\[(]", req, maxsplit=1)[0])
    assert names
    for name in names:
        assert f"{name}=={metadata.version(name)}" in pins


def test_dockerfile_has_no_config_and_installs_exact_version() -> None:
    reqs = ["pyyaml==6.0.2", "pydantic==2.10.0"]
    text = render_dockerfile("debian:13", "1.2.3", reqs)
    assert "FROM debian:13" in text
    assert "useradd" in text
    assert "--create-home builder" in text
    for req in reqs:
        assert req in text
    assert "nginx_install-1.2.3.dist-info" in text
    assert "USER " not in text
    with pytest.raises(ValueError):
        render_dockerfile("debian:13\n", "1.2.3", reqs)
    assert not re.search(r"COPY.*config\.yaml", text)
    for pkg in BUILDER_PACKAGES:
        assert pkg in text
    assert {"pkg-config", "python3", "python3-venv"} <= set(BUILDER_PACKAGES)


def test_build_context_copies_package_without_pycache(tmp_path: Path) -> None:
    ctx = prepare_build_context(tmp_path / "ctx", "debian:13", pinned_requirements())
    assert (ctx / "Dockerfile").is_file()
    assert (ctx / "src/nginx_install/keys/nginx.asc").is_file()
    assert not list(ctx.rglob("__pycache__"))
    assert not list(ctx.rglob("*.pyc"))
    meta = ctx / "src" / f"nginx_install-{__version__}.dist-info" / "METADATA"
    assert f"Version: {__version__}\n" in meta.read_text()
    assert "Name: nginx_install\n" in meta.read_text()


def test_image_tag() -> None:
    pins = ["a==1", "b==2"]
    tag = image_tag("debian:13", "linux/amd64", "1.2.3", pins)
    assert re.fullmatch(r"nginx-install-builder:debian-13-amd64-[0-9a-f]{12}", tag)
    assert image_tag("Reg.io/Foo:1", "linux/arm64", "1.2.3", pins).startswith(
        "nginx-install-builder:reg.io-foo-1-arm64-"
    )
    # A new version or another pin makes another image.
    assert image_tag("debian:13", "linux/amd64", "1.2.4", pins) != tag
    assert image_tag("debian:13", "linux/amd64", "1.2.3", ["a==1", "b==3"]) != tag
    assert image_tag("debian:13", "linux/amd64", "1.2.3", list(pins)) == tag


def _fake_package(root: Path) -> Path:
    pkg = root / "nginx_install"
    (pkg / "installers").mkdir(parents=True)
    (pkg / "keys").mkdir()
    (pkg / "__pycache__").mkdir()
    for rel in ("__init__.py", "cli.py", "installers/__init__.py", "installers/x.py"):
        (pkg / rel).write_text("# module\n")
    (pkg / "keys/nginx.asc").write_text("key\n")
    (pkg / "__pycache__/cli.cpython-312.pyc").write_bytes(b"pyc")
    (pkg / "config.yaml").write_text("license_key: left-behind\n")
    (pkg / ".env").write_text("MAXMIND_KEY=left-behind\n")
    (pkg / "installers/config.yaml").write_text("token: left-behind\n")
    (pkg / "keys/notes.txt").write_text("not package data\n")
    (pkg / "py.typed").write_text("")
    return pkg


def test_build_context_copies_only_the_packages_own_files(tmp_path: Path) -> None:
    pkg = _fake_package(tmp_path / "pkg")

    ctx = prepare_build_context(tmp_path / "ctx", "debian:13", ["a==1"], pkg_dir=pkg)

    copied = sorted(
        p.relative_to(ctx / "src/nginx_install").as_posix()
        for p in (ctx / "src/nginx_install").rglob("*")
        if p.is_file()
    )
    assert copied == [
        "__init__.py", "cli.py", "installers/__init__.py", "installers/x.py",
        "keys/nginx.asc",
    ]
    for path in ctx.rglob("*"):
        assert not path.is_symlink()
        if path.is_file():
            assert b"left-behind" not in path.read_bytes()


@pytest.mark.parametrize(
    "where", ["link.py", "installers/link.py", "keys/link.asc", "linked_dir", "config.yaml"]
)
def test_build_context_refuses_a_symlink_in_the_package(tmp_path: Path, where: str) -> None:
    pkg = _fake_package(tmp_path / "pkg")
    target = tmp_path / "elsewhere"
    target.mkdir()
    (target / "secret.py").write_text("SECRET = 1\n")
    link = pkg / where
    link.unlink(missing_ok=True)
    link.symlink_to(target if where == "linked_dir" else target / "secret.py")

    with pytest.raises(ContainerConfigError, match="symbolic link"):
        prepare_build_context(tmp_path / "ctx", "debian:13", ["a==1"], pkg_dir=pkg)


def test_package_data_matches_pyproject() -> None:
    import tomllib

    pyproject = Path(__file__).resolve().parent.parent / "pyproject.toml"
    poetry = tomllib.loads(pyproject.read_text())["tool"]["poetry"]
    assert poetry["packages"] == [{"include": "nginx_install"}]
    declared = sorted(
        entry["path"].removeprefix("nginx_install/") for entry in poetry["include"]
    )
    assert declared == sorted(container.PACKAGE_DATA)


def test_sanitize_scrubs_secret_keys_at_every_depth() -> None:
    cfg = Config.model_validate(
        {
            "token": "top-secret-token",
            "network": {
                "proxy": "http://proxy.example:3128",
                "extra": {"nested": [{"api_key": "deep-key"}], "api_key": "k2"},
            },
        }
    )
    clean = sanitize_config(cfg)
    dumped = model_dump_yaml(clean)
    assert "top-secret-token" not in dumped
    assert "deep-key" not in dumped
    assert "k2" not in dumped
    assert "http://proxy.example:3128" in dumped
    assert cli._config_fingerprint(clean) == cli._config_fingerprint(cfg)
    Config.model_validate(clean.model_dump(mode="json"))
    assert cfg.model_extra and cfg.model_extra["token"] == "top-secret-token"


def test_pinned_requirements_marker_handling(monkeypatch: pytest.MonkeyPatch) -> None:
    versions = {"a": "1.0"}
    monkeypatch.setattr(metadata, "version", lambda n: versions[n] if n in versions else (_ for _ in ()).throw(metadata.PackageNotFoundError(n)))
    monkeypatch.setattr(metadata, "requires", lambda _n: ['a (>=1)', 'b>=2; extra == "dev"'])
    assert pinned_requirements() == ["a==1.0"]
    monkeypatch.setattr(metadata, "requires", lambda _n: ["missing>=1"])
    with pytest.raises(ContainerConfigError, match="missing"):
        pinned_requirements()
    monkeypatch.setattr(metadata, "requires", lambda _n: ['a>=1; python_version < "3.13"'])
    with pytest.raises(ContainerConfigError, match="python_version"):
        pinned_requirements()


def test_sanitize_scrubs_tuples_and_account_id_but_keeps_other_extras() -> None:
    cfg = Config.model_validate(
        {
            "network": {
                "extra": {
                    "t": ({"token": "tuple-secret"}, [({"password": "pw-deep"},)]),
                    "inner": {"account_id": "987654", "conf_path": "/keep/me"},
                }
            },
        }
    )
    clean = sanitize_config(cfg)
    dumped = model_dump_yaml(clean)
    for gone in ("tuple-secret", "pw-deep", "987654"):
        assert gone not in dumped
    assert "/keep/me" in dumped
    assert cli._config_fingerprint(clean) == cli._config_fingerprint(cfg)
    Config.model_validate(clean.model_dump(mode="json"))
    assert cfg.network.extra["t"][0]["token"] == "tuple-secret"


# --- running a container build (fake engine) ---------------------------------

LICENSE_KEY = "mm-license-Qr8vT3nX5w"
ACCOUNT_ID = "735193"
ENV_KEY = "mm-env-key-Hb4sL9cP2z"
PROXY_PASSWORD = "proxy-pw-Kd7mR2"
TAG = image_tag("debian:13", "linux/amd64", __version__, pinned_requirements())
IMAGE_ID = "sha256:" + "ab" * 32

# Appends each call to calls.jsonl in FAKE_ENGINE_STATE, then acts like the
# engine for the commands a container build runs.
_FAKE_ENGINE = '''\
import json
import os
from pathlib import Path
import shutil
import signal
import sys
import time

state = Path(os.environ["FAKE_ENGINE_STATE"])


def say(variable, stream):
    """Write a variable's text in two writes, split at its "|", with a pause between."""
    text = os.environ.get(variable)
    if not text:
        return
    first, _, rest = text.partition("|")
    stream.write(first)
    stream.flush()
    time.sleep(0.05)
    stream.write(rest)
    stream.flush()

argv = sys.argv[1:]
record = {
    "argv": argv,
    "maxmind_env": sorted(k for k in os.environ if k.startswith("MAXMIND")),
}
record["own_process_group"] = os.getpgrp() != os.getpgid(os.getppid())
with open(state / "calls.jsonl", "a", encoding="utf-8") as log:
    log.write(json.dumps(record) + "\\n")
command = argv[1] if len(argv) > 1 else ""


def wait_for(path):
    until = time.monotonic() + 10
    while not os.path.exists(path) and time.monotonic() < until:
        time.sleep(0.02)


def noting_signals_in(name):
    """Handlers that note each signal this command is sent in name, and exit on it."""
    def noted(received, frame):
        with open(state / name, "a", encoding="utf-8") as notes:
            notes.write(signal.Signals(received).name + "\\n")
        sys.exit(128 + received)

    return noted


if command == "start" and os.environ.get("FAKE_HOLD_ARG", "\\0") in argv:
    # Run on until released, noting any signal this command is sent.
    held = noting_signals_in("held-signalled")
    signal.signal(signal.SIGINT, held)
    signal.signal(signal.SIGTERM, held)
    (state / "held").touch()
    wait_for(state / "release")
if command == os.environ.get("FAKE_SIGNAL_ON") and os.environ.get(
    "FAKE_SIGNAL_ARG", ""
) in " ".join(argv):
    # Signal nginx-install (as Ctrl-C or kill would), then wait to be sent
    # the signal in turn, noting each one that comes, and exit on it; or,
    # like a container's PID 1 behind "start -a", ignore it.
    signalled = noting_signals_in("signalled")
    ignore = os.environ.get("FAKE_SIGNAL_IGNORED") == "1"
    signal.signal(signal.SIGINT, signal.SIG_IGN if ignore else signalled)
    signal.signal(signal.SIGTERM, signal.SIG_IGN if ignore else signalled)
    if os.environ.get("FAKE_SIGNAL_AFTER"):  # until another command gets going
        (state / "waiting").touch()
        wait_for(os.environ["FAKE_SIGNAL_AFTER"])
    os.kill(os.getppid(), getattr(signal, "SIG" + os.environ.get("FAKE_SIGNAL", "INT")))
    wait = float(os.environ.get("FAKE_SIGNAL_WAIT", "10"))
    if os.environ.get("FAKE_SIGNAL_CHATTY") == "1":  # output all the while
        until = time.monotonic() + wait
        while time.monotonic() < until:
            print("still going", flush=True)
            time.sleep(0.05)
    else:
        time.sleep(wait)
if command == "version":
    sys.exit(1 if os.environ.get("FAKE_ENGINE_DOWN") == "1" else 0)
if command == "build":
    say("FAKE_BUILD_STDOUT", sys.stdout)
    if os.environ.get("FAKE_BUILD_FAIL") == "1":
        sys.stderr.write("E: Unable to locate package build-essential\\n")
        sys.exit(100)
    if "--iidfile" in argv:
        iid = os.environ.get("FAKE_IID", "sha256:" + "ab" * 32)
        Path(argv[argv.index("--iidfile") + 1]).write_text(iid + "\\n")
    sys.exit(0)
if command == "run" and argv[-1] == "/etc/os-release":
    sys.stdout.write(os.environ.get("FAKE_OS", 'ID=debian\\nVERSION_ID="13"\\n'))
    sys.exit(0)
if command == "create":
    print("cid")
    sys.exit(0)
if command == "cp":
    src, dst = argv[2], argv[3]
    if src.startswith("/"):
        shutil.copyfile(src, state / "captured_config.yaml")
        mode = os.stat(src).st_mode & 0o777
        (state / "captured_config.mode").write_text(oct(mode))
    elif ":/out/" in src:
        shutil.copyfile(os.environ["FAKE_BUNDLE"], dst)
    else:  # NAME:DIR/. into a directory, which is made if it does not exist
        # The container's filesystem is FAKE_CONTAINER_ROOT: only what the
        # inner build really left there can be copied.
        inside = src.split(":", 1)[1].removesuffix("/.")
        found = os.path.join(os.environ["FAKE_CONTAINER_ROOT"], inside.lstrip("/"))
        if not os.path.isdir(found):
            sys.stderr.write(f"Error: Could not find the file {inside} in container\\n")
            sys.exit(1)
        shutil.copytree(found, dst, dirs_exist_ok=True)
    sys.exit(0)
if command == "start":
    say("FAKE_START_STDOUT", sys.stdout)
    say("FAKE_START_STDERR", sys.stderr)
    for line in range(int(os.environ.get("FAKE_START_LINES", "0"))):
        print("line", line, flush=True)
        time.sleep(0.005)
    flood = int(os.environ.get("FAKE_START_FLOOD", "0"))
    while flood > 0:  # far more than any pipe holds
        sys.stdout.buffer.write(b"x" * 65535 + b"\\n")
        sys.stdout.buffer.flush()
        flood -= 65536
    time.sleep(float(os.environ.get("FAKE_START_SLEEP", "0")))  # silent, and alive
    sys.exit(2 if os.environ.get("FAKE_START_FAIL") == "1" else 0)
if command == "rm":
    sys.exit(1 if os.environ.get("FAKE_RM_FAIL") == "1" else 0)
sys.exit("fake engine: unexpected call " + " ".join(argv))
'''


@dataclass
class FakeEngine:
    state: Path
    scratch: Path
    """tempfile's directory: whatever a build leaves behind shows here."""
    out: Path

    def records(self) -> list[dict[str, Any]]:
        log = self.state / "calls.jsonl"
        if not log.exists():
            return []
        return [json.loads(line) for line in log.read_text().splitlines()]

    def calls(self) -> list[list[str]]:
        return [record["argv"] for record in self.records()]

    def commands(self) -> list[str]:
        return [argv[1] for argv in self.calls()]

    def call(self, command: str) -> list[str]:
        """The first call of command."""
        return next(argv for argv in self.calls() if argv[1] == command)


def _bundle(root: Path, *, staged_text: str | None = None, **meta_overrides: Any) -> Path:
    """A small valid bundle from the Task 8 fixture, with a build_env to summarise."""
    root.mkdir(parents=True)
    built = _published_workspace(root)
    meta = built.gen.load_meta()
    if staged_text is not None:
        (built.gen.stage_dir / "etc" / "nginx" / "geoip.conf").write_text(staged_text)
        meta["staged_files"] = collect_staged_inventory(built.gen.stage_dir)
    meta["build_env"] = {
        **synthetic_build_env(SimpleNamespace(cfg=_config())),
        "required_cpu_features": ["sse4_2", "ssse3"],
    }
    # Built from the sanitised copy of the config the tests request.
    meta["config_fingerprint"] = cli._config_fingerprint(sanitize_config(_config()))
    meta.update(meta_overrides)
    built.gen.save_meta(meta)
    return write_bundle(built.ws, built.gen, root / "bundle.tar.gz")



def _failed_build(engine: FakeEngine, log_text: str = "checking for cc... no\n") -> Path:
    """Run a real build that fails, as the container's inner build does, in
    the container's /work/build: the real workspace cleanup decides what is
    left for --keep-failed-logs to copy. The build's own tool writes
    log_text to a log (configure's, say); return that log's path."""
    work = Path(os.environ["FAKE_CONTAINER_ROOT"]) / WORK.lstrip("/")
    work.parent.mkdir(parents=True, exist_ok=True)
    cfg_path = engine.state / "inner-config.yaml"
    inner = Config()
    inner.installers = []
    cfg_path.write_text(model_dump_yaml(inner), encoding="utf-8")

    async def fail(self: Any, ctx: Any) -> None:
        (ctx.build_dir / "logs" / "configure.log").write_text(log_text)
        (ctx.build_dir / "nginx").mkdir(exist_ok=True)
        (ctx.build_dir / "nginx" / "Makefile").write_text("all:\n")  # not a log
        raise RuntimeError("configure failed")

    with pytest.MonkeyPatch.context() as mp:
        mp.setattr(NginxInstaller, "prepare", fail)
        assert asyncio.run(cli.main(["build", str(work), "-c", str(cfg_path), "-q"])) == 1
    [gen] = (work / "failed-logs").iterdir()
    return gen / "configure.log"


@pytest.fixture
def engine(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> FakeEngine:
    state = tmp_path / "engine"
    bin_dir = state / "bin"
    bin_dir.mkdir(parents=True)
    script = state / "fake_engine.py"
    script.write_text(_FAKE_ENGINE)
    for name in ("docker", "podman"):
        wrapper = bin_dir / name
        wrapper.write_text(
            f"#!/bin/sh\nexec {shlex.quote(sys.executable)} -I -S "
            f'{shlex.quote(str(script))} {name} "$@"\n'
        )
        wrapper.chmod(0o755)
    monkeypatch.setenv("PATH", f"{bin_dir}{os.pathsep}{os.environ.get('PATH', '')}")
    monkeypatch.setenv("FAKE_ENGINE_STATE", str(state))
    monkeypatch.setenv("FAKE_CONTAINER_ROOT", str(state / "container"))
    monkeypatch.setenv("FAKE_BUNDLE", str(_bundle(tmp_path / "fixture")))
    for var in (
        "FAKE_ENGINE_DOWN", "FAKE_BUILD_FAIL", "FAKE_BUILD_STDOUT", "FAKE_OS",
        "FAKE_START_FAIL", "FAKE_START_STDOUT", "FAKE_START_STDERR",
        "FAKE_SIGNAL_ON", "FAKE_SIGNAL_ARG", "FAKE_SIGNAL", "FAKE_SIGNAL_WAIT",
        "FAKE_SIGNAL_IGNORED", "FAKE_SIGNAL_CHATTY", "FAKE_SIGNAL_AFTER",
        "FAKE_HOLD_ARG", "FAKE_START_LINES", "FAKE_START_FLOOD", "FAKE_START_SLEEP",
        "FAKE_RM_FAIL", "FAKE_IID", "MAXMIND_KEY", "MAXMIND_ID",
    ):
        monkeypatch.delenv(var, raising=False)
    scratch = tmp_path / "tmp"
    scratch.mkdir()
    monkeypatch.setattr(tempfile, "tempdir", str(scratch))
    out = tmp_path / "out"
    out.mkdir()
    return FakeEngine(state, scratch, out)


def _config() -> Config:
    """target_cpu set, and GeoIP2 enabled with MaxMind credentials."""
    cfg = _cfg(target_cpu="x86-64-v2")
    geo = next(i for i in cfg.installers if isinstance(i, GeoIP2Installer))
    geo.enabled = True
    geo.license_key = LICENSE_KEY
    geo.account_id = ACCOUNT_ID
    return cfg


def _build(fake: FakeEngine, **overrides: Any) -> int:
    kwargs: dict[str, Any] = {
        "config": _config(),
        "config_path": fake.out.parent / "server.yaml",
        "image": "debian:13",
        "output": fake.out / "server.tar.gz",
        "platform": "linux/amd64",
        "engine": "docker",
        "jobs": None,
        "keep_failed_logs": False,
        "quiet": False,
    }
    kwargs.update(overrides)
    return run_container_build(**kwargs)


def _beside(engine: FakeEngine) -> list[str]:
    """The output directory's entries: a staging directory is never left there."""
    return sorted(p.name for p in engine.out.iterdir())


def _container_name(engine: FakeEngine) -> str:
    create = engine.call("create")
    name = create[create.index("--name") + 1]
    assert re.fullmatch(r"nginx-install-[0-9a-f]{8}", name)
    return name


# The temp directory must be removed by the build itself, not by
# TemporaryDirectory's finalizer, which would warn and hide a missed clean-up.
_REMOVED_EXPLICITLY = pytest.mark.filterwarnings(
    "error::ResourceWarning", "error::pytest.PytestUnraisableExceptionWarning"
)

_MOUNT_OR_ENV_FLAGS = ("-e", "--env", "--env-file", "-v", "--volume", "--mount", "--volumes-from")


def _assert_no_env_or_mounts(argv: list[str]) -> None:
    for arg in argv:
        assert arg not in _MOUNT_OR_ENV_FLAGS, argv
        assert not arg.startswith(tuple(f"{flag}=" for flag in _MOUNT_OR_ENV_FLAGS)), argv
        assert not re.fullmatch(r"-[ev]\S+", arg), argv


def _fail_start_with(monkeypatch: pytest.MonkeyPatch, exc: BaseException) -> None:
    real_run = container._run

    def run(argv: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        if argv[1] == "start":
            raise exc
        return real_run(argv, **kwargs)

    monkeypatch.setattr(container, "_run", run)


def test_happy_path_sequence_and_output(
    engine: FakeEngine, capsys: pytest.CaptureFixture[str]
) -> None:
    out = engine.out / "server.tar.gz"

    assert _build(engine, output=out, jobs=4) == 0

    assert engine.commands() == [
        "version", "build", "run", "create", "cp", "start", "cp", "rm"
    ]
    assert out.is_file()
    assert stat.S_IMODE(out.stat().st_mode) == 0o644
    assert out.read_bytes() == Path(os.environ["FAKE_BUNDLE"]).read_bytes()
    captured = (engine.state / "captured_config.yaml").read_text()
    assert LICENSE_KEY not in captured
    for argv in engine.calls():
        _assert_no_env_or_mounts(argv)

    name = _container_name(engine)
    calls = engine.calls()
    assert calls[0] == ["docker", "version"]
    assert calls[1][:4] == ["docker", "build", "--platform", "linux/amd64"]
    assert calls[1][4] == "--iidfile" and calls[1][6:8] == ["-t", TAG]
    # The image the build made is used by its ID, never by the tag, which
    # another build may have moved in the meantime.
    assert calls[2] == [
        "docker", "run", "--rm", "--platform", "linux/amd64",
        "--entrypoint", "cat", IMAGE_ID, "/etc/os-release",
    ]
    create = calls[3]
    assert create[:6] == ["docker", "create", "--name", name, "--platform", "linux/amd64"]
    assert "-t" not in create  # stdout is not a terminal here
    assert create[-4:-1] == [IMAGE_ID, "sh", "-c"]
    script = create[-1]
    assert (
        "nginx_install build /work/build --user builder "
        "-c /opt/nginx-install-input/config.yaml" in script
    )
    assert "nginx_install pack /work/build" in script
    assert calls[4][:2] == ["docker", "cp"]
    assert calls[4][3] == f"{name}:{CONFIG_IN}"
    assert calls[5] == ["docker", "start", "-a", name]
    # The bundle comes out into a private directory beside the output, never
    # onto the reserved .part file itself.
    assert calls[6][:3] == ["docker", "cp", f"{name}:{OUT_DIR}/bundle.tar.gz"]
    staged = Path(calls[6][3])
    assert staged.parent.parent == engine.out
    assert staged.parent.name.startswith(".nginx-install-")
    assert calls[7] == ["docker", "rm", "-f", name]
    assert list(engine.scratch.iterdir()) == []
    assert [p.name for p in engine.out.iterdir()] == ["server.tar.gz"]

    printed = capsys.readouterr().out
    assert "linux/amd64" in printed
    assert str(out) in printed and " MB" in printed
    assert "x86-64-v2" in printed
    assert "sse4_2 ssse3" in printed
    assert "debian 13" in printed
    assert "nginx-install install server.tar.gz --no-build -c server.yaml" in printed


def test_container_command_runs_build_then_pack_with_the_venv_python(
    engine: FakeEngine,
) -> None:
    assert _build(engine, jobs=3) == 0

    python = [f"{VENV}/bin/python", "-I", "-m", "nginx_install"]
    build = [*python, "build", WORK, "--user", BUILD_USER, "-c", CONFIG_IN, "--jobs", "3"]
    pack = [*python, "pack", WORK, "-c", CONFIG_IN, "-o", f"{OUT_DIR}/bundle.tar.gz"]
    create = engine.call("create")
    assert create[-3:] == ["sh", "-c", f"{shlex.join(build)} && {shlex.join(pack)}"]


def test_no_jobs_and_quiet(engine: FakeEngine, capsys: pytest.CaptureFixture[str]) -> None:
    assert _build(engine, quiet=True) == 0

    assert capsys.readouterr().out == ""
    build, pack = engine.call("create")[-1].split(" && ")
    assert "--jobs" not in build
    assert shlex.split(build)[-1] == "-q" and shlex.split(pack)[-1] == "-q"


def test_create_allocates_no_tty_even_on_a_terminal(
    engine: FakeEngine, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    # The container's output is piped through the redactor, and a TTY would
    # merge its stderr into its stdout.
    # capsys makes sys.stdout a capture object, never the real terminal.
    monkeypatch.setattr(sys.stdout, "isatty", lambda: True)

    assert _build(engine) == 0

    create = engine.call("create")
    assert "-t" not in create and "--tty" not in create


def test_default_output_is_named_after_the_config(
    engine: FakeEngine, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(engine.out)

    assert _build(engine, output=None) == 0

    (written,) = engine.out.iterdir()
    assert re.fullmatch(r"server-\d{8}T\d{6}Z\.tar\.gz", written.name)


@pytest.mark.parametrize("missing", ["not_running", "not_installed"])
def test_engine_down_is_one_clear_error(
    engine: FakeEngine,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    missing: str,
) -> None:
    if missing == "not_running":
        monkeypatch.setenv("FAKE_ENGINE_DOWN", "1")
        name = "docker"
    else:
        empty = tmp_path / "empty-bin"
        empty.mkdir()
        monkeypatch.setenv("PATH", str(empty))
        name = "podman"

    assert _build(engine, engine=name) == 1

    err = capsys.readouterr().err
    assert name in err and "not running" in err
    assert engine.commands() == (["version"] if missing == "not_running" else [])


def test_output_dir_missing_fails_before_build(
    engine: FakeEngine, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    assert _build(engine, output=tmp_path / "nope" / "x.tar.gz") == 1

    assert "nope" in capsys.readouterr().err
    assert engine.calls() == []


@pytest.mark.parametrize("keep_failed_logs", [True, False])
@pytest.mark.parametrize("existing", ["output", "logs"])
def test_existing_output_refused_before_engine(
    engine: FakeEngine, capsys: pytest.CaptureFixture[str], existing: str, keep_failed_logs: bool
) -> None:
    out = engine.out / "server.tar.gz"
    path = {"output": out, "logs": Path(f"{out}.logs")}[existing]
    path.write_bytes(b"keep me")

    assert _build(engine, output=out, keep_failed_logs=keep_failed_logs) == 1

    assert "already exists" in capsys.readouterr().err
    assert path.read_bytes() == b"keep me"
    assert engine.calls() == []


def test_published_file_is_the_file_that_was_checked(
    engine: FakeEngine, monkeypatch: pytest.MonkeyPatch
) -> None:
    out = engine.out / "server.tar.gz"
    checked: list[tuple[Path, int, int]] = []
    real_scan = container.scan_bundle_for_secrets

    def scan(path: Path, **kwargs: Any) -> None:
        staged = Path(path)
        mode = stat.S_IMODE(staged.parent.lstat().st_mode)
        checked.append((staged, staged.lstat().st_ino, mode))
        real_scan(path, **kwargs)

    monkeypatch.setattr(container, "scan_bundle_for_secrets", scan)

    assert _build(engine, output=out) == 0

    ((staged, inode, mode),) = checked
    assert staged.parent.parent == engine.out and staged.parent.name.startswith(".nginx-install-")
    assert mode == 0o700
    assert out.lstat().st_ino == inode
    assert _beside(engine) == ["server.tar.gz"]


def test_output_appearing_during_the_build_is_not_overwritten(
    engine: FakeEngine, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    out = engine.out / "server.tar.gz"
    real_run = container._run

    def run(argv: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        if argv[1] == "start":
            out.write_bytes(b"someone else's")
        return real_run(argv, **kwargs)

    monkeypatch.setattr(container, "_run", run)

    assert _build(engine, output=out) == 1

    assert "already exists" in capsys.readouterr().err
    assert out.read_bytes() == b"someone else's"
    assert _beside(engine) == ["server.tar.gz"]
    assert engine.commands()[-1] == "rm"


@pytest.mark.parametrize("error", [errno.EPERM, errno.ENOTSUP, errno.EXDEV])
def test_output_directory_without_hard_links_is_refused(
    engine: FakeEngine,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    error: int,
) -> None:
    out = engine.out / "server.tar.gz"
    real_link = os.link

    def link(src: Any, dst: Any, **kwargs: Any) -> None:
        if Path(dst) == out:
            raise OSError(error, os.strerror(error))
        real_link(src, dst, **kwargs)

    monkeypatch.setattr(os, "link", link)

    assert _build(engine, output=out) == 1

    err = capsys.readouterr().err
    assert "hard links" in err and "another directory" in err
    assert _beside(engine) == []
    assert engine.commands()[-1] == "rm"


@_REMOVED_EXPLICITLY
def test_unsupported_image_os_refused(
    engine: FakeEngine, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv("FAKE_OS", 'ID=alpine\nVERSION_ID=3.20.0\n')

    assert _build(engine) == 1

    assert "alpine" in capsys.readouterr().err
    assert engine.commands() == ["version", "build", "run"]
    assert list(engine.scratch.iterdir()) == []


@_REMOVED_EXPLICITLY
@pytest.mark.parametrize("quiet", [True, False])
def test_image_build_failure_stops_before_any_container(
    engine: FakeEngine,
    monkeypatch: pytest.MonkeyPatch,
    capfd: pytest.CaptureFixture[str],
    quiet: bool,
) -> None:
    monkeypatch.setenv("FAKE_BUILD_FAIL", "1")

    assert _build(engine, quiet=quiet) == 1

    captured = capfd.readouterr()
    failed = "Building the builder image from debian:13 failed (exit status 100)"
    if quiet:
        # The engine's output is held back, and shown with the error.
        assert captured.out == ""
        assert f"{failed}:\nE: Unable to locate package" in captured.err
    else:
        assert "E: Unable to locate package" in captured.err
        assert f"{failed}\n" in captured.err
    assert engine.commands() == ["version", "build"]
    assert list(engine.scratch.iterdir()) == []


def test_container_that_cannot_be_removed_fails_the_build(
    engine: FakeEngine, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv("FAKE_RM_FAIL", "1")
    out = engine.out / "server.tar.gz"

    assert _build(engine, output=out) == 1

    captured = capsys.readouterr()
    assert f"docker rm -f {_container_name(engine)}" in captured.err
    assert out.is_file() and f"Wrote bundle {out}" in captured.out
    assert _beside(engine) == ["server.tar.gz"]


@pytest.mark.parametrize("keep_failed_logs", [True, False])
def test_start_failure_cleans_up_and_keeps_logs(
    engine: FakeEngine,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    keep_failed_logs: bool,
) -> None:
    monkeypatch.setenv("FAKE_START_FAIL", "1")
    kept = _failed_build(engine)
    out = engine.out / "server.tar.gz"
    logs = Path(f"{out}.logs")

    assert _build(engine, output=out, keep_failed_logs=keep_failed_logs) == 1

    name = _container_name(engine)
    commands = engine.commands()
    assert commands[-1] == "rm" and engine.calls()[-1] == ["docker", "rm", "-f", name]
    assert _beside(engine) == (["server.tar.gz.logs"] if keep_failed_logs else [])
    copy_logs = ["docker", "cp", f"{name}:/work/build/failed-logs/.", str(logs)]
    err = capsys.readouterr().err
    if keep_failed_logs:
        assert engine.calls().index(copy_logs) < len(commands) - 1
        gen = kept.parent.name
        assert (logs / gen / "configure.log").read_text() == "checking for cc... no\n"
        assert any(p.name.startswith("nginx_install-") for p in (logs / gen).iterdir())
        assert not list(logs.rglob("Makefile"))  # logs only, never sources
        assert f"Copied the build logs to {logs}" in err
    else:
        assert copy_logs not in engine.calls()
        assert not logs.exists()
    assert "exit status 2" in err
    for argv in engine.calls():
        _assert_no_env_or_mounts(argv)


def test_a_failure_that_kept_no_logs_is_not_reported_copied(
    engine: FakeEngine, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv("FAKE_START_FAIL", "1")
    out = engine.out / "server.tar.gz"

    # The build failed before it made its workspace: nothing to copy.
    assert _build(engine, output=out, keep_failed_logs=True) == 1
    err = capsys.readouterr().err
    assert "Could not copy the build logs out of the container" in err
    assert "Copied" not in err and _beside(engine) == []

    # An empty failed-logs directory (a failure that wrote no log file).
    (Path(os.environ["FAKE_CONTAINER_ROOT"]) / "work/build/failed-logs/g1").mkdir(parents=True)
    assert _build(engine, output=out, keep_failed_logs=True) == 1
    err = capsys.readouterr().err
    assert "The failed build left no logs to copy" in err
    assert "Copied" not in err and _beside(engine) == []


@pytest.mark.parametrize(
    "log_text",
    [f"LicenseKey {LICENSE_KEY}\n", f"AccountID {ACCOUNT_ID}\n"],
    ids=["license_key", "account_id"],
)
def test_retained_logs_holding_a_secret_are_deleted(
    engine: FakeEngine,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    log_text: str,
) -> None:
    monkeypatch.setenv("FAKE_START_FAIL", "1")
    _failed_build(engine, log_text)
    out = engine.out / "server.tar.gz"

    assert _build(engine, output=out, keep_failed_logs=True) == 1

    err = capsys.readouterr().err
    assert "configure.log" in err and "Deleted" in err
    assert LICENSE_KEY not in err and ACCOUNT_ID not in err
    assert list(engine.out.iterdir()) == []


def test_rejected_logs_that_cannot_be_deleted_are_not_reported_deleted(
    engine: FakeEngine, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv("FAKE_START_FAIL", "1")
    _failed_build(engine, f"LicenseKey {LICENSE_KEY}\n")
    out = engine.out / "server.tar.gz"
    logs = Path(f"{out}.logs")
    real_rmtree = shutil.rmtree

    def rmtree(path: Any, *args: Any, **kwargs: Any) -> None:
        if Path(path) == logs:
            raise PermissionError(errno.EACCES, "Permission denied", str(path))
        real_rmtree(path, *args, **kwargs)

    monkeypatch.setattr(shutil, "rmtree", rmtree)

    assert _build(engine, output=out, keep_failed_logs=True) == 1

    err = capsys.readouterr().err
    assert f"Could not delete {logs}" in err and "Deleted" not in err
    assert LICENSE_KEY not in err


def test_rejected_logs_are_reported_deleted_only_once_they_are_gone(
    engine: FakeEngine, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv("FAKE_START_FAIL", "1")
    kept = _failed_build(engine, f"LicenseKey {LICENSE_KEY}\n")
    out = engine.out / "server.tar.gz"
    logs = Path(f"{out}.logs")
    real_rmtree = shutil.rmtree

    def rmtree(path: Any, *args: Any, **kwargs: Any) -> None:
        if Path(path) == logs:
            # A file under it went missing as it was deleted: rmtree gave up
            # with the rejected file still there.
            raise FileNotFoundError(errno.ENOENT, "No such file or directory", str(logs / "x"))
        real_rmtree(path, *args, **kwargs)

    monkeypatch.setattr(shutil, "rmtree", rmtree)

    assert _build(engine, output=out, keep_failed_logs=True) == 1

    assert (logs / kept.parent.name / "configure.log").is_file()
    err = capsys.readouterr().err
    assert f"Could not delete {logs}" in err and "Deleted" not in err
    assert LICENSE_KEY not in err


def test_logs_left_by_an_interrupted_copy_are_reported_before_it_stops_the_build(
    engine: FakeEngine, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    # The copy sends SIGINT and is sent it in turn; the unchecked copy cannot
    # be deleted. That must be said before KeyboardInterrupt goes on its way.
    monkeypatch.setenv("FAKE_START_FAIL", "1")
    monkeypatch.setenv("FAKE_SIGNAL_ON", "cp")
    monkeypatch.setenv("FAKE_SIGNAL_ARG", "/failed-logs/.")
    out = engine.out / "server.tar.gz"
    logs = Path(f"{out}.logs")
    real_rmtree = shutil.rmtree

    def rmtree(path: Any, *args: Any, **kwargs: Any) -> None:
        if Path(path) == logs:
            raise PermissionError(errno.EACCES, "Permission denied", str(logs / "unchecked.log"))
        real_rmtree(path, *args, **kwargs)

    monkeypatch.setattr(shutil, "rmtree", rmtree)

    with _handlers_from_before():
        with pytest.raises(KeyboardInterrupt):
            _build(engine, output=out, keep_failed_logs=True)

    assert _signalled(engine) == ["SIGINT"]
    assert os.path.isdir(logs)
    err = capsys.readouterr().err
    assert f"Could not delete {logs}" in err and "Permission denied" in err
    assert "unchecked.log" not in err  # names under it were never checked
    assert engine.commands()[-1] == "rm"


@pytest.mark.parametrize("rmtree_does", ["nothing", "fail"])
@pytest.mark.parametrize("lstat_fails_from", [1, 2, 3])
def test_logs_that_cannot_even_be_looked_at_leave_the_interruption_to_go_on(
    engine: FakeEngine,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    lstat_fails_from: int,
    rmtree_does: str,
) -> None:
    """SIGINT during the copy; then, as its copy is deleted, os.lstat of it
    fails with a permission error from the Nth call on. KeyboardInterrupt
    still goes on, after a warning that names the copy."""
    monkeypatch.setenv("FAKE_START_FAIL", "1")
    monkeypatch.setenv("FAKE_SIGNAL_ON", "cp")
    monkeypatch.setenv("FAKE_SIGNAL_ARG", "/failed-logs/.")
    out = engine.out / "server.tar.gz"
    logs = Path(f"{out}.logs")
    real_lstat, real_rmtree = os.lstat, shutil.rmtree
    looked = 0

    def lstat(path: Any, *args: Any, **kwargs: Any) -> os.stat_result:
        nonlocal looked
        if isinstance(path, (str, os.PathLike)) and Path(path) == logs and _signalled(engine):
            looked += 1
            if looked >= lstat_fails_from:
                raise PermissionError(errno.EACCES, "Permission denied", str(path))
        return real_lstat(path, *args, **kwargs)

    def rmtree(path: Any, *args: Any, **kwargs: Any) -> None:
        if Path(path) != logs:
            real_rmtree(path, *args, **kwargs)
        elif rmtree_does == "fail":
            raise PermissionError(errno.EACCES, "Permission denied", str(logs / "unchecked.log"))

    monkeypatch.setattr(os, "lstat", lstat)
    monkeypatch.setattr(shutil, "rmtree", rmtree)

    with _handlers_from_before():
        with pytest.raises((KeyboardInterrupt, OSError)) as excinfo:
            _build(engine, output=out, keep_failed_logs=True)

    assert isinstance(excinfo.value, KeyboardInterrupt)
    assert looked >= 1
    err = capsys.readouterr().err
    assert f"Could not delete {logs}" in err
    assert "unchecked.log" not in err
    assert engine.commands()[-1] == "rm"


def test_remove_tree_succeeds_only_once_the_directory_is_gone(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    tree = tmp_path / "tree"
    tree.mkdir()
    (tree / "file").write_text("x")
    st = tree.lstat()
    made = (st.st_dev, st.st_ino)

    def missing_child(path: Any, *args: Any, **kwargs: Any) -> None:
        raise FileNotFoundError(errno.ENOENT, "No such file or directory", str(tree / "x"))

    with monkeypatch.context() as patch:
        patch.setattr(shutil, "rmtree", missing_child)
        assert container._remove_tree(tree, made) is not None
    assert container._remove_tree(tmp_path / "never-made", made) is None
    other = tmp_path / "other"
    other.mkdir()
    assert container._remove_tree(other, made) is not None  # not the directory made here
    assert other.is_dir()
    assert container._remove_tree(tree, made) is None
    assert not os.path.lexists(tree)


def test_attached_engine_output_is_redacted(
    engine: FakeEngine, monkeypatch: pytest.MonkeyPatch, capfd: pytest.CaptureFixture[str]
) -> None:
    cfg = _config()
    cfg.network.proxy = f"http://proxyuser:{PROXY_PASSWORD}@proxy.example:3128"
    # Each "|" splits the text into two writes, 50 ms apart, inside a value.
    monkeypatch.setenv("FAKE_BUILD_STDOUT", f"#5 key {LICENSE_KEY[:5]}|{LICENSE_KEY[5:]}\n")
    monkeypatch.setenv(
        "FAKE_START_STDOUT",
        f"AccountID {ACCOUNT_ID[:3]}|{ACCOUNT_ID[3:]} and {ACCOUNT_ID} objects\n"
        f'"account_id":\n{" " * 1000}{ACCOUNT_ID}\n',
    )
    monkeypatch.setenv("FAKE_START_STDERR", f"via {PROXY_PASSWORD[:4]}|{PROXY_PASSWORD[4:]}")

    assert _build(engine, config=cfg) == 0

    captured = capfd.readouterr()
    assert "#5 key ***\n" in captured.out
    assert f"AccountID *** and {ACCOUNT_ID} objects\n" in captured.out
    assert f'"account_id":\n{" " * 1000}***\n' in captured.out
    assert captured.err.endswith("via ***")  # held back, then flushed at the end
    for secret in (LICENSE_KEY, PROXY_PASSWORD, f"AccountID {ACCOUNT_ID}"):
        assert secret not in captured.out + captured.err


def test_redactor_catches_values_split_across_any_feeds() -> None:
    redactor = container._Redactor(["s3cr3t-value", "other"], [ACCOUNT_ID])
    text = (
        f"a s3cr3t-value b {{'account_id': '{ACCOUNT_ID}'}} c {ACCOUNT_ID}7 "
        f"AccountID {ACCOUNT_ID}\nother\naccount_id:\n\n   {ACCOUNT_ID}\n"
        f"AccountID {ACCOUNT_ID}7\nAccountID {ACCOUNT_ID}"
    )
    expected = (
        "a *** b {'account_id': '***'} c 7351937 AccountID ***\n***\naccount_id:\n\n   ***\n"
        "AccountID 7351937\nAccountID ***"
    )
    assert redactor.text(text) == expected
    for step in (1, 2, 3, 7, len(text)):
        sink = io.StringIO()
        writer = redactor.writer(sink)
        data = text.encode()
        for i in range(0, len(data), step):
            writer.feed(data[i : i + step])
        writer.close()
        assert sink.getvalue() == expected, step


# A value that overlaps the account key: replaced first, it would hide the key
# and leave the id after it on show.
_OVER_THE_KEY = "pw-Kd7mR2-Account"


def test_redactor_matches_values_and_account_ids_in_the_original_text() -> None:
    redactor = container._Redactor([_OVER_THE_KEY, "abcd", "cdef"], [ACCOUNT_ID])
    text = (
        f"a {_OVER_THE_KEY}_ID: {ACCOUNT_ID} b xabcdefx c {_OVER_THE_KEY}{_OVER_THE_KEY} "
        f"d {_OVER_THE_KEY}_id={ACCOUNT_ID}"
    )
    expected = "a ***_ID: *** b x***x c ****** d ***_id=***"

    assert redactor.text(text) == expected
    data = text.encode()
    for step in (1, 2, 3, 5, 7, 11, len(data)):
        sink = io.StringIO()
        writer = redactor.writer(sink)
        for i in range(0, len(data), step):
            writer.feed(data[i : i + step])
        writer.close()
        assert sink.getvalue() == expected, step


def test_redacting_writer_lets_go_of_a_long_digit_run() -> None:
    secret = "s3cr3t-value"
    redactor = container._Redactor([secret], [ACCOUNT_ID])
    # The most ever held back: the bytes of a value that may be cut in two, or
    # an account key, its separator and the longest id.
    bound = max(len(secret), len("account_id") + len(": ") + len(ACCOUNT_ID))
    data = b"AccountID: " + b"7" * (1 << 20) + b"\n"
    sink = io.StringIO()
    writer = redactor.writer(sink)
    held = 0
    for i in range(0, len(data), 4096):
        writer.feed(data[i : i + 4096])
        held = max(held, len(writer._pending))
    writer.close()

    assert held <= bound
    assert sink.getvalue() == data.decode()


def test_value_over_the_account_key_hides_both_in_output_and_messages(
    engine: FakeEngine, monkeypatch: pytest.MonkeyPatch, capfd: pytest.CaptureFixture[str]
) -> None:
    cfg = _config()
    cfg.network.proxy = f"http://proxyuser:{_OVER_THE_KEY}@proxy.example:3128"
    monkeypatch.setenv("FAKE_START_STDOUT", f"using {_OVER_THE_KEY}_ID: {ACCOUNT_ID}\n")

    assert _build(engine, config=cfg) == 0

    # Quiet, the failed image build's output is shown in the error message.
    monkeypatch.setenv("FAKE_BUILD_FAIL", "1")
    monkeypatch.setenv("FAKE_BUILD_STDOUT", f"using {_OVER_THE_KEY}_ID={ACCOUNT_ID}\n")
    assert _build(engine, config=cfg, output=engine.out / "other.tar.gz", quiet=True) == 1

    captured = capfd.readouterr()
    assert "using ***_ID: ***\n" in captured.out
    assert "using ***_ID=***" in captured.err
    for value in (_OVER_THE_KEY, ACCOUNT_ID):
        assert value not in captured.out + captured.err


def test_redactor_finds_url_credentials_in_the_original_text() -> None:
    # Replaced first, the value "https" would hide the URL, and its password, from the URL check.
    redactor = container._Redactor(["https", "abcd-1234"], [ACCOUNT_ID])
    message = (
        "fetching https://user:hunter2-pw@example.com/x.tar.gz?token=tok-99&ref=main "
        f"with abcd-1234, AccountID {ACCOUNT_ID}"
    )

    assert redactor.text(message) == (
        "fetching ***://***@example.com/x.tar.gz?token=***&ref=main with ***, AccountID ***"
    )


@pytest.mark.parametrize(
    "message",
    [
        "get https://user:pw@example.com/a and http://TOKEN@example.com:8080/b/c@d",
        "https://User:Pw@Example.com/a#frag",
        "ssh://git:pw@example.com/r.git, git://u@example.com/r, ftp://a:b@example.com",
        "https://u:p@h@example.com/x'quoted'",
        "https://example.com/m.git#frag?token=not-a-query",
        "no URL here, user:pw@example.com:path",
    ],
)
def test_redactor_hides_the_url_user_parts_redact_text_hides(message: str) -> None:
    assert container._Redactor([], []).text(message) == redact_text(message)


def test_redactor_hides_url_credentials_in_place() -> None:
    # redact_text rebuilds each URL; the redactor leaves all but the credentials as they were.
    message = (
        "https://example.com/m.git?Token=tok-99&ref=a%20b+c&password=pw&key=&auth"
        "#token=frag, HTTPS://User:Pw@Example.com/x?API%5FKEY=k3"
    )

    assert container._Redactor([], []).text(message) == (
        "https://example.com/m.git?Token=***&ref=a%20b+c&password=***&key=&auth"
        "#token=frag, HTTPS://***@Example.com/x?API%5FKEY=***"
    )


_ENCODED_TOKEN_URL = "https://ghp%5Fexampletoken123:@github.com/x.tar.gz"
_DECODED_TOKEN = "ghp_exampletoken123"


def test_percent_encoded_url_token_is_hidden_in_output_and_messages(
    engine: FakeEngine, monkeypatch: pytest.MonkeyPatch, capfd: pytest.CaptureFixture[str]
) -> None:
    # A URL user part with an empty password is a token: refused in its
    # decoded form, so it must be hidden in that form too.
    cfg = _config()
    geo = next(i for i in cfg.installers if isinstance(i, GeoIP2Installer))
    geo.url = _ENCODED_TOKEN_URL
    fingerprint = cli._config_fingerprint(sanitize_config(cfg))
    built = _bundle(engine.out.parent / "encoded", config_fingerprint=fingerprint)
    monkeypatch.setenv("FAKE_BUNDLE", str(built))
    monkeypatch.setenv("FAKE_START_STDOUT", f"fetching with {_DECODED_TOKEN}\n")

    assert _build(engine, config=cfg) == 0

    # Quiet, the failed image build's output is shown in the error message.
    monkeypatch.setenv("FAKE_BUILD_FAIL", "1")
    monkeypatch.setenv("FAKE_BUILD_STDOUT", f"auth {_DECODED_TOKEN} failed\n")
    assert _build(engine, config=cfg, output=engine.out / "other.tar.gz", quiet=True) == 1

    captured = capfd.readouterr()
    assert "fetching with ***\n" in captured.out
    assert "auth *** failed" in captured.err
    assert _DECODED_TOKEN not in captured.out + captured.err


@_REMOVED_EXPLICITLY
def test_interrupt_cleans_up(engine: FakeEngine, monkeypatch: pytest.MonkeyPatch) -> None:
    _fail_start_with(monkeypatch, KeyboardInterrupt())
    out = engine.out / "server.tar.gz"

    with pytest.raises(KeyboardInterrupt):
        _build(engine, output=out)

    assert engine.commands() == ["version", "build", "run", "create", "cp", "rm"]
    assert _beside(engine) == []
    assert list(engine.scratch.iterdir()) == []


@pytest.mark.parametrize("problem", ["native", "external_plugin"])
def test_native_refused_before_engine(
    engine: FakeEngine, capsys: pytest.CaptureFixture[str], problem: str
) -> None:
    cfg = _cfg() if problem == "native" else _config()
    if problem == "external_plugin":
        cfg.installers.append(
            ExternalPluginInstaller(
                enabled=True, plugin_classname="Plug", plugin_modulename="some_plugin"
            )
        )

    assert _build(engine, config=cfg) == 1

    assert ("target_cpu" if problem == "native" else "plugin") in capsys.readouterr().err
    assert engine.calls() == []


def _hostile_bundle(engine: FakeEngine, secret: str) -> Path:
    return _bundle(engine.out.parent / "hostile", staged_text=f"LicenseKey {secret}\n")


@pytest.mark.parametrize(
    "source", ["config_license_key", "env_maxmind_key", "proxy_password", "source_url_token"]
)
def test_bundle_holding_a_host_secret_is_refused(
    engine: FakeEngine,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    source: str,
) -> None:
    cfg = _config()
    secret = LICENSE_KEY
    if source == "env_maxmind_key":
        secret = ENV_KEY
        monkeypatch.setenv("MAXMIND_KEY", ENV_KEY)
    elif source == "proxy_password":
        secret = PROXY_PASSWORD
        cfg.network.proxy = f"http://proxyuser:{PROXY_PASSWORD}@proxy.example:3128"
    elif source == "source_url_token":
        # A URL user part with no password is a token, not a user name.
        secret = "ghp_exampletoken123"
        geo = next(i for i in cfg.installers if isinstance(i, GeoIP2Installer))
        geo.url = f"https://{secret}@github.com/x.tar.gz"
    monkeypatch.setenv("FAKE_BUNDLE", str(_hostile_bundle(engine, secret)))
    out = engine.out / "server.tar.gz"

    assert _build(engine, config=cfg, output=out) == 1

    captured = capsys.readouterr()
    assert "geoip.conf" in captured.err
    assert secret not in captured.out + captured.err
    assert _beside(engine) == []
    assert engine.commands()[-2:] == ["cp", "rm"]


@pytest.mark.parametrize(("staged", "refused"), [("admin", False), ("longpassword", True)])
def test_host_scan_refuses_only_refusal_grade_secrets(
    engine: FakeEngine,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    staged: str,
    refused: bool,
) -> None:
    # A bare URL user name is redacted from output but never refuses a bundle.
    cfg = _config()
    cfg.network.proxy = "http://admin:longpassword@proxy:3128"
    bundle_path = _bundle(engine.out.parent / "scanned", staged_text=f"user {staged}\n")
    monkeypatch.setenv("FAKE_BUNDLE", str(bundle_path))
    out = engine.out / "server.tar.gz"

    assert _build(engine, config=cfg, output=out) == (1 if refused else 0)

    assert _beside(engine) == ([] if refused else ["server.tar.gz"])
    assert "longpassword" not in capsys.readouterr().err


def test_staging_directory_is_reported_removed_only_once_it_is_gone(
    engine: FakeEngine, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    # A refused bundle is left in the staging directory for clean-up.
    monkeypatch.setenv("FAKE_BUNDLE", str(_hostile_bundle(engine, LICENSE_KEY)))
    real_rmtree = shutil.rmtree
    stages: list[Path] = []

    def rmtree(path: Any, *args: Any, **kwargs: Any) -> None:
        if Path(path).name.startswith(".nginx-install-"):
            stages.append(Path(path))
            raise FileNotFoundError(errno.ENOENT, "No such file or directory", str(path))
        real_rmtree(path, *args, **kwargs)

    monkeypatch.setattr(shutil, "rmtree", rmtree)

    assert _build(engine, output=engine.out / "server.tar.gz") == 1

    (stage,) = stages
    assert (stage / "bundle.tar.gz").is_file()
    err = capsys.readouterr().err
    assert f"Could not remove the staging directory {stage}" in err
    assert LICENSE_KEY not in err
    assert engine.commands()[-1] == "rm"


def test_invalid_bundle_from_the_container_is_refused(
    engine: FakeEngine, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    garbage = engine.out.parent / "garbage.tar.gz"
    garbage.write_bytes(b"not a bundle")
    monkeypatch.setenv("FAKE_BUNDLE", str(garbage))
    out = engine.out / "server.tar.gz"

    assert _build(engine, output=out) == 1

    assert "corrupt or truncated" in capsys.readouterr().err
    assert _beside(engine) == []


def test_readable_archive_that_is_not_a_bundle_is_refused(
    engine: FakeEngine, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    # Secret-free and well-formed, so only the bundle check can refuse it.
    archive = engine.out.parent / "not-a-bundle.tar.gz"
    with tarfile.open(archive, "w:gz") as tf:
        data = b"hello\n"
        info = tarfile.TarInfo("hello.txt")
        info.size = len(data)
        tf.addfile(info, io.BytesIO(data))
    monkeypatch.setenv("FAKE_BUNDLE", str(archive))
    out = engine.out / "server.tar.gz"

    assert _build(engine, output=out) == 1

    assert "no bundle.json" in capsys.readouterr().err
    assert _beside(engine) == []
    assert list(engine.out.iterdir()) == []


@pytest.mark.parametrize(
    "line",
    [
        f"AccountID {ACCOUNT_ID}",
        f"account_id: '{ACCOUNT_ID}'",
        f'{{"account_id": {ACCOUNT_ID}}}',
        f"ACCOUNT_ID={ACCOUNT_ID}",
        f'{{"account_id":\n{" " * 40}"{ACCOUNT_ID}"}}',
        "AccountID 4409716",  # MAXMIND_ID from the environment
    ],
    ids=["geoip_conf", "yaml", "json", "env_style", "json_newline", "env_maxmind_id"],
)
def test_bundle_holding_the_account_id_as_an_account_value_is_refused(
    engine: FakeEngine,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    line: str,
) -> None:
    monkeypatch.setenv("MAXMIND_ID", "4409716")
    bundle_path = _bundle(engine.out.parent / "hostile", staged_text=f"{line}\n")
    monkeypatch.setenv("FAKE_BUNDLE", str(bundle_path))
    out = engine.out / "server.tar.gz"

    assert _build(engine, output=out) == 1

    captured = capsys.readouterr()
    assert "geoip.conf" in captured.err
    assert ACCOUNT_ID not in captured.out + captured.err
    assert "4409716" not in captured.out + captured.err
    assert _beside(engine) == []


def test_account_id_digits_in_unrelated_text_are_accepted(
    engine: FakeEngine, monkeypatch: pytest.MonkeyPatch
) -> None:
    text = f"compiled {ACCOUNT_ID} objects\nAccountID {ACCOUNT_ID}9\nuser_id: {ACCOUNT_ID}\n"
    bundle_path = _bundle(engine.out.parent / "fine", staged_text=text)
    monkeypatch.setenv("FAKE_BUNDLE", str(bundle_path))
    out = engine.out / "server.tar.gz"

    assert _build(engine, output=out) == 0

    assert out.is_file()


@_REMOVED_EXPLICITLY
@pytest.mark.parametrize(
    "outcome",
    ["built", "start_failed", "interrupted", "interrupted_after_copy_in", "secret_refused"],
)
def test_sanitised_config_exists_only_in_a_private_temp_dir(
    engine: FakeEngine, monkeypatch: pytest.MonkeyPatch, outcome: str
) -> None:
    if outcome == "start_failed":
        monkeypatch.setenv("FAKE_START_FAIL", "1")
    elif outcome == "interrupted":
        _fail_start_with(monkeypatch, KeyboardInterrupt())
    elif outcome == "interrupted_after_copy_in":
        real_run = container._run

        def run(argv: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
            proc = real_run(argv, **kwargs)
            if argv[1] == "cp":
                raise KeyboardInterrupt  # before the run removes its temp directory
            return proc

        monkeypatch.setattr(container, "_run", run)
    elif outcome == "secret_refused":
        monkeypatch.setenv("FAKE_BUNDLE", str(_hostile_bundle(engine, LICENSE_KEY)))

    if outcome.startswith("interrupted"):
        with pytest.raises(KeyboardInterrupt):
            _build(engine)
    else:
        assert _build(engine) == (0 if outcome == "built" else 1)

    copy_in = engine.call("cp")
    host_copy = Path(copy_in[2])
    assert copy_in[3].endswith(f":{CONFIG_IN}")
    assert host_copy.is_relative_to(engine.scratch)
    assert not host_copy.exists()
    assert list(engine.scratch.iterdir()) == []
    assert (engine.state / "captured_config.mode").read_text() == oct(0o600)
    captured = (engine.state / "captured_config.yaml").read_text()
    assert LICENSE_KEY not in captured
    assert ACCOUNT_ID not in captured
    assert Config.model_validate(yaml.safe_load(captured)).core.target_cpu == "x86-64-v2"


@pytest.mark.parametrize(("engine_name", "start_fails"), [("docker", False), ("podman", True)])
def test_no_host_environment_or_mounts_reach_the_container(
    engine: FakeEngine,
    monkeypatch: pytest.MonkeyPatch,
    engine_name: str,
    start_fails: bool,
) -> None:
    monkeypatch.setenv("MAXMIND_KEY", ENV_KEY)
    monkeypatch.setenv("MAXMIND_ID", ACCOUNT_ID)
    if start_fails:
        monkeypatch.setenv("FAKE_START_FAIL", "1")

    rc = _build(engine, engine=engine_name, keep_failed_logs=True)

    assert rc == (1 if start_fails else 0)
    records = engine.records()
    assert len(records) == 8  # with start_fails, the logs copy replaces the bundle copy
    for record in records:
        assert record["argv"][0] == engine_name
        _assert_no_env_or_mounts(record["argv"])
        assert record["maxmind_env"] == []
    # Podman passes the host's proxy variables in unless told not to.
    for command, before in (
        ("build", "--iidfile"), ("run", IMAGE_ID), ("create", IMAGE_ID)
    ):
        argv = engine.call(command)
        positional = next(i for i, arg in enumerate(argv) if arg.startswith(before))
        if engine_name == "podman":
            assert "--http-proxy=false" in argv[:positional], argv
        else:
            assert not any(arg.startswith("--http-proxy") for arg in argv), argv


@contextmanager
def _handlers_from_before() -> Iterator[Any]:
    """SIGINT and SIGTERM handlers that fail the test if a signal reaches them
    while the build runs: the build's own handlers must take it, and these
    must be back in place afterwards."""

    def before(signum: int, frame: object) -> None:
        raise AssertionError(f"signal {signum} reached the handler from before the build")

    saved = {sig: signal.signal(sig, before) for sig in (signal.SIGTERM, signal.SIGINT)}
    try:
        yield before
    finally:
        for sig, previous in saved.items():
            signal.signal(sig, previous if previous is not None else signal.SIG_DFL)


def _signalled(engine: FakeEngine) -> list[str]:
    """The signals the engine command that sent one was sent in turn."""
    noted = engine.state / "signalled"
    return noted.read_text().split() if noted.exists() else []


@_REMOVED_EXPLICITLY
@pytest.mark.parametrize(
    ("command", "signame"),
    [("version", "INT"), ("build", "TERM"), ("create", "INT"), ("start", "INT"), ("start", "TERM")],
)
def test_real_signal_is_passed_on_to_the_engine_command_and_stops_the_build(
    engine: FakeEngine, monkeypatch: pytest.MonkeyPatch, command: str, signame: str
) -> None:
    """The engine command sends the signal to this process, then waits to be
    sent it in turn: the build passes it on, stops once the command exits,
    cleans up and publishes nothing."""
    monkeypatch.setenv("FAKE_SIGNAL_ON", command)
    monkeypatch.setenv("FAKE_SIGNAL", signame)
    out = engine.out / "server.tar.gz"
    started = time.monotonic()

    with _handlers_from_before() as before:
        with pytest.raises((KeyboardInterrupt, SystemExit)) as excinfo:
            _build(engine, output=out)
        assert signal.getsignal(signal.SIGINT) is before
        assert signal.getsignal(signal.SIGTERM) is before

    assert time.monotonic() - started < 8  # the command did not sleep its 10s out
    if signame == "TERM":
        assert isinstance(excinfo.value, SystemExit) and excinfo.value.code == 143
    else:
        assert isinstance(excinfo.value, KeyboardInterrupt)
    assert _signalled(engine) == [f"SIG{signame}"]
    assert engine.commands() == {
        "version": ["version"],
        "build": ["version", "build"],
        "create": ["version", "build", "run", "create", "rm"],
        "start": ["version", "build", "run", "create", "cp", "start", "rm"],
    }[command]
    assert _beside(engine) == []
    assert list(engine.scratch.iterdir()) == []


@_REMOVED_EXPLICITLY
@pytest.mark.parametrize(
    ("command", "chatty"), [("create", False), ("start", False), ("start", True)]
)
def test_engine_command_that_ignores_the_signal_is_killed(
    engine: FakeEngine, monkeypatch: pytest.MonkeyPatch, command: str, chatty: bool
) -> None:
    # As "start -a" does when the container's PID 1 ignores the signal.
    monkeypatch.setenv("FAKE_SIGNAL_ON", command)
    monkeypatch.setenv("FAKE_SIGNAL_IGNORED", "1")
    if chatty:
        monkeypatch.setenv("FAKE_SIGNAL_CHATTY", "1")
    out = engine.out / "server.tar.gz"
    started = time.monotonic()

    with _handlers_from_before():
        with pytest.raises(KeyboardInterrupt):
            _build(engine, output=out)

    elapsed = time.monotonic() - started
    if chatty:  # stopped at the first read after the signal
        assert elapsed < container._SIGNAL_GRACE_SECONDS
    else:  # given its time, then killed
        assert container._SIGNAL_GRACE_SECONDS <= elapsed < 8
    assert engine.commands()[-2:] == [command, "rm"]
    assert _beside(engine) == []
    assert list(engine.scratch.iterdir()) == []


@_REMOVED_EXPLICITLY
@pytest.mark.parametrize("signame", ["INT", "TERM"])
@pytest.mark.parametrize("when", ["cleanup_entry", "container_removal"])
def test_real_signal_during_cleanup_lets_it_finish(
    engine: FakeEngine,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    when: str,
    signame: str,
) -> None:
    # A refused bundle: the clean-up has a staging directory to remove too.
    monkeypatch.setenv("FAKE_BUNDLE", str(_hostile_bundle(engine, LICENSE_KEY)))
    signum = getattr(signal, f"SIG{signame}")
    if when == "cleanup_entry":
        real_clean_up = container._clean_up

        def clean_up(*args: Any, **kwargs: Any) -> bool:
            os.kill(os.getpid(), signum)
            return real_clean_up(*args, **kwargs)

        monkeypatch.setattr(container, "_clean_up", clean_up)
    else:
        # rm sends the signal, then waits half a second to be sent it in turn.
        monkeypatch.setenv("FAKE_SIGNAL_ON", "rm")
        monkeypatch.setenv("FAKE_SIGNAL", signame)
        monkeypatch.setenv("FAKE_SIGNAL_WAIT", "0.5")
    out = engine.out / "server.tar.gz"

    with _handlers_from_before():
        with pytest.raises((KeyboardInterrupt, SystemExit)) as excinfo:
            _build(engine, output=out)

    if signame == "TERM":
        assert isinstance(excinfo.value, SystemExit) and excinfo.value.code == 143
    else:
        assert isinstance(excinfo.value, KeyboardInterrupt)
    assert engine.commands()[-2:] == ["cp", "rm"]
    assert _signalled(engine) == []  # rm was left to finish
    # and a Ctrl-C typed at the terminal would not reach it either.
    assert [r["own_process_group"] for r in engine.records()] == [False] * 7 + [True]
    assert _beside(engine) == []  # no staging directory, nothing published
    assert list(engine.scratch.iterdir()) == []
    err = capsys.readouterr().err
    assert "geoip.conf" in err and LICENSE_KEY not in err
    assert "Could not remove" not in err


class _SignalWhenShown(BundleError):
    """A scan's rejection that sends this process SIGINT as it is formatted."""

    def __str__(self) -> str:
        os.kill(os.getpid(), signal.SIGINT)
        return super().__str__()


@pytest.mark.parametrize(
    "how",
    [
        "signal_while_making_the_directory",
        "signal_during_the_copy",
        "copy_fails",
        "signal_while_the_rejection_is_formatted",
        "signal_during_the_deletion",
    ],
)
def test_failed_logs_are_never_left_behind_unchecked(
    engine: FakeEngine,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    how: str,
) -> None:
    monkeypatch.setenv("FAKE_START_FAIL", "1")
    out = engine.out / "server.tar.gz"
    logs = Path(f"{out}.logs")
    started: list[list[str]] = []
    real_popen = subprocess.Popen

    def popen(argv: list[str], *args: Any, **kwargs: Any) -> Any:
        started.append(argv)
        return real_popen(argv, *args, **kwargs)

    monkeypatch.setattr(subprocess, "Popen", popen)
    if how == "signal_while_making_the_directory":
        real_mkdir = os.mkdir

        def mkdir(path: Any, *args: Any, **kwargs: Any) -> None:
            if Path(path) == logs:
                os.kill(os.getpid(), signal.SIGINT)
            real_mkdir(path, *args, **kwargs)

        monkeypatch.setattr(os, "mkdir", mkdir)
    elif how == "signal_during_the_copy":
        monkeypatch.setenv("FAKE_SIGNAL_ON", "cp")
        monkeypatch.setenv("FAKE_SIGNAL_ARG", "/failed-logs/.")
    elif how == "copy_fails":
        real_run = container._run

        def run(argv: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
            proc = real_run(argv, **kwargs)
            if argv[1] == "cp" and argv[2].endswith("/failed-logs/."):
                # Some files were copied before it failed.
                return subprocess.CompletedProcess(argv, 1, "", "Error: no such path\n")
            return proc

        monkeypatch.setattr(container, "_run", run)
    else:
        _failed_build(engine, f"LicenseKey {LICENSE_KEY}\n")
        if how == "signal_while_the_rejection_is_formatted":
            real_scan = container.scan_tree_for_secrets

            def scan(*args: Any, **kwargs: Any) -> None:
                try:
                    real_scan(*args, **kwargs)
                except BundleError as exc:
                    raise _SignalWhenShown(*exc.args) from None

            monkeypatch.setattr(container, "scan_tree_for_secrets", scan)
        else:
            real_rmtree = shutil.rmtree

            def rmtree(path: Any, *args: Any, **kwargs: Any) -> None:
                if Path(path) == logs:
                    os.kill(os.getpid(), signal.SIGINT)
                real_rmtree(path, *args, **kwargs)

            monkeypatch.setattr(shutil, "rmtree", rmtree)

    with _handlers_from_before():
        if how == "copy_fails":
            assert _build(engine, output=out, keep_failed_logs=True) == 1
        else:
            with pytest.raises(KeyboardInterrupt):
                _build(engine, output=out, keep_failed_logs=True)

    assert not os.path.lexists(logs)  # not even an empty directory
    assert _beside(engine) == []
    assert engine.commands()[-1] == "rm"
    copy = ["docker", "cp", f"{_container_name(engine)}:/work/build/failed-logs/.", str(logs)]
    # A signal before the copy stops the build before the copy starts.
    assert started.count(copy) == (0 if how == "signal_while_making_the_directory" else 1)
    if how == "signal_during_the_copy":
        assert _signalled(engine) == ["SIGINT"]
    err = capsys.readouterr().err
    assert LICENSE_KEY not in err
    if how == "copy_fails":
        assert "Could not copy the build logs out of the container (the build may have failed before it kept any): Error: no such path" in err
    elif how in ("signal_while_the_rejection_is_formatted", "signal_during_the_deletion"):
        assert "configure.log" in err and "Deleted the copied build logs" in err


def test_real_signal_while_the_bundle_is_checked_publishes_nothing(
    engine: FakeEngine, monkeypatch: pytest.MonkeyPatch
) -> None:
    real_accept = container._accept_bundle

    def accept(*args: Any, **kwargs: Any) -> tuple[dict[str, Any], int]:
        os.kill(os.getpid(), signal.SIGINT)
        return real_accept(*args, **kwargs)

    monkeypatch.setattr(container, "_accept_bundle", accept)
    out = engine.out / "server.tar.gz"

    with _handlers_from_before():
        with pytest.raises(KeyboardInterrupt):
            _build(engine, output=out)

    assert _beside(engine) == []
    assert engine.commands()[-1] == "rm"


@pytest.mark.parametrize("first", ["INT", "TERM"])
def test_the_first_signal_decides_the_exception(first: str) -> None:
    then = "TERM" if first == "INT" else "INT"
    with _handlers_from_before():
        with pytest.raises((SystemExit, KeyboardInterrupt)) as excinfo:
            with container._Signals():
                os.kill(os.getpid(), getattr(signal, f"SIG{first}"))
                os.kill(os.getpid(), getattr(signal, f"SIG{then}"))

    if first == "TERM":
        assert isinstance(excinfo.value, SystemExit) and excinfo.value.code == 143
    else:
        assert isinstance(excinfo.value, KeyboardInterrupt)


@pytest.mark.parametrize("signame", [None, "INT", "TERM"])
def test_the_signal_decides_over_another_exception(signame: str | None) -> None:
    with _handlers_from_before():
        with pytest.raises(BaseException) as excinfo:
            with container._Signals():
                if signame is not None:
                    os.kill(os.getpid(), getattr(signal, f"SIG{signame}"))
                raise PermissionError(errno.EACCES, "Permission denied")

    if signame is None:
        assert isinstance(excinfo.value, PermissionError)
    else:
        if signame == "TERM":
            assert isinstance(excinfo.value, SystemExit) and excinfo.value.code == 143
        else:
            assert isinstance(excinfo.value, KeyboardInterrupt)
        assert isinstance(excinfo.value.__cause__, PermissionError)


@_REMOVED_EXPLICITLY
def test_a_signal_during_cleanup_does_not_change_the_exception(
    engine: FakeEngine, monkeypatch: pytest.MonkeyPatch
) -> None:
    # SIGINT stops the build at start; SIGTERM then comes as it cleans up.
    monkeypatch.setenv("FAKE_SIGNAL_ON", "start")
    real_clean_up = container._clean_up

    def clean_up(*args: Any, **kwargs: Any) -> bool:
        os.kill(os.getpid(), signal.SIGTERM)
        return real_clean_up(*args, **kwargs)

    monkeypatch.setattr(container, "_clean_up", clean_up)

    with _handlers_from_before():
        with pytest.raises((SystemExit, KeyboardInterrupt)) as excinfo:
            _build(engine, output=engine.out / "server.tar.gz")

    assert isinstance(excinfo.value, KeyboardInterrupt)
    assert _signalled(engine) == ["SIGINT"]
    assert engine.commands()[-2:] == ["start", "rm"]
    assert _beside(engine) == []
    assert list(engine.scratch.iterdir()) == []


def _wait_for(path: Path) -> None:
    until = time.monotonic() + 10
    while not path.exists() and time.monotonic() < until:
        time.sleep(0.02)


@_REMOVED_EXPLICITLY
def test_concurrent_builds_keep_their_signals_apart(
    engine: FakeEngine, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A build in the main thread and one in a worker thread, both at start.
    SIGINT stops the main thread's build and is sent to its command alone:
    the worker's build, whose command started last, carries on and succeeds."""
    main_name, worker_name = "nginx-install-aaaaaaaa", "nginx-install-bbbbbbbb"

    def token_hex(nbytes: int) -> str:
        return ("aa" if threading.current_thread() is threading.main_thread() else "bb") * nbytes

    monkeypatch.setattr(container, "secrets", SimpleNamespace(token_hex=token_hex))
    # The main build's start waits until the worker's runs, then sends this
    # process SIGINT and waits to be sent it in turn. The worker's start runs
    # until released, noting any signal it is sent.
    monkeypatch.setenv("FAKE_SIGNAL_ON", "start")
    monkeypatch.setenv("FAKE_SIGNAL_ARG", main_name)
    monkeypatch.setenv("FAKE_SIGNAL_AFTER", str(engine.state / "held"))
    monkeypatch.setenv("FAKE_HOLD_ARG", worker_name)
    real_run = container._run

    def run(argv: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        if argv[1] == "start" and worker_name in argv:
            _wait_for(engine.state / "waiting")  # the main build's start is running
        return real_run(argv, **kwargs)

    monkeypatch.setattr(container, "_run", run)
    results: list[int] = []
    worker = threading.Thread(
        target=lambda: results.append(_build(engine, output=engine.out / "worker.tar.gz")),
        daemon=True,
    )

    with _handlers_from_before():
        worker.start()
        try:
            with pytest.raises(KeyboardInterrupt):
                _build(engine, output=engine.out / "main.tar.gz")
        finally:
            (engine.state / "release").touch()
            worker.join(30)

    assert not worker.is_alive()
    assert results == [0]
    assert _signalled(engine) == ["SIGINT"]  # the main build's start
    assert not (engine.state / "held-signalled").exists()  # never the worker's
    assert _beside(engine) == ["worker.tar.gz"]
    removed = sorted(argv[-1] for argv in engine.calls() if argv[1] == "rm")
    assert removed == [main_name, worker_name]
    assert list(engine.scratch.iterdir()) == []


def test_write_fd_writes_everything_through_partial_writes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    data = bytes(range(256)) * 40
    real_write = os.write
    calls = 0

    def write(fd: int, chunk: Any) -> int:
        nonlocal calls
        calls += 1
        if calls == 2:
            raise BlockingIOError(errno.EAGAIN, "Resource temporarily unavailable")
        return real_write(fd, bytes(chunk[:7]))

    target = tmp_path / "out.bin"
    with open(target, "wb", buffering=0) as handle, monkeypatch.context() as patch:
        patch.setattr(os, "write", write)
        container._write_fd(handle.fileno(), data)

    assert target.read_bytes() == data
    assert calls > len(data) // 7


def test_engine_output_keeps_its_place_after_the_builds_own_messages(
    engine: FakeEngine, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    # The output goes to the file descriptors behind sys.stdout and
    # sys.stderr, unflushed (a flush could wait on a full pipe and hold off
    # a signal): the build's own messages are flushed as they are written.
    monkeypatch.setenv("FAKE_START_STDOUT", "during the build\n")
    monkeypatch.setenv("FAKE_START_STDERR", "a warning from the build\n")
    monkeypatch.setenv("FAKE_RM_FAIL", "1")  # a warning of the build's own, after it
    paths = {name: tmp_path / f"{name}.txt" for name in ("stdout", "stderr")}
    streams = {name: open(path, "w", encoding="utf-8") for name, path in paths.items()}
    try:
        with monkeypatch.context() as patch:
            for name, stream in streams.items():
                patch.setattr(sys, name, stream)
            assert _build(engine) == 1
    finally:
        for stream in streams.values():
            stream.close()

    stdout = paths["stdout"].read_text().splitlines()
    assert stdout[0] == "Building in a linux/amd64 container from debian:13 with docker"
    summary = next(i for i, line in enumerate(stdout) if line.startswith("Wrote bundle"))
    assert 0 < stdout.index("during the build") < summary  # the summary comes after
    stderr = paths["stderr"].read_text().splitlines()
    assert stderr[0] == "a warning from the build"
    assert stderr[-1].startswith("Could not remove the build container")


class _ClosedTerminal(io.TextIOBase):
    """A terminal whose every write fails, as a closed pipe's does."""

    def __init__(self) -> None:
        self.failed_at: float | None = None

    def write(self, text: str) -> int:
        if self.failed_at is None:
            self.failed_at = time.monotonic()
        raise BrokenPipeError(errno.EPIPE, "Broken pipe")

    def flush(self) -> None:
        pass


@_REMOVED_EXPLICITLY
@pytest.mark.parametrize("stdout", ["stream", "pipe"])
def test_a_failed_write_stops_the_build_while_the_engine_is_silent(
    engine: FakeEngine,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    stdout: str,
) -> None:
    """start prints, then stays alive and silent for 10s. Writing its output
    fails: the build stops at once with that error, and cleans up."""
    monkeypatch.setenv("FAKE_START_STDOUT", "x" * 4096 + "\n")  # more than is held back
    monkeypatch.setenv("FAKE_START_SLEEP", "10")
    terminal: Any
    if stdout == "stream":  # no file descriptor: written through the object
        terminal = _ClosedTerminal()
    else:  # written to the file descriptor: a pipe whose reader has gone
        read_end, write_end = os.pipe()
        os.close(read_end)
        terminal = open(write_end, "w", encoding="utf-8")
    monkeypatch.setattr(sys, "stdout", terminal)  # quiet: only start writes to it
    started: list[float] = []
    real_run = container._run

    def run(argv: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        if argv[1] == "start":
            started.append(time.monotonic())
        return real_run(argv, **kwargs)

    monkeypatch.setattr(container, "_run", run)

    try:
        rc = _build(engine, output=engine.out / "server.tar.gz", quiet=True)
        stopped = time.monotonic()
    finally:
        if stdout == "pipe":
            terminal.close()

    assert rc == 1
    # From the failed write; for the pipe, from start's launch.
    if stdout == "stream":
        assert terminal.failed_at is not None
        assert stopped - terminal.failed_at < 1
    else:
        assert stopped - started[0] < 2
    assert "Broken pipe" in capsys.readouterr().err
    assert engine.commands()[-2:] == ["start", "rm"]
    assert _beside(engine) == []
    assert list(engine.scratch.iterdir()) == []


class _BlockedTerminal(io.TextIOBase):
    """A terminal that blocks every write until released (10s at most). On
    its first write it sends this process SIGINT, after delay seconds."""

    def __init__(self, delay: float) -> None:
        self.released = threading.Event()
        self.written: list[str] = []
        self.signalled_at: float | None = None
        self._delay = delay

    def write(self, text: str) -> int:
        if not self.written:
            threading.Timer(self._delay, self._signal).start()
        self.written.append(text)
        self.released.wait(10)
        return len(text)

    def flush(self) -> None:
        pass

    def _signal(self) -> None:
        self.signalled_at = time.monotonic()
        os.kill(os.getpid(), signal.SIGINT)


@_REMOVED_EXPLICITLY
@pytest.mark.parametrize(
    "when", ["at_the_first_write", "once_the_output_has_ended", "once_the_queue_is_full"]
)
def test_a_blocked_terminal_does_not_hold_up_a_signal(
    engine: FakeEngine, monkeypatch: pytest.MonkeyPatch, when: str
) -> None:
    """The terminal blocks on the first write of start's output. SIGINT comes
    then; or once start has ended, while its output waits to be written; or
    once the reader too is stuck, waiting for room to queue the output that
    start goes on printing. It still stops the build at once, and nothing
    more is written."""
    if when != "once_the_queue_is_full":
        monkeypatch.setenv("FAKE_START_STDOUT", "x" * 4096 + "\n")  # more than is held back
        terminal = _BlockedTerminal(delay=0 if when == "at_the_first_write" else 1)
    else:
        monkeypatch.setenv("FAKE_START_LINES", "1000")  # one read every 5ms, for 5s
        terminal = _BlockedTerminal(delay=1)
    monkeypatch.setattr(sys, "stdout", terminal)  # quiet: only start writes to it
    out = engine.out / "server.tar.gz"

    try:
        with _handlers_from_before():
            with pytest.raises(KeyboardInterrupt):
                _build(engine, output=out, quiet=True)
        stopped = time.monotonic()
        writers = [t for t in threading.enumerate() if t.name == "nginx-install-output"]
    finally:
        terminal.released.set()

    assert terminal.signalled_at is not None
    assert stopped - terminal.signalled_at < container._SIGNAL_GRACE_SECONDS
    assert writers and all(t.daemon for t in writers)  # the one still blocked
    for writer in writers:
        writer.join(5)
    assert len(terminal.written) == 1  # what was queued was dropped
    assert engine.commands()[-2:] == ["start", "rm"]
    assert _beside(engine) == []
    assert list(engine.scratch.iterdir()) == []


def test_sigterm_handler_only_in_the_main_thread(
    engine: FakeEngine, monkeypatch: pytest.MonkeyPatch
) -> None:
    before = (signal.getsignal(signal.SIGTERM), signal.getsignal(signal.SIGINT))
    seen: list[Any] = []
    real_run = container._run

    def run(argv: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        if argv[1] == "start":
            seen.append((signal.getsignal(signal.SIGTERM), signal.getsignal(signal.SIGINT)))
        return real_run(argv, **kwargs)

    monkeypatch.setattr(container, "_run", run)
    results: list[int] = []
    thread = threading.Thread(target=lambda: results.append(_build(engine)))
    thread.start()
    thread.join()

    assert results == [0]
    assert seen == [before]
    assert (signal.getsignal(signal.SIGTERM), signal.getsignal(signal.SIGINT)) == before


@pytest.mark.parametrize("when", ["version", "start", "log_deletion"])
def test_real_sigint_stops_a_container_build_under_asyncio_run(
    engine: FakeEngine,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    when: str,
) -> None:
    """A real Ctrl-C under asyncio.run, which alone would only cancel the main
    task, one this synchronous build never awaits. The engine sends SIGINT to
    this process, then waits 10s to be sent it in turn; the build must pass it
    on, stop, and clean up."""
    out = engine.out / "server.tar.gz"
    argv = ["build", "--container", "debian:13", "-c", str(_write_config(engine)), "-o", str(out)]
    if when == "log_deletion":
        monkeypatch.setenv("FAKE_START_FAIL", "1")
        _failed_build(engine, f"LicenseKey {LICENSE_KEY}\n")
        argv.append("--keep-failed-logs")
        logs = Path(f"{out}.logs")
        real_rmtree = shutil.rmtree

        def rmtree(path: Any, *args: Any, **kwargs: Any) -> None:
            if Path(path) == logs:
                os.kill(os.getpid(), signal.SIGINT)  # as the rejected logs are deleted
            real_rmtree(path, *args, **kwargs)

        monkeypatch.setattr(shutil, "rmtree", rmtree)
    else:
        monkeypatch.setenv("FAKE_SIGNAL_ON", when)
    before = signal.getsignal(signal.SIGINT)
    started = time.monotonic()

    with pytest.raises(KeyboardInterrupt):
        asyncio.run(cli.main(argv))

    assert time.monotonic() - started < 8
    assert signal.getsignal(signal.SIGINT) is before
    assert _signalled(engine) == ([] if when == "log_deletion" else ["SIGINT"])
    assert engine.commands() == {
        "version": ["version"],
        "start": ["version", "build", "run", "create", "cp", "start", "rm"],
        "log_deletion": ["version", "build", "run", "create", "cp", "start", "cp", "rm"],
    }[when]
    assert _beside(engine) == []  # nothing published, no staging, no rejected logs
    assert LICENSE_KEY not in capsys.readouterr().err


def test_sigint_during_publication_lets_it_finish(
    engine: FakeEngine, monkeypatch: pytest.MonkeyPatch
) -> None:
    out = engine.out / "server.tar.gz"
    real_link = os.link

    def link(src: Any, dst: Any, **kwargs: Any) -> None:
        if Path(dst) == out:
            os.kill(os.getpid(), signal.SIGINT)
        real_link(src, dst, **kwargs)

    monkeypatch.setattr(os, "link", link)

    with _handlers_from_before():
        with pytest.raises(KeyboardInterrupt):
            _build(engine, output=out)

    assert out.read_bytes() == Path(os.environ["FAKE_BUNDLE"]).read_bytes()
    assert _beside(engine) == ["server.tar.gz"]
    assert engine.commands()[-1] == "rm"


_CLI = """\
import sys
sys.path.insert(0, sys.argv[1])
from nginx_install.cli import run
raise SystemExit(run(sys.argv[2:]))
"""


def _bytes_in_pipe(fd: int) -> int:
    return int(struct.unpack("i", fcntl.ioctl(fd, termios.FIONREAD, b"\0" * 4))[0])


def test_sigint_with_stdout_a_full_pipe_exits_as_interrupted(engine: FakeEngine) -> None:
    """The CLI in a process of its own, its stdout a pipe this test never
    reads: start floods it until the output thread blocks on the full pipe.
    SIGINT then stops the build, which cleans up, and the process exits as
    interrupted: never aborted at shutdown by a lock the blocked thread holds."""
    root = Path(__file__).resolve().parents[1]
    out = engine.out / "server.tar.gz"
    env = {**os.environ, "FAKE_START_FLOOD": str(8 << 20), "TMPDIR": str(engine.scratch)}
    argv = [
        sys.executable, "-I", "-c", _CLI, str(root),
        "build", "--container", "debian:13", "-c", str(_write_config(engine)), "-o", str(out),
    ]
    errors = engine.state / "cli-stderr"
    with open(errors, "wb") as err:
        cli_proc = subprocess.Popen(
            argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=err, env=env
        )
    assert cli_proc.stdout is not None
    try:
        # Full: well past the first line, and no longer growing.
        held, since = -1, time.monotonic()
        deadline = since + 30
        while True:
            assert time.monotonic() < deadline, "stdout never filled"
            now = _bytes_in_pipe(cli_proc.stdout.fileno())
            if now != held:
                held, since = now, time.monotonic()
            elif held >= 8192 and time.monotonic() - since >= 0.5:
                break
            time.sleep(0.05)
        assert cli_proc.poll() is None
        cli_proc.send_signal(signal.SIGINT)
        status = cli_proc.wait(10)
    finally:
        if cli_proc.poll() is None:
            cli_proc.kill()
            cli_proc.wait()
        cli_proc.stdout.close()

    stderr = errors.read_text(errors="replace")
    assert status in (-signal.SIGINT, 130), (status, stderr[-2000:])
    assert "Fatal Python error" not in stderr
    assert "KeyboardInterrupt" in stderr
    assert engine.commands()[-2:] == ["start", "rm"]
    assert engine.calls()[-1][:3] == ["docker", "rm", "-f"]
    assert _beside(engine) == []  # no staging directory, nothing published
    assert list(engine.scratch.iterdir()) == []


def _write_config(engine: FakeEngine) -> Path:
    path = engine.out.parent / "server.yaml"
    path.write_text(model_dump_yaml(_config()), encoding="utf-8")
    return path


async def test_cli_container_rejects_build_dir(
    engine: FakeEngine, capsys: pytest.CaptureFixture[str]
) -> None:
    cfg = str(_write_config(engine))

    assert await cli.main(["build", "./x", "--container", "debian:13", "-c", cfg]) == 1

    assert "build directory" in capsys.readouterr().err
    assert engine.calls() == []


@pytest.mark.parametrize(
    ("argv", "message"),
    [
        (["install", "--container", "debian:13"], "only with the build action"),
        (["pack", "./x", "--container", "debian:13"], "only with the build action"),
        (["install-helper", "--container", "debian:13"], "only with the build action"),
        (["build", "--container", "debian:13", "--dry"], "no dry run"),
    ],
)
async def test_cli_container_refuses_other_actions_and_dry_runs(
    engine: FakeEngine, capsys: pytest.CaptureFixture[str], argv: list[str], message: str
) -> None:
    cfg = str(_write_config(engine))

    assert await cli.main([*argv, "-c", cfg]) == 1

    assert message in capsys.readouterr().err
    assert engine.calls() == []


async def test_cli_container_build_passes_its_options(
    engine: FakeEngine, capsys: pytest.CaptureFixture[str]
) -> None:
    cfg = str(_write_config(engine))
    out = engine.out / "x.tar.gz"

    rc = await cli.main(
        [
            "build", "--container", "debian:13", "-c", cfg, "-o", str(out),
            "--engine", "podman", "--platform", "linux/amd64", "-j", "3", "-q",
        ]
    )

    assert rc == 0
    assert out.is_file()
    assert capsys.readouterr().out == ""
    assert {argv[0] for argv in engine.calls()} == {"podman"}
    create = engine.call("create")
    assert create[4:6] == ["--platform", "linux/amd64"]
    build = engine.call("build")
    assert build[build.index("-t") + 1].startswith("nginx-install-builder:debian-13-amd64-")
    assert "--jobs 3" in create[-1]


# --- final review I10: the image and the bundle belong to this build ----------


@pytest.mark.parametrize("iid", ["", "latest", "sha256:" + "AB" * 32, "ab" * 31, "../x"])
def test_an_invalid_image_id_refuses_the_build(
    engine: FakeEngine, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
    iid: str,
) -> None:
    monkeypatch.setenv("FAKE_IID", iid)

    assert _build(engine) == 1

    assert "image ID" in capsys.readouterr().err
    assert engine.commands() == ["version", "build"]
    assert _beside(engine) == []


def test_a_bare_image_id_is_used_as_written(
    engine: FakeEngine, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("FAKE_IID", "cd" * 32)  # podman writes no sha256: prefix

    assert _build(engine) == 0

    assert engine.call("create")[-4] == "cd" * 32


@pytest.mark.parametrize(
    "overrides, problem",
    [
        ({"config_fingerprint": {"flavor": "openresty"}}, "fingerprint"),
        ({"build_env": {"os_id": "debian", "os_version_id": "13", "target_cpu": "haswell",
                        "required_cpu_features": []}}, "target_cpu"),
        ({"build_env": {"os_id": "debian", "os_version_id": "13",
                        "required_cpu_features": []}}, "target_cpu"),
    ],
)
def test_a_bundle_for_another_request_is_refused(
    engine: FakeEngine, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
    overrides: dict[str, Any], problem: str,
) -> None:
    other = _bundle(engine.out.parent / "other", **overrides)
    monkeypatch.setenv("FAKE_BUNDLE", str(other))

    assert _build(engine) == 1

    err = capsys.readouterr().err
    assert problem in err
    assert _beside(engine) == [] and engine.commands()[-1] == "rm"


def test_a_bundle_from_another_package_version_is_refused(
    engine: FakeEngine, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
) -> None:
    with monkeypatch.context() as patched:
        patched.setattr(bundle_module, "__version__", "0.0.1")
        other = _bundle(engine.out.parent / "old")
    monkeypatch.setenv("FAKE_BUNDLE", str(other))

    assert _build(engine) == 1

    err = capsys.readouterr().err
    assert "0.0.1" in err and __version__ in err
    assert _beside(engine) == []


def test_the_success_fixture_matches_its_config(engine: FakeEngine) -> None:
    clean = sanitize_config(_config())
    assert any(isinstance(i, GeoIP2Installer) and i.enabled for i in clean.installers)
    meta = read_bundle_meta(Path(os.environ["FAKE_BUNDLE"]))
    assert meta["config_fingerprint"] == cli._config_fingerprint(clean)
    assert meta["config_fingerprint"] == cli._config_fingerprint(_config())


# --- final review I5: CPU compatibility is checked for x86-64 only ------------


@pytest.mark.parametrize(
    "platform", ["linux/arm64", "linux/arm/v7", "linux/riscv64", "linux/386", "LINUX/AMD64", ""]
)
async def test_only_linux_amd64_containers_are_built(
    engine: FakeEngine, capsys: pytest.CaptureFixture[str], platform: str
) -> None:
    cfg = str(_write_config(engine))
    out = engine.out / "x.tar.gz"

    rc = await cli.main(
        ["build", "--container", "debian:13", "-c", cfg, "-o", str(out), "--platform", platform]
    )

    assert rc == 1
    assert "ISA compatibility can be checked for x86-64 only" in capsys.readouterr().err
    assert engine.calls() == [] and not out.exists()


# --- final review I12, M2: a blocked terminal holds off neither a signal nor the clean-up


class _BlockedFlush(io.TextIOBase):
    """A stdout whose flush waits, as on a full pipe nobody reads; its file
    descriptor (a file) takes the forwarded output."""

    def __init__(self, path: Path) -> None:
        self._file = open(path, "w", encoding="utf-8")  # noqa: SIM115
        self.flushes = 0

    def fileno(self) -> int:
        return self._file.fileno()

    def writable(self) -> bool:
        return True

    def write(self, text: str) -> int:
        return self._file.write(text)

    def flush(self) -> None:
        self.flushes += 1
        time.sleep(15)  # the handlers set for the build never raise


def test_a_blocked_stdout_flush_does_not_hold_off_a_signal(
    engine: FakeEngine, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setenv("FAKE_SIGNAL_ON", "start")
    blocked = _BlockedFlush(tmp_path / "stdout")
    monkeypatch.setattr(sys, "stdout", blocked)
    started = time.monotonic()

    with _handlers_from_before():
        with pytest.raises(KeyboardInterrupt):
            _build(engine, quiet=True)

    assert time.monotonic() - started < 8
    assert blocked.flushes == 0
    assert engine.commands()[-1] == "rm"
    assert _beside(engine) == []


@pytest.mark.parametrize("failure", ["start", "bundle"])
def test_clean_up_runs_before_any_warning_is_written(
    engine: FakeEngine, monkeypatch: pytest.MonkeyPatch, failure: str
) -> None:
    if failure == "start":
        monkeypatch.setenv("FAKE_START_FAIL", "1")
    else:  # refused once it is staged beside the output
        bad = engine.state / "bad.tar.gz"
        bad.write_bytes(b"not a bundle")
        monkeypatch.setenv("FAKE_BUNDLE", str(bad))
    seen: list[tuple[str, list[str], list[str]]] = []

    class Recording(io.StringIO):
        def write(self, text: str) -> int:
            seen.append((text, engine.commands(), _beside(engine)))
            return super().write(text)

    monkeypatch.setattr(sys, "stderr", Recording())

    assert _build(engine, quiet=True) == 1

    warnings = [(cmds, beside) for text, cmds, beside in seen if text.strip()]
    assert warnings  # a failure is reported
    for commands, beside in warnings:
        assert commands[-1] == "rm"  # the container was removed first
        assert beside == []  # and the staging directory


def test_fileno_of_a_stream_without_one_is_none() -> None:
    assert container._fileno(object()) is None  # type: ignore[arg-type]
    assert container._fileno(io.StringIO()) is None


# --- final review M1: the summary says when the configure stand-in was used ---


@pytest.mark.parametrize("shim", [True, False])
def test_container_summary_names_the_features_the_stand_in_dropped(
    engine: FakeEngine, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
    shim: bool,
) -> None:
    root = engine.state / "shim-fixture"
    env = {
        **synthetic_build_env(SimpleNamespace(cfg=_config())),
        "configure_cpu_shim": shim,
        "configure_cpu_missing": ["avx512f", "avx512bw"] if shim else [],
    }
    monkeypatch.setenv("FAKE_BUNDLE", str(_bundle(root, build_env=env)))

    assert _build(engine) == 0

    out = capsys.readouterr().out
    line = "  configure stand-in: used; the build machine lacks avx512f avx512bw"
    assert (line in out) is shim
    assert ("stand-in" in out) is shim


# --- final review M5: a missing installation is diagnosed ---------------------


def test_pinned_requirements_diagnose_a_missing_installation(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def requires(name: str) -> list[str]:
        raise metadata.PackageNotFoundError(name)

    monkeypatch.setattr(metadata, "requires", requires)
    with pytest.raises(ContainerConfigError, match="poetry install") as excinfo:
        pinned_requirements()
    assert "nginx-install is not installed in this Python environment" in str(excinfo.value)


def test_container_build_reports_a_missing_installation(
    engine: FakeEngine, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    def requires(name: str) -> list[str]:
        raise metadata.PackageNotFoundError(name)

    monkeypatch.setattr(metadata, "requires", requires)

    assert _build(engine) == 1

    err = capsys.readouterr().err
    assert "nginx-install is not installed in this Python environment" in err
    assert "Traceback" not in err
    assert "build" not in engine.commands()
