from __future__ import annotations

from dataclasses import dataclass
from importlib import metadata
import json
import os
from pathlib import Path
import re
import shlex
import signal
import stat
import subprocess
import sys
import tempfile
import threading
from typing import Any

import pytest
import yaml

from nginx_install import __version__, cli, container
from nginx_install.bundle import write_bundle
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
from nginx_install.installers import ExternalPluginInstaller, GeoIP2Installer
from nginx_install.utils import model_dump_yaml
from nginx_install.workspace import collect_staged_inventory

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
    ctx = prepare_build_context(tmp_path / "ctx", "debian:13")
    assert (ctx / "Dockerfile").is_file()
    assert (ctx / "src/nginx_install/keys/nginx.asc").is_file()
    assert not list(ctx.rglob("__pycache__"))
    assert not list(ctx.rglob("*.pyc"))
    meta = ctx / "src" / f"nginx_install-{__version__}.dist-info" / "METADATA"
    assert f"Version: {__version__}\n" in meta.read_text()
    assert "Name: nginx_install\n" in meta.read_text()


def test_image_tag() -> None:
    assert (
        image_tag("debian:13", "linux/amd64")
        == "nginx-install-builder:debian-13-amd64"
    )
    assert image_tag("Reg.io/Foo:1", "linux/arm64") == (
        "nginx-install-builder:reg.io-foo-1-arm64"
    )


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
TAG = "nginx-install-builder:debian-13-amd64"

# Appends each call to calls.jsonl in FAKE_ENGINE_STATE, then acts like the
# engine for the commands a container build runs.
_FAKE_ENGINE = '''\
import json
import os
from pathlib import Path
import shutil
import sys

state = Path(os.environ["FAKE_ENGINE_STATE"])
argv = sys.argv[1:]
record = {
    "argv": argv,
    "maxmind_env": sorted(k for k in os.environ if k.startswith("MAXMIND")),
}
with open(state / "calls.jsonl", "a", encoding="utf-8") as log:
    log.write(json.dumps(record) + "\\n")
command = argv[1] if len(argv) > 1 else ""
if command == "version":
    sys.exit(1 if os.environ.get("FAKE_ENGINE_DOWN") == "1" else 0)
if command == "build":
    if os.environ.get("FAKE_BUILD_FAIL") == "1":
        sys.stderr.write("E: Unable to locate package build-essential\\n")
        sys.exit(100)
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
    else:
        os.mkdir(dst)
        Path(dst, "build.log").write_text("failed\\n")
    sys.exit(0)
if command == "start":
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


def _bundle(root: Path, *, staged_text: str | None = None) -> Path:
    """A small valid bundle from the Task 8 fixture, with a build_env to summarise."""
    root.mkdir(parents=True)
    built = _published_workspace(root)
    meta = built.gen.load_meta()
    if staged_text is not None:
        (built.gen.stage_dir / "etc" / "nginx" / "geoip.conf").write_text(staged_text)
        meta["staged_files"] = collect_staged_inventory(built.gen.stage_dir)
    meta["build_env"] = {
        "os_id": "debian",
        "os_version_id": "13",
        "target_cpu": "x86-64-v2",
        "required_cpu_features": ["sse4_2", "ssse3"],
    }
    built.gen.save_meta(meta)
    return write_bundle(built.ws, built.gen, root / "bundle.tar.gz")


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
    monkeypatch.setenv("FAKE_BUNDLE", str(_bundle(tmp_path / "fixture")))
    for var in (
        "FAKE_ENGINE_DOWN", "FAKE_BUILD_FAIL", "FAKE_OS", "FAKE_START_FAIL", "FAKE_RM_FAIL",
        "MAXMIND_KEY", "MAXMIND_ID",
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


def _part(out: Path) -> Path:
    return Path(f"{out}.part")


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

    def run(argv: list[str], *, capture: bool = False) -> subprocess.CompletedProcess[str]:
        if argv[1] == "start":
            raise exc
        return real_run(argv, capture=capture)

    monkeypatch.setattr(container, "_run", run)


def test_happy_path_sequence_and_output(
    engine: FakeEngine, capsys: pytest.CaptureFixture[str]
) -> None:
    out = engine.out / "server.tar.gz"

    assert _build(engine, output=out, jobs=4) == 0

    assert engine.commands() == [
        "version", "build", "run", "create", "cp", "start", "cp", "rm"
    ]
    assert out.is_file() and not _part(out).exists()
    assert stat.S_IMODE(out.stat().st_mode) == 0o644
    assert out.read_bytes() == Path(os.environ["FAKE_BUNDLE"]).read_bytes()
    captured = (engine.state / "captured_config.yaml").read_text()
    assert LICENSE_KEY not in captured
    for argv in engine.calls():
        _assert_no_env_or_mounts(argv)

    name = _container_name(engine)
    calls = engine.calls()
    assert calls[0] == ["docker", "version"]
    assert calls[1][:6] == ["docker", "build", "--platform", "linux/amd64", "-t", TAG]
    assert calls[2] == [
        "docker", "run", "--rm", "--platform", "linux/amd64",
        "--entrypoint", "cat", TAG, "/etc/os-release",
    ]
    create = calls[3]
    assert create[:6] == ["docker", "create", "--name", name, "--platform", "linux/amd64"]
    assert "-t" not in create  # stdout is not a terminal here
    assert create[-4:-1] == [TAG, "sh", "-c"]
    script = create[-1]
    assert (
        "nginx_install build /work/build --user builder "
        "-c /opt/nginx-install-input/config.yaml" in script
    )
    assert "nginx_install pack /work/build" in script
    assert calls[4][:2] == ["docker", "cp"]
    assert calls[4][3] == f"{name}:{CONFIG_IN}"
    assert calls[5] == ["docker", "start", "-a", name]
    assert calls[6] == ["docker", "cp", f"{name}:{OUT_DIR}/bundle.tar.gz", str(_part(out))]
    assert calls[7] == ["docker", "rm", "-f", name]
    assert list(engine.scratch.iterdir()) == []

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


def test_tty_only_when_stdout_is_a_terminal(
    engine: FakeEngine, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    # capsys makes sys.stdout a capture object, never the real terminal.
    monkeypatch.setattr(sys.stdout, "isatty", lambda: True)

    assert _build(engine) == 0

    create = engine.call("create")
    assert "-t" in create[: create.index(TAG)]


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


@pytest.mark.parametrize("existing", ["output", "part", "logs"])
def test_existing_output_refused_before_engine(
    engine: FakeEngine, capsys: pytest.CaptureFixture[str], existing: str
) -> None:
    out = engine.out / "server.tar.gz"
    path = {"output": out, "part": _part(out), "logs": Path(f"{out}.logs")}[existing]
    path.write_bytes(b"keep me")

    assert _build(engine, output=out, keep_failed_logs=True) == 1

    assert "already exists" in capsys.readouterr().err
    assert path.read_bytes() == b"keep me"
    assert engine.calls() == []


def test_output_appearing_during_the_build_is_not_overwritten(
    engine: FakeEngine, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    out = engine.out / "server.tar.gz"
    real_run = container._run

    def run(argv: list[str], *, capture: bool = False) -> subprocess.CompletedProcess[str]:
        if argv[1] == "start":
            out.write_bytes(b"someone else's")
        return real_run(argv, capture=capture)

    monkeypatch.setattr(container, "_run", run)

    assert _build(engine, output=out) == 1

    assert "already exists" in capsys.readouterr().err
    assert out.read_bytes() == b"someone else's"
    assert not _part(out).exists()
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
    assert not _part(out).exists()


@pytest.mark.parametrize("keep_failed_logs", [True, False])
def test_start_failure_cleans_up_and_keeps_logs(
    engine: FakeEngine,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    keep_failed_logs: bool,
) -> None:
    monkeypatch.setenv("FAKE_START_FAIL", "1")
    out = engine.out / "server.tar.gz"
    logs = Path(f"{out}.logs")

    assert _build(engine, output=out, keep_failed_logs=keep_failed_logs) == 1

    name = _container_name(engine)
    commands = engine.commands()
    assert commands[-1] == "rm" and engine.calls()[-1] == ["docker", "rm", "-f", name]
    assert not out.exists() and not _part(out).exists()
    copy_logs = ["docker", "cp", f"{name}:/work/build/generations/.", str(logs)]
    if keep_failed_logs:
        assert engine.calls().index(copy_logs) < len(commands) - 1
        assert (logs / "build.log").is_file()
    else:
        assert copy_logs not in engine.calls()
        assert not logs.exists()
    assert "exit status 2" in capsys.readouterr().err
    for argv in engine.calls():
        _assert_no_env_or_mounts(argv)


@_REMOVED_EXPLICITLY
def test_interrupt_cleans_up(engine: FakeEngine, monkeypatch: pytest.MonkeyPatch) -> None:
    _fail_start_with(monkeypatch, KeyboardInterrupt())
    out = engine.out / "server.tar.gz"

    with pytest.raises(KeyboardInterrupt):
        _build(engine, output=out)

    assert engine.commands() == ["version", "build", "run", "create", "cp", "rm"]
    assert not out.exists() and not _part(out).exists()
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


@pytest.mark.parametrize("source", ["config_license_key", "env_maxmind_key", "proxy_password"])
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
        cfg.network.proxy = f"http://builder:{PROXY_PASSWORD}@proxy.example:3128"
    monkeypatch.setenv("FAKE_BUNDLE", str(_hostile_bundle(engine, secret)))
    out = engine.out / "server.tar.gz"

    assert _build(engine, config=cfg, output=out) == 1

    captured = capsys.readouterr()
    assert "geoip.conf" in captured.err
    assert secret not in captured.out + captured.err
    assert not out.exists() and not _part(out).exists()
    assert engine.commands()[-2:] == ["cp", "rm"]


def test_invalid_bundle_from_the_container_is_refused(
    engine: FakeEngine, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    garbage = engine.out.parent / "garbage.tar.gz"
    garbage.write_bytes(b"not a bundle")
    monkeypatch.setenv("FAKE_BUNDLE", str(garbage))
    out = engine.out / "server.tar.gz"

    assert _build(engine, output=out) == 1

    assert "corrupt or truncated" in capsys.readouterr().err
    assert not out.exists() and not _part(out).exists()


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

        def run(argv: list[str], *, capture: bool = False) -> subprocess.CompletedProcess[str]:
            proc = real_run(argv, capture=capture)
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


def _restore_sigterm(previous: Any) -> None:
    signal.signal(signal.SIGTERM, previous if previous is not None else signal.SIG_DFL)


@_REMOVED_EXPLICITLY
def test_sigterm_exits_143_after_cleaning_up(
    engine: FakeEngine, monkeypatch: pytest.MonkeyPatch
) -> None:
    real_run = container._run

    def run(argv: list[str], *, capture: bool = False) -> subprocess.CompletedProcess[str]:
        if argv[1] == "start":
            handler = signal.getsignal(signal.SIGTERM)
            assert callable(handler)
            handler(signal.SIGTERM, None)  # what a SIGTERM runs
        return real_run(argv, capture=capture)

    monkeypatch.setattr(container, "_run", run)
    out = engine.out / "server.tar.gz"

    def previous(signum: int, frame: object) -> None:
        raise AssertionError("the previous handler ran")

    saved = signal.signal(signal.SIGTERM, previous)
    try:
        with pytest.raises(SystemExit) as excinfo:
            _build(engine, output=out)
        assert signal.getsignal(signal.SIGTERM) is previous
    finally:
        _restore_sigterm(saved)

    assert excinfo.value.code == 143
    assert engine.commands() == ["version", "build", "run", "create", "cp", "rm"]
    assert not out.exists() and not _part(out).exists()
    assert list(engine.scratch.iterdir()) == []


def test_sigterm_during_cleanup_waits_for_it(
    engine: FakeEngine, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("FAKE_START_FAIL", "1")
    real_run = container._run

    def run(argv: list[str], *, capture: bool = False) -> subprocess.CompletedProcess[str]:
        if argv[1] == "rm":
            handler = signal.getsignal(signal.SIGTERM)
            assert callable(handler)
            handler(signal.SIGTERM, None)  # arrives while the container is removed
        return real_run(argv, capture=capture)

    monkeypatch.setattr(container, "_run", run)
    saved = signal.getsignal(signal.SIGTERM)
    try:
        with pytest.raises(SystemExit) as excinfo:
            _build(engine)
        assert signal.getsignal(signal.SIGTERM) == saved
    finally:
        _restore_sigterm(saved)

    assert excinfo.value.code == 143
    assert engine.commands()[-1] == "rm"  # the removal still ran


def test_sigterm_handler_only_in_the_main_thread(
    engine: FakeEngine, monkeypatch: pytest.MonkeyPatch
) -> None:
    before = signal.getsignal(signal.SIGTERM)
    seen: list[Any] = []
    real_run = container._run

    def run(argv: list[str], *, capture: bool = False) -> subprocess.CompletedProcess[str]:
        if argv[1] == "start":
            seen.append(signal.getsignal(signal.SIGTERM))
        return real_run(argv, capture=capture)

    monkeypatch.setattr(container, "_run", run)
    results: list[int] = []
    thread = threading.Thread(target=lambda: results.append(_build(engine)))
    thread.start()
    thread.join()

    assert results == [0]
    assert seen == [before]
    assert signal.getsignal(signal.SIGTERM) == before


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
            "--engine", "podman", "--platform", "linux/arm64", "-j", "3", "-q",
        ]
    )

    assert rc == 0
    assert out.is_file()
    assert capsys.readouterr().out == ""
    assert {argv[0] for argv in engine.calls()} == {"podman"}
    create = engine.call("create")
    assert create[4:6] == ["--platform", "linux/arm64"]
    assert "nginx-install-builder:debian-13-arm64" in create
    assert "--jobs 3" in create[-1]
