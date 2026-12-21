from __future__ import annotations

from collections.abc import Sequence
import dataclasses
import errno
import json
from getpass import getuser
import os
from pathlib import Path
import shutil
from typing import Any

import pytest

import nginx_install
from nginx_install import buildenv, cli, cpu, sources, workspace
from nginx_install.config import Config
from nginx_install.context import Context
from nginx_install.installers import NginxInstaller
from nginx_install.utils import model_dump_yaml
from nginx_install.workspace import Workspace, WorkspaceError, collect_staged_inventory

pytestmark = pytest.mark.real_buildenv

_BY_OPTION = {e.option: e.flag for e in cpu.ISA_EXTENSIONS}
_MARCH = {
    "-march=x86-64": {"sse", "sse2"},
    "-march=haswell": {"avx2"},
}


def _fake_features(cc: Any, flags: Sequence[str], run: Any = None) -> frozenset[str]:
    out: set[str] = set()
    for f in flags:
        out |= _MARCH.get(f, set())
        if f in _BY_OPTION:
            out.add(_BY_OPTION[f])
    return frozenset(out)


def _ctx(tmp_path: Path, configure_opts: list[str], target_cpu: str | None) -> Context:
    cfg = Config()
    cfg.installers = []
    cfg.core.configure_opts = configure_opts
    cfg.core.target_cpu = target_cpu
    return Context(cfg, tmp_path / "gen", False, False, True, getuser())


async def test_required_features_include_zlib_forced_sse42_but_not_pclmul(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    ctx = _ctx(tmp_path, ["--with-zlib=../modules/zlib"], "x86-64")
    try:
        zdir = ctx.nginx_src_dir / "../modules/zlib"
        zdir.mkdir(parents=True)
        (zdir / "Makefile").write_text(
            "CC=cc\nCFLAGS=-g -O3 -march=x86-64 -DHAS_PCLMUL -mpclmul "
            "-DHAS_SSE42 -msse4.2 -DADLER32_SIMD_SSSE3 -mssse3\n"
        )
        monkeypatch.setattr(cpu, "compiler_isa_features", _fake_features)
        assert buildenv.required_cpu_features(ctx) == [
            "sse",
            "sse2",
            "sse4_2",
            "ssse3",
        ]
    finally:
        await ctx.aclose()


async def test_required_features_include_openssl_march(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    ctx = _ctx(
        tmp_path,
        ["--with-openssl=../modules/openssl", "--with-openssl-opt=-march=haswell"],
        "x86-64",
    )
    try:
        monkeypatch.setattr(cpu, "compiler_isa_features", _fake_features)
        assert "avx2" in buildenv.required_cpu_features(ctx)
    finally:
        await ctx.aclose()


async def test_build_compiler_is_used_for_features_and_version(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    ctx = _ctx(tmp_path, [], "x86-64")
    try:
        ctx.build_compiler = ("/opt/x/bin/gcc",)
        seen: list[str] = []

        def fake_features(cc: Any, flags: Sequence[str], run: Any = None) -> frozenset[str]:
            seen.append(" ".join(cc))
            assert run == ctx.probe_compiler
            return frozenset()

        monkeypatch.setattr(cpu, "compiler_isa_features", fake_features)
        buildenv.required_cpu_features(ctx)
        assert seen and set(seen) == {"/opt/x/bin/gcc"}

        versions: list[str] = []
        monkeypatch.setattr(
            buildenv, "_compiler_version", lambda ctx, cc: versions.append(" ".join(cc)) or "v"
        )
        monkeypatch.setattr(buildenv, "_dpkg_arch", lambda: "amd64")
        monkeypatch.setattr(
            buildenv, "read_os_release", lambda *a, **k: {"ID": "debian", "VERSION_ID": "13"}
        )
        monkeypatch.setattr(buildenv, "_glibc_version", lambda: "glibc 2.41")
        monkeypatch.setattr(buildenv.platform, "machine", lambda: "x86_64")
        assert buildenv.collect_build_env(ctx)["compiler"] == "v"
        assert versions == ["/opt/x/bin/gcc"]
    finally:
        await ctx.aclose()


async def test_collect_build_env_shape(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    ctx = _ctx(tmp_path, [], None)
    try:
        monkeypatch.setattr(cpu, "compiler_isa_features", _fake_features)
        monkeypatch.setattr(
            buildenv,
            "read_os_release",
            lambda *a, **k: {
                "ID": "debian",
                "VERSION_ID": "13",
                "VERSION_CODENAME": "trixie",
            },
        )
        monkeypatch.setattr(buildenv, "_dpkg_arch", lambda: "amd64")
        monkeypatch.setattr(buildenv, "_glibc_version", lambda: "glibc 2.41")
        monkeypatch.setattr(buildenv.platform, "machine", lambda: "x86_64")
        monkeypatch.setattr(
            buildenv, "_compiler_version", lambda ctx, cc: "cc (Debian 14.2.0-19) 14.2.0"
        )
        env: dict[str, Any] = buildenv.collect_build_env(ctx)
        assert set(env) == {
            "package_version",
            "os_id",
            "os_version_id",
            "os_codename",
            "dpkg_arch",
            "machine",
            "glibc_version",
            "compiler",
            "target_cpu",
            "required_cpu_features",
            "configure_cpu_shim",
            "configure_cpu_missing",
        }
        assert env["target_cpu"] == "native"
        assert env["package_version"] == nginx_install.__version__
        assert env["os_id"] == "debian"
        assert env["dpkg_arch"] == "amd64"
    finally:
        await ctx.aclose()


def test_parse_os_release() -> None:
    text = 'ID=debian\nVERSION_ID="13"\n# c\n\nNAME="Debian GNU/Linux"\n'
    assert buildenv.parse_os_release(text) == {
        "ID": "debian",
        "VERSION_ID": "13",
        "NAME": "Debian GNU/Linux",
    }


def test_read_os_release_missing(tmp_path: Path) -> None:
    assert buildenv.read_os_release(tmp_path / "nope") == {}


def test_zlib_makefile_cflags_missing(tmp_path: Path) -> None:
    assert buildenv.zlib_makefile_cflags(tmp_path) == []


async def test_quoted_machine_flags_are_probed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    ctx = _ctx(
        tmp_path,
        [
            "--with-openssl=../modules/openssl",
            '--with-openssl-opt="-maes"',
            '--with-cc-opt="-mavx2" -O2',
        ],
        "x86-64",
    )
    try:
        seen: list[list[str]] = []

        def fake(cc: Any, flags: Sequence[str], run: Any = None) -> frozenset[str]:
            seen.append(list(flags))
            return _fake_features(cc, flags)

        monkeypatch.setattr(cpu, "compiler_isa_features", fake)
        got = buildenv.required_cpu_features(ctx)
        assert {"avx2", "aes"} <= set(got)
    finally:
        await ctx.aclose()


@pytest.mark.parametrize("cflags", ["-O3 -g", ""], ids=["nonempty", "empty"])
async def test_zlib_probed_for_compiler_default_without_machine_flags(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, cflags: str
) -> None:
    ctx = _ctx(tmp_path, ["--with-zlib=../modules/zlib"], "x86-64")
    try:
        zdir = ctx.nginx_src_dir / "../modules/zlib"
        zdir.mkdir(parents=True)
        (zdir / "Makefile").write_text(f"CFLAGS={cflags}\n")
        calls: list[list[str]] = []

        def fake(cc: Any, flags: Sequence[str], run: Any = None) -> frozenset[str]:
            calls.append(list(flags))
            return frozenset({"sse4_2"}) if not flags else frozenset()

        monkeypatch.setattr(cpu, "compiler_isa_features", fake)
        assert "sse4_2" in buildenv.required_cpu_features(ctx)
        assert [] in calls
    finally:
        await ctx.aclose()


def test_zlib_makefile_unreadable_propagates(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def boom(self: Path, *a: Any, **k: Any) -> str:
        raise PermissionError("denied")

    monkeypatch.setattr(Path, "read_text", boom)
    with pytest.raises(PermissionError):
        buildenv.zlib_makefile_cflags(tmp_path)


# ---------------------------------------------------------------------------
# Server checks: a prebuilt nginx must match this server's OS, arch and CPU
# ---------------------------------------------------------------------------


def _elf(tmp_path: Path, machine: int, name: str = "nginx") -> Path:
    path = tmp_path / name
    path.write_bytes(
        b"\x7fELF" + bytes([2, 1]) + b"\0" * 12 + machine.to_bytes(2, "little") + b"\0" * 44
    )
    return path


def _meta(**overrides: Any) -> dict[str, Any]:
    env: dict[str, Any] = {
        "package_version": nginx_install.__version__,
        "os_id": "debian",
        "os_version_id": "13",
        "dpkg_arch": "amd64",
        "machine": "x86_64",
        "glibc_version": "glibc 2.41",
        "required_cpu_features": ["avx2", "sse2"],
    }
    env.update(overrides)
    return {"build_env": env}


_DEBIAN_HOST = buildenv.HostFacts(
    os_id="debian",
    os_version_id="13",
    dpkg_arch="amd64",
    machine="x86_64",
    cpu_flags=frozenset({"fpu", "sse2", "avx2", "bmi2"}),
)


def test_matching_host_passes_without_warnings(tmp_path: Path) -> None:
    assert buildenv.check_host_matches_build(_meta(), _elf(tmp_path, 62), _DEBIAN_HOST) == []


def test_os_mismatch_message(tmp_path: Path) -> None:
    host = dataclasses.replace(_DEBIAN_HOST, os_id="ubuntu", os_version_id="24.04")
    with pytest.raises(WorkspaceError, match="built on debian 13, this server is ubuntu 24.04"):
        buildenv.check_host_matches_build(_meta(), _elf(tmp_path, 62), host)


@pytest.mark.parametrize("case", ["dpkg_arch", "elf_machine"])
def test_arch_mismatch(tmp_path: Path, case: str) -> None:
    if case == "dpkg_arch":
        host = dataclasses.replace(_DEBIAN_HOST, dpkg_arch="arm64")
        staged = _elf(tmp_path, 62)
    else:
        host = _DEBIAN_HOST
        staged = _elf(tmp_path, 183)
    with pytest.raises(WorkspaceError, match="architecture"):
        buildenv.check_host_matches_build(_meta(), staged, host)


def test_non_elf_staged_binary_is_refused(tmp_path: Path) -> None:
    staged = tmp_path / "nginx"
    staged.write_bytes(b"#!/bin/sh\necho not nginx\n")
    with pytest.raises(WorkspaceError, match="not an ELF"):
        buildenv.check_host_matches_build(_meta(), staged, _DEBIAN_HOST)


def test_missing_cpu_features_named(tmp_path: Path) -> None:
    host = dataclasses.replace(_DEBIAN_HOST, cpu_flags=frozenset({"fpu", "sse2"}))
    meta = _meta(target_cpu="haswell")
    with pytest.raises(WorkspaceError) as exc_info:
        buildenv.check_host_matches_build(meta, _elf(tmp_path, 62), host)
    msg = str(exc_info.value)
    assert "avx2" in msg
    assert "sse2" not in msg
    assert "target_cpu haswell" in msg


def test_check_order_os_before_arch_before_cpu(tmp_path: Path) -> None:
    host = buildenv.HostFacts(
        os_id="ubuntu",
        os_version_id="24.04",
        dpkg_arch="arm64",
        machine="aarch64",
        cpu_flags=frozenset(),
    )
    with pytest.raises(WorkspaceError, match="built on debian 13"):
        buildenv.check_host_matches_build(_meta(), _elf(tmp_path, 62), host)
    host = dataclasses.replace(host, os_id="debian", os_version_id="13")
    with pytest.raises(WorkspaceError, match="architecture"):
        buildenv.check_host_matches_build(_meta(), _elf(tmp_path, 62), host)


def test_old_build_without_build_env_warns(tmp_path: Path) -> None:
    staged = tmp_path / "nginx"
    staged.write_bytes(b"prebuilt-nginx")  # pre-change fixtures are not ELF
    warnings = buildenv.check_host_matches_build({}, staged, _DEBIAN_HOST)
    assert len(warnings) == 1
    assert "build environment" in warnings[0]


_REQUIRED = ("os_id", "os_version_id", "machine", "dpkg_arch", "glibc_version")


@pytest.mark.parametrize("key", [*_REQUIRED, "required_cpu_features"])
@pytest.mark.parametrize("value", ["<absent>", None, "", 13, ["x"]])
def test_incomplete_build_env_is_refused(tmp_path: Path, key: str, value: Any) -> None:
    # Only an absent build_env is a legacy build: a record missing a field
    # no longer skips that check.
    meta = _meta()
    if value == "<absent>":
        del meta["build_env"][key]
    elif key == "required_cpu_features" and value == ["x"]:
        meta["build_env"][key] = ["sse2", 5]
    else:
        meta["build_env"][key] = value
    with pytest.raises(WorkspaceError, match=key):
        buildenv.check_host_matches_build(meta, _elf(tmp_path, 62), _DEBIAN_HOST)


@pytest.mark.parametrize("env", [None, [], "debian", {"package_version": "0.2.1"}])
def test_null_or_malformed_build_env_is_refused(tmp_path: Path, env: Any) -> None:
    with pytest.raises(WorkspaceError, match="build_env"):
        buildenv.check_host_matches_build(
            {"build_env": env}, _elf(tmp_path, 62), _DEBIAN_HOST
        )


@pytest.mark.parametrize(
    "unknown", ["os_release", "dpkg_arch", "machine", "glibc_version"]
)
async def test_build_fails_rather_than_record_an_unknown_fact(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, unknown: str
) -> None:
    ctx = _ctx(tmp_path, [], "x86-64")
    try:
        monkeypatch.setattr(cpu, "compiler_isa_features", _fake_features)
        monkeypatch.setattr(buildenv, "_compiler_version", lambda ctx, cc: "cc 14")
        osr = {"ID": "debian", "VERSION_ID": "13"}
        monkeypatch.setattr(
            buildenv, "read_os_release", lambda *a, **k: {} if unknown == "os_release" else osr
        )
        monkeypatch.setattr(
            buildenv, "_dpkg_arch", lambda: None if unknown == "dpkg_arch" else "amd64"
        )
        monkeypatch.setattr(
            buildenv.platform, "machine", lambda: "" if unknown == "machine" else "x86_64"
        )
        monkeypatch.setattr(
            buildenv, "_glibc_version", lambda: None if unknown == "glibc_version" else "glibc 2.41"
        )
        with pytest.raises(WorkspaceError, match="could not learn"):
            buildenv.collect_build_env(ctx)
    finally:
        await ctx.aclose()


async def test_install_refuses_a_null_build_env_before_host_change(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    ws_dir, cfg_path = _prebuilt_workspace(tmp_path, _meta()["build_env"])
    gen = Workspace.open_or_create(ws_dir, allow_create=False).get_current_generation()
    assert gen is not None
    meta = gen.load_meta()
    meta["build_env"] = None
    gen.save_meta(meta)
    host_actions = _record_host_actions(monkeypatch)
    monkeypatch.setattr(buildenv, "current_host_facts", lambda **_: _DEBIAN_HOST)

    for extra in (["--keep-build"], ["--dry"]):
        argv = ["install", str(ws_dir), "--no-build", *extra, "-c", str(cfg_path), "-q"]
        assert await cli.main(argv) == 1
        assert "build_env" in capsys.readouterr().err
    assert host_actions == []


def test_package_version_difference_warns(tmp_path: Path) -> None:
    meta = _meta(package_version="0.0.1-old")
    warnings = buildenv.check_host_matches_build(meta, _elf(tmp_path, 62), _DEBIAN_HOST)
    assert len(warnings) == 1
    assert "0.0.1-old" in warnings[0]
    assert nginx_install.__version__ in warnings[0]


def test_elf_machine_honours_byte_order(tmp_path: Path) -> None:
    assert sources.elf_machine(_elf(tmp_path, 183)) == 183
    big = tmp_path / "big"
    big.write_bytes(b"\x7fELF" + bytes([2, 2]) + b"\0" * 12 + (21).to_bytes(2, "big") + b"\0" * 44)
    assert sources.elf_machine(big) == 21
    for name, data in (("text", b"#!/bin/sh\n" + b"\0" * 64), ("short", b"\x7fELF\x02\x01")):
        bad = tmp_path / name
        bad.write_bytes(data)
        with pytest.raises(ValueError):
            sources.elf_machine(bad)


def test_current_host_facts_reads_sources(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        buildenv, "read_os_release", lambda *a, **k: {"ID": "ubuntu", "VERSION_ID": "26.04"}
    )
    monkeypatch.setattr(buildenv, "_dpkg_arch", lambda: "amd64")
    monkeypatch.setattr(buildenv.platform, "machine", lambda: "x86_64")
    monkeypatch.setattr(cpu, "cpuinfo_flags", lambda *a, **k: frozenset({"avx2"}))
    assert buildenv.current_host_facts() == buildenv.HostFacts(
        os_id="ubuntu",
        os_version_id="26.04",
        dpkg_arch="amd64",
        machine="x86_64",
        cpu_flags=frozenset({"avx2"}),
    )


def test_current_host_facts_tolerates_missing_files(monkeypatch: pytest.MonkeyPatch) -> None:
    def no_cpuinfo(*a: Any, **k: Any) -> frozenset[str]:
        raise FileNotFoundError("/proc/cpuinfo")

    monkeypatch.setattr(buildenv, "read_os_release", lambda *a, **k: {})
    monkeypatch.setattr(buildenv, "_dpkg_arch", lambda: None)
    monkeypatch.setattr(buildenv.platform, "machine", lambda: "arm64")
    monkeypatch.setattr(cpu, "cpuinfo_flags", no_cpuinfo)
    facts = buildenv.current_host_facts()
    assert (facts.os_id, facts.os_version_id, facts.dpkg_arch) == ("", "", None)
    assert facts.cpu_flags is None


def test_unreadable_cpu_flags_refused_only_when_features_required(tmp_path: Path) -> None:
    host = dataclasses.replace(_DEBIAN_HOST, cpu_flags=None)
    with pytest.raises(
        WorkspaceError,
        match=(
            "could not read this server's CPU flags from /proc/cpuinfo; "
            "the build requires avx2, sse2"
        ),
    ):
        buildenv.check_host_matches_build(_meta(), _elf(tmp_path, 62), host)
    meta = _meta(required_cpu_features=[])
    assert buildenv.check_host_matches_build(meta, _elf(tmp_path, 62), host) == []


def _prebuilt_workspace(
    tmp_path: Path, build_env: dict[str, Any] | None, *, pre_branch_fingerprint: bool = False
) -> tuple[Path, Path]:
    """A published, built generation like tests/test_installer.py's prebuilt setup."""
    ws_dir = tmp_path / "prebuilt_ws"
    ws = Workspace.open_or_create(ws_dir)
    cfg = Config()
    cfg.core.sbin_path = Path("/usr/sbin/nginx")
    cfg.installers = []
    cfg_path = tmp_path / "config.yaml"
    cfg_path.write_text(model_dump_yaml(cfg), encoding="utf-8")

    fingerprint = cli._config_fingerprint(cfg)
    if pre_branch_fingerprint:
        fingerprint.pop("target_cpu")
    gen = ws.create_generation({"config_fingerprint": fingerprint})
    staged_bin = gen.stage_dir / "usr" / "sbin" / "nginx"
    staged_bin.parent.mkdir(parents=True, exist_ok=True)
    _elf(staged_bin.parent, 62)
    os.chmod(staged_bin, 0o755)
    meta = gen.load_meta()
    meta["state"] = "built"
    meta["staged_files"] = collect_staged_inventory(gen.stage_dir)
    if build_env is not None:
        meta["build_env"] = build_env
    gen.save_meta(meta)
    ws.publish_generation(gen.gen_id)
    return ws_dir, cfg_path


def _record_host_actions(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    host_actions: list[str] = []

    async def _fail_prepare(self: Any, ctx: Context) -> None:
        raise AssertionError("prepare() must not run for install --no-build")

    async def _fail_build(self: Any, ctx: Context) -> None:
        raise AssertionError("build() must not run for install --no-build")

    async def _fake_host_action(self: Any, action: str, payload: dict[str, Any]) -> dict[str, Any]:
        host_actions.append(action)
        return {"status": "ok"}

    monkeypatch.setattr(NginxInstaller, "prepare", _fail_prepare)
    monkeypatch.setattr(NginxInstaller, "build", _fail_build)
    monkeypatch.setattr(Context, "run_host_action", _fake_host_action)
    return host_actions


def _tree_state(root: Path) -> dict[str, tuple[int, int]]:
    return {
        str(p.relative_to(root)): (p.stat().st_size, p.stat().st_mtime_ns)
        for p in sorted(root.rglob("*"))
    }


async def test_install_refuses_mismatched_build_before_host_change(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    ubuntu_env = _meta(os_id="ubuntu", os_version_id="24.04")["build_env"]
    ws_dir, cfg_path = _prebuilt_workspace(tmp_path, ubuntu_env)
    host_actions = _record_host_actions(monkeypatch)
    monkeypatch.setattr(buildenv, "current_host_facts", lambda **_: _DEBIAN_HOST)
    base = ["install", str(ws_dir), "--no-build", "--keep-build", "-c", str(cfg_path), "-q"]

    rc = await cli.main(base)
    assert rc == 1
    assert host_actions == []
    assert "built on ubuntu 24.04, this server is debian 13" in capsys.readouterr().err

    before = _tree_state(ws_dir)

    def _no_lock(*a: Any, **k: Any) -> Any:
        raise AssertionError("--dry must not take the workspace lock")

    with monkeypatch.context() as m:
        m.setattr(workspace.WorkspaceLock, "acquire", _no_lock)
        rc_dry = await cli.main([*base, "--dry"])
        assert rc_dry == 1
        assert host_actions == []
        assert "built on ubuntu 24.04, this server is debian 13" in capsys.readouterr().err

        # The same workspace passes on a matching server, in --dry and for real.
        # (The fake replaces run_host_action's own dry-run guard, so it records.)
        ubuntu_host = dataclasses.replace(_DEBIAN_HOST, os_id="ubuntu", os_version_id="24.04")
        m.setattr(buildenv, "current_host_facts", lambda **_: ubuntu_host)
        assert await cli.main([*base, "--dry"]) == 0
        host_actions.clear()
    assert _tree_state(ws_dir) == before

    monkeypatch.setattr(buildenv, "current_host_facts", lambda **_: ubuntu_host)
    assert await cli.main(base) == 0
    assert "deploy" in host_actions


async def test_install_without_build_env_warns_once(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    ws_dir, cfg_path = _prebuilt_workspace(tmp_path, None)
    host_actions = _record_host_actions(monkeypatch)
    monkeypatch.setattr(buildenv, "current_host_facts", lambda **_: _DEBIAN_HOST)

    base = ["install", str(ws_dir), "--no-build", "--keep-build", "-c", str(cfg_path)]
    assert await cli.main(base) == 0
    assert "deploy" in host_actions
    assert capsys.readouterr().err.count("build environment") == 1

    assert await cli.main([*base, "-q"]) == 0
    assert "build environment" not in capsys.readouterr().err


_LOCK_FILES = (workspace.WORKSPACE_LOCK, workspace.WORKSPACE_OP_LOCK)


async def test_dry_run_creates_no_lock_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    ws_dir, cfg_path = _prebuilt_workspace(tmp_path, _meta()["build_env"])
    for name in _LOCK_FILES:
        (ws_dir / name).unlink(missing_ok=True)
    before = _tree_state(ws_dir)
    _record_host_actions(monkeypatch)

    def _forbidden(*a: Any, **k: Any) -> Any:
        raise AssertionError("--dry must not lock the workspace")

    monkeypatch.setattr(workspace.fcntl, "flock", _forbidden)
    monkeypatch.setattr(workspace.WorkspaceLock, "acquire", _forbidden)
    argv = ["install", str(ws_dir), "--no-build", "--dry", "-c", str(cfg_path), "-q"]

    ubuntu_host = dataclasses.replace(_DEBIAN_HOST, os_id="ubuntu", os_version_id="24.04")
    monkeypatch.setattr(buildenv, "current_host_facts", lambda **_: ubuntu_host)
    assert await cli.main(argv) == 1
    assert "built on debian 13, this server is ubuntu 24.04" in capsys.readouterr().err

    monkeypatch.setattr(buildenv, "current_host_facts", lambda **_: _DEBIAN_HOST)
    assert await cli.main(argv) == 0

    assert not any((ws_dir / name).exists() for name in _LOCK_FILES)
    assert _tree_state(ws_dir) == before


_AS_ROOT = pytest.mark.skipif(os.geteuid() == 0, reason="root ignores file permissions")
_SKIPPED = "prebuilt checks were skipped in the dry run"


@pytest.mark.parametrize(
    "failure",
    [
        pytest.param("unreadable_workspace", marks=_AS_ROOT),
        pytest.param("unreadable_marker", marks=_AS_ROOT),
        pytest.param("unreadable_meta", marks=_AS_ROOT),
        pytest.param("unreadable_staged_binary", marks=_AS_ROOT),
        pytest.param("unreadable_stage_dir", marks=_AS_ROOT),
        pytest.param("unreadable_stage_root", marks=_AS_ROOT),
        pytest.param("unreadable_generations", marks=_AS_ROOT),
        "elf_read_error",
    ],
)
async def test_dry_run_read_failures_warn_and_continue(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    failure: str,
) -> None:
    ws_dir, cfg_path = _prebuilt_workspace(tmp_path, _meta()["build_env"])
    gen = Workspace.open_or_create(ws_dir, allow_create=False).get_current_generation()
    assert gen is not None
    _record_host_actions(monkeypatch)
    monkeypatch.setattr(buildenv, "current_host_facts", lambda **_: _DEBIAN_HOST)
    argv = ["install", str(ws_dir), "--no-build", "--dry", "-c", str(cfg_path)]

    unreadable = {
        "unreadable_workspace": ws_dir,
        "unreadable_marker": ws_dir / workspace.WORKSPACE_MARKER,
        "unreadable_meta": gen.meta_path,
        "unreadable_staged_binary": gen.stage_dir / "usr" / "sbin" / "nginx",
        "unreadable_stage_dir": gen.stage_dir / "usr" / "sbin",
        "unreadable_stage_root": gen.stage_dir,
        "unreadable_generations": gen.root.parent,
    }.get(failure)
    if failure == "elf_read_error":

        def _unreadable_elf(path: Path) -> int:
            raise PermissionError(13, "Permission denied", str(path))

        monkeypatch.setattr(buildenv, "elf_machine", _unreadable_elf)

    mode = unreadable.stat().st_mode if unreadable is not None else 0
    if unreadable is not None:
        unreadable.chmod(0)
    try:
        assert await cli.main(argv) == 0
        assert capsys.readouterr().err.count(_SKIPPED) == 1
        assert await cli.main([*argv, "-q"]) == 0
        assert _SKIPPED not in capsys.readouterr().err
    finally:
        if unreadable is not None:
            unreadable.chmod(mode)


@pytest.mark.parametrize(
    "failure",
    [
        "invalid_marker_json",
        "invalid_marker_format",
        "unrecorded_current",
        "dangling_generation",
        "missing_meta",
        "invalid_meta_json",
    ],
)
async def test_dry_run_refuses_a_structurally_invalid_workspace(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    failure: str,
) -> None:
    # Read-only inspection has shown the workspace cannot be installed: the
    # dry run says so (even with -q) instead of skipping its checks.
    ws_dir, cfg_path = _prebuilt_workspace(tmp_path, _meta()["build_env"])
    gen = Workspace.open_or_create(ws_dir, allow_create=False).get_current_generation()
    assert gen is not None
    host_actions = _record_host_actions(monkeypatch)
    monkeypatch.setattr(buildenv, "current_host_facts", lambda **_: _DEBIAN_HOST)
    marker = ws_dir / workspace.WORKSPACE_MARKER
    if failure == "invalid_marker_json":
        marker.write_text("{", encoding="utf-8")
    elif failure == "invalid_marker_format":
        marker.write_text('{"owner": "someone"}', encoding="utf-8")
    elif failure == "unrecorded_current":
        data = json.loads(marker.read_text())
        data["generations"] = []
        marker.write_text(json.dumps(data), encoding="utf-8")
    elif failure == "dangling_generation":
        shutil.rmtree(gen.root)
    elif failure == "missing_meta":
        gen.meta_path.unlink()
    else:
        gen.meta_path.write_text("not json", encoding="utf-8")

    for quiet in ([], ["-q"]):
        argv = ["install", str(ws_dir), "--no-build", "--dry", "-c", str(cfg_path), *quiet]
        assert await cli.main(argv) == 1
        err = capsys.readouterr().err
        assert "An error occurred" in err
        assert _SKIPPED not in err
    assert host_actions == []


@pytest.mark.parametrize(
    "failure",
    [
        "dangling_generation",
        "missing_meta",
        "elf_read_error",
        pytest.param("unreadable_stage_dir", marks=_AS_ROOT),
    ],
)
async def test_read_failures_still_refuse_a_real_install(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, failure: str
) -> None:
    ws_dir, cfg_path = _prebuilt_workspace(tmp_path, _meta()["build_env"])
    gen = Workspace.open_or_create(ws_dir, allow_create=False).get_current_generation()
    assert gen is not None
    host_actions = _record_host_actions(monkeypatch)
    monkeypatch.setattr(buildenv, "current_host_facts", lambda **_: _DEBIAN_HOST)
    locked = gen.stage_dir / "usr" / "sbin"
    if failure == "dangling_generation":
        shutil.rmtree(gen.root)
    elif failure == "missing_meta":
        gen.meta_path.unlink()
    elif failure == "elf_read_error":

        def _unreadable_elf(path: Path) -> int:
            raise PermissionError(13, "Permission denied", str(path))

        monkeypatch.setattr(buildenv, "elf_machine", _unreadable_elf)
    else:
        locked.chmod(0)
    argv = ["install", str(ws_dir), "--no-build", "--keep-build", "-c", str(cfg_path), "-q"]
    try:
        assert await cli.main(argv) == 1
    finally:
        if failure == "unreadable_stage_dir":
            locked.chmod(0o755)
    assert host_actions == []


@pytest.mark.parametrize(
    "entry", ["malformed_path", "symlinked_parent", "overlong_name", "overlong_dir"]
)
async def test_dry_run_invalid_inventory_still_refuses(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    entry: str,
) -> None:
    ws_dir, cfg_path = _prebuilt_workspace(tmp_path, _meta()["build_env"])
    gen = Workspace.open_or_create(ws_dir, allow_create=False).get_current_generation()
    assert gen is not None
    # Outside the stage directory and unreadable: following the entry must
    # not turn the refusal into a skipped check.
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "f").write_bytes(b"x")
    meta = gen.load_meta()
    record = {"kind": "file", "sha256": "0" * 64, "size": 1}
    if entry == "malformed_path":
        # stage -> gen -> generations -> prebuilt_ws -> tmp_path
        meta["staged_files"]["../../../../outside/f"] = record
        expected = "Invalid host path"
    elif entry == "symlinked_parent":
        (gen.stage_dir / "usr" / "evil").symlink_to(outside)
        meta["staged_files"]["/usr/evil/f"] = record
        expected = "symlinked"
    elif entry == "overlong_name":
        meta["staged_files"]["/usr/" + "x" * 300] = record
        expected = "too long"
    else:
        meta["staged_files"]["/usr/" + "x" * 300 + "/f"] = record
        expected = "too long"
    gen.save_meta(meta)
    _record_host_actions(monkeypatch)
    monkeypatch.setattr(buildenv, "current_host_facts", lambda **_: _DEBIAN_HOST)

    outside.chmod(0)
    try:
        for extra in (["--dry"], ["--keep-build"]):
            argv = ["install", str(ws_dir), "--no-build", *extra, "-c", str(cfg_path), "-q"]
            assert await cli.main(argv) == 1
            err = capsys.readouterr().err
            assert expected in err
            assert _SKIPPED not in err
    finally:
        outside.chmod(0o755)


def test_verify_staged_inventory_separates_read_failures(tmp_path: Path) -> None:
    stage = tmp_path / "stage"
    (stage / "usr" / "sbin").mkdir(parents=True)
    _elf(stage / "usr" / "sbin", 62)
    inventory = collect_staged_inventory(stage)

    outside = tmp_path / "outside"
    outside.mkdir()
    (stage / "usr" / "evil").symlink_to(outside)
    bad = {**inventory, "/usr/evil/f": {"kind": "file", "sha256": "0" * 64, "size": 1}}
    with pytest.raises(WorkspaceError, match="symlinked") as exc_info:
        workspace.verify_staged_inventory(stage, bad)
    assert not isinstance(exc_info.value, workspace.WorkspaceReadError)
    (stage / "usr" / "evil").unlink()

    for name in ("/usr/" + "x" * 300, "/usr/" + "x" * 300 + "/f"):
        overlong = {**inventory, name: {"kind": "file", "sha256": "0" * 64, "size": 1}}
        with pytest.raises(WorkspaceError, match="too long") as exc_info:
            workspace.verify_staged_inventory(stage, overlong)
        assert not isinstance(exc_info.value, workspace.WorkspaceReadError)

    if os.geteuid() == 0:
        return  # root ignores file permissions
    for locked in (stage / "usr" / "sbin", stage / "usr", stage / "usr" / "sbin" / "nginx"):
        mode = locked.stat().st_mode
        locked.chmod(0)
        try:
            with pytest.raises(workspace.WorkspaceReadError):
                workspace.verify_staged_inventory(stage, inventory)
        finally:
            locked.chmod(mode)


@pytest.mark.parametrize("failure", ["inventory", "fingerprint", "os"])
async def test_dry_run_validation_failures_still_refuse(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    failure: str,
) -> None:
    ws_dir, cfg_path = _prebuilt_workspace(tmp_path, _meta()["build_env"])
    gen = Workspace.open_or_create(ws_dir, allow_create=False).get_current_generation()
    assert gen is not None
    _record_host_actions(monkeypatch)
    host = _DEBIAN_HOST
    if failure == "inventory":
        staged = gen.stage_dir / "usr" / "sbin" / "nginx"
        staged.write_bytes(staged.read_bytes() + b"tampered")
    elif failure == "fingerprint":
        cfg = Config()
        cfg.core.sbin_path = Path("/usr/local/sbin/nginx")
        cfg.installers = []
        cfg_path.write_text(model_dump_yaml(cfg), encoding="utf-8")
    else:
        host = dataclasses.replace(_DEBIAN_HOST, os_id="ubuntu", os_version_id="24.04")
    monkeypatch.setattr(buildenv, "current_host_facts", lambda **_: host)

    argv = ["install", str(ws_dir), "--no-build", "--dry", "-c", str(cfg_path)]
    assert await cli.main(argv) == 1
    assert _SKIPPED not in capsys.readouterr().err


# A regular file is a bundle from pack, checked in --dry as in a real run:
# see tests/test_bundle.py::test_install_from_truncated_bundle_fails_before_host_change.
@pytest.mark.parametrize("kind", ["legacy_dir", "missing_dir"])
async def test_dry_run_on_readable_dir_without_marker_is_silent(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    kind: str,
) -> None:
    build_dir = tmp_path / "legacy_build"
    if kind == "legacy_dir":
        build_dir.mkdir()
        (build_dir / "keep.bin").write_bytes(b"keep")
    cfg = Config()
    cfg.installers = []
    cfg_path = tmp_path / "config.yaml"
    cfg_path.write_text(model_dump_yaml(cfg), encoding="utf-8")
    _record_host_actions(monkeypatch)

    def _no_host_facts(**_: Any) -> buildenv.HostFacts:
        raise AssertionError("a directory without a marker has nothing to check")

    monkeypatch.setattr(buildenv, "current_host_facts", _no_host_facts)
    argv = ["install", str(build_dir), "--no-build", "--dry", "-c", str(cfg_path)]
    assert await cli.main(argv) == 0
    assert "Warning" not in capsys.readouterr().err


async def test_pre_branch_workspace_without_target_cpu_or_build_env_installs(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    ws_dir, cfg_path = _prebuilt_workspace(tmp_path, None, pre_branch_fingerprint=True)
    gen = Workspace.open_or_create(ws_dir, allow_create=False).get_current_generation()
    assert gen is not None
    meta = gen.load_meta()
    assert "target_cpu" not in meta["config_fingerprint"]
    assert "build_env" not in meta
    host_actions = _record_host_actions(monkeypatch)
    monkeypatch.setattr(buildenv, "current_host_facts", lambda **_: _DEBIAN_HOST)

    argv = ["install", str(ws_dir), "--no-build", "--keep-build", "-c", str(cfg_path)]
    assert await cli.main(argv) == 0
    assert "deploy" in host_actions
    err = capsys.readouterr().err
    assert err.count("Warning:") == 1
    assert err.count("build environment") == 1


def test_unknown_host_arch_refused_when_build_records_one(tmp_path: Path) -> None:
    host = dataclasses.replace(_DEBIAN_HOST, dpkg_arch=None)
    with pytest.raises(WorkspaceError) as exc_info:
        buildenv.check_host_matches_build(_meta(), _elf(tmp_path, 62), host)
    msg = str(exc_info.value)
    assert "could not determine this server's architecture" in msg
    assert "dpkg --print-architecture" in msg
    assert "amd64" in msg

    warnings = buildenv.check_host_matches_build(_meta(), _elf(tmp_path, 62), host, dry=True)
    assert len(warnings) == 1
    assert "architecture" in warnings[0] and "amd64" in warnings[0]


def test_elf_read_error_is_not_a_validation_failure(tmp_path: Path) -> None:
    with pytest.raises(OSError):
        buildenv.check_host_matches_build(_meta(), tmp_path / "absent", _DEBIAN_HOST)


def _host_files(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, os_release: str, cpuinfo: str
) -> None:
    (tmp_path / "os-release").write_text(os_release, encoding="utf-8")
    (tmp_path / "cpuinfo").write_text(cpuinfo, encoding="utf-8")
    monkeypatch.setattr(buildenv, "_OS_RELEASE", tmp_path / "os-release")
    monkeypatch.setattr(buildenv, "_CPUINFO", tmp_path / "cpuinfo")


@pytest.mark.parametrize(
    ("machine", "dpkg_arch"), [("x86_64", "amd64"), ("aarch64", "arm64"), ("riscv64", None)]
)
def test_current_host_facts_dry_starts_no_subprocess(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, machine: str, dpkg_arch: str | None
) -> None:
    _host_files(
        tmp_path, monkeypatch, 'ID=debian\nVERSION_ID="13"\n', "flags\t\t: fpu sse2\n"
    )

    def _no_dpkg() -> str | None:
        raise AssertionError("a dry run must not run dpkg")

    monkeypatch.setattr(buildenv, "_dpkg_arch", _no_dpkg)
    monkeypatch.setattr(buildenv.platform, "machine", lambda: machine)
    assert buildenv.current_host_facts(dry=True) == buildenv.HostFacts(
        os_id="debian",
        os_version_id="13",
        dpkg_arch=dpkg_arch,
        machine=machine,
        cpu_flags=frozenset({"fpu", "sse2"}),
    )


def test_cpu_check_uses_flags_common_to_all_processors(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _host_files(
        tmp_path,
        monkeypatch,
        'ID=debian\nVERSION_ID="13"\n',
        "processor\t: 0\nflags\t\t: fpu sse2 avx2\n\n"
        "processor\t: 1\nflags\t\t: fpu sse2\n",
    )
    monkeypatch.setattr(buildenv.platform, "machine", lambda: "x86_64")
    host = buildenv.current_host_facts(dry=True)
    with pytest.raises(WorkspaceError, match="lacks avx2 required"):
        buildenv.check_host_matches_build(_meta(), _elf(tmp_path, 62), host)


def _raise_eio(*_: Any, **__: Any) -> Any:
    raise OSError(errno.EIO, "Input/output error")


def _named(path: Any, name: str) -> bool:
    return isinstance(path, (str, os.PathLike)) and os.path.basename(os.fspath(path)) == name


def _fail_lookup(monkeypatch: pytest.MonkeyPatch, name: str, *, times: int | None = None) -> None:
    """Fail with EIO the stat, lstat or open lookups of a path called name.

    With times, only that many lookups fail; later ones succeed.
    """
    real = {fn: getattr(os, fn) for fn in ("stat", "lstat", "open")}
    failed = 0

    def _wrap(fn: str) -> Any:
        def _lookup(path: Any, *a: Any, **k: Any) -> Any:
            nonlocal failed
            if _named(path, name) and (times is None or failed < times):
                failed += 1
                _raise_eio()
            return real[fn](path, *a, **k)

        return _lookup

    for fn in real:
        monkeypatch.setattr(os, fn, _wrap(fn))


def _fail_read(monkeypatch: pytest.MonkeyPatch, name: str) -> None:
    """Let a file called name open, then fail reading it with EIO."""
    real_open, real_read, real_close = os.open, os.read, os.close
    opened: set[int] = set()

    def _open(path: Any, *a: Any, **k: Any) -> int:
        fd = real_open(path, *a, **k)
        if _named(path, name):
            opened.add(fd)
        return fd

    def _read(fd: int, *a: Any, **k: Any) -> bytes:
        if fd in opened:
            _raise_eio()
        return real_read(fd, *a, **k)

    def _close(fd: int) -> None:
        opened.discard(fd)
        real_close(fd)

    monkeypatch.setattr(os, "open", _open)
    monkeypatch.setattr(os, "read", _read)
    monkeypatch.setattr(os, "close", _close)


@pytest.mark.parametrize(
    "where",
    [
        "marker_lookup",
        "marker_read",
        "marker_is_directory",
        "meta_lookup",
        "meta_read",
        "meta_is_directory",
        "meta_is_fifo",
        "meta_is_symlink",
        "meta_parent_is_file",
        "generation_lookup",
        "generation_lookup_once",
        "generation_is_file",
        "generation_is_symlink",
        "staged_file",
        "elf_header",
        "root",
    ],
)
async def test_dry_run_other_os_errors_refuse(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    where: str,
) -> None:
    """Only a permission problem lets --dry skip the checks; other OS errors refuse."""
    ws_dir, cfg_path = _prebuilt_workspace(tmp_path, _meta()["build_env"])
    gen = Workspace.open_or_create(ws_dir, allow_create=False).get_current_generation()
    assert gen is not None
    _record_host_actions(monkeypatch)
    monkeypatch.setattr(buildenv, "current_host_facts", lambda **_: _DEBIAN_HOST)
    build_dir = ws_dir
    expected = "Input/output error"
    target, _, step = where.partition("_")
    path = {
        "marker": ws_dir / workspace.WORKSPACE_MARKER,
        "meta": gen.meta_path,
        "generation": gen.root,
    }.get(target)
    moved_gen = tmp_path / "moved_gen"
    if step in ("lookup", "lookup_once"):
        assert path is not None
        # lookup_once: a single failing lookup must not be retried away.
        _fail_lookup(monkeypatch, path.name, times=1 if step == "lookup_once" else None)
    elif step == "read":
        assert path is not None
        _fail_read(monkeypatch, path.name)
    elif step == "parent_is_file":
        # The generation directory is found, then turns into a regular file
        # before meta.json is opened: ENOTDIR is not "missing".
        real_open = os.open

        def _open(p: Any, *a: Any, **k: Any) -> int:
            if _named(p, workspace.META_FILENAME) and not moved_gen.exists():
                gen.root.rename(moved_gen)
                gen.root.write_bytes(b"not a directory")
            return real_open(p, *a, **k)

        monkeypatch.setattr(os, "open", _open)
        expected = "Not a directory"
    elif step.startswith("is_") and target == "generation":
        gen.root.rename(moved_gen)
        if step == "is_file":
            gen.root.write_bytes(b"not a directory")
            expected = "not a directory"
        else:
            gen.root.symlink_to(moved_gen, target_is_directory=True)
            expected = "symlinked"
    elif step.startswith("is_"):
        assert path is not None
        path.unlink()
        if step == "is_directory":
            path.mkdir()
            expected = "Is a directory"
        elif step == "is_fifo":
            os.mkfifo(path)
            expected = "Not a regular file"
        else:
            path.symlink_to(tmp_path / "elsewhere.json")
            expected = "symlinked"
    elif where == "staged_file":
        monkeypatch.setattr(workspace, "sha256_file", _raise_eio)
    elif where == "elf_header":
        monkeypatch.setattr(buildenv, "elf_machine", _raise_eio)
    else:
        build_dir = tmp_path / ("x" * 300)
        expected = "too long"

    argv = ["install", str(build_dir), "--no-build", "--dry", "-c", str(cfg_path), "-q"]
    assert await cli.main(argv) == 1
    err = capsys.readouterr().err
    assert expected in err
    assert _SKIPPED not in err


def test_only_the_marker_treats_enotdir_as_missing(tmp_path: Path) -> None:
    not_a_dir = tmp_path / "file"
    not_a_dir.write_bytes(b"x")
    with pytest.raises(workspace.WorkspaceMissingError):
        workspace._read_marker_json(not_a_dir)

    (tmp_path / workspace.GENERATIONS_DIR).mkdir()
    gen = workspace.Generation(tmp_path, "gen-x")
    gen.root.write_bytes(b"x")
    with pytest.raises(WorkspaceError, match="Not a directory") as exc_info:
        gen.load_meta()
    assert not isinstance(exc_info.value, workspace.WorkspaceMissingError)
    assert isinstance(exc_info.value.__cause__, NotADirectoryError)


def _vanish_when_read(monkeypatch: pytest.MonkeyPatch, path: Path) -> None:
    """Delete path once a lookup has found it, or just before it is opened."""
    real_stat, real_open = os.stat, os.open

    def _stat(p: Any, *a: Any, **k: Any) -> os.stat_result:
        result = real_stat(p, *a, **k)
        if _named(p, path.name):
            path.unlink(missing_ok=True)
        return result

    def _open(p: Any, *a: Any, **k: Any) -> int:
        if _named(p, path.name):
            path.unlink(missing_ok=True)
        return real_open(p, *a, **k)

    monkeypatch.setattr(os, "stat", _stat)
    monkeypatch.setattr(os, "open", _open)


@pytest.mark.parametrize("target", ["marker", "meta"])
async def test_dry_run_file_vanishing_mid_read_counts_as_missing(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    target: str,
) -> None:
    """A marker gone by the time it is read is missing: nothing to check. A
    meta.json gone then leaves a generation that cannot be installed, which
    the dry run refuses as the real run would."""
    ws_dir, cfg_path = _prebuilt_workspace(tmp_path, _meta()["build_env"])
    gen = Workspace.open_or_create(ws_dir, allow_create=False).get_current_generation()
    assert gen is not None
    _record_host_actions(monkeypatch)
    facts_calls: list[bool] = []

    def _host_facts(**_: Any) -> buildenv.HostFacts:
        facts_calls.append(True)
        return _DEBIAN_HOST

    monkeypatch.setattr(buildenv, "current_host_facts", _host_facts)
    path = ws_dir / workspace.WORKSPACE_MARKER if target == "marker" else gen.meta_path
    _vanish_when_read(monkeypatch, path)

    argv = ["install", str(ws_dir), "--no-build", "--dry", "-c", str(cfg_path)]
    assert await cli.main(argv) == (0 if target == "marker" else 1)
    assert not path.exists()
    assert facts_calls == []
    err = capsys.readouterr().err
    if target == "marker":
        # Like any directory without a marker: nothing to check, silently.
        assert "Warning" not in err
    else:
        assert _SKIPPED not in err
        assert "Generation metadata missing" in err


# --- final review I3: probes for what is built --------------------------------


async def test_openssl_flags_are_probed_only_for_bundled_openssl(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    ctx = _ctx(tmp_path, ["--with-openssl-opt=-march=haswell"], "x86-64")
    try:
        monkeypatch.setattr(cpu, "compiler_isa_features", _fake_features)
        # The system OpenSSL is used: its options are never compiled here.
        assert "avx2" not in buildenv.required_cpu_features(ctx)
    finally:
        await ctx.aclose()


@pytest.mark.parametrize("makefile", [None, "CC=cc\n", "CFLAGS=-O3 '-march=x86-64\n"])
async def test_bundled_zlib_flags_must_be_learned(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, makefile: str | None
) -> None:
    ctx = _ctx(tmp_path, ["--with-zlib=../modules/zlib"], "x86-64")
    try:
        zdir = ctx.nginx_src_dir / "../modules/zlib"
        zdir.mkdir(parents=True)
        if makefile is not None:
            (zdir / "Makefile").write_text(makefile)
        monkeypatch.setattr(cpu, "compiler_isa_features", _fake_features)
        with pytest.raises(WorkspaceError, match="zlib"):
            buildenv.required_cpu_features(ctx)
    finally:
        await ctx.aclose()


async def test_a_failed_zlib_probe_fails_the_build(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    ctx = _ctx(tmp_path, ["--with-zlib=../modules/zlib"], "x86-64")
    try:
        zdir = ctx.nginx_src_dir / "../modules/zlib"
        zdir.mkdir(parents=True)
        (zdir / "Makefile").write_text("CFLAGS=-O3 -msse4.2\n")

        def fake(cc: Any, flags: Sequence[str], run: Any = None) -> frozenset[str]:
            if "-msse4.2" in flags:
                raise RuntimeError("probe failed")
            return frozenset()

        monkeypatch.setattr(cpu, "compiler_isa_features", fake)
        with pytest.raises(RuntimeError, match="probe failed"):
            buildenv.required_cpu_features(ctx)
    finally:
        await ctx.aclose()


# --- final review M1: the stand-in's missing features are recorded ------------


async def test_build_env_records_the_features_the_stand_in_dropped(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    ctx = _ctx(tmp_path, [], "skylake-avx512")
    try:
        monkeypatch.setattr(buildenv, "read_os_release", lambda *a, **k: {"ID": "debian", "VERSION_ID": "13"})
        monkeypatch.setattr(buildenv, "_dpkg_arch", lambda: "amd64")
        monkeypatch.setattr(buildenv, "_glibc_version", lambda: "glibc 2.41")
        monkeypatch.setattr(buildenv.platform, "machine", lambda: "x86_64")
        monkeypatch.setattr(buildenv, "_compiler_version", lambda ctx, cc: "cc 14")
        monkeypatch.setattr(buildenv, "required_cpu_features", lambda ctx: ["avx512f"])
        ctx.configure_cpu_shim = True
        ctx.configure_cpu_missing = ["avx512f", "avx512bw"]
        env = buildenv.collect_build_env(ctx)
        assert env["configure_cpu_shim"] is True
        assert env["configure_cpu_missing"] == ["avx512f", "avx512bw"]
    finally:
        await ctx.aclose()
