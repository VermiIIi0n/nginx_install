from __future__ import annotations

from collections.abc import Sequence
import dataclasses
from getpass import getuser
import os
from pathlib import Path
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


def _fake_features(cc: str, flags: Sequence[str]) -> frozenset[str]:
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
        ctx.build_compiler = "/opt/x/bin/gcc"
        seen: list[str] = []

        def fake_features(cc: str, flags: Sequence[str]) -> frozenset[str]:
            seen.append(cc)
            return frozenset()

        monkeypatch.setattr(cpu, "compiler_isa_features", fake_features)
        buildenv.required_cpu_features(ctx)
        assert seen and set(seen) == {"/opt/x/bin/gcc"}

        versions: list[str] = []
        monkeypatch.setattr(
            buildenv, "_compiler_version", lambda cc: versions.append(cc) or "v"
        )
        monkeypatch.setattr(buildenv, "_dpkg_arch", lambda: "amd64")
        monkeypatch.setattr(buildenv, "read_os_release", lambda *a, **k: {})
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
        monkeypatch.setattr(
            buildenv, "_compiler_version", lambda cc: "cc (Debian 14.2.0-19) 14.2.0"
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

        def fake(cc: str, flags: Sequence[str]) -> frozenset[str]:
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

        def fake(cc: str, flags: Sequence[str]) -> frozenset[str]:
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


def test_missing_build_env_keys_are_skipped(tmp_path: Path) -> None:
    host = buildenv.HostFacts(
        os_id="", os_version_id="", dpkg_arch=None, machine="", cpu_flags=frozenset()
    )
    meta = {"build_env": {"package_version": nginx_install.__version__}}
    assert buildenv.check_host_matches_build(meta, tmp_path / "absent", host) == []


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
    for meta in (_meta(required_cpu_features=[]), _meta(required_cpu_features=None)):
        assert buildenv.check_host_matches_build(meta, _elf(tmp_path, 62), host) == []


def _prebuilt_workspace(tmp_path: Path, build_env: dict[str, Any] | None) -> tuple[Path, Path]:
    """A published, built generation like tests/test_installer.py's prebuilt setup."""
    ws_dir = tmp_path / "prebuilt_ws"
    ws = Workspace.open_or_create(ws_dir)
    cfg = Config()
    cfg.core.sbin_path = Path("/usr/sbin/nginx")
    cfg.installers = []
    cfg_path = tmp_path / "config.yaml"
    cfg_path.write_text(model_dump_yaml(cfg), encoding="utf-8")

    gen = ws.create_generation({"config_fingerprint": cli._config_fingerprint(cfg)})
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
    monkeypatch.setattr(buildenv, "current_host_facts", lambda: _DEBIAN_HOST)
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
        m.setattr(buildenv, "current_host_facts", lambda: ubuntu_host)
        assert await cli.main([*base, "--dry"]) == 0
        host_actions.clear()
    assert _tree_state(ws_dir) == before

    monkeypatch.setattr(buildenv, "current_host_facts", lambda: ubuntu_host)
    assert await cli.main(base) == 0
    assert "deploy" in host_actions


async def test_install_without_build_env_warns_once(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    ws_dir, cfg_path = _prebuilt_workspace(tmp_path, None)
    host_actions = _record_host_actions(monkeypatch)
    monkeypatch.setattr(buildenv, "current_host_facts", lambda: _DEBIAN_HOST)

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
    monkeypatch.setattr(buildenv, "current_host_facts", lambda: ubuntu_host)
    assert await cli.main(argv) == 1
    assert "built on debian 13, this server is ubuntu 24.04" in capsys.readouterr().err

    monkeypatch.setattr(buildenv, "current_host_facts", lambda: _DEBIAN_HOST)
    assert await cli.main(argv) == 0

    assert not any((ws_dir / name).exists() for name in _LOCK_FILES)
    assert _tree_state(ws_dir) == before


@pytest.mark.skipif(os.geteuid() == 0, reason="root ignores file permissions")
@pytest.mark.parametrize("target", ["workspace", "meta", "staged_binary"])
async def test_dry_run_on_unreadable_workspace_warns_and_continues(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    target: str,
) -> None:
    ws_dir, cfg_path = _prebuilt_workspace(tmp_path, _meta()["build_env"])
    gen = Workspace.open_or_create(ws_dir, allow_create=False).get_current_generation()
    assert gen is not None
    locked = {
        "workspace": ws_dir,
        "meta": gen.meta_path,
        "staged_binary": gen.stage_dir / "usr" / "sbin" / "nginx",
    }[target]
    _record_host_actions(monkeypatch)
    monkeypatch.setattr(buildenv, "current_host_facts", lambda: _DEBIAN_HOST)
    argv = ["install", str(ws_dir), "--no-build", "--dry", "-c", str(cfg_path)]

    mode = locked.stat().st_mode
    locked.chmod(0)
    try:
        assert await cli.main(argv) == 0
        assert capsys.readouterr().err.count("prebuilt checks were skipped in the dry run") == 1
        assert await cli.main([*argv, "-q"]) == 0
        assert "skipped" not in capsys.readouterr().err
    finally:
        locked.chmod(mode)
