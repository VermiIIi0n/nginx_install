from __future__ import annotations

from collections.abc import Sequence
from getpass import getuser
from pathlib import Path
from typing import Any

import pytest

import nginx_install
from nginx_install import buildenv, cpu
from nginx_install.config import Config
from nginx_install.context import Context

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
