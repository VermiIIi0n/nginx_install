from __future__ import annotations

from collections.abc import AsyncIterator, Callable, Iterable, Sequence
from dataclasses import dataclass
from getpass import getuser
import logging
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
from typing import Any

import pytest

from nginx_install import cli, cpu
from nginx_install.config import Config
from nginx_install.context import Context
from nginx_install.installers import GeoIP2Installer, NginxInstaller
from nginx_install.installers.core import (
    REQUIRED_NGINX_FEATURES,
    find_auto_config_header,
    missing_nginx_features,
)
from nginx_install.utils import model_dump_yaml

MakeCtx = Callable[..., tuple[Config, Context]]


class _Ok:
    def raise_for_returncode(self) -> None:
        return None


class _Fail:
    def __init__(self, argv: list[str]) -> None:
        self.argv = argv

    def raise_for_returncode(self) -> None:
        raise subprocess.CalledProcessError(1, self.argv)


@dataclass
class _ShimSeen:
    """The stand-in directory as ./configure would have found it."""

    path: Path
    mode: int
    files: dict[str, tuple[int, str]]


class _Runner:
    def __init__(self) -> None:
        self.calls: list[list[str]] = []
        self.shims: list[_ShimSeen] = []
        self.fail_configure = False


def _header(features: Iterable[str]) -> str:
    return "".join(f"#ifndef {f}\n#define {f} 1\n#endif\n\n" for f in features)


def _objs_dir(src: Path, flavor: str) -> Path:
    if flavor == "openresty":
        return src / "build" / "nginx-1.31.9" / "objs"
    return src / "objs"


def _write_tree(
    ctx: Context,
    flavor: str = "vanilla",
    features: Iterable[str] = REQUIRED_NGINX_FEATURES,
    autoconf_err: str | None = None,
) -> Path:
    objs = _objs_dir(ctx.nginx_src_dir, flavor)
    objs.mkdir(parents=True, exist_ok=True)
    (objs / "ngx_auto_config.h").write_text(_header(features))
    if autoconf_err is not None:
        (objs / "autoconf.err").write_text(autoconf_err)
    return objs


@pytest.fixture
async def make_ctx(tmp_path: Path) -> AsyncIterator[MakeCtx]:
    made: list[Context] = []

    def _make(flavor: str = "vanilla", dry_run: bool = False) -> tuple[Config, Context]:
        cfg = Config()
        cfg.installers = []
        cfg.core.flavor = flavor  # type: ignore[assignment]
        ctx = Context(cfg, tmp_path / "gen", dry_run, False, True, getuser())
        made.append(ctx)
        return cfg, ctx

    yield _make
    for ctx in made:
        await ctx.aclose()


@pytest.fixture
def runner(monkeypatch: pytest.MonkeyPatch) -> _Runner:
    rec = _Runner()

    async def fake_run_cmd(
        self: Context, cmds: Sequence[str], cwd: Any = None, **kw: Any
    ) -> _Ok | _Fail:
        argv = [str(c) for c in cmds]
        rec.calls.append(argv)
        if argv[0] == "env":
            shim = Path(argv[1].removeprefix("PATH=").split(":")[0])
            rec.shims.append(
                _ShimSeen(
                    shim,
                    stat.S_IMODE(shim.stat().st_mode),
                    {
                        f.name: (stat.S_IMODE(f.stat().st_mode), f.read_text())
                        for f in shim.iterdir()
                    },
                )
            )
        if rec.fail_configure and "./configure" in argv:
            return _Fail(argv)
        return _Ok()

    monkeypatch.setattr(Context, "run_cmd", fake_run_cmd)
    return rec


@pytest.fixture
def calls(runner: _Runner) -> list[list[str]]:
    return runner.calls


@pytest.fixture
def systmp(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """A private stand-in for the system temp dir, kept apart from build_dir."""
    tmp = tmp_path / "systmp"
    tmp.mkdir()
    monkeypatch.setattr(tempfile, "tempdir", str(tmp))
    return tmp


def _isa(
    monkeypatch: pytest.MonkeyPatch, target: set[str], host: set[str]
) -> list[tuple[str, list[str]]]:
    """Fake both probes; records (cc, flags), with flags None for the host probe."""
    probes: list[tuple[str, list[str]]] = []

    def fake_compiler(cc: str, flags: Sequence[str]) -> frozenset[str]:
        probes.append((cc, list(flags)))
        return frozenset(target)

    def fake_host(cc: str = "cc") -> frozenset[str]:
        probes.append((cc, ["<host>"]))
        return frozenset(host)

    monkeypatch.setattr(cpu, "compiler_isa_features", fake_compiler)
    monkeypatch.setattr(cpu, "host_isa_features", fake_host)
    return probes


def _fake_cc_path(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, *names: str) -> Path:
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir(exist_ok=True)
    for name in names or ("cc",):
        exe = bin_dir / name
        exe.write_text(f"#!{sys.executable}\n")
        exe.chmod(0o755)
    monkeypatch.setenv("PATH", str(bin_dir))
    return bin_dir


class _Records(logging.Handler):
    def __init__(self) -> None:
        super().__init__(logging.DEBUG)
        self.records: list[logging.LogRecord] = []

    def emit(self, record: logging.LogRecord) -> None:
        self.records.append(record)


def _warnings(ctx: Context) -> _Records:
    handler = _Records()
    ctx.logger.addHandler(handler)
    return handler


async def test_native_build_runs_plain_configure_and_jobs(
    make_ctx: MakeCtx,
    runner: _Runner,
    systmp: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    probes = _isa(monkeypatch, {"sse2"}, {"sse2", "avx2"})
    cfg, ctx = make_ctx()
    _write_tree(ctx)
    ctx.jobs = 3
    await cfg.core.build(ctx)
    calls = runner.calls
    assert calls[0] == ["./configure", *cfg.core.build_options]
    assert ["make", "-j", "3"] == calls[1]
    assert calls[2][0] == "make" and calls[2][-1] == "install"
    assert ctx.configure_cpu_shim is False
    assert runner.shims == [] and list(systmp.iterdir()) == []
    # The target probe sees the full --with-cc-opt, including the target -march.
    assert f"-march={cfg.core.effective_target_cpu}" in probes[0][1]
    assert [cc for cc, _ in probes] == ["cc", "cc"]


async def test_foreign_build_wraps_only_configure(
    make_ctx: MakeCtx,
    runner: _Runner,
    systmp: Path,
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    _isa(monkeypatch, {"avx2", "sse2"}, {"sse2"})
    bin_dir = _fake_cc_path(tmp_path, monkeypatch)
    cfg, ctx = make_ctx()
    _write_tree(ctx)
    records = _warnings(ctx)
    await cfg.core.build(ctx)
    calls = runner.calls
    [seen] = runner.shims
    shim = seen.path
    assert calls[0][0] == "env" and calls[0][1] == f"PATH={shim}:{bin_dir}"
    assert calls[0][2] == "./configure"
    assert calls[0][3:] == cfg.core.build_options
    assert calls[1][0] == "make" and calls[2][0] == "make"
    assert ctx.configure_cpu_shim is True
    # A private directory outside the build tree, runnable but not writable by
    # the build user, removed once configure is done.
    assert shim.parent == systmp and shim.name.startswith("nginx-install-cpu-")
    assert not shim.is_relative_to(ctx.build_dir)
    assert seen.mode == 0o755
    assert set(seen.files) == {"cc"}
    cc_mode, cc_text = seen.files["cc"]
    assert cc_mode == 0o755 and "-mavx2" in cc_text
    assert str(bin_dir / "cc") in cc_text
    assert not shim.exists()
    assert not (ctx.build_dir / ".cpu-shim").exists()
    warned = [r for r in records.records if r.levelno == logging.WARNING]
    assert len(warned) == 1 and "avx2" in warned[0].getMessage()


async def test_foreign_build_removes_shim_when_configure_fails(
    make_ctx: MakeCtx,
    runner: _Runner,
    systmp: Path,
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    _isa(monkeypatch, {"avx2", "sse2"}, {"sse2"})
    _fake_cc_path(tmp_path, monkeypatch)
    cfg, ctx = make_ctx()
    _write_tree(ctx)
    runner.fail_configure = True
    with pytest.raises(subprocess.CalledProcessError):
        await cfg.core.build(ctx)
    [seen] = runner.shims
    assert seen.mode == 0o755 and "cc" in seen.files
    assert not seen.path.exists()
    assert list(systmp.iterdir()) == []
    assert [c[0] for c in runner.calls] == ["env"]


async def test_foreign_build_shims_bare_with_cc(
    make_ctx: MakeCtx,
    runner: _Runner,
    systmp: Path,
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    probes = _isa(monkeypatch, {"avx2", "sse2"}, {"sse2"})
    _fake_cc_path(tmp_path, monkeypatch, "cc", "clang-19")
    cfg, ctx = make_ctx()
    cfg.core.configure_opts.append("--with-cc=clang-19")
    _write_tree(ctx)
    await cfg.core.build(ctx)
    assert runner.calls[0][0] == "env"
    [seen] = runner.shims
    assert set(seen.files) == {"cc", "clang-19"}
    assert [cc for cc, _ in probes] == ["clang-19", "clang-19"]
    assert list(systmp.iterdir()) == []


@pytest.mark.parametrize(
    "with_cc, expected",
    [
        ("--with-cc=gcc-14", "gcc-14"),
        ("--with-cc=/usr/bin/gcc-14", "cc"),
        ("--with-cc=ccache gcc", "cc"),
        ("--with-cc=", "cc"),
    ],
)
async def test_probe_uses_bare_with_cc_compiler(
    with_cc: str,
    expected: str,
    make_ctx: MakeCtx,
    runner: _Runner,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    probes = _isa(monkeypatch, {"sse2"}, {"sse2"})
    cfg, ctx = make_ctx()
    cfg.core.configure_opts.append(with_cc)
    _write_tree(ctx)
    await cfg.core.build(ctx)
    assert probes[0][0] == expected  # target probe
    assert probes[1] == (expected, ["<host>"])  # host probe
    assert runner.calls[0][0] == "./configure"


async def test_foreign_build_with_absolute_with_cc_is_refused(
    make_ctx: MakeCtx,
    calls: list[list[str]],
    systmp: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _isa(monkeypatch, {"avx2", "sse2"}, {"sse2"})
    cfg, ctx = make_ctx()
    _write_tree(ctx)
    cfg.core.configure_opts.append("--with-cc=/usr/bin/gcc-14")
    with pytest.raises(RuntimeError, match="--with-cc"):
        await cfg.core.build(ctx)
    assert calls == []
    assert list(systmp.iterdir()) == []


async def test_native_build_with_absolute_with_cc_is_allowed(
    make_ctx: MakeCtx, calls: list[list[str]], monkeypatch: pytest.MonkeyPatch
) -> None:
    _isa(monkeypatch, {"sse2"}, {"sse2"})
    cfg, ctx = make_ctx()
    _write_tree(ctx)
    cfg.core.configure_opts.append("--with-cc=/usr/bin/gcc-14")
    await cfg.core.build(ctx)
    assert calls[0][0] == "./configure"


@pytest.mark.parametrize("flavor", ["vanilla", "openresty"])
async def test_missing_epoll_fails_after_configure(
    flavor: str,
    make_ctx: MakeCtx,
    calls: list[list[str]],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _isa(monkeypatch, {"sse2"}, {"sse2"})
    cfg, ctx = make_ctx(flavor)
    err = "".join(f"early-{i:03d}\n" for i in range(60)) + "SIGILL-marker\n"
    features = [f for f in REQUIRED_NGINX_FEATURES if f != "NGX_HAVE_EPOLL"]
    _write_tree(ctx, flavor, features, autoconf_err=err)
    with pytest.raises(RuntimeError, match="NGX_HAVE_EPOLL") as exc:
        await cfg.core.build(ctx)
    assert "SIGILL-marker" in str(exc.value)
    assert "early-059" in str(exc.value)
    assert "early-000" not in str(exc.value)
    assert [c[0] for c in calls] == ["./configure"]
    assert all(c[0] != "make" for c in calls)


async def test_dry_run_skips_probe(
    make_ctx: MakeCtx, calls: list[list[str]], monkeypatch: pytest.MonkeyPatch
) -> None:
    def boom(*a: Any, **kw: Any) -> frozenset[str]:
        raise AssertionError("probe must not run in a dry run")

    monkeypatch.setattr(cpu, "compiler_isa_features", boom)
    monkeypatch.setattr(cpu, "host_isa_features", boom)
    cfg, ctx = make_ctx(dry_run=True)
    ctx.jobs = 2
    await cfg.core.build(ctx)
    assert calls[0][0] == "./configure"
    assert ["make", "-j", "2"] == calls[1]
    assert ctx.configure_cpu_shim is False


async def test_context_defaults(make_ctx: MakeCtx) -> None:
    _, ctx = make_ctx()
    assert ctx.jobs == (os.cpu_count() or 1)
    assert ctx.configure_cpu_shim is False


@pytest.mark.parametrize("argv, expected", [(["-j", "7"], 7), ([], None)])
async def test_execute_sets_jobs_from_cli(
    argv: list[str],
    expected: int | None,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    seen: list[int] = []

    async def fake_prepare(self: NginxInstaller, ctx: Context) -> None:
        return None

    async def fake_build(self: NginxInstaller, ctx: Context) -> None:
        seen.append(ctx.jobs)

    monkeypatch.setattr(NginxInstaller, "prepare", fake_prepare)
    monkeypatch.setattr(NginxInstaller, "build", fake_build)
    cfg = Config()
    cfg.installers = []
    cfg_path = tmp_path / "config.yaml"
    cfg_path.write_text(model_dump_yaml(cfg), encoding="utf-8")
    rc = await cli.main(
        ["build", str(tmp_path / "ws"), "-c", str(cfg_path), "-q", "--dry", *argv]
    )
    assert rc == 0
    assert seen == [expected if expected is not None else (os.cpu_count() or 1)]


def test_find_auto_config_header(tmp_path: Path) -> None:
    src = tmp_path / "nginx"
    with pytest.raises(RuntimeError):
        find_auto_config_header(src, "vanilla")
    with pytest.raises(RuntimeError):
        find_auto_config_header(src, "openresty")

    vanilla = src / "objs" / "ngx_auto_config.h"
    vanilla.parent.mkdir(parents=True)
    vanilla.write_text("")
    assert find_auto_config_header(src, "vanilla") == vanilla

    first = src / "build" / "nginx-1.31.9" / "objs" / "ngx_auto_config.h"
    first.parent.mkdir(parents=True)
    first.write_text("")
    assert find_auto_config_header(src, "openresty") == first

    second = src / "build" / "nginx-1.29.0" / "objs" / "ngx_auto_config.h"
    second.parent.mkdir(parents=True)
    second.write_text("")
    with pytest.raises(RuntimeError):
        find_auto_config_header(src, "openresty")
    with pytest.raises(RuntimeError):
        find_auto_config_header(src, "tengine")


def test_missing_nginx_features() -> None:
    assert missing_nginx_features(_header(REQUIRED_NGINX_FEATURES)) == []
    assert missing_nginx_features("") == list(REQUIRED_NGINX_FEATURES)
    text = _header(f for f in REQUIRED_NGINX_FEATURES if f != "NGX_HAVE_SYSVSHM")
    assert missing_nginx_features(text) == ["NGX_HAVE_SYSVSHM"]
    # nginx writes "#define X 0" (auto/nohave) for a feature it did not find.
    zeroed = text + "#ifndef NGX_HAVE_SYSVSHM\n#define NGX_HAVE_SYSVSHM  0\n#endif\n"
    assert missing_nginx_features(zeroed) == ["NGX_HAVE_SYSVSHM"]
    assert REQUIRED_NGINX_FEATURES == (
        "NGX_HAVE_EPOLL",
        "NGX_HAVE_SENDFILE",
        "NGX_HAVE_GCC_ATOMIC",
        "NGX_HAVE_MAP_ANON",
        "NGX_HAVE_SYSVSHM",
        "NGX_HAVE_POSIX_SEM",
    )


async def test_geoip2_libmaxminddb_make_uses_jobs(
    make_ctx: MakeCtx, calls: list[list[str]], monkeypatch: pytest.MonkeyPatch
) -> None:
    async def fake_download(self: Context, *a: Any, **kw: Any) -> None:
        return None

    monkeypatch.setattr(Context, "download", fake_download)
    _, ctx = make_ctx(dry_run=True)
    ctx.jobs = 5
    await GeoIP2Installer()._build_maxminddb(ctx)
    assert calls[0] == ["./configure", "--prefix=/usr/local"]
    assert ["make", "-j", "5"] in calls


def test_jobs_option_parsed() -> None:
    parser = cli.build_parser()
    assert parser.parse_args(["build", "-j", "4"]).jobs == 4
    assert parser.parse_args(["build", "--jobs", "6"]).jobs == 6
    assert parser.parse_args(["build"]).jobs is None
    for bad in ("0", "-2", "x"):
        with pytest.raises(SystemExit):
            parser.parse_args(["build", "-j", bad])
