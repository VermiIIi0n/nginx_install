from __future__ import annotations

from collections.abc import AsyncIterator, Callable, Iterable, Sequence
from dataclasses import dataclass, field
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


@dataclass
class _Res:
    returncode: int = 0
    output: str = ""
    argv: list[str] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return self.returncode == 0

    def get_output_str(self) -> str:
        return self.output

    def raise_for_returncode(self) -> None:
        if self.returncode:
            raise subprocess.CalledProcessError(self.returncode, self.argv)


@dataclass
class _ShimSeen:
    """The stand-in directory as ./configure would have found it."""

    path: Path
    mode: int
    files: dict[str, tuple[int, str]]


def _kind(argv: list[str]) -> str:
    if argv[:2] == ["sh", "-c"]:
        return "resolve"
    if argv[0] == "env":
        return "verify" if argv[2] == "sh" else "configure"
    if argv[0] == "./configure":
        return "configure"
    if argv[:2] == ["make", "-j"]:
        return "make"
    if argv[0] == "make" and argv[-1] == "install":
        return "install"
    return argv[0]


class _Runner:
    """Fake ``Context.run_cmd``: records commands and answers the build user's shell."""

    def __init__(self) -> None:
        self.calls: list[list[str]] = []
        self.kwargs: list[dict[str, Any]] = []
        self.shims: list[_ShimSeen] = []
        # What the build user's environment reports.
        self.user_path = "/home/builder/bin:/usr/bin"
        self.compilers: dict[str, str] = {
            n: f"/usr/bin/{n}" for n in ("cc", "gcc-14", "clang-19", "ccache")
        }
        self.compilers["/usr/bin/gcc-14"] = "/usr/bin/gcc-14"
        self.cc_env = ""  # CC in the build user's environment
        self.verify_lines: list[str] | None = None  # None: names hit the stand-ins
        self.verify_rc = 0
        self.fail_configure = False

    def kinds(self) -> list[str]:
        return [_kind(c) for c in self.calls]

    def call(self, kind: str) -> tuple[list[str], dict[str, Any]]:
        i = self.kinds().index(kind)
        return self.calls[i], self.kwargs[i]

    def respond(self, argv: list[str]) -> _Res:
        kind = _kind(argv)
        if kind == "resolve":
            found = self.compilers.get(argv[-1])
            out = f"{self.user_path}\n{self.cc_env}\n" + (f"{found}\n" if found else "")
            return _Res(0 if found else 1, out, argv)
        if kind == "verify":
            shim = argv[1].removeprefix("PATH=").split(":")[0]
            lines = self.verify_lines
            if lines is None:
                lines = [f"{shim}/{n}" for n in argv[6:]]
            return _Res(self.verify_rc, "".join(f"{x}\n" for x in lines), argv)
        if kind == "configure" and argv[0] == "env":
            shim_dir = Path(argv[1].removeprefix("PATH=").split(":")[0])
            self.shims.append(
                _ShimSeen(
                    shim_dir,
                    stat.S_IMODE(shim_dir.stat().st_mode),
                    {
                        f.name: (stat.S_IMODE(f.stat().st_mode), f.read_text())
                        for f in shim_dir.iterdir()
                    },
                )
            )
        if kind == "configure" and self.fail_configure:
            return _Res(1, "", argv)
        return _Res(0, "", argv)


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
    ) -> _Res:
        argv = [str(c) for c in cmds]
        rec.calls.append(argv)
        rec.kwargs.append(dict(kw, cwd=cwd))
        return rec.respond(argv)

    monkeypatch.setattr(Context, "run_cmd", fake_run_cmd)
    # The CLI's own PATH must not leak into configure: only the build user's.
    monkeypatch.setenv("PATH", "/cli/only/bin")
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
    """Fake both probes; records (cc, flags), flags ["<host>"] for the host probe."""
    probes: list[tuple[str, list[str]]] = []

    def name(cc: str | Sequence[str]) -> str:
        return cc if isinstance(cc, str) else " ".join(cc)

    def fake_compiler(
        cc: str | Sequence[str], flags: Sequence[str], run: Any = None
    ) -> frozenset[str]:
        probes.append((name(cc), list(flags)))
        return frozenset(target)

    def fake_host(cc: str | Sequence[str] = "cc", run: Any = None) -> frozenset[str]:
        probes.append((name(cc), ["<host>"]))
        return frozenset(host)

    monkeypatch.setattr(cpu, "compiler_isa_features", fake_compiler)
    monkeypatch.setattr(cpu, "host_isa_features", fake_host)
    return probes


def _fake_user_bin(tmp_path: Path, runner: _Runner, *names: str) -> Path:
    """Real fake compilers on the build user's PATH, where the stand-ins look."""
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir(exist_ok=True)
    for name in names or ("cc",):
        exe = bin_dir / name
        exe.write_text(f"#!{sys.executable}\n")
        exe.chmod(0o755)
        runner.compilers[name] = str(exe)
    runner.user_path = str(bin_dir)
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
    assert runner.kinds() == ["resolve", "configure", "make", "install"]
    resolve, resolve_kw = runner.call("resolve")
    assert resolve[-1] == "cc"
    assert resolve_kw["user"] == ctx.build_user
    assert resolve_kw["mirror_output"] is False
    assert runner.call("configure")[0] == ["./configure", *cfg.core.build_options]
    assert runner.call("make")[0] == ["make", "-j", "3"]
    assert ctx.configure_cpu_shim is False
    assert ctx.configure_cpu_missing == []
    assert ctx.build_compiler == ("/usr/bin/cc",)
    assert runner.shims == [] and list(systmp.iterdir()) == []
    # Both probes use the compiler the build user resolves; the target probe
    # sees the full --with-cc-opt, including the target -march.
    assert [cc for cc, _ in probes] == ["/usr/bin/cc", "/usr/bin/cc"]
    assert f"-march={cfg.core.effective_target_cpu}" in probes[0][1]


async def test_foreign_build_wraps_only_configure(
    make_ctx: MakeCtx,
    runner: _Runner,
    systmp: Path,
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    probes = _isa(monkeypatch, {"avx2", "sse2"}, {"sse2"})
    bin_dir = _fake_user_bin(tmp_path, runner)
    cfg, ctx = make_ctx()
    _write_tree(ctx)
    records = _warnings(ctx)
    await cfg.core.build(ctx)
    assert runner.kinds() == ["resolve", "verify", "configure", "make", "install"]
    assert [cc for cc, _ in probes] == [str(bin_dir / "cc")] * 2
    [seen] = runner.shims
    shim = seen.path
    configure, configure_kw = runner.call("configure")
    # The stand-ins first, then the build user's PATH (not the CLI's).
    assert configure[:3] == ["env", f"PATH={shim}:{bin_dir}", "./configure"]
    assert configure[3:] == cfg.core.build_options
    assert configure_kw["user"] == ctx.build_user
    assert runner.call("make")[0] == ["make", "-j", str(ctx.jobs)]
    # The compiler is resolved from the directory configure and make run in.
    cwds = {runner.call(k)[1]["cwd"] for k in ("resolve", "configure", "make")}
    assert cwds == {ctx.nginx_src_dir}
    assert runner.call("install")[0][0] == "make"
    assert ctx.configure_cpu_shim is True
    assert ctx.configure_cpu_missing == ["avx2"]  # for the summaries (M1)
    # The stand-ins were checked as the build user with the same PATH.
    verify, verify_kw = runner.call("verify")
    assert verify[:3] == ["env", f"PATH={shim}:{bin_dir}", "sh"]
    assert verify[6:] == ["cc"]
    assert verify_kw["user"] == ctx.build_user
    assert verify_kw["mirror_output"] is False
    # A private directory outside the build tree, runnable but not writable by
    # the build user, removed once configure is done.
    assert shim.parent == systmp and shim.name.startswith("nginx-install-cpu-")
    assert not shim.is_relative_to(ctx.build_dir)
    assert seen.mode == 0o755
    assert set(seen.files) == {"cc"}
    cc_mode, cc_text = seen.files["cc"]
    assert cc_mode == 0o755 and "-mavx2" in cc_text
    assert str(bin_dir / "cc") in cc_text  # execs the compiler that was probed
    assert not shim.exists()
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
    _fake_user_bin(tmp_path, runner)
    cfg, ctx = make_ctx()
    _write_tree(ctx)
    runner.fail_configure = True
    with pytest.raises(subprocess.CalledProcessError):
        await cfg.core.build(ctx)
    [seen] = runner.shims
    assert seen.mode == 0o755 and "cc" in seen.files
    assert not seen.path.exists()
    assert list(systmp.iterdir()) == []
    assert runner.kinds() == ["resolve", "verify", "configure"]


@pytest.mark.parametrize(
    "lines, rc",
    [(["/usr/bin/cc"], 0), ([], 1)],
    ids=["resolves-elsewhere", "not-runnable"],
)
async def test_foreign_build_fails_when_build_user_cannot_use_shim(
    lines: list[str],
    rc: int,
    make_ctx: MakeCtx,
    runner: _Runner,
    systmp: Path,
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    _isa(monkeypatch, {"avx2", "sse2"}, {"sse2"})
    _fake_user_bin(tmp_path, runner)
    runner.verify_lines = lines
    runner.verify_rc = rc
    cfg, ctx = make_ctx()
    _write_tree(ctx)
    with pytest.raises(RuntimeError, match="TMPDIR"):
        await cfg.core.build(ctx)
    assert runner.kinds() == ["resolve", "verify"]
    assert list(systmp.iterdir()) == []


@pytest.mark.parametrize(
    "template",
    ["{bin}:bin", "{bin}::{bin}", "{bin}:", ":{bin}", "{bin}:."],
    ids=["relative", "empty-middle", "empty-end", "empty-start", "dot"],
)
async def test_foreign_build_refuses_relative_build_user_path(
    template: str,
    make_ctx: MakeCtx,
    runner: _Runner,
    systmp: Path,
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    _isa(monkeypatch, {"avx2", "sse2"}, {"sse2"})
    bin_dir = _fake_user_bin(tmp_path, runner)
    runner.user_path = template.format(bin=bin_dir)
    cfg, ctx = make_ctx()
    _write_tree(ctx)
    with pytest.raises(RuntimeError, match="relative entries"):
        await cfg.core.build(ctx)
    assert runner.kinds() == ["resolve"]
    assert list(systmp.iterdir()) == []


async def test_native_build_ignores_relative_build_user_path(
    make_ctx: MakeCtx, runner: _Runner, monkeypatch: pytest.MonkeyPatch
) -> None:
    _isa(monkeypatch, {"sse2"}, {"sse2"})
    runner.user_path = "bin::/usr/bin"
    cfg, ctx = make_ctx()
    _write_tree(ctx)
    await cfg.core.build(ctx)
    assert runner.kinds() == ["resolve", "configure", "make", "install"]


async def test_foreign_build_refuses_compiler_mismatch(
    make_ctx: MakeCtx,
    runner: _Runner,
    systmp: Path,
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    probes = _isa(monkeypatch, {"avx2", "sse2"}, {"sse2"})
    bin_dir = _fake_user_bin(tmp_path, runner)
    # The build user's shell found another cc than this process finds on the
    # same PATH (e.g. different lookup rules); the stand-in would exec the wrong one.
    other = tmp_path / "other" / "cc"
    other.parent.mkdir()
    other.write_text(f"#!{sys.executable}\n")
    other.chmod(0o755)
    runner.compilers["cc"] = str(other)
    cfg, ctx = make_ctx()
    _write_tree(ctx)
    with pytest.raises(RuntimeError, match="different compiler") as exc:
        await cfg.core.build(ctx)
    assert str(other) in str(exc.value) and str(bin_dir / "cc") in str(exc.value)
    assert [cc for cc, _ in probes] == [str(other)] * 2
    assert runner.kinds() == ["resolve"]
    assert list(systmp.iterdir()) == []


async def test_foreign_build_accepts_symlinked_compiler(
    make_ctx: MakeCtx,
    runner: _Runner,
    systmp: Path,
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    _isa(monkeypatch, {"avx2", "sse2"}, {"sse2"})
    bin_dir = _fake_user_bin(tmp_path, runner)
    # /usr/bin/cc -> gcc-14 style: the shell reports the link target's other
    # name, which is the same file.
    real = tmp_path / "real" / "gcc-14"
    real.parent.mkdir()
    (bin_dir / "cc").replace(real)
    (bin_dir / "cc").symlink_to(real)
    runner.compilers["cc"] = str(real)
    cfg, ctx = make_ctx()
    _write_tree(ctx)
    await cfg.core.build(ctx)
    assert runner.kinds() == ["resolve", "verify", "configure", "make", "install"]


async def test_build_fails_when_compiler_not_found_for_build_user(
    make_ctx: MakeCtx,
    runner: _Runner,
    systmp: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    probes = _isa(monkeypatch, {"avx2", "sse2"}, {"sse2"})
    runner.compilers = {}
    cfg, ctx = make_ctx()
    _write_tree(ctx)
    with pytest.raises(RuntimeError, match="'cc' not found"):
        await cfg.core.build(ctx)
    assert runner.kinds() == ["resolve"]
    assert probes == []
    assert list(systmp.iterdir()) == []


async def test_foreign_build_shims_bare_with_cc(
    make_ctx: MakeCtx,
    runner: _Runner,
    systmp: Path,
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    probes = _isa(monkeypatch, {"avx2", "sse2"}, {"sse2"})
    bin_dir = _fake_user_bin(tmp_path, runner, "cc", "clang-19")
    cfg, ctx = make_ctx()
    cfg.core.configure_opts.append("--with-cc=clang-19")
    _write_tree(ctx)
    await cfg.core.build(ctx)
    assert runner.call("resolve")[0][-1] == "clang-19"
    assert [cc for cc, _ in probes] == [str(bin_dir / "clang-19")] * 2
    assert runner.call("verify")[0][6:] == ["cc", "clang-19"]
    [seen] = runner.shims
    assert set(seen.files) == {"cc", "clang-19"}
    assert str(bin_dir / "clang-19") in seen.files["clang-19"][1]
    assert list(systmp.iterdir()) == []


@pytest.mark.parametrize(
    "with_cc, looked_up, probed",
    [
        ("--with-cc=gcc-14", "gcc-14", "/usr/bin/gcc-14"),
        ("--with-cc=/usr/bin/gcc-14", "/usr/bin/gcc-14", "/usr/bin/gcc-14"),
        ("--with-cc=ccache gcc-14", "ccache", "/usr/bin/ccache gcc-14"),
        ("--with-cc='ccache'  gcc-14 -m64", "ccache", "/usr/bin/ccache gcc-14 -m64"),
    ],
)
async def test_probes_use_the_selected_compiler(
    with_cc: str,
    looked_up: str,
    probed: str,
    make_ctx: MakeCtx,
    runner: _Runner,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    probes = _isa(monkeypatch, {"sse2"}, {"sse2"})
    cfg, ctx = make_ctx()
    cfg.core.configure_opts.append(with_cc)
    _write_tree(ctx)
    await cfg.core.build(ctx)
    assert runner.call("resolve")[0][-1] == looked_up
    assert probes[0][0] == probed  # target probe
    assert probes[1] == (probed, ["<host>"])  # host probe
    assert " ".join(ctx.build_compiler or ()) == probed
    assert runner.call("configure")[0][0] == "./configure"


async def test_probes_use_cc_from_the_build_users_environment(
    make_ctx: MakeCtx, runner: _Runner, monkeypatch: pytest.MonkeyPatch
) -> None:
    # nginx's ./configure runs ${CC:-cc}: the environment the build user's
    # commands get is the one the lookup sees.
    probes = _isa(monkeypatch, {"sse2"}, {"sse2"})
    runner.cc_env = "clang-19"
    cfg, ctx = make_ctx()
    _write_tree(ctx)
    await cfg.core.build(ctx)
    assert [c[-1] for c in runner.calls if _kind(c) == "resolve"] == ["cc", "clang-19"]
    assert [cc for cc, _ in probes] == ["/usr/bin/clang-19"] * 2


@pytest.mark.parametrize(
    "with_cc, match",
    [
        ("--with-cc=", "names no compiler"),
        ("--with-cc=toolchain/gcc", "relative path"),
        ("--with-cc=$HOME/bin/gcc", "cannot be probed reliably"),
        ("--with-cc=gcc `id`", "cannot be probed reliably"),
        ("--with-cc='gcc", "cannot be parsed"),
    ],
)
async def test_compiler_forms_that_cannot_be_probed_are_refused(
    with_cc: str,
    match: str,
    make_ctx: MakeCtx,
    runner: _Runner,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    probes = _isa(monkeypatch, {"sse2"}, {"sse2"})
    cfg, ctx = make_ctx()
    cfg.core.configure_opts.append(with_cc)
    _write_tree(ctx)
    with pytest.raises(RuntimeError, match=match) as exc:
        await cfg.core.build(ctx)
    assert "--with-cc" in str(exc.value)
    assert runner.kinds() == [] and probes == []


@pytest.mark.parametrize("cc_env", ["toolchain/cc", "cc $(id)"])
async def test_cc_from_the_environment_that_cannot_be_probed_is_refused(
    cc_env: str, make_ctx: MakeCtx, runner: _Runner, monkeypatch: pytest.MonkeyPatch
) -> None:
    probes = _isa(monkeypatch, {"sse2"}, {"sse2"})
    runner.cc_env = cc_env
    cfg, ctx = make_ctx()
    _write_tree(ctx)
    with pytest.raises(RuntimeError, match="CC"):
        await cfg.core.build(ctx)
    assert runner.kinds() == ["resolve"] and probes == []


async def test_foreign_build_with_a_wrapper_compiler_is_refused(
    make_ctx: MakeCtx, runner: _Runner, systmp: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _isa(monkeypatch, {"avx2", "sse2"}, {"sse2"})
    cfg, ctx = make_ctx()
    _write_tree(ctx)
    cfg.core.configure_opts.append("--with-cc=ccache gcc-14")
    with pytest.raises(RuntimeError, match="wrapper"):
        await cfg.core.build(ctx)
    assert runner.kinds() == ["resolve"] and list(systmp.iterdir()) == []


@pytest.mark.parametrize("path", ["/usr/bin/gcc-14"])
async def test_foreign_build_with_path_with_cc_is_refused(
    path: str,
    make_ctx: MakeCtx,
    runner: _Runner,
    systmp: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _isa(monkeypatch, {"avx2", "sse2"}, {"sse2"})
    cfg, ctx = make_ctx()
    _write_tree(ctx)
    cfg.core.configure_opts.append(f"--with-cc={path}")
    with pytest.raises(RuntimeError, match="--with-cc"):
        await cfg.core.build(ctx)
    assert runner.kinds() == ["resolve"]
    assert list(systmp.iterdir()) == []


async def test_native_build_with_absolute_with_cc_is_allowed(
    make_ctx: MakeCtx, runner: _Runner, monkeypatch: pytest.MonkeyPatch
) -> None:
    _isa(monkeypatch, {"sse2"}, {"sse2"})
    cfg, ctx = make_ctx()
    _write_tree(ctx)
    cfg.core.configure_opts.append("--with-cc=/usr/bin/gcc-14")
    await cfg.core.build(ctx)
    assert runner.kinds() == ["resolve", "configure", "make", "install"]
    assert runner.call("configure")[0][0] == "./configure"


@pytest.mark.parametrize("flavor", ["vanilla", "openresty"])
async def test_missing_epoll_fails_after_configure(
    flavor: str,
    make_ctx: MakeCtx,
    runner: _Runner,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _isa(monkeypatch, {"sse2"}, {"sse2"})
    cfg, ctx = make_ctx(flavor)
    err = "".join(f"early-{i:03d}\n" for i in range(60)) + "SIGILL-marker\n"
    features = [f for f in REQUIRED_NGINX_FEATURES if f != "NGX_HAVE_EPOLL"]
    _write_tree(ctx, flavor, features, autoconf_err=err)
    with pytest.raises(RuntimeError, match="NGX_HAVE_EPOLL") as exc:
        await cfg.core.build(ctx)
    msg = str(exc.value)
    assert "SIGILL-marker" in msg
    # Exactly the last 40 of 61 lines: early-021 .. early-059 and the marker.
    assert "early-021" in msg and "early-059" in msg
    assert "early-020" not in msg
    assert runner.kinds() == ["resolve", "configure"]


async def test_dry_run_skips_probe(
    make_ctx: MakeCtx, runner: _Runner, monkeypatch: pytest.MonkeyPatch
) -> None:
    def boom(*a: Any, **kw: Any) -> frozenset[str]:
        raise AssertionError("probe must not run in a dry run")

    monkeypatch.setattr(cpu, "compiler_isa_features", boom)
    monkeypatch.setattr(cpu, "host_isa_features", boom)
    cfg, ctx = make_ctx(dry_run=True)
    ctx.jobs = 2
    await cfg.core.build(ctx)
    assert runner.kinds() == ["configure", "make", "install"]
    assert runner.calls[0][0] == "./configure"
    assert runner.call("make")[0] == ["make", "-j", "2"]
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
