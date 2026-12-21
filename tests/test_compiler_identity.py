"""Every compiler probe runs as the build user, the way the build runs the
compiler (final review C2)."""

from __future__ import annotations

import io
import os
from pathlib import Path
from typing import Any

import pytest

from nginx_install import buildenv, context
from nginx_install.config import Config
from nginx_install.context import Context
from nginx_install.installers.core import REQUIRED_NGINX_FEATURES

BUILDER = "nginx-test-builder"


class _Proc:
    """A finished process whose output depends on the command it stands for."""

    def __init__(self, argv: list[str], out: str, rc: int = 0) -> None:
        self.args = argv
        self.stdout = io.BytesIO(out.encode())
        self.stderr = io.BytesIO(b"")
        self.stdin = None
        self.returncode = rc
        self.pid = 4242

    def wait(self, timeout: float | None = None) -> int:
        return self.returncode

    def poll(self) -> int:
        return self.returncode

    def terminate(self) -> None:
        pass

    def kill(self) -> None:
        pass


class _Popen:
    """Records each command context.py starts, with its identity and cwd."""

    def __init__(self, src: Path) -> None:
        self.calls: list[tuple[list[str], dict[str, Any]]] = []
        self.src = src

    def __call__(self, argv: list[str], **kw: Any) -> _Proc:
        self.calls.append((list(argv), kw))
        inner = argv[argv.index("--") + 1 :] if argv[:1] == ["sudo"] else argv
        if inner[:2] == ["sh", "-c"]:  # the compiler lookup
            return _Proc(argv, "/usr/bin:/bin\n\n/usr/bin/cc\n")
        if "-dM" in inner:
            return _Proc(argv, "#define __SSE2__ 1\n#define __SSE__ 1\n")
        if inner[-1:] == ["--version"]:
            return _Proc(argv, "cc (Fake) 14.2.0\n")
        if inner[:1] == ["./configure"]:
            objs = self.src / "objs"
            objs.mkdir(parents=True, exist_ok=True)
            (objs / "ngx_auto_config.h").write_text(
                "".join(f"#define {f} 1\n" for f in REQUIRED_NGINX_FEATURES)
            )
        return _Proc(argv, "")

    def probes(self) -> list[tuple[list[str], dict[str, Any]]]:
        return [
            (argv, kw)
            for argv, kw in self.calls
            if "-dM" in argv or argv[-1:] == ["--version"]
        ]


@pytest.fixture
async def ctx(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Any:
    monkeypatch.setattr(os, "geteuid", lambda: 1000)  # not root: sudo -u is the way
    cfg = Config()
    cfg.installers = []
    cfg.core.target_cpu = "x86-64-v2"
    made = Context(cfg, tmp_path / "gen", False, False, True, BUILDER)
    made.nginx_src_dir.mkdir(parents=True, exist_ok=True)
    yield made
    await made.aclose()


def _check_identity(popen: _Popen, src: Path) -> None:
    probes = popen.probes()
    assert probes, "no compiler probe ran"
    for argv, kw in probes:
        assert argv[:4] == ["sudo", "-u", BUILDER, "--"], argv
        assert argv[4] == "/usr/bin/cc"
        assert Path(kw["cwd"]) == src


async def test_build_probes_run_as_the_build_user(
    ctx: Context, monkeypatch: pytest.MonkeyPatch
) -> None:
    popen = _Popen(ctx.nginx_src_dir)
    monkeypatch.setattr(context.subprocess, "Popen", popen)

    await ctx.cfg.core.build(ctx)

    _check_identity(popen, ctx.nginx_src_dir)
    flags = [argv for argv, _ in popen.probes()]
    assert any("-march=native" in argv for argv in flags)  # the host probe
    assert any("-march=x86-64-v2" in argv for argv in flags)  # the target probe
    # The real compiler invocations run the same way.
    configure = next(argv for argv, _ in popen.calls if "./configure" in argv)
    assert configure[:4] == ["sudo", "-u", BUILDER, "--"]


@pytest.mark.real_buildenv
async def test_build_env_probes_run_as_the_build_user(
    ctx: Context, monkeypatch: pytest.MonkeyPatch
) -> None:
    popen = _Popen(ctx.nginx_src_dir)
    monkeypatch.setattr(context.subprocess, "Popen", popen)
    monkeypatch.setattr(buildenv, "_dpkg_arch", lambda: "amd64")
    monkeypatch.setattr(
        buildenv, "read_os_release", lambda *a, **k: {"ID": "debian", "VERSION_ID": "13"}
    )
    monkeypatch.setattr(buildenv, "_glibc_version", lambda: "glibc 2.41")
    monkeypatch.setattr(buildenv.platform, "machine", lambda: "x86_64")
    ctx.build_compiler = ("/usr/bin/cc",)
    ctx.cfg.core.configure_opts = [
        "--with-openssl=../modules/openssl",
        "--with-zlib=../modules/zlib",
    ]
    zlib = ctx.nginx_src_dir / "../modules/zlib"
    zlib.mkdir(parents=True)
    (zlib / "Makefile").write_text("CFLAGS=-O3 -march=x86-64-v2 -msse4.2\n")

    env = buildenv.collect_build_env(ctx)

    assert env["compiler"] == "cc (Fake) 14.2.0"
    assert env["required_cpu_features"] == ["sse", "sse2"]
    _check_identity(popen, ctx.nginx_src_dir)
    # cc opt, openssl opt and zlib CFLAGS probes, then the version string.
    assert len(popen.probes()) == 4
