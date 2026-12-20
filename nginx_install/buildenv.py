"""Facts about the build machine recorded in a generation's meta.json."""

from __future__ import annotations

import os
import platform
import re
import shlex
import subprocess
from pathlib import Path
from typing import TYPE_CHECKING, Any

from . import __version__, cpu

if TYPE_CHECKING:
    from .context import Context

SUPPORTED_OS: frozenset[tuple[str, str]] = frozenset(
    {("debian", "13"), ("ubuntu", "24.04"), ("ubuntu", "26.04")}
)

_CFLAGS_LINE = re.compile(r"^CFLAGS\s*=(.*)$", re.MULTILINE)


def parse_os_release(text: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, value = line.partition("=")
        value = value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
            value = value[1:-1]
        out[key.strip()] = value
    return out


def read_os_release(path: Path = Path("/etc/os-release")) -> dict[str, str]:
    try:
        return parse_os_release(path.read_text())
    except OSError:
        return {}


def _zlib_cflags_or_none(zlib_dir: Path) -> list[str] | None:
    """The Makefile's CFLAGS tokens; None if there is no Makefile or CFLAGS line."""
    try:
        text = (zlib_dir / "Makefile").read_text()
    except FileNotFoundError:
        return None
    found = _CFLAGS_LINE.findall(text)
    if not found:
        return None
    try:
        return shlex.split(found[-1])
    except ValueError:
        return found[-1].split()


def zlib_makefile_cflags(zlib_dir: Path) -> list[str]:
    return _zlib_cflags_or_none(zlib_dir) or []


def _run_first_line(argv: list[str]) -> str | None:
    try:
        proc = subprocess.run(argv, capture_output=True, text=True, timeout=30)
    except (OSError, subprocess.SubprocessError):
        return None
    if proc.returncode != 0:
        return None
    lines = proc.stdout.strip().splitlines()
    return lines[0].strip() if lines else None


def _dpkg_arch() -> str | None:
    return _run_first_line(["dpkg", "--print-architecture"])


def _compiler_version(cc: str) -> str | None:
    return _run_first_line([cc, "--version"])


def _glibc_version() -> str | None:
    try:
        val = os.confstr("CS_GNU_LIBC_VERSION")
    except (AttributeError, ValueError, OSError):
        return None
    return val or None


def _option_value(opts: list[str], flag: str) -> str | None:
    value: str | None = None
    for opt in opts:
        if opt.startswith(flag):
            value = opt.removeprefix(flag)
    return value


def required_cpu_features(ctx: Context) -> list[str]:
    """ISA extensions the compiled code may use without a runtime check."""
    core = ctx.cfg.core
    opts = core.build_options
    cc = ctx.build_compiler or "cc"
    features: set[str] = set()

    cc_opt = _option_value(opts, "--with-cc-opt=")
    if cc_opt:
        features |= cpu.compiler_isa_features(cc, shlex.split(cc_opt))

    openssl_opt = _option_value(opts, "--with-openssl-opt=")
    if openssl_opt:
        features |= cpu.compiler_isa_features(cc, shlex.split(openssl_opt))

    zlib_rel = _option_value(opts, "--with-zlib=")
    if zlib_rel:
        zlib_cflags = _zlib_cflags_or_none(ctx.nginx_src_dir / zlib_rel)
        if zlib_cflags is not None:
            # Probe even without machine flags: the compiler's own default
            # may imply extensions.
            flags = cpu.machine_flags(zlib_cflags)
            # Cloudflare zlib checks CPUID before using PCLMUL, so its forced
            # -mpclmul does not make the binary require the instruction. The
            # other forced flags (SSE4.2, SSSE3) are used unchecked.
            features |= cpu.compiler_isa_features(cc, flags) - {"pclmulqdq"}

    return sorted(features)


def collect_build_env(ctx: Context) -> dict[str, Any]:
    osr = read_os_release()
    return {
        "package_version": __version__,
        "os_id": osr.get("ID"),
        "os_version_id": osr.get("VERSION_ID"),
        "os_codename": osr.get("VERSION_CODENAME"),
        "dpkg_arch": _dpkg_arch(),
        "machine": platform.machine(),
        "glibc_version": _glibc_version(),
        "compiler": _compiler_version(ctx.build_compiler or "cc"),
        "target_cpu": ctx.cfg.core.effective_target_cpu,
        "required_cpu_features": required_cpu_features(ctx),
        "configure_cpu_shim": ctx.configure_cpu_shim,
    }
