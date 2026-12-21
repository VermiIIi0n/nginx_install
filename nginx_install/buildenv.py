"""Facts about the build machine recorded in a generation's meta.json."""

from __future__ import annotations

import os
import platform
import re
import shlex
import subprocess
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Any

from . import __version__, cpu
from .sources import elf_machine
from .workspace import WorkspaceError

if TYPE_CHECKING:
    from .context import Context

SUPPORTED_OS: frozenset[tuple[str, str]] = frozenset(
    {("debian", "13"), ("ubuntu", "24.04"), ("ubuntu", "26.04")}
)

# The machines whose CPU features are learned and checked (cpu.ISA_EXTENSIONS
# are x86 extensions): x86-64 only.
ISA_CHECKED_MACHINES = frozenset({"x86_64"})
# platform.machine() -> ELF e_machine (EM_X86_64, EM_AARCH64)
_ELF_MACHINES = {"x86_64": 62, "aarch64": 183}

_OS_RELEASE = Path("/etc/os-release")
_CPUINFO = Path("/proc/cpuinfo")
# platform.machine() -> dpkg architecture, for dry runs, which must not run dpkg
_DPKG_ARCHES = {"x86_64": "amd64", "aarch64": "arm64"}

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


def _bundled_zlib_cflags(zlib_dir: Path) -> list[str]:
    """The CFLAGS the bundled zlib was built with, from its generated
    Makefile; WorkspaceError if they cannot be learned."""
    why = "has no CFLAGS line"
    try:
        text = (zlib_dir / "Makefile").read_text()
    except FileNotFoundError:
        why = "was not generated"
        text = ""
    found = _CFLAGS_LINE.findall(text)
    if found:
        try:
            return cpu.split_options(found[-1])
        except ValueError:
            why = "has CFLAGS that cannot be parsed"
    raise WorkspaceError(
        f"The bundled zlib's Makefile {why}, so the CPU features its code "
        "requires cannot be learned"
    )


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


def _compiler_version(ctx: Context, cc: Sequence[str]) -> str | None:
    """The first line of the compiler's --version, run as the build user."""
    try:
        out = ctx.probe_compiler([*cc, "--version"])
    except (OSError, RuntimeError):
        return None
    lines = out.strip().splitlines()
    return lines[0].strip() if lines else None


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


def _build_compiler(ctx: Context) -> tuple[str, ...]:
    return ctx.build_compiler or ("cc",)


def required_cpu_features(ctx: Context) -> list[str]:
    """ISA extensions the compiled code may use without a runtime check.

    Every probe runs as the build user (Context.probe_compiler), with the
    compiler the build ran.
    """
    core = ctx.cfg.core
    opts = core.build_options
    cc = _build_compiler(ctx)
    run = ctx.probe_compiler
    features: set[str] = set()

    cc_opt = _option_value(opts, "--with-cc-opt=")
    if cc_opt:
        features |= cpu.compiler_isa_features(cc, cpu.split_options(cc_opt), run)

    # OpenSSL's options are compiled here only when the bundled OpenSSL is
    # built (--with-openssl=); the system OpenSSL is used otherwise.
    openssl_opt = _option_value(opts, "--with-openssl-opt=")
    if openssl_opt and _option_value(opts, "--with-openssl="):
        features |= cpu.compiler_isa_features(cc, cpu.split_options(openssl_opt), run)

    zlib_rel = _option_value(opts, "--with-zlib=")
    if zlib_rel:
        # The bundled zlib was built with the CFLAGS its configure generated
        # (Cloudflare zlib forces some -m flags): they must be learned.
        zlib_cflags = _bundled_zlib_cflags(ctx.nginx_src_dir / zlib_rel)
        # Probe even without machine flags: the compiler's own default
        # may imply extensions.
        flags = cpu.machine_flags(zlib_cflags)
        # Cloudflare zlib checks CPUID before using PCLMUL, so its forced
        # -mpclmul does not make the binary require the instruction. The
        # other forced flags (SSE4.2, SSSE3) are used unchecked.
        features |= cpu.compiler_isa_features(cc, flags, run) - {"pclmulqdq"}

    return sorted(features)


# The facts a prebuilt nginx is checked against on the server; a build that
# cannot learn one fails, and a recorded build_env without one is refused.
REQUIRED_BUILD_ENV_FIELDS = ("os_id", "os_version_id", "machine", "dpkg_arch", "glibc_version")


def build_env_problems(env: Any) -> list[str]:
    """What makes env, a recorded build_env, unusable for the server checks:
    each required field missing or not a non-empty string, and
    required_cpu_features missing or not a list of strings."""
    if not isinstance(env, dict):
        return ["it is not a mapping"]
    problems = [
        f"{key} is missing or empty"
        for key in REQUIRED_BUILD_ENV_FIELDS
        if not (isinstance(env.get(key), str) and env[key])
    ]
    features = env.get("required_cpu_features")
    if not isinstance(features, list) or not all(
        isinstance(feature, str) and feature for feature in features
    ):
        problems.append("required_cpu_features is not a list of strings")
    return problems


def collect_build_env(ctx: Context) -> dict[str, Any]:
    """This build machine's facts, recorded in the generation's meta.json.

    Raises WorkspaceError if a required fact (REQUIRED_BUILD_ENV_FIELDS)
    cannot be learned: the build fails rather than record it as unknown.
    """
    env = _build_env(ctx)
    problems = build_env_problems(env)
    if problems:
        raise WorkspaceError(
            f"The build could not learn this machine's facts for the server checks "
            f"({'; '.join(problems)}); a supported Debian or Ubuntu system with dpkg "
            "is required"
        )
    return env


def _build_env(ctx: Context) -> dict[str, Any]:
    osr = read_os_release()
    return {
        "package_version": __version__,
        "os_id": osr.get("ID"),
        "os_version_id": osr.get("VERSION_ID"),
        "os_codename": osr.get("VERSION_CODENAME"),
        "dpkg_arch": _dpkg_arch(),
        "machine": platform.machine(),
        "glibc_version": _glibc_version(),
        "compiler": _compiler_version(ctx, _build_compiler(ctx)),
        "target_cpu": ctx.cfg.core.effective_target_cpu,
        "required_cpu_features": required_cpu_features(ctx),
        "configure_cpu_shim": ctx.configure_cpu_shim,
        "configure_cpu_missing": list(ctx.configure_cpu_missing),
    }


@dataclass(frozen=True)
class HostFacts:
    """What a prebuilt nginx must match on the server it is installed on."""

    os_id: str
    os_version_id: str
    dpkg_arch: str | None
    machine: str
    cpu_flags: frozenset[str] | None  # None: /proc/cpuinfo could not be read


def current_host_facts(*, dry: bool = False) -> HostFacts:
    """This server's facts. A dry run starts no subprocess: it derives the
    dpkg architecture from the machine name instead of running dpkg."""
    osr = read_os_release(_OS_RELEASE)
    flags: frozenset[str] | None
    try:
        flags = cpu.cpuinfo_flags(_CPUINFO)
    except OSError:
        flags = None
    machine = platform.machine()
    return HostFacts(
        os_id=osr.get("ID", ""),
        os_version_id=osr.get("VERSION_ID", ""),
        dpkg_arch=_DPKG_ARCHES.get(machine) if dry else _dpkg_arch(),
        machine=machine,
        cpu_flags=flags,
    )


def _recorded(env: dict[str, Any], key: str) -> str | None:
    value = env.get(key)
    return value if isinstance(value, str) and value else None


def _describe(*parts: str | None) -> str:
    return " ".join(p for p in parts if p) or "unknown"


def check_host_matches_build(
    meta: dict[str, Any], staged_sbin: Path, host: HostFacts, *, dry: bool = False
) -> list[str]:
    """Refuse a prebuilt nginx made for another OS, architecture or CPU.

    Returns warnings; raises WorkspaceError on a mismatch, and OSError if the
    staged binary cannot be read. Only a build_env that is absent altogether
    (a build by an older nginx-install) is a warning; one that is null,
    malformed or incomplete is refused (see build_env_problems). With dry,
    an unknown host architecture is a warning, not a refusal.
    """
    if "build_env" not in meta:
        return [
            "Prebuilt workspace records no build environment (built by an older "
            "nginx-install); its OS, architecture and CPU were not checked "
            "against this server"
        ]
    env = meta["build_env"]
    problems = build_env_problems(env)
    if problems:
        raise WorkspaceError(
            "Refusing prebuilt nginx: its recorded build_env is malformed or "
            f"incomplete ({'; '.join(problems)}), so it cannot be checked against "
            "this server; rebuild it with this nginx-install"
        )

    built_id = env["os_id"]
    built_ver = env["os_version_id"]
    if built_id != host.os_id or built_ver != host.os_version_id:
        raise WorkspaceError(
            f"Refusing prebuilt nginx: built on {_describe(built_id, built_ver)}, "
            f"this server is {_describe(host.os_id, host.os_version_id)}"
        )

    warnings: list[str] = []
    built_arch = env["dpkg_arch"]
    built_for = f"{built_arch}/{env['machine']}"
    if not host.dpkg_arch:
        if not dry:
            raise WorkspaceError(
                "Refusing prebuilt nginx: could not determine this server's "
                "architecture (dpkg --print-architecture failed); the build is "
                f"for {built_for}"
            )
        warnings.append(
            "The dry run could not determine this server's architecture from "
            f"machine {_describe(host.machine)}; the build is for {built_for}"
        )
    elif built_arch != host.dpkg_arch:
        raise WorkspaceError(
            f"Refusing prebuilt nginx for another architecture: built for {built_for}, "
            f"this server is {host.dpkg_arch}/{_describe(host.machine)}"
        )
    expected = _ELF_MACHINES.get(host.machine)
    if expected is not None:
        try:
            actual = elf_machine(staged_sbin)  # OSError: a read failure, raised as is
        except ValueError as exc:
            raise WorkspaceError(
                f"Cannot check the architecture of the staged nginx: {exc}"
            ) from exc
        if actual != expected:
            names = {v: k for k, v in _ELF_MACHINES.items()}
            raise WorkspaceError(
                "Refusing prebuilt nginx for another architecture: built for "
                f"{names.get(actual, 'unknown')} (ELF machine {actual}), "
                f"this server is {host.machine} (ELF machine {expected})"
            )

    required: list[str] = env["required_cpu_features"]
    if required and host.cpu_flags is None:
        raise WorkspaceError(
            "Refusing prebuilt nginx: could not read this server's CPU flags "
            "from /proc/cpuinfo; the build requires "
            f"{', '.join(sorted(set(required)))}"
        )
    missing = sorted(set(required) - (host.cpu_flags or frozenset()))
    if missing:
        raise WorkspaceError(
            f"Refusing prebuilt nginx: this server's CPU lacks {', '.join(missing)} "
            f"required by target_cpu {_describe(_recorded(env, 'target_cpu'))}"
        )

    built_pkg = _recorded(env, "package_version")
    if built_pkg is not None and built_pkg != __version__:
        warnings.append(
            f"Prebuilt nginx was built by nginx-install {built_pkg}; "
            f"this is nginx-install {__version__}"
        )
    return warnings
