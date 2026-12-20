"""Instruction-set detection and the ./configure compiler stand-in."""

from __future__ import annotations

import os
import re
import shlex
import shutil
import subprocess
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class IsaExtension:
    macro: str  # compiler-defined macro
    flag: str  # /proc/cpuinfo flag name
    option: str  # the -m option that enables it


# Only user-mode compute extensions the compiler emits for ordinary C.
# System-level ones (pku, xsave*, clwb, clflushopt, fsgsbase, rdrand, rdseed,
# prfchw, lahf) are excluded on purpose: hypervisors often hide them and nginx
# code never emits them, so requiring them would refuse good servers.
ISA_EXTENSIONS: tuple[IsaExtension, ...] = (
    IsaExtension("__SSE__", "sse", "-msse"),
    IsaExtension("__SSE2__", "sse2", "-msse2"),
    IsaExtension("__SSE3__", "pni", "-msse3"),
    IsaExtension("__SSSE3__", "ssse3", "-mssse3"),
    IsaExtension("__SSE4_1__", "sse4_1", "-msse4.1"),
    IsaExtension("__SSE4_2__", "sse4_2", "-msse4.2"),
    IsaExtension("__POPCNT__", "popcnt", "-mpopcnt"),
    IsaExtension("__AVX__", "avx", "-mavx"),
    IsaExtension("__AVX2__", "avx2", "-mavx2"),
    IsaExtension("__FMA__", "fma", "-mfma"),
    IsaExtension("__BMI__", "bmi1", "-mbmi"),
    IsaExtension("__BMI2__", "bmi2", "-mbmi2"),
    IsaExtension("__LZCNT__", "abm", "-mlzcnt"),
    IsaExtension("__MOVBE__", "movbe", "-mmovbe"),
    IsaExtension("__F16C__", "f16c", "-mf16c"),
    IsaExtension("__AES__", "aes", "-maes"),
    IsaExtension("__PCLMUL__", "pclmulqdq", "-mpclmul"),
    IsaExtension("__SHA__", "sha_ni", "-msha"),
    IsaExtension("__ADX__", "adx", "-madx"),
    IsaExtension("__AVX512F__", "avx512f", "-mavx512f"),
    IsaExtension("__AVX512CD__", "avx512cd", "-mavx512cd"),
    IsaExtension("__AVX512BW__", "avx512bw", "-mavx512bw"),
    IsaExtension("__AVX512DQ__", "avx512dq", "-mavx512dq"),
    IsaExtension("__AVX512VL__", "avx512vl", "-mavx512vl"),
    IsaExtension("__AVX512VNNI__", "avx512_vnni", "-mavx512vnni"),
    IsaExtension("__AVX512VBMI__", "avx512vbmi", "-mavx512vbmi"),
    IsaExtension("__AVX512IFMA__", "avx512ifma", "-mavx512ifma"),
    IsaExtension("__VAES__", "vaes", "-mvaes"),
    IsaExtension("__VPCLMULQDQ__", "vpclmulqdq", "-mvpclmulqdq"),
    IsaExtension("__GFNI__", "gfni", "-mgfni"),
    IsaExtension("__AVXVNNI__", "avx_vnni", "-mavxvnni"),
)

_BY_MACRO = {e.macro: e.flag for e in ISA_EXTENSIONS}
_DEFINE = re.compile(r"^\s*#\s*define\s+(\w+)", re.MULTILINE)


def machine_flags(tokens: Iterable[str]) -> list[str]:
    return [t for t in tokens if t.startswith("-m")]


def isa_features_from_macros(text: str) -> frozenset[str]:
    return frozenset(
        _BY_MACRO[m] for m in _DEFINE.findall(text) if m in _BY_MACRO
    )


def compiler_isa_features(cc: str, flags: Sequence[str]) -> frozenset[str]:
    cmd = [cc, *machine_flags(flags), "-dM", "-E", "-x", "c", os.devnull]
    proc = subprocess.run(cmd, capture_output=True, text=True)
    if proc.returncode != 0:
        raise RuntimeError(
            f"{' '.join(cmd)} failed ({proc.returncode}): {proc.stderr.strip()}"
        )
    return isa_features_from_macros(proc.stdout)


def host_isa_features(cc: str = "cc") -> frozenset[str]:
    # -march=native uses CPUID, so it is right under Rosetta where
    # /proc/cpuinfo shows the ARM host.
    return compiler_isa_features(cc, ["-march=native"])


def cpuinfo_flags(path: Path = Path("/proc/cpuinfo")) -> frozenset[str]:
    """The flags every processor has: nginx may run on any of them."""
    common: frozenset[str] | None = None
    for line in path.read_text().splitlines():
        key, sep, value = line.partition(":")
        if sep and key.strip() == "flags":
            flags = frozenset(value.split())
            common = flags if common is None else common & flags
    return common if common is not None else frozenset()


_SHIM = """#!/bin/sh
# nginx-install configure stand-in: test programs must only use instructions this machine runs.
for a do
  shift
  case $a in
    -march=*) set -- "$@" "-march=@BASELINE@" ;;
    @DROP_CASES@) ;;
    *) set -- "$@" "$a" ;;
  esac
done
exec @REAL@ "$@"
"""


def write_configure_shim(
    shim_dir: Path,
    missing: Iterable[str],
    *,
    baseline_march: str = "x86-64",
    compilers: Sequence[str] = ("cc", "gcc"),
    search_path: str | None = None,
) -> Path:
    if not re.fullmatch(r"[A-Za-z0-9_.+-]+", baseline_march):
        raise ValueError(f"invalid baseline march: {baseline_march!r}")
    for name in compilers:
        if not name or os.path.basename(name) != name or name in (".", ".."):
            raise ValueError(f"compiler must be a bare name, got {name!r}")
    missing_set = set(missing)
    drops = "|".join(
        e.option for e in ISA_EXTENSIONS if e.flag in missing_set
    ) or "-mnone-dropped"
    shim_dir.mkdir(parents=True, exist_ok=True)
    written = 0
    for name in compilers:
        real = shutil.which(name, path=search_path)
        if real is None:
            continue
        real = str(Path(real).absolute())
        script = (
            _SHIM.replace("@BASELINE@", baseline_march)
            .replace("@DROP_CASES@", drops)
            .replace("@REAL@", shlex.quote(real))
        )
        target = shim_dir / name
        target.write_text(script)
        target.chmod(0o755)
        written += 1
    if not written:
        raise RuntimeError(
            f"none of {', '.join(compilers)} found on PATH for the configure stand-in"
        )
    return shim_dir
