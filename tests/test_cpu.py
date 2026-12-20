from __future__ import annotations

import os
import stat
import subprocess
import sys
from pathlib import Path

import pytest

from nginx_install.cpu import (
    compiler_isa_features,
    cpuinfo_flags,
    host_isa_features,
    isa_features_from_macros,
    machine_flags,
    write_configure_shim,
)

SKYLAKE_MACROS = "__ADX__ __AES__ __AVX__ __AVX2__ __AVX512BW__ __AVX512CD__ __AVX512DQ__ __AVX512F__ __AVX512VL__ __BMI__ __BMI2__ __CLFLUSHOPT__ __CLWB__ __F16C__ __FMA__ __FSGSBASE__ __FXSR__ __LAHF_SAHF__ __LZCNT__ __MMX__ __MOVBE__ __PCLMUL__ __PKU__ __POPCNT__ __PRFCHW__ __RDRND__ __RDSEED__ __SSE__ __SSE2__ __SSE3__ __SSE4_1__ __SSE4_2__ __SSSE3__ __XSAVE__ __XSAVEC__ __XSAVEOPT__ __XSAVES__"
IVYBRIDGE_MACROS = "__AVX__ __F16C__ __FSGSBASE__ __FXSR__ __LAHF_SAHF__ __MMX__ __PCLMUL__ __POPCNT__ __RDRND__ __SSE__ __SSE2__ __SSE3__ __SSE4_1__ __SSE4_2__ __SSSE3__ __XSAVE__ __XSAVEOPT__"
SUKIDAYO_FLAGS = "fpu vme de pse tsc msr pae mce cx8 apic sep mtrr pge mca cmov pat pse36 clflush mmx fxsr sse sse2 ss ht syscall nx pdpe1gb rdtscp lm constant_tsc rep_good nopl xtopology nonstop_tsc cpuid tsc_known_freq pni pclmulqdq ssse3 fma cx16 pcid sse4_1 sse4_2 x2apic movbe popcnt tsc_deadline_timer aes xsave avx f16c rdrand hypervisor lahf_lm abm 3dnowprefetch cpuid_fault pti fsgsbase tsc_adjust bmi1 avx2 smep bmi2 erms invpcid mpx avx512f avx512dq rdseed adx smap clflushopt clwb avx512cd avx512bw avx512vl xsaveopt xsavec xgetbv1 xsaves ida arat pku ospke"
FIRE_FLAGS = "fpu vme de pse tsc msr pae mce cx8 apic sep mtrr pge mca cmov pse36 clflush mmx fxsr sse sse2 ss ht syscall nx pdpe1gb rdtscp lm rep_good nopl xtopology cpuid tsc_known_freq pni pclmulqdq ssse3 cx16 pcid sse4_1 sse4_2 x2apic popcnt aes xsave avx f16c rdrand hypervisor lahf_lm cpuid_fault pti fsgsbase smep xsaveopt"


def _defines(names: str) -> str:
    return "".join(f"#define {n} 1\n" for n in names.split())


def _fake(path: Path, body: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(f"#!{sys.executable}\n{body}")
    path.chmod(0o755)
    return path


def test_skylake_target_fits_sukidayo_not_fire() -> None:
    need = isa_features_from_macros(_defines(SKYLAKE_MACROS))
    assert {"avx2", "avx512f", "bmi2", "fma", "sse4_2", "pni"} <= need
    assert need <= frozenset(SUKIDAYO_FLAGS.split())
    assert {"avx2", "avx512f", "bmi2"} <= need - frozenset(FIRE_FLAGS.split())


def test_ivybridge_target_fits_fire() -> None:
    need = isa_features_from_macros(_defines(IVYBRIDGE_MACROS))
    assert need <= frozenset(FIRE_FLAGS.split())
    assert "aes" not in need


def test_system_level_extensions_are_not_required() -> None:
    need = isa_features_from_macros(
        _defines("__PKU__ __XSAVES__ __CLWB__ __RDRND__ __FSGSBASE__")
    )
    assert need == frozenset()


def test_machine_flags_keeps_only_m_options() -> None:
    assert machine_flags(["-O3", "-I/x", "-march=haswell", "-mavx2", "-DX"]) == [
        "-march=haswell",
        "-mavx2",
    ]


def test_compiler_isa_features_runs_cc_with_machine_flags_only(tmp_path: Path) -> None:
    argv_file = tmp_path / "argv"
    cc = _fake(
        tmp_path / "cc",
        "import sys\n"
        f"open({str(argv_file)!r}, 'w').write('\\n'.join(sys.argv[1:]))\n"
        f"print({_defines('__SSE2__ __AVX2__')!r}, end='')\n",
    )
    got = compiler_isa_features(str(cc), ["-O3", "-I/x", "-march=haswell"])
    assert got == frozenset({"sse2", "avx2"})
    argv = argv_file.read_text().split("\n")
    assert "-march=haswell" in argv and "-dM" in argv
    assert "-O3" not in argv and "-I/x" not in argv


def test_compiler_isa_features_raises_on_failure(tmp_path: Path) -> None:
    cc = _fake(
        tmp_path / "cc",
        "import sys\nsys.stderr.write('bad cpu')\nsys.exit(1)\n",
    )
    with pytest.raises(RuntimeError, match="bad cpu"):
        compiler_isa_features(str(cc), ["-march=nope"])


def test_host_isa_features_uses_march_native(tmp_path: Path) -> None:
    cc = _fake(
        tmp_path / "cc",
        "import sys\n"
        "print('#define __AVX__ 1' if '-march=native' in sys.argv else '')\n",
    )
    assert host_isa_features(str(cc)) == frozenset({"avx"})


def test_cpuinfo_flags_reads_every_flags_line(tmp_path: Path) -> None:
    p = tmp_path / "cpuinfo"
    p.write_text(
        "processor\t: 0\nflags\t\t: fpu avx2 bmi2\n\n"
        "processor\t: 1\nflags\t\t: bmi2 fpu avx2\n"
    )
    assert cpuinfo_flags(p) == frozenset({"fpu", "avx2", "bmi2"})
    q = tmp_path / "empty"
    q.write_text("processor : 0\n")
    assert cpuinfo_flags(q) == frozenset()


def test_cpuinfo_flags_keeps_only_flags_every_processor_has(tmp_path: Path) -> None:
    p = tmp_path / "cpuinfo"
    p.write_text(
        "processor\t: 0\nvendor_id\t: GenuineIntel\nflags\t\t: fpu sse2 avx2 bmi2\n\n"
        "processor\t: 1\nvendor_id\t: GenuineIntel\nflags\t\t: fpu sse2 bmi2\n\n"
        "processor\t: 2\nvendor_id\t: GenuineIntel\nflags\t\t: fpu sse2 avx2\n"
    )
    assert cpuinfo_flags(p) == frozenset({"fpu", "sse2"})


def test_configure_shim_rewrites_march_and_drops_missing_isa_flags(
    tmp_path: Path,
) -> None:
    _fake(
        tmp_path / "bin" / "cc",
        "import sys\nprint('\\n'.join(sys.argv[1:]))\n",
    )
    shim = write_configure_shim(
        tmp_path / "shim", {"avx2", "bmi2"}, search_path=str(tmp_path / "bin")
    )
    cc = shim / "cc"
    assert os.access(cc, os.X_OK)
    assert stat.S_IMODE(cc.stat().st_mode) == 0o755
    assert not (shim / "gcc").exists()
    out = subprocess.run(
        [str(cc), "-O3", "-march=skylake-avx512", "-mavx2", "-mbmi2", "-maes",
         "-DX=1", "a b"],
        capture_output=True, text=True, check=True,
    ).stdout.splitlines()
    assert out == ["-O3", "-march=x86-64", "-maes", "-DX=1", "a b"]


def test_configure_shim_raises_when_no_compiler(tmp_path: Path) -> None:
    (tmp_path / "bin").mkdir()
    with pytest.raises(RuntimeError):
        write_configure_shim(
            tmp_path / "shim", set(), search_path=str(tmp_path / "bin")
        )


def test_configure_shim_resolves_relative_search_path(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _fake(tmp_path / "bin" / "cc", "import sys\nprint('\\n'.join(sys.argv[1:]))\n")
    monkeypatch.chdir(tmp_path)
    shim = write_configure_shim(tmp_path / "shim", set(), search_path="bin")
    other = tmp_path / "elsewhere"
    other.mkdir()
    out = subprocess.run(
        [str(shim / "cc"), "-DX"], capture_output=True, text=True, check=True,
        cwd=other,
    ).stdout.splitlines()
    assert out == ["-DX"]


def test_configure_shim_rejects_compiler_paths(tmp_path: Path) -> None:
    real = _fake(tmp_path / "bin" / "cc", "print('real')\n")
    before = real.read_text()
    for bad in (str(real), "../cc", "sub/cc"):
        with pytest.raises(ValueError):
            write_configure_shim(
                tmp_path / "bin", set(), compilers=(bad,),
                search_path=str(tmp_path / "bin"),
            )
    assert real.read_text() == before


def test_configure_shim_rejects_bad_baseline(tmp_path: Path) -> None:
    _fake(tmp_path / "bin" / "cc", "print('x')\n")
    with pytest.raises(ValueError):
        write_configure_shim(
            tmp_path / "shim", set(), baseline_march='x"; rm -rf /',
            search_path=str(tmp_path / "bin"),
        )


def test_configure_shim_passthrough_with_nothing_missing(tmp_path: Path) -> None:
    _fake(tmp_path / "bin" / "cc", "import sys\nprint('\\n'.join(sys.argv[1:]))\n")
    shim = write_configure_shim(
        tmp_path / "shim", set(), search_path=str(tmp_path / "bin")
    )
    out = subprocess.run(
        [str(shim / "cc"), "-mavx2", "-march=haswell", "-c", "x y.c", "-mbmi2"],
        capture_output=True, text=True, check=True,
    ).stdout.splitlines()
    assert out == ["-mavx2", "-march=x86-64", "-c", "x y.c", "-mbmi2"]


def test_configure_shim_keeps_dotdot_through_symlink(tmp_path: Path) -> None:
    _fake(tmp_path / "real" / "bin" / "cc", "print('right')\n")
    (tmp_path / "real" / "sub").mkdir()
    (tmp_path / "link").symlink_to(tmp_path / "real" / "sub")
    # Physically real/bin; lexically normalised it would be tmp/bin (missing).
    shim = write_configure_shim(
        tmp_path / "shim", set(), search_path=f"{tmp_path}/link/../bin"
    )
    out = subprocess.run(
        [str(shim / "cc")], capture_output=True, text=True, check=True
    ).stdout
    assert out.strip() == "right"
