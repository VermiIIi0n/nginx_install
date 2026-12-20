# Off-host builds Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Let nginx-install build in a Docker container on a fast machine, pack the result into one self-describing file, and install that file on a server only when the server's OS, architecture and CPU features fit. On the way, fix the unoptimised bundled zlib and name the target CPU once.

**Architecture:** Four parts, each shippable alone:
1. `NginxInstaller` gains `target_cpu` (unset means `native`) and derives the compiler, LTO-link, zlib and OpenSSL options from it.
2. A new `cpu.py` detects instruction-set extensions through the compiler's predefined macros. The build uses a compiler stand-in during `./configure` when the build machine can't run the target's instructions, checks configure's results, and records a `build_env` block in `meta.json`.
3. A new `bundle.py` writes and safely extracts `.tar.gz` bundles. The CLI gains `pack` and `install --no-build FILE`, and a new `buildenv.py` checks the host against `build_env` before any host change.
4. A new `container.py` lets `build --container IMAGE` drive `docker` or `podman` (create, cp, start, cp, rm).

**Tech Stack:** Python 3.12+, pydantic v2, pytest with pytest-asyncio (`asyncio_mode = "auto"`), stdlib `tarfile`, `subprocess` and `shlex`, and the Docker or Podman CLI.

**Spec:** `docs/superpowers/specs/2026-12-20-offhost-builds-design.md`. Read it before starting any task.

## Global Constraints

- **Python and dependencies:** Python `^3.12`. No new runtime dependencies; use only the stdlib for tar/gzip, subprocess and hashing.
- **Supported target OSes:** Debian stable (`debian 13`), `ubuntu 24.04` and `ubuntu 26.04`.
- **Default target:** an unset `core.target_cpu` means `native`, unless `cc_opts` already contain `-march=`. Container builds refuse an effective target of `native`.
- **No new default flags:** no LTO, `-fno-plt`, `-fno-semantic-interposition`, `-fcf-protection=none` or `enable-ec_nistp_64_gcc_128`.
- **Bundles:** format version `1`, gzip tarball, mode `0644`, no secrets. They are installed with `install --no-build FILE`.
- **Container defaults:** platform `linux/amd64`, engine `docker`. Never use bind mounts; config and bundle move with `<engine> cp`.
- **Secrets:** no `_SENSITIVE_FIELD_NAMES` value or GeoIP2 runtime-only value (MaxMind `account_id`, `license_key`) may enter an image, a container, a bundle or a log.
- **Old workspaces still install:** workspaces built before this change, with no `target_cpu` in their fingerprint and no `build_env`, must still validate and install, with warnings only.
- **Tests:** `.venv/bin/python -m pytest -q -p no:cacheprovider` runs on macOS and Linux. Use fake compilers and fake engines; never call a real `docker` or `gcc` in unit tests.
- **Type check:** `.venv/bin/python -m pytest --mypy -m mypy nginx_install -q --no-cov` must pass.

## Review Focus

Most likely first:

1. **A corrupt or truncated bundle file** passed to `install --no-build` must fail with a clear message and no host action. Covered in Task 9.
2. **A container build whose `-o` directory doesn't exist or isn't writable** must fail before the image build or compile starts, not after 10 minutes. Covered in Task 12.
3. **Ctrl-C during a container build** must leave no container and no `.part` file behind. Covered in Task 12.
4. **A Docker engine that is installed but not running** (Colima stopped) must give one clear line naming the engine, before any other step. Covered in Task 12.
5. **A config with a user `--with-zlib-opt=` but no bundled zlib** (system zlib) must pass the option through unchanged and add no zlib flags of its own. Covered in Task 2.

---

## Part 1: build defaults, a single target CPU, and the zlib fix

### Task 1: `core.target_cpu` and the compiler and link flags derived from it

**Files:**
- Modify: `nginx_install/installers/core.py`: `NginxInstaller` fields (around lines 305-348), validators, and `build_options` (lines 404-447)
- Test: `tests/test_target_cpu.py` (new)

**Interfaces:**
- Produces:
  - `NginxInstaller.target_cpu: str | None = None`
  - `NginxInstaller.effective_target_cpu -> str`, a property
  - `march_from_opts(opts: Iterable[str]) -> str | None`, at module level in `core.py`. It returns the value of the last `-march=` token after splitting each opt on whitespace.
  - The constant `_TARGET_CPU_RE = re.compile(r"^[A-Za-z0-9_.+-]+$")`.

- [ ] **Step 1: Write the failing tests** in `tests/test_target_cpu.py`:

```python
import pytest
from pydantic import ValidationError
from nginx_install.installers import NginxInstaller


def _opt(core: NginxInstaller, prefix: str) -> list[str]:
    return [o.removeprefix(prefix) for o in core.build_options if o.startswith(prefix)]


def _cc(core: NginxInstaller) -> list[str]:
    return _opt(core, "--with-cc-opt=")[0].split()


def _ld(core: NginxInstaller) -> list[str]:
    return _opt(core, "--with-ld-opt=")[0].split()


def test_unset_target_cpu_means_native() -> None:
    core = NginxInstaller()
    assert core.target_cpu is None
    assert core.effective_target_cpu == "native"
    cc = _cc(core)
    assert cc.count("-march=native") == 1
    assert "-fPIC" not in cc and "-funroll-loops" not in cc
    assert "-march=native" not in core.cc_opts


def test_legacy_march_in_cc_opts_is_used_once() -> None:
    core = NginxInstaller(cc_opts=["-O3", "-march=ivybridge", "-mtune=generic", "-maes"])
    assert core.effective_target_cpu == "ivybridge"
    assert [t for t in _cc(core) if t.startswith("-march=")] == ["-march=ivybridge"]


def test_explicit_target_cpu_added_without_mutating_cc_opts() -> None:
    core = NginxInstaller(target_cpu="skylake-avx512", cc_opts=["-O2"])
    assert "-march=skylake-avx512" in _cc(core)
    assert core.cc_opts == ["-O2"]


def test_empty_target_cpu_is_unset() -> None:
    assert NginxInstaller(target_cpu="  ").target_cpu is None


@pytest.mark.parametrize("where", [
    {"cc_opts": ["-march=ivybridge"]},
    {"configure_opts": ["--with-cc-opt=-march=ivybridge"]},
    {"configure_opts": ["--with-zlib-opt=-O3 -march=ivybridge"]},
    {"configure_opts": ["--with-openssl-opt=-march=ivybridge"]},
])
def test_target_cpu_conflicts_with_march_elsewhere(where: dict) -> None:
    with pytest.raises(ValidationError, match="target_cpu"):
        NginxInstaller(target_cpu="skylake-avx512", **where)


@pytest.mark.parametrize("bad", ["sky lake", "-march=x", "a;b", "x$(id)"])
def test_target_cpu_rejects_unsafe_values(bad: str) -> None:
    with pytest.raises(ValidationError):
        NginxInstaller(target_cpu=bad)


def test_lto_link_gets_codegen_flags_once() -> None:
    core = NginxInstaller(target_cpu="skylake-avx512", cc_opts=["-O3", "-flto=auto"])
    ld = _ld(core)
    assert ld.count("-march=skylake-avx512") == 1 and ld.count("-O3") == 1
    no_lto = NginxInstaller(target_cpu="skylake-avx512", cc_opts=["-O3"])
    assert not any(t.startswith("-march=") for t in _ld(no_lto))
    explicit = NginxInstaller(cc_opts=["-O2", "-march=ivybridge", "-flto"],
                              ld_opts=["-O3", "-march=ivybridge", "-flto"])
    ld3 = _ld(explicit)
    assert ld3.count("-march=ivybridge") == 1 and "-O2" not in ld3
```

- [ ] **Step 2: Run the tests to confirm they fail**

Run: `.venv/bin/python -m pytest tests/test_target_cpu.py -q -p no:cacheprovider --no-cov`
Expected: FAIL, because `NginxInstaller` has no `target_cpu`.

- [ ] **Step 3: Implement in `nginx_install/installers/core.py`**
  - **Default `cc_opts`:** remove `-march=native`, `-fPIC` and `-funroll-loops`.
  - **New field:** `target_cpu: str | None = None`, with a `field_validator` that strips the value, maps an empty string to `None`, and rejects anything not matching `_TARGET_CPU_RE` with `ValueError(f"Invalid target_cpu {v!r}")`.
  - **Conflict check:** a `model_validator(mode="after")`. When `target_cpu` is set and `march_from_opts` finds a `-march=` in `cc_opts`, or in the value of any `--with-cc-opt=`, `--with-zlib-opt=` or `--with-openssl-opt=` entry of `configure_opts`, raise `ValueError` worded `core.target_cpu is set to '<t>' but -march also appears in <cc_opts|--with-zlib-opt|...>; remove it from there`.
    - `BaseInstaller` has no `validate_assignment`, so this runs only at construction. That's intended: prepare appends to `configure_opts` later.
  - **`effective_target_cpu`:** `target_cpu`, else `march_from_opts(cc_opts plus every --with-cc-opt= value)`, else `"native"`.
  - **In `build_options`:**
    - After collecting `cc_parts`, append `f"-march={effective}"` unless `march_from_opts(cc_parts)` already returns a value.
    - If any cc or ld part starts with `-flto`, append `-march=<effective>` to `ld_parts` when no ld part starts with `-march=`. Also append the last `-O*` token of `cc_parts` when no ld part starts with `-O`.
    - Never assign to `self.cc_opts` or `self.ld_opts`.

- [ ] **Step 4: Run the new tests and the existing build-options test**

Run: `.venv/bin/python -m pytest tests/test_target_cpu.py tests/test_installer.py -q -p no:cacheprovider --no-cov`
Expected: all pass. `test_build_options_single_cc_and_ld_opt` still finds `-march=native` through the default target.

- [ ] **Step 5: Commit**

```bash
git add nginx_install/installers/core.py tests/test_target_cpu.py
git commit -m "Add core.target_cpu and derive -march for compile and LTO link"
```

### Task 2: options for the bundled zlib and OpenSSL

**Files:**
- Modify: `nginx_install/installers/core.py` (`build_options`)
- Test: `tests/test_target_cpu.py`

**Interfaces:**
- Consumes: `effective_target_cpu` from Task 1.
- Produces: `build_options` emits at most one `--with-zlib-opt=` and one `--with-openssl-opt=`.

- [ ] **Step 1: Write the failing tests**, appended to `tests/test_target_cpu.py`:

```python
def test_bundled_zlib_gets_optimisation_and_target() -> None:
    core = NginxInstaller(target_cpu="x86-64-v2", configure_opts=["--with-zlib=../modules/zlib"])
    assert _opt(core, "--with-zlib-opt=") == ["-O3 -march=x86-64-v2"]


def test_user_zlib_opt_merged_last() -> None:
    core = NginxInstaller(cc_opts=["-march=ivybridge"],
                          configure_opts=["--with-zlib-opt=-O2 -DFOO", "--with-zlib=../modules/zlib"])
    assert _opt(core, "--with-zlib-opt=") == ["-O3 -march=ivybridge -O2 -DFOO"]


def test_system_zlib_gets_no_zlib_opt() -> None:
    assert _opt(NginxInstaller(target_cpu="x86-64-v2"), "--with-zlib-opt=") == []
    passthrough = NginxInstaller(configure_opts=["--with-zlib-opt=-O2"])
    assert _opt(passthrough, "--with-zlib-opt=") == ["-O2"]


def test_bundled_openssl_gets_no_tests_and_target() -> None:
    core = NginxInstaller(target_cpu="native", configure_opts=[
        "--with-openssl-opt=enable-ktls", "--with-openssl=../deps/openssl-3.5.10"])
    assert _opt(core, "--with-openssl-opt=") == ["no-tests -march=native enable-ktls"]
```

- [ ] **Step 2: Run the tests to confirm they fail**

Run: `.venv/bin/python -m pytest tests/test_target_cpu.py -q -p no:cacheprovider --no-cov`
Expected: the four new tests FAIL.

- [ ] **Step 3: Implement** in the `build_options` loop.
  - Collect the values of `--with-zlib-opt=` and `--with-openssl-opt=` entries, in order, instead of appending them to `ret`.
  - **zlib:** when any option starts with `--with-zlib=`, emit one `--with-zlib-opt=` whose value is `-O3 -march=<effective>` followed by the user values. Otherwise emit the joined user values unchanged, if there are any.
  - **OpenSSL:** the same, with `--with-openssl=`, and the derived prefix `no-tests -march=<effective>`.
  - Add a comment explaining both prefixes:
    - Cloudflare zlib is built with `CFLAGS="$ZLIB_OPT"` only, and its configure gives no `-O` for set-but-empty or `-g`-only CFLAGS.
    - nginx keeps only the last occurrence of an option, so the user's values go last, where they win on conflicts.
  - Leave `ZlibCFInstaller.prepare`'s `./configure` call in place. Its `make distclean` needs the generated Makefile (see the spec).
  - No `prepare_revision` bump is needed: the options are derived at build time, not stored in the prepare metadata. This deliberately differs from the spec, which asked for the bump only because it expected the configure call to be removed.

- [ ] **Step 4: Run the tests**

Run: `.venv/bin/python -m pytest tests/test_target_cpu.py tests/test_installer.py -q -p no:cacheprovider --no-cov`
Expected: all pass.

- [ ] **Step 5: Commit**

```bash
git add nginx_install/installers/core.py tests/test_target_cpu.py
git commit -m "Optimise bundled zlib and pass the target CPU to zlib and OpenSSL"
```

### Task 3: fingerprint `target_cpu`, and document Part 1

**Files:**
- Modify: `nginx_install/cli.py`: `_config_fingerprint` (around line 350) and the `core_keys` in `_check_build_compatibility` (around line 475)
- Modify: `README.md`: the "Change `-march`" paragraphs (around lines 110-114) and the option list (around line 142)
- Test: `tests/test_target_cpu.py`

**Interfaces:**
- Produces: `_config_fingerprint(config)["target_cpu"]`, which is `config.core.target_cpu` (`str | None`).

- [ ] **Step 1: Write the failing tests**

```python
from nginx_install import cli
from nginx_install.config import Config
from nginx_install.workspace import WorkspaceError


def test_old_fingerprint_without_target_cpu_still_validates() -> None:
    cfg = Config()
    fp = cli._config_fingerprint(cfg)
    assert fp["target_cpu"] is None
    fp.pop("target_cpu")
    cli._check_build_compatibility({"config_fingerprint": fp}, cfg)


def test_target_cpu_change_is_a_fingerprint_mismatch() -> None:
    old = cli._config_fingerprint(Config())
    old.pop("target_cpu")
    cfg = Config()
    cfg.core.target_cpu = "skylake-avx512"
    with pytest.raises(WorkspaceError, match="target_cpu"):
        cli._check_build_compatibility({"config_fingerprint": old}, cfg)
```

- [ ] **Step 2: Run the tests to confirm they fail.** Expected: `KeyError: 'target_cpu'`.

- [ ] **Step 3: Implement**
  - Add `"target_cpu": config.core.target_cpu` to `_config_fingerprint`, and `"target_cpu"` to `core_keys`. A missing recorded key compares as `None` through `recorded.get`.
  - **README:**
    - Replace the "Change `-march`" paragraphs with `target_cpu` guidance: leave it unset to build for this machine (`native`). When building for another server, set it to that server's CPU (find it with `gcc -march=native -Q --help=target | grep march` on the server), or to `x86-64-v2` for a portable x86 build.
    - Note that builds with Cloudflare zlib need a CPU with SSE4.2.
    - Add `core.target_cpu` to the option list.

- [ ] **Step 4: Run the full suite.**

Run: `.venv/bin/python -m pytest -q -p no:cacheprovider --no-cov`
Expected: all pass.

- [ ] **Step 5: Commit**

```bash
git add nginx_install/cli.py README.md tests/test_target_cpu.py
git commit -m "Record target_cpu in the build fingerprint and document it"
```

## Part 2: build-environment record and the foreign-CPU guard

### Task 4: `nginx_install/cpu.py`, instruction-set detection and the configure stand-in

**Files:**
- Create: `nginx_install/cpu.py`
- Test: `tests/test_cpu.py` (new)

**Interfaces:**
- Produces:
  - `@dataclass(frozen=True) class IsaExtension: macro: str; flag: str; option: str`
  - `ISA_EXTENSIONS: tuple[IsaExtension, ...]`
  - `machine_flags(tokens: Iterable[str]) -> list[str]`, which keeps only the tokens starting with `-m`.
  - `isa_features_from_macros(text: str) -> frozenset[str]`, which maps `#define NAME ...` lines to `/proc/cpuinfo` flag names.
  - `compiler_isa_features(cc: str, flags: Sequence[str]) -> frozenset[str]`, which runs `[cc, *machine_flags(flags), "-dM", "-E", "-x", "c", os.devnull]` and raises `RuntimeError` with the stderr on a non-zero exit.
  - `host_isa_features(cc: str = "cc") -> frozenset[str]`, which is `compiler_isa_features(cc, ["-march=native"])`. It uses CPUID via gcc, so it is right under Rosetta, where `/proc/cpuinfo` shows the ARM host.
  - `cpuinfo_flags(path: Path = Path("/proc/cpuinfo")) -> frozenset[str]`, which reads the first `flags` line.
  - `write_configure_shim(shim_dir: Path, missing: Iterable[str], *, baseline_march: str = "x86-64", compilers: Sequence[str] = ("cc", "gcc"), search_path: str | None = None) -> Path`. It writes a stand-in for each compiler found on `search_path`, skips the ones that aren't found, and raises `RuntimeError` only if none is found.

- [ ] **Step 1: Write the failing tests.** The constants are real data from gcc 14.2 on Debian 13 and from the two servers.

```python
SKYLAKE_MACROS = "__ADX__ __AES__ __AVX__ __AVX2__ __AVX512BW__ __AVX512CD__ __AVX512DQ__ __AVX512F__ __AVX512VL__ __BMI__ __BMI2__ __CLFLUSHOPT__ __CLWB__ __F16C__ __FMA__ __FSGSBASE__ __FXSR__ __LAHF_SAHF__ __LZCNT__ __MMX__ __MOVBE__ __PCLMUL__ __PKU__ __POPCNT__ __PRFCHW__ __RDRND__ __RDSEED__ __SSE__ __SSE2__ __SSE3__ __SSE4_1__ __SSE4_2__ __SSSE3__ __XSAVE__ __XSAVEC__ __XSAVEOPT__ __XSAVES__"
IVYBRIDGE_MACROS = "__AVX__ __F16C__ __FSGSBASE__ __FXSR__ __LAHF_SAHF__ __MMX__ __PCLMUL__ __POPCNT__ __RDRND__ __SSE__ __SSE2__ __SSE3__ __SSE4_1__ __SSE4_2__ __SSSE3__ __XSAVE__ __XSAVEOPT__"
SUKIDAYO_FLAGS = "fpu vme de pse tsc msr pae mce cx8 apic sep mtrr pge mca cmov pat pse36 clflush mmx fxsr sse sse2 ss ht syscall nx pdpe1gb rdtscp lm constant_tsc rep_good nopl xtopology nonstop_tsc cpuid tsc_known_freq pni pclmulqdq ssse3 fma cx16 pcid sse4_1 sse4_2 x2apic movbe popcnt tsc_deadline_timer aes xsave avx f16c rdrand hypervisor lahf_lm abm 3dnowprefetch cpuid_fault pti fsgsbase tsc_adjust bmi1 avx2 smep bmi2 erms invpcid mpx avx512f avx512dq rdseed adx smap clflushopt clwb avx512cd avx512bw avx512vl xsaveopt xsavec xgetbv1 xsaves ida arat pku ospke"
FIRE_FLAGS = "fpu vme de pse tsc msr pae mce cx8 apic sep mtrr pge mca cmov pse36 clflush mmx fxsr sse sse2 ss ht syscall nx pdpe1gb rdtscp lm rep_good nopl xtopology cpuid tsc_known_freq pni pclmulqdq ssse3 cx16 pcid sse4_1 sse4_2 x2apic popcnt aes xsave avx f16c rdrand hypervisor lahf_lm cpuid_fault pti fsgsbase smep xsaveopt"

def _defines(names: str) -> str:
    return "".join(f"#define {n} 1\n" for n in names.split())

def test_skylake_target_fits_sukidayo_not_fire() -> None:
    need = isa_features_from_macros(_defines(SKYLAKE_MACROS))
    assert {"avx2", "avx512f", "bmi2", "fma", "sse4_2", "pni"} <= need
    assert need <= frozenset(SUKIDAYO_FLAGS.split())
    assert {"avx2", "avx512f", "bmi2"} <= need - frozenset(FIRE_FLAGS.split())

def test_ivybridge_target_fits_fire() -> None:
    need = isa_features_from_macros(_defines(IVYBRIDGE_MACROS))
    assert need <= frozenset(FIRE_FLAGS.split())
    assert "aes" not in need   # ivybridge alone does not enable AES-NI

def test_system_level_extensions_are_not_required() -> None:
    need = isa_features_from_macros(_defines("__PKU__ __XSAVES__ __CLWB__ __RDRND__ __FSGSBASE__"))
    assert need == frozenset()
```

  - **Compiler test:** `test_compiler_isa_features_runs_cc_with_machine_flags_only` uses a fake `cc` written to `tmp_path` (shebang `sys.executable`). The fake records its argv to a file and prints `_defines("__SSE2__ __AVX2__")`. Assert that the result is `{"sse2", "avx2"}`. Assert that the recorded argv contains `-march=haswell` and `-dM`, and not `-O3` or `-I/x`, when called with `["-O3", "-I/x", "-march=haswell"]`. Also assert that a non-zero exit raises `RuntimeError`.
  - **Stand-in test:** `test_configure_shim_rewrites_march_and_drops_missing_isa_flags` writes a fake real compiler `cc` into `tmp_path/bin` that prints each argument on its own line. It calls `write_configure_shim(tmp_path/"shim", {"avx2", "bmi2"}, search_path=str(tmp_path/"bin"))` and runs `shim/cc -O3 -march=skylake-avx512 -mavx2 -mbmi2 -maes -DX=1 "a b"`. Assert the printed lines are `["-O3", "-march=x86-64", "-maes", "-DX=1", "a b"]`. Assert that no `gcc` stand-in is written when only `cc` exists on `search_path`, and that `write_configure_shim` raises `RuntimeError` when neither compiler is found.

- [ ] **Step 2: Run the tests to confirm they fail**

Run: `.venv/bin/python -m pytest tests/test_cpu.py -q -p no:cacheprovider --no-cov`
Expected: FAIL with `ModuleNotFoundError: nginx_install.cpu`.

- [ ] **Step 3: Implement `nginx_install/cpu.py`**
  - **`ISA_EXTENSIONS`:** only user-mode compute extensions the compiler emits for ordinary C. Add a comment saying why system-level ones (`pku`, `xsave*`, `clwb`, `clflushopt`, `fsgsbase`, `rdrand`, `rdseed`, `prfchw`, `lahf`) are excluded: hypervisors often hide them, and nginx code never emits them, so requiring them would refuse good servers. Entries, as (macro, flag, option):
    - `__SSE__ sse -msse`
    - `__SSE2__ sse2 -msse2`
    - `__SSE3__ pni -msse3`
    - `__SSSE3__ ssse3 -mssse3`
    - `__SSE4_1__ sse4_1 -msse4.1`
    - `__SSE4_2__ sse4_2 -msse4.2`
    - `__POPCNT__ popcnt -mpopcnt`
    - `__AVX__ avx -mavx`
    - `__AVX2__ avx2 -mavx2`
    - `__FMA__ fma -mfma`
    - `__BMI__ bmi1 -mbmi`
    - `__BMI2__ bmi2 -mbmi2`
    - `__LZCNT__ abm -mlzcnt`
    - `__MOVBE__ movbe -mmovbe`
    - `__F16C__ f16c -mf16c`
    - `__AES__ aes -maes`
    - `__PCLMUL__ pclmulqdq -mpclmul`
    - `__SHA__ sha_ni -msha`
    - `__ADX__ adx -madx`
    - `__AVX512F__ avx512f -mavx512f`
    - `__AVX512CD__ avx512cd -mavx512cd`
    - `__AVX512BW__ avx512bw -mavx512bw`
    - `__AVX512DQ__ avx512dq -mavx512dq`
    - `__AVX512VL__ avx512vl -mavx512vl`
    - `__AVX512VNNI__ avx512_vnni -mavx512vnni`
    - `__AVX512VBMI__ avx512vbmi -mavx512vbmi`
    - `__AVX512IFMA__ avx512ifma -mavx512ifma`
    - `__VAES__ vaes -mvaes`
    - `__VPCLMULQDQ__ vpclmulqdq -mvpclmulqdq`
    - `__GFNI__ gfni -mgfni`
    - `__AVXVNNI__ avx_vnni -mavxvnni`
  - **Stand-in script:** each script is POSIX `sh`, mode 0755, with the real compiler path resolved by `shutil.which(name, path=search_path)` when it is written:

```sh
#!/bin/sh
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
```

  - **Filling the template:** `@DROP_CASES@` is the `|`-joined `option` values of the missing features, or the never-matching `-mnone-dropped` when nothing is dropped. `@REAL@` is the resolved path, quoted for the shell with `shlex.quote`.

- [ ] **Step 4: Run the tests.** Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add nginx_install/cpu.py tests/test_cpu.py
git commit -m "Add instruction-set detection and the configure compiler stand-in"
```

### Task 5: use the guard in the core build, check configure's results, and add `--jobs`

**Files:**
- Modify: `nginx_install/installers/core.py`: `NginxInstaller.build` (lines 657-688)
- Modify: `nginx_install/installers/geoip2.py`: line 231, `make -j`
- Modify: `nginx_install/context.py`: `Context.__init__` (around line 548)
- Modify: `nginx_install/cli.py`: `build_parser`, and `_execute` (around line 1132)
- Test: `tests/test_core_build.py` (new)

**Interfaces:**
- Consumes: `cpu.compiler_isa_features`, `cpu.host_isa_features` and `cpu.write_configure_shim` from Task 4.
- Produces:
  - Two `Context` attributes: `jobs: int` (default `os.cpu_count() or 1`) and `configure_cpu_shim: bool` (default `False`).
  - In `core.py`: `REQUIRED_NGINX_FEATURES = ("NGX_HAVE_EPOLL", "NGX_HAVE_SENDFILE", "NGX_HAVE_GCC_ATOMIC", "NGX_HAVE_MAP_ANON", "NGX_HAVE_SYSVSHM", "NGX_HAVE_POSIX_SEM")`.
  - `find_auto_config_header(nginx_src_dir: Path, flavor: str) -> Path`.
  - `missing_nginx_features(header_text: str) -> list[str]`.
  - The CLI option `-j/--jobs N`, a positive int.

- [ ] **Step 1: Write the failing tests** in `tests/test_core_build.py`.
  - **Helpers:**
    - A `Context(cfg, tmp_path / "gen", False, False, True, getuser())` with `cfg.installers = []`.
    - A fake nginx source tree:
      - vanilla: `gen/nginx/objs/ngx_auto_config.h`;
      - OpenResty: `gen/nginx/build/nginx-1.31.9/objs/ngx_auto_config.h`.
      - The header holds `#ifndef X\n#define X 1\n#endif` for each required feature.
    - `Context.run_cmd` monkeypatched to record each argv and return an object whose `raise_for_returncode()` does nothing.
    - `nginx_install.cpu.compiler_isa_features` and `host_isa_features` monkeypatched.
  - **Tests:**

```python
async def test_native_build_runs_plain_configure_and_jobs(...):
    # target features <= host features
    ctx.jobs = 3
    await cfg.core.build(ctx)
    assert calls[0][0] == "./configure"
    assert ["make", "-j", "3"] == calls[1]
    assert ctx.configure_cpu_shim is False

async def test_foreign_build_wraps_only_configure(...):
    # target {"avx2","sse2"}, host {"sse2"}
    await cfg.core.build(ctx)
    assert calls[0][0] == "env" and calls[0][1].startswith(f"PATH={ctx.build_dir / '.cpu-shim'}:")
    assert calls[0][2] == "./configure"
    assert calls[1][0] == "make"
    assert ctx.configure_cpu_shim is True
    assert (ctx.build_dir / ".cpu-shim" / "cc").is_file()

async def test_foreign_build_with_absolute_with_cc_is_refused(...):
    cfg.core.configure_opts.append("--with-cc=/usr/bin/gcc-14")
    with pytest.raises(RuntimeError, match="--with-cc"):
        await cfg.core.build(ctx)

@pytest.mark.parametrize("flavor", ["vanilla", "openresty"])
async def test_missing_epoll_fails_after_configure(flavor, ...):
    # header lacks NGX_HAVE_EPOLL; objs/autoconf.err contains "SIGILL-marker"
    with pytest.raises(RuntimeError, match="NGX_HAVE_EPOLL") as exc:
        await cfg.core.build(ctx)
    assert "SIGILL-marker" in str(exc.value)
    assert all(c[0] != "make" for c in calls)

async def test_dry_run_skips_probe(...):
    # ctx.dry_run True; probes monkeypatched to raise; build must not call them
```

  - **CLI test:** `test_jobs_option_parsed` asserts `cli.build_parser().parse_args(["build", "-j", "4"]).jobs == 4`, and that `-j 0` makes argparse exit.

- [ ] **Step 2: Run the tests to confirm they fail.** Run: `.venv/bin/python -m pytest tests/test_core_build.py -q -p no:cacheprovider --no-cov`

- [ ] **Step 3: Implement**
  - **`Context`:** add the attributes. **CLI:** `-j/--jobs` with `type=` a positive-int parser; `_execute` sets `ctx.jobs = args.jobs` when given.
  - **`NginxInstaller.build`:**
    - Take the `--with-cc-opt=` value from `build_options`, `shlex.split` it, and, unless `ctx.dry_run`, compute `missing = target - host` with `await ctx.run_in_thread(...)`.
    - **If anything is missing:**
      - Raise `RuntimeError` when any configure option starts with `--with-cc=/`.
      - Otherwise write the stand-in to `ctx.build_dir / ".cpu-shim"`.
      - Run `["env", f"PATH={shim}:{os.environ.get('PATH', os.defpath)}", "./configure", *opts]`. Use the `env` argv rather than the `env=` keyword, because `sudo -u` resets the environment.
      - Set `ctx.configure_cpu_shim = True` and log one warning naming the missing features.
    - **After configure, unless dry:** read `find_auto_config_header(...)`. If `missing_nginx_features` is non-empty, raise `RuntimeError` naming the features plus the last 40 lines of `objs/autoconf.err` beside the header.
    - **`make`:** use `str(ctx.jobs)`, here and in `GeoIP2Installer` line 231.
    - **Do not change** the flags of LuaJIT or libmaxminddb.
  - **`find_auto_config_header`:**
    - vanilla: `nginx_src_dir/objs/ngx_auto_config.h`;
    - OpenResty: exactly one match of `nginx_src_dir/build/nginx-*/objs/ngx_auto_config.h`;
    - otherwise raise `RuntimeError`.
  - **`missing_nginx_features`:** look for `#define NAME` lines.

- [ ] **Step 4: Run the full suite** (`-q -p no:cacheprovider --no-cov`). Expected: all pass.

- [ ] **Step 5: Commit**

```bash
git add nginx_install/installers/core.py nginx_install/installers/geoip2.py nginx_install/context.py nginx_install/cli.py tests/test_core_build.py
git commit -m "Guard configure against foreign CPUs, verify its results, add --jobs"
```

### Task 6: record `build_env` in the generation metadata

**Files:**
- Create: `nginx_install/buildenv.py`
- Modify: `nginx_install/cli.py`: `_build` (around line 984), so that `built_meta["build_env"]` is written
- Test: `tests/test_buildenv.py` (new)

**Interfaces:**
- Consumes:
  - `cpu.compiler_isa_features` and `cpu.machine_flags` (Task 4);
  - `NginxInstaller.effective_target_cpu` and `build_options` (Tasks 1 and 2);
  - `Context.configure_cpu_shim` (Task 5).
- Produces:
  - `SUPPORTED_OS: frozenset[tuple[str, str]] = {("debian", "13"), ("ubuntu", "24.04"), ("ubuntu", "26.04")}`
  - `parse_os_release(text: str) -> dict[str, str]`, which handles `KEY=value` and `KEY="value"` lines.
  - `read_os_release(path: Path = Path("/etc/os-release")) -> dict[str, str]`, which calls `parse_os_release` and returns `{}` when the file is missing.
  - `zlib_makefile_cflags(zlib_dir: Path) -> list[str]`, which tokenises the `CFLAGS=` line of `zlib_dir/Makefile` and returns `[]` if there is none.
  - `required_cpu_features(ctx: Context) -> list[str]`, sorted.
  - `collect_build_env(ctx: Context) -> dict[str, Any]`, whose keys are exactly `package_version`, `os_id`, `os_version_id`, `os_codename`, `dpkg_arch`, `machine`, `glibc_version`, `compiler`, `target_cpu`, `required_cpu_features` and `configure_cpu_shim`.

- [ ] **Step 1: Write the failing tests**
  - **`test_required_features_include_zlib_forced_sse42_but_not_pclmul`:**
    - Set up a ctx with `target_cpu="x86-64"`, `--with-zlib=../modules/zlib` and a `gen/modules/zlib/Makefile` containing `CFLAGS=-g -O3 -march=x86-64 -DHAS_PCLMUL -mpclmul -DHAS_SSE42 -msse4.2 -DADLER32_SIMD_SSSE3 -mssse3`.
    - Monkeypatch `cpu.compiler_isa_features` with a function that maps tokens to flags through `ISA_EXTENSIONS` (`-mssse3` → `ssse3`, and so on; `-march=x86-64` → `{"sse", "sse2"}`).
    - Assert the result `== ["sse", "sse2", "sse4_2", "ssse3"]`. PCLMUL is left out because Cloudflare zlib checks CPUID before using it.
  - **`test_required_features_include_openssl_march`:** an OpenSSL target from `--with-openssl-opt=-march=haswell` with the fake mapping `{"avx2"}`, combined with an `x86-64` cc target, must include `avx2`.
  - **`test_collect_build_env_shape`:**
    - Monkeypatch `read_os_release` to return `{"ID": "debian", "VERSION_ID": "13", "VERSION_CODENAME": "trixie"}`. Monkeypatch the `dpkg --print-architecture` and `cc --version` helpers to return `"amd64"` and `"cc (Debian 14.2.0-19) 14.2.0"`.
    - Assert the exact key set, `target_cpu == "native"` for an unset config, and `package_version == nginx_install.__version__`.

- [ ] **Step 2: Run the tests to confirm they fail.**

- [ ] **Step 3: Implement**
  - **Helpers:** `_dpkg_arch() -> str | None` and `_compiler_version() -> str | None` are small subprocess wrappers that return `None` on failure. `glibc_version` comes from `os.confstr("CS_GNU_LIBC_VERSION")`, guarded for macOS (`None`).
  - **`required_cpu_features`:** the union of
    - the cc tokens from the `--with-cc-opt=` value of `build_options`;
    - the machine flags of the `--with-openssl-opt=` value;
    - the zlib `CFLAGS` from `ctx.nginx_src_dir / <--with-zlib= value>`, minus `{"pclmulqdq"}`, with a comment explaining why.
  - **In `_build`, unless dry:** `built_meta["build_env"] = await ctx.run_in_thread(collect_build_env, ctx)`.

- [ ] **Step 4: Isolate the existing tests from the real compiler.** Some existing tests run `_build` with a fake core build (`tests/test_installer.py:2821`, `:4517`), and would now reach `collect_build_env`.
  - Add an autouse fixture to `tests/conftest.py` that monkeypatches `nginx_install.cli.collect_build_env`, the name `cli.py` imports, to return `{"package_version": nginx_install.__version__}`, unless the test is marked `real_buildenv`.
  - Register the marker under `[tool.pytest.ini_options] markers` in `pyproject.toml`.
  - Mark every test in `tests/test_buildenv.py` with `pytestmark = pytest.mark.real_buildenv`.

- [ ] **Step 5: Run the full suite.** Expected: all pass.

- [ ] **Step 6: Commit**

```bash
git add nginx_install/buildenv.py nginx_install/cli.py tests/test_buildenv.py tests/conftest.py pyproject.toml
git commit -m "Record the build environment and required CPU features in meta.json"
```

## Part 3: bundles and server-side checks

### Task 7: server checks before any host change

**Files:**
- Modify: `nginx_install/sources.py`, adding `elf_machine` next to `parse_elf_needed_libraries` (line 526)
- Modify: `nginx_install/buildenv.py`
- Modify: `nginx_install/cli.py`: `_WorkspaceSession.for_prebuilt` (line 799) and `select` (line 845)
- Test: `tests/test_buildenv.py`

**Interfaces:**
- Produces:
  - `sources.elf_machine(path: Path) -> int`. It reads `e_machine` honouring `EI_DATA` and raises `ValueError` for a non-ELF file.
  - `@dataclass(frozen=True) class HostFacts: os_id: str; os_version_id: str; dpkg_arch: str | None; machine: str; cpu_flags: frozenset[str]`
  - `current_host_facts() -> HostFacts`
  - `check_host_matches_build(meta: dict[str, Any], staged_sbin: Path, host: HostFacts) -> list[str]`. It returns warnings and raises `WorkspaceError` on a mismatch.
  - `_ELF_MACHINES = {"x86_64": 62, "aarch64": 183}`.

- [ ] **Step 1: Write the failing tests**
  - **Helper:** `_elf(tmp_path, machine)` writes `b"\x7fELF" + bytes([2, 1]) + b"\0" * 12 + machine.to_bytes(2, "little") + b"\0" * 44` (`e_machine` is at offset 18).
  - **Base meta:** `{"build_env": {"package_version": nginx_install.__version__, "os_id": "debian", "os_version_id": "13", "dpkg_arch": "amd64", "machine": "x86_64", "required_cpu_features": ["avx2", "sse2"]}}`.
  - **Tests:**
    - `test_matching_host_passes_without_warnings`: the result `== []`.
    - `test_os_mismatch_message`, with an ubuntu 24.04 host: a `WorkspaceError` matching `built on debian 13, this server is ubuntu 24.04`.
    - `test_arch_mismatch`: `dpkg_arch="arm64"`, or an ELF machine of 183 on an x86_64 host, gives a `WorkspaceError` matching `architecture`.
    - `test_missing_cpu_features_named`: host flags without `avx2` give a `WorkspaceError` whose message contains `avx2` and does not contain `sse2`.
    - `test_old_build_without_build_env_warns`: `{}` meta returns one warning containing `build environment`.
    - `test_package_version_difference_warns`.
    - **CLI test** `test_install_refuses_mismatched_build_before_host_change`: reuse the prebuilt-workspace setup of `test_prebuilt_no_build_skips_prepare_and_validates_inventory` (`tests/test_installer.py:948`) with an ELF staged binary and a `build_env` naming ubuntu. Monkeypatch `buildenv.current_host_facts` to a debian host. Assert `rc == 1` and that `host_actions == []`, both for a real run and for `--dry`.

- [ ] **Step 2: Run the tests to confirm they fail.**

- [ ] **Step 3: Implement**
  - **Check order:** OS, then architecture (`dpkg_arch` and ELF), then CPU features (`set(required) - host.cpu_flags`), then the package-version warning.
  - **Messages:**
    - `built on <os_id> <ver>, this server is <id> <ver>`
    - `built for <dpkg_arch>/<machine>, this server is ...` (architecture)
    - `this server's CPU lacks <flags> required by target_cpu <t>`
  - **`for_prebuilt`:** after `_validate_prebuilt`, call the check with the staged `sbin_path`. Print warnings to stderr unless `--quiet`.
  - **`select`, when `args.dry` and the action is `install --no-build` with a `build_dir` that is a managed workspace:**
    - Run `_validate_prebuilt` and the host check read-only: `Workspace.open_or_create(root, allow_create=False).get_current_generation()`, with no lock and no writes.
    - Then return the dry scratch directory as today.
    - `test_dry_run_no_root_no_subprocesses_no_host_or_build_writes` must keep passing.

- [ ] **Step 4: Run the full suite.** Expected: all pass. Existing prebuilt tests have no `build_env` and only warn.

- [ ] **Step 5: Commit**

```bash
git add nginx_install/sources.py nginx_install/buildenv.py nginx_install/cli.py tests/test_buildenv.py
git commit -m "Refuse prebuilt installs for a different OS, architecture or CPU"
```

### Task 8: `nginx_install/bundle.py`, writing and safely extracting bundles

**Files:**
- Create: `nginx_install/bundle.py`
- Test: `tests/test_bundle.py` (new)

**Interfaces:**
- Consumes: `Workspace`, `Generation`, `WORKSPACE_MARKER`, `GENERATIONS_DIR`, `META_FILENAME` and `FORMAT_VERSION` from `workspace.py`.
- Produces:
  - `BUNDLE_FORMAT = 1`
  - `BundleError(WorkspaceError)`
  - `write_bundle(workspace: Workspace, generation: Generation, out_path: Path) -> Path`
  - `read_bundle_manifest(bundle_path: Path) -> dict[str, Any]`, which returns the parsed `bundle.json`.
  - `read_bundle_meta(bundle_path: Path) -> dict[str, Any]`, which returns the parsed generation `meta.json` after checking it against `meta_sha256`.
  - `extract_bundle(bundle_path: Path, dest_dir: Path) -> Path`, which returns the extracted workspace root, `dest_dir / "workspace"`.

**Layout inside the tarball** (all members relative):
- `bundle.json`
- `workspace/.nginx_install_workspace.json`
- `workspace/generations/<id>/meta.json`
- `workspace/generations/<id>/stage/...`
- `workspace/generations/<id>/logs/...`

`bundle.json` holds `{"format": 1, "package_version", "created_at", "generation", "meta_sha256", "marker_sha256"}`. The marker is rewritten to `{"owner": "nginx_install", "format_version": FORMAT_VERSION, "created_at": <now>, "current": <id>, "generations": [<id>]}`.

- [ ] **Step 1: Write the failing tests** in `tests/test_bundle.py`.
  - **Fixture:** build a published generation as in `tests/test_installer.py:956-968`. Its stage holds:
    - `usr/sbin/nginx` (0755);
    - the absolute symlink `etc/nginx/bin/openresty -> /usr/sbin/nginx`;
    - the relative symlink `usr/local/lib/libx.so -> libx.so.1` and its target `libx.so.1`;
    - `logs/build.log`.
  - **Tests:**
    - `test_round_trip_validates`: `write_bundle`, then `extract_bundle`, then `cli._validate_prebuilt(Workspace.open_or_create(root, allow_create=False).get_current_generation(), cfg)` does not raise. The extracted `nginx` is executable, and lock files are absent.
    - `test_bundle_file_mode_and_part_file`: the output mode is `0o644`, and no `*.part` remains.
    - `test_tampered_file_rejected`: rewrite a member's bytes inside the tar. Extraction succeeds, and `_validate_prebuilt` raises with `digest mismatch`.
    - **Rejections**, each raising `BundleError` before anything is written outside `dest_dir`:
      - `test_symlink_not_in_inventory_rejected`
      - `test_symlink_outside_stage_rejected`
      - `test_path_traversal_rejected` (`workspace/../evil`)
      - `test_absolute_member_rejected`
      - `test_device_node_rejected`
      - `test_unknown_format_rejected` (`format: 2`)
      - `test_meta_hash_mismatch_rejected`
      - `test_truncated_bundle_rejected` (the first half of the bytes), matching `corrupt or truncated`
    - `test_setuid_bits_dropped`: a member with mode `0o4755` is extracted as `0o755`.

- [ ] **Step 2: Run the tests to confirm they fail.**

- [ ] **Step 3: Implement**
  - **`write_bundle`:** add members in sorted path order with `uid`/`gid` 0 and `uname`/`gname` `""`. Write to `out_path.with_name(out_path.name + ".part")`, `chmod 0o644`, then `os.replace`. Remove the `.part` file on any exception.
  - **`extract_bundle`, pass 1:** read `bundle.json` and `meta.json` through `extractfile`, check the format and both hashes, and load `staged_files`.
  - **Pass 2:** for every member:
    - reject names that are absolute or contain `..`, and anything outside `workspace/`;
    - allow only regular files, directories and symlinks;
    - accept a symlink only under `workspace/generations/<id>/stage/`, and only when `staged_files["/" + rel]` is `{"kind": "symlink", "link_target": member.linkname}`;
    - create files with `os.open(..., O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, mode & 0o777 & ~0o7000)`, and directories as 0o755.
  - **Errors:** map `tarfile.ReadError`, `EOFError` and `zlib.error` to `BundleError("bundle is corrupt or truncated: ...")`.

- [ ] **Step 4: Run the tests.** Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add nginx_install/bundle.py tests/test_bundle.py
git commit -m "Add self-describing build bundles with validated extraction"
```

### Task 9: the CLI `pack` action and `install --no-build FILE`

**Files:**
- Modify: `nginx_install/cli.py`:
  - `ActionType` (line 55);
  - `build_parser`: add `pack` to the choices, plus `-o/--output`;
  - `main`: dispatch `pack` before `_execute`;
  - `_WorkspaceSession.needs_build_user`, `select`, and a new `for_bundle`.
- Modify: `README.md`, with a "Build on one machine, install on another" section
- Modify: `scripts/ci-test-wheel.sh`, adding a pack-and-install group after "Separate build and install"
- Test: `tests/test_bundle.py`

**Interfaces:**
- Consumes: `bundle.write_bundle` and `bundle.extract_bundle` (Task 8), and `check_host_matches_build` (Task 7, already called by `for_prebuilt`).
- Produces:
  - `_pack(args: argparse.Namespace, config: Config) -> int`
  - `_WorkspaceSession.for_bundle(bundle_path: Path) -> Path`
  - `_WorkspaceSession.bundle: Path | None`, set when `build_dir` is a regular file.

- [ ] **Step 1: Write the failing tests**
  - **`test_pack_then_install_from_file`:**
    - Pack the Task 8 fixture: `cli.main(["pack", str(ws_dir), "-c", cfg_path, "-o", str(out)]) == 0`.
    - Hash `out`, then run `cli.main(["install", str(out), "--no-build", "-c", cfg_path, "-q"]) == 0` with the fake `run_host_action`. Use `tempfile.tempdir` monkeypatched to `tmp_path / "t"`.
    - Assert that a `deploy` action ran, that the bundle hash is unchanged, and that `tmp_path / "t"` contains no leftovers.
  - **`test_pack_requires_output_and_built_generation`:** a missing `-o` gives rc 1 with a message. A workspace whose current generation isn't `built` gives rc 1.
  - **`test_install_from_truncated_bundle_fails_before_host_change`:** rc 1, `host_actions == []`.
  - **`test_bundle_install_needs_no_build_user`:** under `os.geteuid` monkeypatched to 0 and no `--user`, the install does not raise the "Refusing to run build stages directly as root" error.

- [ ] **Step 2: Run the tests to confirm they fail.**

- [ ] **Step 3: Implement**
  - **`_pack`:**
    - Require `build_dir` and `output`.
    - Open the workspace with `allow_create=False`, take `acquire_operation_lock()`, and require a current generation with `state == "built"`.
    - Run `_validate_prebuilt`, then `write_bundle`, and print the path unless quiet.
    - Catch `WorkspaceError` and `OSError` and report them to stderr with rc 1.
    - Don't run the host checks.
  - **`_WorkspaceSession`:**
    - `self.bundle = root if root is not None and root.is_file() else None`.
    - `needs_build_user` returns `False` when `self.bundle` is set.
    - In `select`, for `install --no-build` with a bundle: `return self.for_bundle(self.bundle)`. That method calls `scratch("bundle")`, then `extract_bundle`, then `self.for_prebuilt(<extracted root>)`.
    - The dry path does the same validation (extract to scratch, validate, host check) and then returns the dry scratch directory.
  - **README:** add the off-host section showing `nginx-install build ./build`, `nginx-install pack ./build -o server.tar.gz` and `nginx-install install server.tar.gz --no-build -c config.yaml`. Note that the server's config must match the build's config, apart from the MaxMind credentials.
  - **CI script:** after the "Separate build and install" group, add a group that runs `pack` into `$work/bundle.tar.gz`, then `install "$work/bundle.tar.gz" --no-build`, then `uninstall`, all with `-c "$work/config.yaml"`.

- [ ] **Step 4: Verify**

Run: `.venv/bin/python -m pytest -q -p no:cacheprovider --no-cov && bash -n scripts/ci-test-wheel.sh && .venv/bin/python -m pytest --mypy -m mypy nginx_install -q --no-cov`
Expected: all pass, and `bash -n` prints nothing.

- [ ] **Step 5: Commit**

```bash
git add nginx_install/cli.py README.md scripts/ci-test-wheel.sh tests/test_bundle.py
git commit -m "Add pack action and install --no-build from a bundle file"
```

## Part 4: container builds

### Task 10: container preparation (config sanitising, refusals, builder image context)

**Files:**
- Create: `nginx_install/container.py`
- Move: `_SENSITIVE_FIELD_NAMES` and `_GEOIP2_RUNTIME_ONLY_FIELDS` from `nginx_install/cli.py:66-92` to `nginx_install/config.py` as `SENSITIVE_FIELD_NAMES` and `GEOIP2_RUNTIME_ONLY_FIELDS`. `cli.py` imports them under the old private names, so nothing else changes.
- Test: `tests/test_container.py` (new)

**Interfaces:**
- Produces:
  - `BUILDER_PACKAGES: tuple[str, ...]`: `BUILD_APT_PACKAGES` plus `pkg-config`, `python3` and `python3-venv`.
  - Path constants:
    - `VENV = "/opt/nginx-install"`
    - `CONFIG_IN = "/opt/nginx-install-input/config.yaml"`
    - `WORK = "/work/build"`
    - `OUT_DIR = "/out"`
    - `BUILD_USER = "builder"`
  - `ContainerConfigError(ValueError)`
  - `check_container_config(config: Config) -> None`
  - `sanitize_config(config: Config) -> Config`
  - `pinned_requirements() -> list[str]`
  - `render_dockerfile(base_image: str, version: str, requirements: Sequence[str]) -> str`
  - `prepare_build_context(ctx_dir: Path, base_image: str) -> Path`
  - `image_tag(base_image: str, platform: str) -> str`

- [ ] **Step 1: Write the failing tests**
  - **`test_native_target_refused`:**
    - an unset target with default `cc_opts`;
    - an explicit `native`;
    - `-march=native` in `cc_opts`.
    Each raises `ContainerConfigError` matching `target_cpu`. `target_cpu="x86-64-v2"` passes.
  - **`test_enabled_external_plugin_refused`:** use a config holding an `ExternalPluginInstaller` or a non-builtin module (as `tests/test_installer.py:812` builds one).
  - **`test_sanitized_config_has_no_maxmind_secrets_and_same_fingerprint`:**
    - Enable `GeoIP2Installer` with `account_id="123456"` and `license_key="sekrit-key"`.
    - In `model_dump_yaml(sanitize_config(cfg))`, assert that neither `"sekrit-key"` nor `"123456"` appears.
    - Assert `cli._config_fingerprint(sanitize_config(cfg)) == cli._config_fingerprint(cfg)`.
    - Assert the original `cfg` is unchanged.
  - **`test_pinned_requirements_cover_runtime_deps`:** every name in `importlib.metadata.requires("nginx_install")`, markers stripped, appears as `name==<installed version>`.
  - **`test_dockerfile_has_no_config_and_installs_exact_version`:** the rendered text contains `FROM debian:13`, `useradd`, `--create-home builder`, each pinned requirement, and a `METADATA` line `Version: <__version__>`. It contains no `config.yaml` `COPY`.
  - **`test_build_context_copies_package_without_pycache`:** `prepare_build_context` creates `src/nginx_install/keys/nginx.asc`, contains no `__pycache__`, and contains `Dockerfile`.
  - **`test_image_tag`:** `image_tag("debian:13", "linux/amd64") == "nginx-install-builder:debian-13-amd64"`.

- [ ] **Step 2: Run the tests to confirm they fail.**

- [ ] **Step 3: Implement**
  - **`sanitize_config`:** `model_copy(deep=True)`, then for each installer reset every field whose lowercased name is in `SENSITIVE_FIELD_NAMES`, plus the `GEOIP2_RUNTIME_ONLY_FIELDS` on `GeoIP2Installer`, to the field's default.
  - **Dockerfile stages:**
    1. `apt-get install --no-install-recommends` of `BUILDER_PACKAGES`, then `rm -rf /var/lib/apt/lists/*`.
    2. `useradd --create-home builder`, and `mkdir -p /opt/nginx-install-input /work /out`.
    3. `python3 -m venv /opt/nginx-install` and `pip install` of the pins.
    4. `COPY src/nginx_install` into the venv's `purelib`, found with `python -c 'import sysconfig; print(sysconfig.get_paths()["purelib"])'`, plus a generated `nginx_install-<ver>.dist-info/METADATA` (`Metadata-Version: 2.1`, `Name: nginx_install`, `Version: <ver>`). Without it, `__version__` inside the image would be `0.0.0+unknown`.
  - **Copying the package:** `shutil.copytree(Path(nginx_install.__file__).parent, ..., ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))`.

- [ ] **Step 4: Run the tests and mypy.** Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add nginx_install/container.py nginx_install/config.py nginx_install/cli.py tests/test_container.py
git commit -m "Prepare container builds: sanitised config, refusals and builder image"
```

### Task 11: running the container build, and the CLI options

**Files:**
- Modify: `nginx_install/container.py`
- Modify: `nginx_install/cli.py`: `build_parser` gets `--container IMAGE`, `--platform` (default `linux/amd64`), `--engine` (choices `docker`/`podman`, default `docker`) and `--keep-failed-logs`. `main` dispatches before `_execute`.
- Modify: `README.md`, with a "Build in a container (macOS or Linux)" section
- Test: `tests/test_container.py`

**Interfaces:**
- Consumes: Task 10, `bundle.read_bundle_meta` (Task 8), and `buildenv.SUPPORTED_OS` and `buildenv.parse_os_release` (Task 6).
- Produces: `run_container_build(*, config: Config, config_path: Path, image: str, output: Path | None, platform: str, engine: str, jobs: int | None, keep_failed_logs: bool, quiet: bool) -> int`.

- [ ] **Step 1: Write the failing tests.** Use a fake engine: a Python script in `tmp_path/bin/docker` that appends its argv as JSON to `calls.jsonl` and behaves as follows.
  - **`version`:** exits 0, or 1 when `FAKE_ENGINE_DOWN=1`.
  - **`build`:** exits 0.
  - **`run --rm ... cat /etc/os-release`:** prints `ID=debian\nVERSION_ID="13"`, or the `FAKE_OS` text.
  - **`create`:** prints `cid`.
  - **`cp <host> cid:<path>`:** copies the host file to `tmp_path/captured_config.yaml`.
  - **`start -a`:** exits 0, or 2 when `FAKE_START_FAIL=1`.
  - **`cp cid:/out/<f> <host>`:** writes a small valid bundle made with the Task 8 fixture.
  - **`rm -f`:** exits 0.

  The tests:
  - **`test_happy_path_sequence_and_output`:**
    - The engine calls run in the order `version`, `build`, `run`(os-release), `create`, `cp` in, `start`, `cp` out, `rm`.
    - The output file exists with no `.part`, and rc is 0.
    - `captured_config.yaml` lacks the license key.
    - No argv contains `-v` or `--volume`.
    - `create`'s argv contains `--platform linux/amd64` and ends with a command that runs `nginx_install build /work/build --user builder -c /opt/nginx-install-input/config.yaml` and then `nginx_install pack /work/build`.
  - **`test_engine_down_is_one_clear_error`:** `FAKE_ENGINE_DOWN=1` gives rc 1, stderr contains `docker` and `not running`, and the only call was `version`.
  - **`test_output_dir_missing_fails_before_build`:** `output=tmp_path/"nope"/"x.tar.gz"` gives rc 1, and no `build` or `create` call.
  - **`test_unsupported_image_os_refused`:** `FAKE_OS` set to alpine gives rc 1, and no `create`.
  - **`test_start_failure_cleans_up_and_keeps_logs`:** `FAKE_START_FAIL=1` with `keep_failed_logs=True` gives rc 1. `rm -f` was called, no `.part` remains, and a `cp cid:/work/build/generations/. <out>.logs` call happened before `rm`.
  - **`test_interrupt_cleans_up`:** monkeypatch `container._run` to raise `KeyboardInterrupt` on `start`. Assert that `KeyboardInterrupt` propagates, `rm -f` was still called, and no `.part` remains.
  - **`test_native_refused_before_engine`:** `ContainerConfigError` gives rc 1 and zero engine calls.
  - **`test_cli_container_rejects_build_dir`:** `cli.main(["build", "./x", "--container", "debian:13", "-c", cfg])` gives rc 1 with a message.

- [ ] **Step 2: Run the tests to confirm they fail.**

- [ ] **Step 3: Implement `run_container_build`**
  1. Run `check_container_config`.
  2. Resolve the output: by default `Path.cwd() / f"{config_path.stem}-{UTC %Y%m%dT%H%M%SZ}.tar.gz"`. Require its parent to exist and be writable, checked with `os.access(parent, os.W_OK)`.
  3. Run `<engine> version`. On failure: `"<engine> is not running or not installed (start Colima or Docker Desktop)"`.
  4. In a `tempfile.TemporaryDirectory()`:
     - run `prepare_build_context` and `<engine> build --platform P -t <tag> <ctx>`;
     - check the os-release with `<engine> run --rm --platform P --entrypoint cat <tag> /etc/os-release` against `SUPPORTED_OS`;
     - write the sanitised YAML with `write_private_yaml`.
  5. Run `create`, with `-t` only if `sys.stdout.isatty()` and a name `nginx-install-<secrets.token_hex(4)>`. The command is `sh -c` with the two `python -I -m nginx_install` lines joined by `&&` and the arguments `shlex.quote`d. `--jobs N` is passed when given.
  6. Run `cp` in, then `start -a`, then `cp` out to `<output>.part`. On a `start` failure with `keep_failed_logs`, copy the logs first.
  7. In `finally`: `rm -f <name>`, and unlink `<output>.part` if it exists. Install a `SIGTERM` handler that raises `SystemExit(143)` for the duration, and restore the previous one.
  8. Run `os.replace(part, output)`. Unless quiet, print the path, the size in MB, and the `target_cpu`, `required_cpu_features` and OS read from `read_bundle_meta(output)["build_env"]`. Then print `nginx-install install <name> --no-build -c config.yaml`.
  9. Run every engine command through `_run(argv: list[str], *, capture: bool = False) -> subprocess.CompletedProcess[str]`.

  **CLI:** if `args.container`:
  - require `action == "build"` and no `build_dir`;
  - load the config as today;
  - `return container.run_container_build(...)`.

  **README:** the new section shows:
  - the Colima start line: `colima start --vm-type vz --vz-rosetta --arch aarch64 --cpu 8 --memory 10`;
  - `nginx-install build --container debian:13 -c server.yaml -o server.tar.gz`;
  - that `target_cpu` is required;
  - the server-side install command.

- [ ] **Step 4: Verify**

Run: `.venv/bin/python -m pytest -q -p no:cacheprovider --no-cov && .venv/bin/python -m pytest --mypy -m mypy nginx_install -q --no-cov`
Expected: all pass.

- [ ] **Step 5: Commit**

```bash
git add nginx_install/container.py nginx_install/cli.py README.md tests/test_container.py
git commit -m "Add build --container: build in Docker or Podman and emit a bundle"
```

### Task 12: CI job for a real container build, then a bundle install

**Files:**
- Create: `.github/workflows/container-build.yml`

- [ ] **Step 1: Write the workflow**
  - **Triggers:** the same `on:` paths as `debian-test.yml`. `permissions: contents: read`.
  - **Job `bundle`,** on `ubuntu-latest`:
    1. Check out with the pinned `actions/checkout` SHA used in `debian-test.yml`.
    2. `pipx install poetry && poetry install`.
    3. Generate `config.yaml` with `poetry run python scripts/congen.py config.yaml core --flavor vanilla -v stable`.
    4. Set `core.target_cpu: x86-64-v2` with a `python -c` YAML edit.
    5. Run `poetry run nginx-install build --container debian:13 -c config.yaml -o bundle.tar.gz --jobs 4`.
    6. Upload `bundle.tar.gz` and `config.yaml` as an artifact.
  - **Job `install`,** `needs: bundle`, `container: debian:13`:
    - Set up as `debian-test.yml` does: the builder user, sudo, poetry and `poetry install`.
    - Download the artifact.
    - Run `sudo "$(poetry env info --path)/bin/nginx-install" install-helper`.
    - Then `nginx-install install bundle.tar.gz --no-build -c config.yaml`, and `nginx-install uninstall -c config.yaml`.

- [ ] **Step 2: Validate the YAML**

Run: `.venv/bin/python -c "import yaml,sys; yaml.safe_load(open('.github/workflows/container-build.yml'))" && echo ok`
Expected: `ok`. Run `actionlint` too if it is installed.

- [ ] **Step 3: Commit**

```bash
git add .github/workflows/container-build.yml
git commit -m "CI: build in a container and install the bundle on Debian 13"
```

### Task 13: manual acceptance on the owner's machine (no deploy)

This task is run by the session agent, not a subagent. It copies to the servers only after asking the owner.

- [ ] **Step 1:** `colima start --vm-type vz --vz-rosetta --arch aarch64 --cpu 8 --memory 10 --disk 60`.
- [ ] **Step 2:** Make a scratch copy of sukidayo's config in the session scratchpad.
  - Set `core.target_cpu: skylake-avx512`.
  - Remove `-march=` from `cc_opts`, `--with-zlib-opt=` and `--with-openssl-opt=`.
  - Run `.venv/bin/nginx-install build --container debian:13 -c <copy> -o <scratchpad>/suki.tar.gz`.
  - Expected:
    - rc 0;
    - a warning naming the missing AVX features (the stand-in was used);
    - the summary's `required_cpu_features` includes `avx512f` and `sse4_2`.
- [ ] **Step 3:** Ask the owner before copying the bundle to `fire` and `sukidayo`. Then, on each server, run `install <bundle> --no-build -c <copy> --dry`, with the copy also on the server. Expected: sukidayo passes, and fire refuses with `this server's CPU lacks avx2 ... avx512f ...`.
- [ ] **Step 4:** Delete the scratch config copies (they contain the MaxMind key). `colima stop`.
