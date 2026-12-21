# Off-host builds: container builds, portable bundles and a single target CPU

Date: 2026-12-20. Status: draft, awaiting the owner's approval.

## Why

The owner runs nginx-install on small, slow servers (2 vCPU, Debian 13). Compiling OpenResty there is too slow. The owner will keep building on this Mac (Apple Silicon) or on other, stronger machines and send finished builds to the servers.

This was done by hand for two servers in December 2026:

- **fire:** a QEMU vCPU equivalent to `ivybridge`, with no AVX2.
- **sukidayo:** an EC2 Xeon 8259CL (`skylake-avx512`).

The manual process was:

1. Run a `debian:trixie` `linux/amd64` container in Colima (Rosetta) with a venv holding the same nginx-install version.
2. Copy the server's `config.yaml` in. It contains a MaxMind licence key.
3. Run the build, about 11 minutes.
4. Tar only the parts of the workspace a deploy needs, about 25 MB instead of 5.8 GB, using explicit paths.
5. Copy the tarball to the server and run `install --no-build <dir>` there.

It worked, but every step was manual, and it exposed defects in the package itself. This design fixes those defects and turns the process into two commands:

- on the build machine: `nginx-install build --container debian:13 -c sukidayo.yaml -o sukidayo.tar.gz`
- on the server: `nginx-install install --no-build sukidayo.tar.gz`

## What we found (facts the design relies on)

### Cloudflare zlib is compiled at -O0

nginx builds a bundled zlib with `CFLAGS="$ZLIB_OPT"`, as zlib's entire CFLAGS (`auto/lib/zlib/make`). The value of `ZLIB_OPT` depends on the flavour:

- **OpenResty:** its `configure` turns `--with-zlib-opt=X` into `-g X`, and passes `-g` when the option is unset.
- **Vanilla:** `ZLIB_OPT` is empty when the option is unset.

Cloudflare zlib's `configure` uses `cflags=${CFLAGS-"-O3"}`, so a set-but-empty or `-g`-only CFLAGS gives no `-O` at all. `ZlibCFInstaller` never passes `--with-zlib-opt`. Fixing this made gzip 2.4× faster on sukidayo.

### Default compiler flags assume an on-host build

The default `core.cc_opts` contain:

- `-march=native`, which describes the build machine and is wrong off-host.
- `-fPIC`, which nginx already adds itself for dynamic modules (`ngx_pic_opt` in `auto/cc/conf` and `auto/make`).
- `-funroll-loops`.

### Measured effect of the extra flags

Benchmarks on sukidayo compared builds with and without `-march=skylake-avx512`, LTO, `-fno-plt`, `-fno-semantic-interposition`, and without `-fPIC` and `-funroll-loops`. Small requests, Lua and TLS (P-256) handshakes changed by less than ±2%. The gzip gain came from the zlib fix. Brotli uses the system `libbrotlienc`.

### nginx's configure runs test programs built with the target CPU flags

`CC_TEST_FLAGS` includes `NGX_CC_OPT` (`auto/cc/conf`), and the following checks execute the program they compile (`ngx_feature_run=yes` or `value`):

- **`auto/os/linux`:** epoll, `sendfile()`, `sendfile64()`, and two `prctl` checks.
- **`auto/unix`:** `MAP_ANON` and `/dev/zero` mmap, System V shared memory, POSIX semaphores, `sys_nerr` and `_sys_nerr`.
- **`auto/cc/conf`:** gcc atomics and the variadic macros checks.

`auto/types/sizeof` and `auto/endianness` also run programs, but their failures stop configure loudly.

A build machine that cannot execute the target's instructions can therefore crash a test, and nginx then silently treats the feature as missing. For epoll, nginx would quietly fall back to `poll`. Two common cases:

- **Rosetta in a Colima VM** executes no AVX, AVX2, FMA, BMI2 or AVX-512 (each test program exited with SIGILL).
- **An older physical CPU** building for a newer target.

In the manual builds the results happened to match a native build. The owner wants target-tuned builds from the Mac, so refusing these builds is not acceptable.

### Configure steps that must keep their current flags

- **LuaJIT:** OpenResty's `configure` builds it during configure with its own `XCFLAGS`, which also reach the host tools `minilua` and `buildvm`. It must not receive a target `-march`.
- **libmaxminddb:** `GeoIP2Installer` builds it and runs `make check` (`geoip2.py:238`). It must not receive target flags either.

### Cloudflare zlib sets its own instruction-set flags and needs its prepare-time configure

- **Forced flags.** On x86_64, Cloudflare zlib's `configure` adds `-mssse3`, `-msse4.2` and `-mpclmul` whenever the compiler accepts them, whatever `CFLAGS` says. `deflate.c` calls `_mm_crc32_u32` (SSE4.2), and `adler32` uses SSSE3, with no runtime check. Any build with Cloudflare zlib therefore needs SSSE3 and SSE4.2 on the server, even with no target CPU set.
- **Prepare-time configure is required.** nginx's zlib make rule runs `make distclean` in the zlib directory before re-running `CFLAGS="$ZLIB_OPT" ./configure` (`auto/lib/zlib/make`). The Cloudflare repo has no `Makefile` checked in, only `Makefile.in`, so the `./configure` in `ZlibCFInstaller.prepare` is what makes `distclean` work. Keep it.
- **No CPU risk in zlib's configure.** Its instruction-set checks only compile (`try $CC ... -c`). The one program it runs (the pointer-size check) runs only when `size_t` is missing, which never happens with glibc. Building zlib with a target the build machine can't execute is therefore safe at configure time.

### A build doesn't record what OS it was built for

Generation `meta.json` records `runtime_packages`; sukidayo's include `libperl5.40` and `libgeoip1t64`, both specific to Debian 13. A Debian 13 build sent to Ubuntu 24.04 would fail part-way through installing packages. Nothing records the OS, the CPU architecture or the CPU features a build needs.

### The workspace can't be extracted with the existing safe extractor

The staged tree contains an absolute symlink: `stage/etc/nginx/bin/openresty -> /usr/sbin/nginx`. `sources.safe_extract_tar` rejects absolute symlinks, so it cannot be reused to unpack a bundle as-is.

### Facts about the code

- **Secret fields:** `_SENSITIVE_FIELD_NAMES` and `_GEOIP2_RUNTIME_ONLY_FIELDS` (`cli.py`) are already excluded from the build fingerprint.
- **MaxMind credentials:** `GeoIP2Installer` reads them from `MAXMIND_ID` and `MAXMIND_KEY` at install time (`geoip2.py:395`).
- **Parallelism:** `make -j` is hard-coded to `cpu_count()` (`core.py:670`, `geoip2.py:231`).
- **Generated configs:** `write_private_yaml(Config())` writes every default out, so existing configs carry explicit `cc_opts`. A changed default only affects new configs, and configs that leave the key out.
- **macOS:** the package imports and loads configs on macOS, so the container driver can live in the same CLI.
- **Running as root:** inside a container, `nginx-install` can run as root with `--user <builder>`. Host actions then run in-process (`context.run_host_action`), and compile steps drop to the build user.

## Goals

1. Default builds are faster: zlib is optimised, and the default flags drop `-fPIC` and `-funroll-loops`. A default build still targets the machine it runs on (`native`), because the owner normally installs on the machine that builds.
2. The target CPU is named once in the config, and the compiler, the LTO link, zlib and OpenSSL all follow it.
3. A build on a machine that cannot run the target's instructions still produces a correct, target-tuned binary. If it cannot, it fails loudly.
4. A finished build packs into one self-describing file that a server can install directly.
5. A server refuses a bundle built for a different distro, a different architecture, CPU features it lacks, or a different config, and refuses before changing anything on the host.
6. One command on the Mac (or any Docker host) builds inside a container and produces that file.

## Non-goals

- Copying bundles to servers or installing over SSH.
- Building for a different distro than the container image, or cross-compiling to another architecture without an emulated container.
- New default flags without a measured gain: LTO, `-fno-plt`, `-fno-semantic-interposition`, `-fcf-protection=none`, `enable-ec_nistp_64_gcc_128`.
- External plugins (`pymodule_paths`) in container builds, in this version.
- Changes to the owner's server-side wrapper (`~/services/nginx/install.sh`), which lives outside this repo.

## Anti-goals (failures even if the feature works)

- The MaxMind key, or any other `_SENSITIVE_FIELD_NAMES` value, ending up in an image layer, a leftover container, a bundle or a log.
- A build that silently lost epoll, sendfile or atomics.
- A server deploy that starts changing the host and then fails on a mismatch a check could have caught.
- Existing configs or already-built workspaces breaking without an explicit message. Old built workspaces must still validate and install.
- The container using a different nginx-install version from the one the user ran.

## Approaches considered

### The container driver (the owner picked option 1)

1. **The CLI drives `docker run` itself (chosen).** The host-side command builds or reuses a cached builder image, starts a throwaway container that runs the normal `build` and then `pack`, and copies the bundle out. It keeps live progress, makes clean-up on Ctrl-C straightforward, and works with Docker, Colima, OrbStack and Podman.
2. **A generated Dockerfile built with `docker buildx build --output`.** BuildKit cache mounts and secret mounts are built in. Rejected for four reasons:
   - It needs buildx.
   - Channel versions (`stable`, `latest`, `lts`) and untagged git refs can be silently served from a stale layer cache.
   - Progress output is poorer.
   - Failure logs are awkward to retrieve.
3. **A Dockerfile and shell script shipped in the repo.** This is the least code. Rejected because nothing enforces version matching, removing the secret fields, or the checks, and the user runs the steps by hand.

### Foreign-CPU configure (my call: approach c plus a check)

- **(a) Refuse the build:** rejected, because it blocks the owner's main use.
- **(b) Run configure twice, once with baseline flags and once with the target flags, and compare:** this only detects the problem. It can't fix it, and it doubles configure time.
- **(c) Configure with baseline flags, then rewrite the target flags into `objs/Makefile`:** fragile. Vanilla and OpenResty put the Makefile in different places, and `NGX_CONFIGURE` would then misreport the flags in `nginx -V`.
- **(d) A compiler stand-in used only while configure runs (chosen).** It is placed first on `PATH`, and the target's instruction-set flags never reach the test programs. The real flags still reach `objs/Makefile` and `nginx -V`, because nginx writes the `--with-cc-opt` text, not what the compiler saw. `make` runs with the real compiler.
- **Plus a check after configure, always on.** It fails the build if the Linux features nginx must always find are missing.

### Bundle install (my call)

The server installs straight from the file (`install --no-build FILE`) rather than through a separate unpack step. One command, and the bundle file is never modified.

## Design

The work comes in four parts, in this order. Each part can ship on its own.

### Part 1: build defaults, a single target CPU, and the zlib fix

**New `core.target_cpu: str | None = None`.**
- It accepts a `-march` value such as `skylake-avx512`, `x86-64-v2`, `ivybridge` or `native`, and is validated against `^[A-Za-z0-9_.+-]+$`.
- `None` (unset) means `native`, unless `cc_opts` already contain a `-march=` (existing configs), in which case that value is used. The owner normally installs on the machine that builds, so the default stays tuned to that machine, as it is today.
- An explicit `native` is also accepted and means the same thing.
- The config is rejected if `target_cpu` is set and `-march=` also appears in `cc_opts`, or in a `--with-cc-opt=`, `--with-zlib-opt=` or `--with-openssl-opt=` inside `configure_opts`. The message says which one to remove. The owner's current sukidayo config has `-march` in all three places, so migrating it to `target_cpu` means removing them.

**The effective target** is `target_cpu` if set, else the `-march=` value already in `cc_opts` (for existing configs), else `native`. There is always an effective target. It is used as follows:

- **Compiler:** `NginxInstaller.build_options` adds `-march=<target>` to the `--with-cc-opt` parts unless `cc_opts` already carry the `-march` it came from. It does not modify `self.cc_opts`.
- **Link:** when an `-flto` flag appears in the cc or ld parts, the `--with-ld-opt` parts also get `-march=<target>` and the `-O` level from `cc_opts`, if they aren't already there. With LTO the code is generated at link time, and nginx's final link (`LINK = $(CC)`) does not include CFLAGS.
- **zlib:** `ZlibCFInstaller` always emits `--with-zlib-opt=-O3`, followed by `-march=<target>` when there is a target. If the user's `configure_opts` contain their own `--with-zlib-opt=`, `build_options` merges the two values into one option, with the user's part last so that it wins. nginx keeps only the last occurrence, so leaving both in would silently drop one.
  - Keep the `./configure` call in `ZlibCFInstaller.prepare` (see the findings above).
  - Bump the installer's `prepare_revision` so stale preparations aren't reused.
  - As built: the bump was intentionally omitted. The zlib flags are derived at build time, not stored in the preparation, and the full config fingerprint (target included) is compared, so a stale preparation cannot be reused with different flags.
  - Without a target (`native`), zlib gets `-O3 -march=native`.
- **OpenSSL:** `OpenSSLInstaller` emits `--with-openssl-opt=no-tests`, followed by `-march=<target>` when there is a target. User-supplied `--with-openssl-opt=` values are merged the same way as for zlib.
- **Never passed the target:** LuaJIT `XCFLAGS` and libmaxminddb. Their build steps run programs on the build machine.

**New default `cc_opts`:** the current list without `-march=native`, `-fPIC` and `-funroll-loops`. `-march=native` moves out of `cc_opts` because the unset `target_cpu` now supplies it, so a fresh default config still builds for the local CPU. Generated configs gain `target_cpu: null` (unset, meaning `native`). The README replaces the "change `-march`" paragraph with `target_cpu` guidance: leave it unset when installing on the build machine; when building for another server, name that server's CPU, or use `x86-64-v2` for one build that runs on both of today's servers.

Configs that omit `cc_opts` see a changed default list. Builds they made before this change then fail the prebuilt check with the existing "mismatch for cc_opts" message, and a rebuild fixes it. Generated configs write `cc_opts` out and aren't affected.

**Fingerprint:**
- `_config_fingerprint` records `target_cpu`.
- `_check_build_compatibility` compares it, treating a missing recorded value as `None`, so workspaces built before this change still validate against unchanged configs.
- A config migrated from `-march` in `cc_opts` to `target_cpu` deliberately stops matching old builds. Their zlib was built at -O0 anyway.

### Part 2: build-environment record and the foreign-CPU guard

Every build, on a host or in a container, records a `build_env` object in generation `meta.json`:

| Field | Meaning |
|---|---|
| `package_version` | nginx-install version |
| `os_id`, `os_version_id`, `os_codename` | from `/etc/os-release` |
| `dpkg_arch`, `machine` | `dpkg --print-architecture`, `uname -m` |
| `glibc_version` | glibc version |
| `compiler` | first line of `cc --version` |
| `target_cpu` | the effective target (`native`, or a named CPU) |
| `required_cpu_features` | the instruction-set extensions the target flags enable |
| `configure_cpu_shim` | whether the configure stand-in was used |

**Deriving `required_cpu_features`:** the set must describe what the finished binary actually executes, not only what the target says.
- Collect each flag set the build really compiled with:
  - nginx: the cc parts, including the target;
  - OpenSSL: the merged `--with-openssl-opt` value;
  - Cloudflare zlib: the `CFLAGS` line of its generated `Makefile` after the build, which includes the `-mssse3 -msse4.2` it forces.
- For each set, run `cc <flags> -dM -E - </dev/null` and map the ISA macros to `/proc/cpuinfo` flag names. Examples: `__AVX2__` → `avx2`, `__BMI2__` → `bmi2`, `__AVX512F__` → `avx512f`, `__SSE4_2__` → `sse4_2`, `__SSSE3__` → `ssse3`, `__POPCNT__` → `popcnt`, `__AES__` → `aes`. The result is the union of all sets.
- The mapping table lives in code. Unknown macros are ignored.
- A feature whose code is guarded by a runtime CPUID check, such as Cloudflare zlib's PCLMUL path, may be left out. A comment must say why.
- With `native`, the set is the build machine's own features, so a native build copied to a weaker server is refused there with the missing flags named.
- Bundled libraries can add requirements of their own: Cloudflare zlib forces SSSE3 and SSE4.2 even with a target that lacks them. The README notes that builds with Cloudflare zlib need a CPU with SSE4.2, which every x86 server made since about 2010 has.

**Probing the build machine:**
- As built: run the build's compiler (as the build user) with `-march=native -dM -E - </dev/null` and map the ISA macros to flag names with the same table as above. GCC resolves `-march=native` with CPUID, so the macros name the extensions this machine executes.
- Why not a `__builtin_cpu_supports` program: compiling, linking and running a test binary needs a writable, executable temp file and adds a failure mode, while the macro probe is the same read-only preprocessor call used to derive `required_cpu_features`, so both sides use one mapping. It was validated on real Rosetta (Colima `linux/amd64`).
- It must use CPUID and not `/proc/cpuinfo`. In a Colima `linux/amd64` container under Rosetta, the kernel is arm64 and `/proc/cpuinfo` describes the ARM host; only CPUID reflects what translated code can execute.
- If any required feature is missing, the build is foreign.
- CPU features are learned and checked for x86-64 only. `build --container --platform` accepts only `linux/amd64`. A native build on another architecture still works and is checked by architecture; `pack` warns when it sets an explicit `target_cpu`, whose CPU compatibility the server cannot check.

**Configure stand-in, used only for foreign builds:**
- `NginxInstaller.build` creates a private temp directory with `cc` and `gcc` stand-ins and passes `env` with that directory first on `PATH`, but only to the `./configure` call. For OpenResty that covers nginx's configure and the LuaJIT build it runs.
- Each stand-in execs the real compiler, found by absolute path before `PATH` is changed. It replaces any `-march=<x>` with `-march=x86-64` (or the build machine's baseline on other architectures). It drops `-m<feature>` flags naming extensions the probe found missing, and leaves every other argument alone.
- `make` and `make install` run with the normal environment. Cloudflare zlib's configure, which runs during `make`, needs no stand-in (see the findings above).
- If `configure_opts` contain `--with-cc=` with an absolute path, the stand-in can't apply, so a foreign build fails with an explanation.
- Builds where nothing is foreign run exactly as today.

**Required-feature check after configure, always on:**
- Read `objs/ngx_auto_config.h`. Vanilla keeps it at `nginx_src_dir/objs/`; OpenResty at `nginx_src_dir/build/nginx-<ver>/objs/`.
- On Linux, require `NGX_HAVE_EPOLL`, `NGX_HAVE_SENDFILE`, `NGX_HAVE_GCC_ATOMIC`, `NGX_HAVE_MAP_ANON`, `NGX_HAVE_SYSVSHM` and `NGX_HAVE_POSIX_SEM`. The builder confirms this list against a native build on Debian 13 and Ubuntu 24.04 and adjusts it, keeping only features glibc Linux always has.
- `sys_nerr` is legitimately absent on glibc 2.32 and later, so it is excluded.
- On failure, report the missing features and the tail of `objs/autoconf.err`.

**`--jobs N`:** a new CLI option that replaces the hard-coded `cpu_count()` for nginx and libmaxminddb. It defaults to `cpu_count()`. LTO under emulation can run out of memory.

### Part 3: bundles and server-side checks

**New action `pack`:** `nginx-install pack <workspace> -o <file>`.
- It requires a managed workspace whose current generation has `state == "built"` and passes `_validate_prebuilt` against the given config: the fingerprint, the inventory and the binary.
- It does not run the server checks below. Inside a Rosetta container `/proc/cpuinfo` describes the ARM host, so a CPU check there would reject every container build.
- It writes a gzip tarball (stdlib `tarfile`; zstd would need Python 3.14 or a new dependency) to `<file>.part`, then renames it into place. The file is mode 0644 and contains no secrets.
- Contents:
  - `bundle.json`: format version 1, package version, `created_at`, generation id, and the SHA-256 of the packed `meta.json` and marker.
  - The workspace marker, rewritten to list only that generation.
  - `generations/<id>/meta.json`, `stage/` and `logs/`.
- Lock files are excluded. Empty `deps/`, `modules/` and `nginx/` are excluded unless validation needs them; the builder checks.
- Member order is sorted and ownership is normalised to 0:0.

**`install --no-build FILE`:** when `build_dir` is a regular file, `_WorkspaceSession` treats it as a bundle.
1. Read `bundle.json` and refuse an unknown format version.
2. Extract into a private scratch directory (0700) with a bundle-specific extractor:
   - Only regular files, directories and symlinks are allowed, and every path must stay inside the scratch directory.
   - A symlink is accepted only under `stage/`, and only if `meta.json`'s `staged_files` lists that path as a symlink with exactly that target. Absolute targets are fine there, because they are staged for `/`.
   - Ownership and setuid/setgid bits from the archive are ignored.
3. Check the `bundle.json` hashes, then the existing `_validate_prebuilt`: the fingerprint, the per-file SHA-256 and the nginx binary.
4. Run the server checks below.
5. Continue with the existing prebuilt deploy path.

The scratch directory is always removed. The bundle file is never modified. `needs_build_user()` and `for_prebuilt()` must not send a file down the legacy build-directory path.

**Server checks:** a new function, separate from `_validate_prebuilt`, called only on the install path (`for_prebuilt`), for bundles and workspace directories alike. It runs before any host action and is included in `--dry`.
1. **OS:** `build_env.os_id` and `os_version_id` must equal the server's `/etc/os-release`. Error example: `built on debian 13, this server is ubuntu 24.04`.
2. **Architecture:** `dpkg_arch` must equal the server's, and the ELF `e_machine` of the staged `sbin_path` must match the server.
3. **CPU features:** `required_cpu_features` must be a subset of the server's `/proc/cpuinfo` flags. The error names the missing flags and the target.
4. **Package version:** a different version gives a warning, not an error, because the fingerprint already covers what matters.

A workspace without `build_env` (built before this change) skips checks 1–3 with a warning.

### Part 4: container builds

**CLI:** `nginx-install build --container IMAGE [-o FILE] [--platform linux/amd64] [--engine docker|podman] [--jobs N] [--keep-failed-logs]`.

**Arguments and defaults:**
- `--platform` defaults to `linux/amd64` and is printed at start.
- `-o` defaults to `<config stem>-<UTC timestamp>.tar.gz` in the current directory, and may point anywhere on the host.
- The engine defaults to `docker`. If it is missing, or its daemon is down, the error says so (for example "start Colima").

**What runs on the host (macOS or Linux, no root):**
1. Load and validate the config. Refuse enabled external plugins. Refuse any config whose effective target is `native`: an unset `target_cpu` with no `-march` in `cc_opts`, an explicit `native`, or `-march=native` in `cc_opts`. Inside a container, native means the build VM's CPU. The message says to set `target_cpu` to the server's CPU (for example `skylake-avx512`) or to `x86-64-v2`.
2. Make a sanitised copy of the config with every sensitive and GeoIP2 runtime-only field reset to its default. Those fields are already outside the fingerprint, so the build's fingerprint still matches the server's real config. Write the copy as a 0600 temp file and delete it in `finally`. The MaxMind key never leaves the host process.
3. Ensure the builder image:
   - **Layer 1:** the base image, `python3` and `python3-venv`, and the static build packages (`BUILD_APT_PACKAGES`, `pkg-config`). The tag is derived from the base image, platform and package list, e.g. `nginx-install-builder:<distro>-<arch>-<hash>`.
   - **Layer 2:** a venv with the third-party dependencies at the versions installed in the running environment, from `importlib.metadata`, installed from PyPI as Linux wheels. The host's own wheels can't be copied, because pydantic-core and pyyaml are compiled for the host.
   - **Layer 3:** a copy of the running `nginx_install` package directory, including `keys/*.asc`, installed with `--no-deps`. This works for PyPI installs and source checkouts alike. Only this layer is rebuilt on code changes.
   - The Dockerfile is generated and fed with a temp build context, and the config is never part of it.
4. Run the build without bind mounts. Colima shares only `$HOME` and `/tmp/colima` by default, and macOS temp files live under `/var/folders`, so bind mounts aren't reliable here.
   ```
   <engine> create --name nginx-install-<nonce> --platform <p> <image> <build+pack command>
   <engine> cp <sanitised config> nginx-install-<nonce>:/run/nginx-install/config.yaml
   <engine> start -a nginx-install-<nonce>
   <engine> cp nginx-install-<nonce>:/out/<file> <host path>.part
   <engine> rm -f nginx-install-<nonce>          # always, in finally
   ```
   - The command inside runs as root: `nginx-install build /work/build --user builder -c /run/nginx-install/config.yaml --jobs N`, then `nginx-install pack /work/build -c … -o /out/<file>`.
   - The sanitised config drops the MaxMind credentials and every field named like a secret; for the URL credentials it keeps, see "As built" below. It exists only in the container's writable layer, which is deleted with the container.
   - As built: the sanitised config drops the MaxMind `account_id` and `license_key` and every field named like a secret, but keeps the proxy and source URLs with any credentials in them, because the build downloads through them. Those reach only the throwaway container, by `<engine> cp`, never the image (whose build context holds only the package) nor an environment variable; the returned bundle and any kept logs are scanned and refused if they hold one (by pack's rules: URL credentials of at least 8 characters refuse; shorter ones are only redacted).
   - The workspace stays on the container's own filesystem, never a macOS bind mount, which is many times slower.
   - The build user is created in the image.
   - Root inside the throwaway container lets the existing `install_packages` host action run in-process for any version-specific build packages not baked into layer 1.
5. Rename `<host path>.part` to the final name, then print the path, size, target CPU, required CPU features, OS and the server command to run.

**Failure and interruption:**
- On SIGINT or SIGTERM, run `<engine> rm -f <name>` and remove the `.part` file.
- With `--keep-failed-logs`, a failed build first copies `/work/build/generations/*/logs` out with `<engine> cp` to `<file>.logs/`, before the container is removed.
  - As built: a failed build moves its generation's `logs/` to `<workspace>/failed-logs/<generation>/` before the generation is removed, and the host copies only `/work/build/failed-logs/.`, reporting a copy only if it holds a file.

**Image check:** the image must report a supported OS (Debian stable, Ubuntu 24.04 or 26.04) in `/etc/os-release`; otherwise refuse.

**Version resolution:** channel versions resolve inside the container at build time, as they do today. The bundle records `resolved_version`, and the server compares it to its config through the existing `_check_version_compatibility`.

## Tests

- **Unit, `build_options`:** `target_cpu` with and without LTO, legacy `-march` in `cc_opts`, the conflict error, and merging of `--with-zlib-opt` and `--with-openssl-opt`.
- **Unit, fingerprint:** a recorded fingerprint without `target_cpu` validates against a config without it.
- **Unit, `target_cpu` default:** unset with no `-march` in `cc_opts` gives `-march=native` in the cc, zlib and OpenSSL options. Unset with a legacy `-march=ivybridge` gives `ivybridge` and no duplicate flag.
- **Unit, feature mapping and the configure stand-in:** macro → flag mapping, the union across nginx, OpenSSL and zlib flags (a `x86-64` target with Cloudflare zlib must yield `ssse3` and `sse4_2`), and the stand-in's argument rewriting on fixed argument lists.
- **Unit, `pack`:** it succeeds without running the server checks.
- **Unit, bundle round-trip:** pack, then extract, then `_validate_prebuilt`. Include the absolute `openresty` symlink, a tampered file, a symlink not in `staged_files`, path traversal, a device node and an unknown format version.
- **Unit, server checks:** a fake `os-release`, `/proc/cpuinfo` and ELF header.
- **Unit, container command:** the engine is mocked. Assert that the sanitised config contains no MaxMind key, the run arguments, clean-up on failure, and that an unset or `native` target is refused.
- **CI:** one job builds in a `debian:latest` container on `ubuntu-latest`, packs, then installs from the bundle in a fresh container. The existing workflows already build inside a `debian:latest` container.

## Left to the builder

These are the builder's calls; each decision goes in a code comment where it isn't obvious:

- The exact option names and help text.
- The bundle's internal directory names.
- The macro → flag table.
- The stand-in's exact rewrite rules within the invariant above.
- Image tag hashing.
- Whether layer 1 pre-installs version-specific packages.
- The confirmed list of required features after configure.
- Test structure.

## Calls made without the owner's explicit decision

Each of these can be changed:

1. Unset `target_cpu` means `native` (the owner's decision), and container builds require an explicit target.
2. Container builds default to `--platform linux/amd64`.
3. External plugins are refused in container builds for now.
4. Container settings are CLI options, not config fields, so the config fingerprint and per-server configs stay unchanged.
5. Bundles are `.tar.gz`, include build logs, and are installed directly with `install --no-build FILE`.
6. OpenSSL gets `no-tests` by default, because it builds faster. `enable-ec_nistp_64_gcc_128` is not added, because it gave no measured gain.
7. The configure stand-in is used only when the probe finds the build machine can't run the target's code.
8. Cloudflare zlib keeps its SSE4.2/SSSE3 speed-ups, and bundles record those features as required. The alternative, forcing zlib down to the target and losing part of the gzip gain, was rejected.
9. Container builds move the config and the bundle with `<engine> cp`, not bind mounts, so they work wherever the Mac's temp folder or output path lives.
