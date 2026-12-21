# Auto Nginx Installation Script

This script builds and installs Nginx or OpenResty on Ubuntu 24.04 LTS, Ubuntu 26.04 LTS, and Debian stable (currently Debian 13, Trixie). It requires Python 3.12 or newer and sudo access for host changes.

## Supported Modules

- Many common first-party modules (Check auto-generated `config.yaml` for details)
- [Dynamic Record Resizing for TLS](https://github.com/nginx-modules/ngx_http_tls_dyn_size)
- [brotli](https://github.com/google/ngx_brotli)
- [headers-more](https://github.com/openresty/headers-more-nginx-module)
- [geoip2](https://github.com/leev/ngx_http_geoip2_module)
- [fancyindex](https://github.com/aperezdc/ngx-fancyindex)
- OpenSSL from source
- [Zlib-Cloudflare](https://github.com/cloudflare/zlib) from source
- [Substitutions Filter](https://github.com/yaoweibin/ngx_http_substitutions_filter_module)
- [Development Kit](https://github.com/vision5/ngx_devel_kit)

## Supported Flavors

- Vanilla
- OpenResty

Go to discussions to request more modules.

## Installation

Use a trusted Python environment. From an activated virtual environment, install the package and its privileged helper.

```bash
python -m pip install -U nginx-install
sudo "$(command -v nginx-install)" install-helper
```

For a source checkout, use Poetry.

```bash
git clone https://github.com/VermiIIi0n/nginx_install.git
cd nginx_install
pip install -U poetry
poetry install
sudo "$(poetry env info --path)/bin/nginx-install" install-helper
```

The setup command runs the selected installation as root. Only run it from an environment you trust. It copies the helper into a root-owned system directory, normally `/usr/local/libexec/nginx_install/host.py`. Repeat this step after upgrades and on each deployment host. Run the remaining commands as your normal user. For a Poetry checkout, prefix them with `poetry run`.

### Upgrading from 0.1.12

1. Use Python 3.12 or newer, upgrade the package and install the helper as shown above.
2. Back up your existing configuration and service unit. Review `nginx-install install --dry -c config.yaml` before deploying. Protect any existing config that contains credentials with `chmod 600 config.yaml`.
3. Choose a new, empty build directory for your first managed build. The installer leaves old workspaces alone. Uninstall relies on the new deployment manifest and skips host files when there is no manifest.

## Quick Start

After setting up the helper, run the following command and accept the prompt to create a private `config.yaml` (mode `0600`).

```bash
nginx-install uninstall --dry
```

Edit your `config.yaml` and run the following command to install Nginx:

```bash
nginx-install install
```

Reinstallation preserves local edits to the managed `nginx.service`. Check its paths if you change the binary or configuration location. For an existing GeoIP database directory, ensure the update account has write access. The installer preserves the directory's owner and permissions.

To uninstall Nginx and restore previously displaced files and service state, run the following command. If you modified a managed file, uninstall keeps your edit and records any displaced original in `/var/lib/nginx_install/recovery.json`.

```bash
nginx-install uninstall
```

## Usage

### Installed by `pip`

```bash
nginx-install { prepare | build | install | uninstall | clean | pack } [build_dir]
```

When you first run the script, you will be asked to create a `config.yaml` under the current directory. You can also specify the file using the `-c`/`--config` option.

The first positional argument is the action to be performed.

The second positional argument specifies the managed workspace directory. For `prepare`, `build`, `install` and `uninstall` it is optional: if not specified, an ephemeral temporary workspace is used. `clean`, `pack` and `install --no-build` require it, and `install --no-build` also accepts a bundle file written by `pack` (see below).

Sources are downloaded, verified, and compiled under an unprivileged build user. NGINX, OpenResty, and OpenSSL follow future upstream releases dynamically (`stable`, `mainline`, `latest`, `lts`, or semantic version ranges) and verify every archive via its official detached `.tar.gz.asc` PGP signature against bundled vendor keyrings (`nginx.asc`, `openresty.asc`, `openssl.asc`) without hardcoded SHA-256 digests (optional `sha256` overrides are also supported). Only upstream artifacts that do not publish PGP signatures (`libmaxminddb` and `geoipupdate`) use pinned SHA-256 digests. Root privileges are requested only for package installation and isolated host deployment/uninstallation.

To just build the Nginx binary:

```bash
nginx-install build ./build
```

To install from a previously built workspace without rebuilding or fetching build dependencies:

```bash
nginx-install install ./build --no-build
```

To build and install Nginx in one step:

```bash
nginx-install install
```

**Workspace safety:** Configuration is validated before any workspace changes occur. Managed workspaces publish new build generations atomically on success and clean only recorded generations; unrelated directories or existing files outside managed generations are never erased. Use `--keep-build` to preserve the managed workspace after `install` or `uninstall`.

Currently only partial support for cross-compiling. If your target system matches the build system, you can copy the managed build workspace to the target system and run `install --no-build` there, or pack it into one file as described below.

### Build on one machine, install on another

Build on a fast machine, pack the build into one bundle file, copy the bundle to the server and install it there:

```bash
# On the build machine
nginx-install build ./build
nginx-install pack ./build -o server.tar.gz

# On the server, after copying server.tar.gz and config.yaml
nginx-install install server.tar.gz --no-build -c config.yaml
```

`pack` requires a managed workspace (`./build` above) whose current build has finished and still passes validation against the config. It does not change the workspace, and it refuses to write the bundle inside the workspace, over a directory or through a symlink. `pack` and installing a bundle never offer to create a missing config: pass the config the build was made with. As root, a config with external plugins needs the same unprivileged account as the build (`--user` or `SUDO_USER`): `pack` checks the plugins in that account's worker, as the build did, never in the root process. The bundle is a gzip tarball (mode 0644) that holds the staged files, the build metadata and the build logs. It never holds the config, and `pack` refuses to write one that contains the value of any field named like a secret, at any depth of the config (`license_key`, `password`, `token` and so on), or `MAXMIND_KEY`, whatever its length. It also refuses a MaxMind account id (an `account_id` setting or `MAXMIND_ID`) where it is given as an account key's value, as in `AccountID 12345`. Only values taken from the proxy or an installer's URL need at least 8 characters to refuse a bundle, since a build can contain a shorter one by chance: a password, a `user:password` pair, a token (a URL user part with no password, as in `https://TOKEN@github.com/...`) or a sensitive query value (such as `token=`). User names that come with a password never refuse one. All of them are still hidden in output.

The server's config must match the build's config, apart from the MaxMind credentials (`account_id` and `license_key`), which are used only at install time. Before changing anything on the host, `install` refuses a bundle that is damaged, would unpack to more than 1 GiB, was built from a different config, or was built for a different OS, architecture or CPU. A build made by an older nginx-install records no build environment: it installs with a warning, and its OS, architecture and CPU are not checked. It extracts the bundle into a private temporary directory, which is always removed, and never modifies the bundle file. `--dry` runs the same checks.

**Set `core.target_cpu` in `config.yaml` if you are installing on systems with different CPUs**

By default (`target_cpu` unset) the build targets the machine it runs on (`-march=native`), unless `core.cc_opts` already contain a `-march=` flag, in which case that value is used. A native build may not run on other systems. When building for another server, set `core.target_cpu` to that server's CPU. Find it by running `gcc -march=native -Q --help=target | grep march` on the server. For a portable x86 build, use `x86-64-v2`. The value is applied to nginx, bundled zlib and bundled OpenSSL, and is recorded in the build fingerprint, so a prebuilt workspace built for a different target is refused.

To switch an existing config to `target_cpu`, first remove `-march=` from `core.cc_opts` and from any `--with-cc-opt=`, `--with-zlib-opt=` or `--with-openssl-opt=` entries in `core.configure_opts`. Otherwise validation rejects the config, and the error names the option to remove it from. A `-march=` or `-mcpu=` in `core.ld_opts` or `--with-ld-opt=` must name the same CPU as the target (an LTO link gets it automatically), and an empty `-march=` is refused everywhere. Options are split as the shell splits them, so `-march="native"` counts as `native`.

Builds with Cloudflare zlib need a CPU with SSE4.2.

The CPU check covers x86-64 servers only. A build for another architecture (on that architecture itself) still works and its architecture is checked, but the CPU features its target needs are not: `pack` warns when such a build sets `target_cpu`.

### Build in a container (macOS or Linux)

`build --container IMAGE` builds inside a throwaway Docker or Podman container and writes the same bundle file as `pack`, without root on the build machine. On an Apple Silicon Mac, Colima runs `linux/amd64` containers with Rosetta:

```bash
# On the build machine
colima start --vm-type vz --vz-rosetta --arch aarch64 --cpu 8 --memory 10
nginx-install build --container debian:13 -c server.yaml -o server.tar.gz

# On the server, after copying server.tar.gz and server.yaml
nginx-install install server.tar.gz --no-build -c server.yaml
```

- **The build needs a target CPU other than `native`.** Inside a container, `native` is the build VM's CPU, not the server's. Set `core.target_cpu` to the server's CPU (for example `skylake-avx512`) or to `x86-64-v2`; a `-march=` flag in `core.cc_opts` other than `-march=native` also works when `target_cpu` is unset. A container build refuses a config whose target is `native`: an unset `target_cpu` without such a flag, `target_cpu: native`, or `-march=native` in any compiler or linker option.
- The image must run the server's OS: `debian:13`, `ubuntu:24.04` or `ubuntu:26.04`. Other images are refused.
- Options: `--platform` (only `linux/amd64`, the default: the server's CPU compatibility can be checked for x86-64 only), `--engine docker|podman` (default `docker`) and `-j N`/`--jobs N` (parallel make jobs; the default is the number of CPUs, here those of the build VM). Without `-o`, the bundle is written to `<config name>-<UTC time>.tar.gz` in the current directory. An existing file is never overwritten: the bundle is copied into a private, hidden `.nginx-install-*` directory beside the output, checked there, and then hard-linked to the output's name, so the output's directory must support hard links. The hidden directory is always removed.
- The builder image, `nginx-install-builder:<image>-<arch>-<hash>` (the hash covers this nginx-install version and its pinned dependencies), holds the build packages and this nginx-install version, never a config: only the package's own modules and signing keys are copied into it, and a package directory holding a symbolic link is refused. It is cached between builds. Each build uses the image it built by its image ID, never the tag. Before the bundle is written, nginx-install checks that it is the build requested: made by this nginx-install version, with the config's fingerprint and its target CPU.
- Only a copy of the config goes into the container, with the MaxMind `account_id` and `license_key` removed, and any other field named like a secret (`password`, `token`, `api_key` and so on). The build's fingerprint still matches the server's config. The proxy and source URLs stay, with any credentials in them, because the build downloads through them: they go only into the throwaway container, by `docker cp`, never into the builder image, and the bundle (and any kept logs) is refused if it holds one, by the rules for `pack` above. Files move with `docker cp` (or `podman cp`), never through a bind mount, and no environment variable is passed in. On Podman, nginx-install also turns off the proxy variables Podman would pass in from your shell (`--http-proxy=false`). Docker may still add proxy settings from `~/.docker/config.json` to the image build and the container. The container is removed after the build, whether it succeeds, fails, or is interrupted with Ctrl-C or SIGTERM.
- Ctrl-C or SIGTERM is passed on to the docker or podman command that is running. The build stops as soon as that command exits or prints more output, and at most 2 seconds later; a command still running then is killed, and the rest of its output is dropped. This holds for the forwarded output even when nothing is reading it, as with a full pipe: the output still waiting is dropped. The container and the staging directory are removed before nginx-install writes any warning, so a full pipe cannot hold off the clean-up; nginx-install's own messages, which it writes directly, can still wait for a full pipe before it exits. The first signal decides how nginx-install stops: with exit status 143 after SIGTERM, and with `KeyboardInterrupt` after Ctrl-C (SIGINT), which the shell reports as status 130. A later signal is passed on too, but does not change that, even when it comes during the clean-up, or when something else fails on the way out. A bundle is published only if no signal has come by the time its publication begins. A signal that comes while the checked bundle is being published lets that finish: the bundle stays at the output path, no summary is printed, and nginx-install then stops as above. The clean-up always finishes: the signal is not passed on to it, and the command that removes the container runs in its own process group, so a Ctrl-C typed in the terminal does not reach it either.
- The build's output is shown as it runs, with every secret from the config (URL user names included) and `MAXMIND_KEY` replaced by `***`, and so is the MaxMind account id where it follows an account key: `AccountID`, `account_id` or `maxmind_id` in any case, then any spaces, tabs, newlines or quotes with at most one `:` or `=`. Both kinds are matched against the original output, so a secret that overlaps an account key still hides the id after it. Every value that would refuse a bundle (see `pack` above) is hidden too, in the same form. nginx-install's own messages also hide credentials in any URL, found in the original message along with the rest, so a value hidden there cannot keep a URL's password from being found. A few bytes of output may appear only when more arrive or the step ends: at most the length of the longest secret, or of an account id after its key. If the output cannot be written (its pipe was closed, say), the build stops within a fraction of a second with that error, even while the step prints nothing, and cleans up.
- Before writing the bundle, nginx-install checks it and refuses one that holds a value `pack` would refuse (see above), or that gives the MaxMind account id (from the config or `MAXMIND_ID`) after an account key as described above. The account id alone, as a bare number, is not refused.
- With `--keep-failed-logs`, a failed build first copies the build's logs (never its sources or build products) to `<output>.logs`, one directory per failed generation. A failed build keeps its logs in `<workspace>/failed-logs/<generation>/` when its generation is removed, on any machine; `clean` removes them. The copy is reported only if it holds at least one file. They are checked the same way, and deleted if they hold such a value; the warning says so only once the directory is found to be gone. If the copy fails or is interrupted, the directory is removed, even when it is empty. If it cannot be deleted, a warning names it, and is given before an interrupted build stops.

### Installed by `git clone`

If you cloned the repository, run:

```bash
poetry run python -m nginx_install <...>
```

Troubleshooting: an `nginx-install` command that does not know `pack` or `build --container` is a stale console script from an older, non-editable install; run `poetry install` again, or use `python -m nginx_install`. A container build that reports nginx-install is not installed in this Python environment needs the same: it pins the builder image's dependencies to the versions installed here.

## Dry Run

Use `--dry` to run the script in dry-run mode. Dry runs execute strictly as the invoking user (never requesting root), use a private temporary scratch directory, do not modify `build_dir` or any host files, and print the planned actions.

```bash
nginx-install --dry build
```

## Configuration

The `config.yaml` file specifies the version of Nginx to install, the enabled modules, and the build options.

Use `-c`/`--config` to specify the path of the `config.yaml` file (defaults to `./config.yaml`). If `-q`/`--quiet` is specified and the file does not exist, the script exits with status 1 without prompting.

Useful options in `config.yaml`:

- `core.nginx_version`: The version of Nginx (or OpenResty) to install. Can be `stable`, `mainline`, `latest`, an exact version (e.g. `1.30.9`), or a semantic version range (e.g. `^1.28.0`, `<=1.30.9`). Tracks future upstream releases automatically and verifies `.tar.gz.asc` PGP signatures against the bundled vendor keyring.
- `core.flavor`: `vanilla` or `openresty`.
- `core.cc_opts` / `core.ld_opts`: Compiler and linker flags passed as single `--with-cc-opt` and `--with-ld-opt` arguments.
- `core.target_cpu`: CPU to optimise for (`-march=<value>`). Unset means `native`, or the `-march=` already in `cc_opts`. Remove any existing `-march=` flags before setting it. Use `x86-64-v2` for a portable x86 build.
- `OpenSSLInstaller.version`: `lts` (default), `latest`, an exact version (e.g. `3.5.10`), or a semantic version range; verified via `.tar.gz.asc` against the bundled OpenSSL PGP keyring.
- Git module `url` / `ref`: Built-in Git modules automatically fetch their newest non-prerelease tag (or default branch for untagged/branch-maintained modules). Set `url` and/or `ref` (tag, branch, or commit SHA) in `config.yaml` to override the source.
- `pymodule_paths`: A list of paths to Python modules for adding custom `Installer` classes (only loaded when a custom plugin is enabled).

## Customization

You can add your own modules by subclassing `BaseInstaller`. Every `Installer` class implements 5 `async` methods corresponding to the 5 stages:

- `prepare`
- `build`
- `install`
- `uninstall`
- `clean`

**Only enable plugins you trust.** Enabled plugins can read configuration and request privileged host changes through `ctx.run_host_action`. Running them in a separate worker when invoked as root does not restrict those requests. Disabled external plugins in `config.yaml` are never imported.

### Context

The `ctx` (`Context`) argument exposes:

- `build_dir`: The active generation directory inside the workspace.
- `workspace_root`: The managed workspace root directory.
- `cfg`: The validated `Config` object.
- `core`: The `NginxInstaller` object.
- `verbose`, `quiet`, `dry_run`: CLI flags. Always respect `dry_run` in custom installers.
- `user`: The unprivileged build user.
- `client`: An `httpx.AsyncClient` instance.
- `logger`: Standard Python `logging.Logger`.
- `progress`: A `rich.progress.Progress` instance.
- `run_cmd`: `async` command runner defaulting to `shell=False` with argument vectors (`list[str]`); pass `shell=True` explicitly for trusted shell scripts.
- `download`: `async` file downloader with progress bar, URL credential redaction, and optional SHA-256 verification.
- `git_clone`: `async` Git checkout helper that resolves the newest non-prerelease tag or remote default branch (or an explicit `ref` / custom `url` from config) and verifies reused checkouts for origin, target revision, and clean worktree status.
- `run_host_action`: Privileged host deployment helper executing in isolated mode (`python3 -I -S`).
