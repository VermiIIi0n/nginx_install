# Auto Nginx Installation Script

This script is designed to install Nginx on modern Ubuntu; other Debian-based systems might also work.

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

```bash
pip install -U nginx-install
```

or

```bash
git clone https://github.com/VermiIIi0n/nginx_install.git
cd nginx_install
pip install -U poetry
poetry install
```

## Quick Start

Create a `config.yaml` by running any action when `config.yaml` does not yet exist:

```bash
nginx-install uninstall --dry  # creates a config.yaml file and quits
```

Edit your `config.yaml` and run the following command to install Nginx:

```bash
nginx-install install
```

To uninstall Nginx and restore any previously displaced files and service state:

```bash
nginx-install uninstall
```

## Usage

### Installed by `pip`

```bash
nginx-install { prepare | build | install | uninstall | clean } [build_dir]
```

When you first run the script, you will be asked to create a `config.yaml` under the current directory. You can also specify the file using the `-c`/`--config` option.

The first positional argument is the action to be performed.

The second positional argument is optional and is used to specify the managed workspace directory. If not specified, an ephemeral temporary workspace is used.

Sources are downloaded, verified, and compiled under an unprivileged build user. NGINX, OpenResty, and OpenSSL follow future upstream releases dynamically (`stable`, `mainline`, `latest`, `lts`, or semantic version ranges) and verify every archive via its official detached `.tar.gz.asc` PGP signature against bundled vendor keyrings (`nginx.asc`, `openresty.asc`, `openssl.asc`) without hardcoded SHA-256 digests (optional `sha256` overrides are also supported). Only upstream artifacts that do not publish PGP signatures (`libmaxminddb` and `geoipupdate`) use pinned SHA-256 digests. Root privileges are requested only for package installation and isolated host deployment/uninstallation.

To just build the Nginx binary:

```bash
nginx-install build ./build
```

To install from a previously built workspace without rebuilding or fetching build dependencies:

```bash
nginx-install install --no-build ./build
```

To build and install Nginx in one step:

```bash
nginx-install install
```

**Workspace safety:** Configuration is validated before any workspace changes occur. Managed workspaces publish new build generations atomically on success and clean only recorded generations; unrelated directories or existing files outside managed generations are never erased. Use `--keep-build` to preserve the managed workspace after `install` or `uninstall`.

Currently only partial support for cross-compiling. If your target system matches the build system, you can copy the managed build workspace to the target system and run `install --no-build` there. The target selects runtime packages using the active configuration and its own package database.

For a legacy build tree, the installer runs the staged binary as the build user to check its flavor and version. An exact version or version range works offline. A release channel such as `stable` requires a lookup of the current upstream release.

Use physical directory paths for custom installation destinations. The host helper accepts standard Debian directory aliases such as `/var/run` pointing to `/run`.

**Change `-march` in `config.yaml` if you are installing on systems with different CPUs**

By default, the `core` installer uses `-march=native`, which may cause problems on other systems. Check your `-march` by running `gcc -march=native -Q --help=target | grep march` on your target system and adjust `core.cc_opts` in `config.yaml` accordingly.

### Installed by `git clone`

If you cloned the repository, run:

```bash
poetry run python -m nginx_install <...>
```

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

Disabled external plugins in `config.yaml` are never imported.

When an enabled external plugin is configured under sudo, the CLI runs as the selected build user before loading the plugin. That user needs access to the configuration and workspace. Privileged host actions use the usual sudo path. Plugins that require additional target packages can declare distribution package names in `runtime_apt_packages(ctx)`.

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
