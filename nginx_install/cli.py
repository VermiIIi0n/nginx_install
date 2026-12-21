from __future__ import annotations

import argparse
import asyncio
from collections.abc import Callable, Coroutine, Sequence
from contextlib import suppress
from dataclasses import dataclass
from getpass import getuser
import os
from pathlib import Path
import pwd
import re
import shutil
import stat
from subprocess import CalledProcessError
import sys
import tempfile
from typing import Any, Literal, cast

from semantic_version import SimpleSpec, Version
import yaml

from . import __version__, buildenv, container
from ._plugin_worker import run_plugin_validate_in_worker
from .buildenv import collect_build_env
from .bundle import BundleError, extract_bundle, write_bundle
from .config import Config, config_error_summary
from .fingerprint import (
    OPENRESTY_FORBIDDEN_INSTALLERS as _OPENRESTY_FORBIDDEN_INSTALLERS,
    config_fingerprint as _config_fingerprint,
    effective_installers as _effective_installers,
    installer_build_fingerprint as _installer_build_fingerprint,
)
from .context import (
    DEFAULT_TRUSTED_HOST_HELPER_PATH,
    Context,
    _ScopedPrepareContext,
    account_ids as _account_ids,
    env_secrets as _env_secrets,
    install_trusted_host_helper,
    refusal_secrets as _refusal_secrets,
    withheld_secrets as _withheld_secrets,
)
from .installers.base import (
    BaseInstaller,
    ExternalPluginInstaller,
    is_builtin_module,
)
from .installers.core import normalize_cc_opt
from .sources import redact_argv, redact_text
from .utils import write_private_yaml
from .workspace import (
    WORKSPACE_LOCK,
    WORKSPACE_MARKER,
    WORKSPACE_OP_LOCK,
    Generation,
    Workspace,
    WorkspaceError,
    WorkspaceLock,
    WorkspaceMissingError,
    WorkspaceReadError,
    collect_runtime_requirements,
    collect_staged_inventory,
    detect_legacy_nginx_version,
    is_managed_workspace,
    read_current_generation,
    validate_legacy_build_dir,
    validate_runtime_package_name,
    verify_staged_inventory,
)


ActionType = Literal[
    "prepare", "build", "install", "uninstall", "clean", "install-helper", "pack"
]

_OPENRESTY_DOT_VER_RE = re.compile(r"^(\d+\.\d+\.\d+)\.(\d+)$")
def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        "nginx_install",
        description="nginx installation script",
    )
    parser.add_argument(
        "action",
        type=str,
        help="Action to perform",
        choices=[
            "prepare",
            "build",
            "install",
            "uninstall",
            "clean",
            "install-helper",
            "pack",
        ],
    )
    parser.add_argument(
        "build_dir",
        type=str,
        help=(
            "Directory to build in; for install --no-build, also a bundle file "
            "written by pack"
        ),
        nargs="?",
        default=None,
    )
    parser.add_argument(
        "-V",
        "--version",
        action="version",
        version=__version__,
    )
    parser.add_argument(
        "-c",
        "--config",
        type=str,
        help="Path to config file",
        default="config.yaml",
    )
    parser.add_argument(
        "-u",
        "--user",
        type=str,
        help="Unprivileged user for building and owning build_dir",
        default=None,
    )
    parser.add_argument(
        "-o",
        "--output",
        type=str,
        default=None,
        metavar="FILE",
        help="Bundle file to write (pack, build --container)",
    )
    parser.add_argument(
        "-q",
        "--quiet",
        action="store_true",
        help="Suppress all output unless error occurs",
    )
    parser.add_argument(
        "-r",
        "--reload",
        action="store_true",
        help="Reload Nginx after install",
    )
    parser.add_argument(
        "--keep-build",
        action="store_true",
        help="Keep build directory after completion",
    )
    parser.add_argument(
        "--no-build",
        action="store_true",
        help="Skip prepare and build steps in install action",
    )
    parser.add_argument(
        "--allow-unverified-legacy",
        action="store_true",
        help="Allow installing a legacy build with an unverified version",
    )
    parser.add_argument(
        "--helper-dest",
        type=str,
        default=None,
        help="Helper destination (defaults to a root-protected system path)",
    )
    parser.add_argument(
        "--dry",
        action="store_true",
        help="Dry run, print planned commands without modifying host or build_dir",
    )
    parser.add_argument(
        "--verbose",
        action="store_true",
        help="Print debug information",
    )
    parser.add_argument(
        "-j",
        "--jobs",
        type=_positive_int,
        default=None,
        metavar="N",
        help="Parallel make jobs (default: number of CPUs)",
    )
    parser.add_argument(
        "--container",
        type=str,
        default=None,
        metavar="IMAGE",
        help=(
            "build only: build inside a throwaway Docker or Podman container from "
            "IMAGE (debian:13, ubuntu:24.04 or ubuntu:26.04) and write a bundle file"
        ),
    )
    parser.add_argument(
        "--platform",
        type=str,
        default="linux/amd64",
        help=(
            "Platform of the build --container image; only linux/amd64 (the "
            "default), as CPU compatibility is checked for x86-64 only"
        ),
    )
    parser.add_argument(
        "--engine",
        choices=["docker", "podman"],
        default="docker",
        help="Container engine for build --container (default: docker)",
    )
    parser.add_argument(
        "--keep-failed-logs",
        action="store_true",
        help="When build --container fails, copy the build's logs out to FILE.logs",
    )
    return parser


def _positive_int(value: str) -> int:
    try:
        n = int(value)
    except ValueError:
        raise argparse.ArgumentTypeError(f"{value!r} is not an integer") from None
    if n < 1:
        raise argparse.ArgumentTypeError(f"must be a positive integer, got {n}")
    return n


def _resolve_build_user(
    explicit_user: str | None,
    *,
    require_non_root: bool = True,
    why: str | None = None,
) -> str:
    """The account build stages (and install-time extraction) run as.

    why, when given, says why a non-root account is required (an install
    step), in place of the build stages."""
    if explicit_user:
        try:
            pw = pwd.getpwnam(explicit_user)
        except KeyError as exc:
            raise PermissionError(
                f"Specified build user {explicit_user!r} does not exist"
            ) from exc
        if require_non_root and pw.pw_uid == 0:
            if why is not None:
                raise PermissionError(
                    f"Refusing to install with root account {explicit_user!r} as the "
                    f"unprivileged account: {why}; specify a non-root account with --user"
                )
            raise PermissionError(
                f"Refusing to run build stages as root account {explicit_user!r}; "
                "specify a non-root account with --user"
            )
        return pw.pw_name

    euid = os.geteuid()
    if euid != 0:
        try:
            return pwd.getpwuid(euid).pw_name
        except KeyError:
            return getuser()

    sudo_user = os.environ.get("SUDO_USER", "").strip()
    if sudo_user:
        try:
            pw = pwd.getpwnam(sudo_user)
            if pw.pw_uid != 0:
                return pw.pw_name
        except KeyError:
            pass

    if require_non_root:
        if why is not None:
            raise PermissionError(
                f"Refusing to install directly as root without a non-root account: "
                f"{why}. Re-run via sudo, or specify --user <non-root-user>."
            )
        raise PermissionError(
            "Refusing to run build stages directly as root without a "
            "non-root build account. "
            "Re-run as a non-root user, via sudo, or specify --user <non-root-user>."
        )

    try:
        return pwd.getpwuid(0).pw_name
    except KeyError:
        return getuser()


def _chown_tree_to_user(root: Path, username: str) -> None:
    if os.geteuid() != 0 or not root.exists():
        return
    try:
        pw = pwd.getpwnam(username)
    except KeyError:
        return
    if pw.pw_uid == 0:
        return
    uid, gid = pw.pw_uid, pw.pw_gid
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        try:
            os.lchown(dirpath, uid, gid)
        except OSError:
            pass
        for name in dirnames:
            try:
                os.lchown(os.path.join(dirpath, name), uid, gid)
            except OSError:
                pass
        for name in filenames:
            try:
                os.lchown(os.path.join(dirpath, name), uid, gid)
            except OSError:
                pass


def _chown_managed_workspace_to_user(
    workspace: Workspace,
    username: str,
    *,
    include_root: bool = False,
) -> None:
    """Chown only installer-owned workspace metadata, recorded generations
    and recorded failed-log directories.

    generations/ itself is changed, but not walked. failed-logs/ and the
    recorded directories in it are changed through its directory handle
    (Workspace.chown_failed_logs), and only when any are recorded. Never
    touches unrelated operator files residing inside workspace.root.
    """
    if os.geteuid() != 0 or not workspace.root.exists():
        return
    try:
        pw = pwd.getpwnam(username)
    except KeyError:
        return
    if pw.pw_uid == 0:
        return
    uid, gid = pw.pw_uid, pw.pw_gid

    paths = [
        workspace.root / name
        for name in (WORKSPACE_MARKER, WORKSPACE_LOCK, WORKSPACE_OP_LOCK)
    ]
    if include_root and workspace.root.is_dir():
        paths.append(workspace.root)
    if workspace.generations_dir.is_dir():
        paths.append(workspace.generations_dir)
    for path in paths:
        if path.exists() and not path.is_symlink():
            try:
                os.lchown(path, uid, gid)
            except OSError:
                pass

    try:
        gen_dirs = workspace.iter_recorded_generation_dirs()
    except WorkspaceError:
        gen_dirs = []
    for gen_dir in gen_dirs:
        _chown_tree_to_user(gen_dir, username)
    try:
        workspace.chown_failed_logs(uid, gid)
    except (OSError, WorkspaceError):
        pass  # an invalid marker or an unreadable failed-logs/: nothing changes there


def _prepare_revisions(config: Config) -> dict[str, int]:
    """Return non-zero preparation compatibility revisions for enabled installers."""
    revs: dict[str, int] = {}
    for inst in _effective_installers(config):
        rev = getattr(inst, "prepare_revision", 0)
        if isinstance(rev, int) and rev > 0:
            revs[inst.classname] = rev
    return revs


def _normalize_version_str(ver_str: str) -> str:
    cleaned = ver_str.strip()
    m_or = _OPENRESTY_DOT_VER_RE.match(cleaned)
    if m_or:
        return f"{m_or.group(1)}-{m_or.group(2)}"
    return cleaned


def _check_version_compatibility(
    requested_version: str,
    recorded_version_spec: Any,
    resolved_version: Any,
) -> None:
    req = requested_version.strip()
    rec_spec = (
        str(recorded_version_spec).strip()
        if recorded_version_spec is not None
        else None
    )
    res_ver = str(resolved_version).strip() if resolved_version is not None else None

    if req in ("stable", "mainline", "latest"):
        if rec_spec != req:
            raise WorkspaceError(
                f"Prebuilt artifact mismatch for nginx_version: "
                f"built with {rec_spec!r} (resolved {res_ver!r}), config "
                f"requests {req!r}"
            )
        return

    try:
        spec = SimpleSpec(_normalize_version_str(req))
    except ValueError as exc:
        raise WorkspaceError(
            f"Invalid requested nginx_version specification {req!r}: {exc}"
        ) from exc

    candidate: str | None = None
    if res_ver:
        candidate = res_ver
    elif rec_spec and rec_spec not in ("stable", "mainline", "latest"):
        try:
            Version(_normalize_version_str(rec_spec))
            candidate = rec_spec
        except ValueError:
            candidate = None

    if candidate is None:
        if rec_spec == req:
            return
        raise WorkspaceError(
            f"Prebuilt artifact is missing resolved_version needed to satisfy "
            f"requested nginx_version {req!r} (built with {rec_spec!r})"
        )

    try:
        built_ver = Version(_normalize_version_str(candidate))
    except ValueError as exc:
        raise WorkspaceError(
            f"Prebuilt artifact has invalid resolved_version {candidate!r}: {exc}"
        ) from exc

    if spec.select([built_ver]) is None:
        raise WorkspaceError(
            f"Prebuilt artifact version {candidate!r} does not satisfy "
            f"requested nginx_version {req!r}"
        )


def _normalize_compat_opt_list(value: Any, *, configure_opts: bool = False) -> Any:
    if not isinstance(value, list):
        return value
    out: list[Any] = []
    for item in value:
        if not isinstance(item, str):
            out.append(item)
        elif configure_opts:
            if item.startswith("--with-cc-opt="):
                out.append(
                    "--with-cc-opt="
                    + normalize_cc_opt(item.removeprefix("--with-cc-opt="))
                )
            else:
                out.append(item)
        else:
            out.append(normalize_cc_opt(item))
    return out


def _check_build_compatibility(meta: dict[str, Any], config: Config) -> None:
    recorded = meta.get("config_fingerprint")
    if not isinstance(recorded, dict):
        raise WorkspaceError("Staged build metadata is missing config_fingerprint")
    expected = _config_fingerprint(config)

    _check_version_compatibility(
        expected["nginx_version"],
        recorded.get("nginx_version"),
        meta.get("resolved_version"),
    )

    core_keys = (
        "flavor",
        "sha256",
        "sbin_path",
        "config_prefix",
        "config_name",
        "modules_path",
        "error_log_path",
        "http_log_path",
        "pid_path",
        "lock_path",
        "cache_path",
        "user",
        "group",
        "configure_opts",
        "cc_opts",
        "ld_opts",
        "target_cpu",
    )
    for key in core_keys:
        rec_val = recorded.get(key)
        exp_val = expected.get(key)
        if key == "cc_opts":
            rec_cmp = _normalize_compat_opt_list(rec_val, configure_opts=False)
            exp_cmp = _normalize_compat_opt_list(exp_val, configure_opts=False)
        elif key == "configure_opts":
            rec_cmp = _normalize_compat_opt_list(rec_val, configure_opts=True)
            exp_cmp = _normalize_compat_opt_list(exp_val, configure_opts=True)
        else:
            rec_cmp = rec_val
            exp_cmp = exp_val
        if rec_cmp != exp_cmp:
            raise WorkspaceError(
                f"Prebuilt artifact mismatch for {key}: "
                f"built with {rec_val!r}, config requests {exp_val!r}"
            )

    if recorded.get("enabled_installers") != expected.get("enabled_installers"):
        raise WorkspaceError(
            "Prebuilt artifact mismatch for enabled_installers: "
            f"built with {recorded.get('enabled_installers')!r}, "
            f"config requests {expected.get('enabled_installers')!r}"
        )

    if recorded.get("installers") != expected.get("installers"):
        raise WorkspaceError(
            _installer_mismatch(recorded.get("installers"), expected["installers"])
        )


def _installer_mismatch(recorded: Any, expected: list[dict[str, Any]]) -> str:
    """Which installer settings differ, by installer and top-level key only:
    a setting's value may be anything, so none is ever shown."""
    prefix = "Prebuilt artifact mismatch for enabled installer build settings"
    if not isinstance(recorded, list) or len(recorded) != len(expected):
        return f"{prefix}: the build recorded a different list of installers"
    for built, wanted in zip(recorded, expected):
        if built == wanted:
            continue
        name = wanted.get("classname")
        if not isinstance(built, dict):
            return f"{prefix}: the build recorded no settings for {name}"
        keys = sorted(
            str(key)
            for key in set(built) | set(wanted)
            if built.get(key, _MISSING) != wanted.get(key, _MISSING)
        )
        return (
            f"{prefix}: {name} differs in {', '.join(repr(key) for key in keys)} "
            "between the build and this config"
        )
    return prefix  # not reached: the lists differ somewhere


_MISSING = object()


def _staged_path(stage_dir: Path, path: Path) -> Path:
    return stage_dir.resolve() / os.path.normpath(str(path)).lstrip("/")


def _dry_read_refuses(exc: BaseException) -> bool:
    """Whether a failure to read the workspace refuses --dry instead of skipping.

    Only a permission problem skips the checks (with a warning): the dry run
    may lack the rights the real run has. Everything else that read-only
    inspection establishes refuses as the real run would: an invalid
    marker, a current generation the marker does not record, a dangling
    generation, a missing or invalid meta.json, and any other OSError.
    """
    return not isinstance(exc, (WorkspaceReadError, PermissionError))


def _verify_staged_nginx_binary(
    stage_dir: Path,
    inventory: dict[str, dict[str, Any]],
    sbin_path: Path,
) -> None:
    """Require a nonempty regular file at the configured sbin_path inside stage_dir."""
    norm_sbin = os.path.normpath(str(sbin_path))
    entry = inventory.get(norm_sbin)
    size = entry.get("size", 0) if isinstance(entry, dict) else 0
    if not isinstance(size, int) or isinstance(size, bool):
        raise WorkspaceError(
            f"Staged inventory entry for {norm_sbin} has an invalid size {size!r}"
        )
    if not isinstance(entry, dict) or entry.get("kind") != "file" or size <= 0:
        raise WorkspaceError(
            f"Staged build does not contain a nonempty regular NGINX "
            f"executable at {norm_sbin}"
        )

    staged_bin = _staged_path(stage_dir, sbin_path)
    if staged_bin.is_symlink() or not staged_bin.is_file():
        raise WorkspaceError(
            f"Staged NGINX executable is missing or not a regular file: {norm_sbin}"
        )
    if os.lstat(staged_bin).st_size <= 0:
        raise WorkspaceError(f"Staged NGINX executable is empty: {norm_sbin}")


async def _run_hooks_parallel(
    coros: Sequence[Coroutine[Any, Any, Any]],
    ctx: Context,
) -> None:
    """Run hooks concurrently and wait for sibling cleanup on failure."""
    if not coros:
        return
    tasks = [asyncio.create_task(coro) for coro in coros]
    try:
        done, _ = await asyncio.wait(tasks, return_when=asyncio.FIRST_EXCEPTION)
        errors = [task.exception() for task in done if not task.cancelled()]
        for error in errors:
            if error is not None:
                raise error
    except BaseException:
        pending_all = [t for t in tasks if not t.done()]
        for t in pending_all:
            t.cancel()
        ctx.terminate_active_processes()
        if pending_all:
            await asyncio.gather(*pending_all, return_exceptions=True)
        raise


def _load_and_validate_config(config_path: Path) -> Config:
    raw_text = config_path.read_text(encoding="utf-8")
    loaded = yaml.safe_load(raw_text)
    if loaded is None:
        loaded = {}
    if not isinstance(loaded, dict):
        raise ValueError(f"Config file {config_path} must contain a YAML mapping")
    return Config.model_validate(loaded)


async def _stage_legacy_tree(
    ctx: Context, nginx_src_dir: Path
) -> dict[str, dict[str, Any]]:
    stage_dir = Path(tempfile.mkdtemp(prefix="nginx_install-legacy-stage-"))
    ctx.stage_dir_override = stage_dir
    if os.geteuid() == 0 and ctx.build_user != "root":
        _chown_tree_to_user(stage_dir, ctx.build_user)

    rs = await ctx.run_cmd(
        ["make", f"DESTDIR={stage_dir}", "install"],
        cwd=nginx_src_dir,
        user=ctx.build_user,
    )
    rs.raise_for_returncode()
    inventory = collect_staged_inventory(stage_dir)
    _verify_staged_nginx_binary(stage_dir, inventory, ctx.core.sbin_path)
    rt_reqs = collect_runtime_requirements(
        stage_dir,
        inventory,
        sbin_path=str(ctx.core.sbin_path),
        modules_path=str(ctx.core.modules_path),
        config_prefix=str(ctx.core.config_prefix),
    )
    ctx.required_shared_libs = rt_reqs["shared_libraries"]
    ctx.runtime_packages = rt_reqs["runtime_packages"]
    return inventory


def _install_helper(args: argparse.Namespace) -> int:
    target_dest = Path(args.helper_dest) if args.helper_dest else None
    if args.dry:
        if not args.quiet:
            print(
                f"[dry-run] Install privileged host helper to "
                f"{target_dest or DEFAULT_TRUSTED_HOST_HELPER_PATH}"
            )
        return 0
    try:
        installed = install_trusted_host_helper(target_dest)
    except Exception as exc:
        sys.stderr.write(f"An error occurred: {redact_text(str(exc))}\n")
        return 1
    if not args.quiet:
        print(f"Installed privileged host helper at {installed}")
    return 0


@dataclass(frozen=True)
class _BuildDir:
    """build_dir, resolved and looked up once before anything else uses it."""

    path: Path
    mode: int | None
    """st_mode, or None when the path does not exist or could not be read."""
    unreadable: PermissionError | None = None
    """Set instead of refusing when a dry run may not look the path up."""

    @property
    def is_file(self) -> bool:
        return self.mode is not None and stat.S_ISREG(self.mode)


def _lookup_build_dir(args: argparse.Namespace) -> _BuildDir | None:
    """Resolve build_dir and stat it exactly once, raising every lookup error.

    os.path.realpath(strict=True) and one os.stat: Path.resolve() would stat
    the path again on Python 3.12, swallow most errors doing so and raise
    RuntimeError for a symlink loop. A missing path keeps its usual meaning
    for the action. A permission error is recorded for a dry run (the
    prebuilt checks are skipped with a warning) and refuses a real run. Any
    other error, a symlink loop included, refuses with a WorkspaceError.
    """
    raw = args.build_dir
    if raw is None:
        return None
    try:
        resolved = Path(os.path.realpath(raw, strict=True))
        return _BuildDir(resolved, os.stat(resolved).st_mode)
    except FileNotFoundError:
        return _BuildDir(Path(os.path.realpath(raw)), None)
    except PermissionError as exc:
        if args.dry:
            return _BuildDir(Path(os.path.realpath(raw)), None, unreadable=exc)
        raise WorkspaceError(f"Cannot look up build directory {raw}: {exc}") from exc
    except (OSError, RuntimeError, ValueError) as exc:
        raise WorkspaceError(f"Cannot look up build directory {raw}: {exc}") from exc


def _missing_config_refusal(
    args: argparse.Namespace, build_dir: _BuildDir | None
) -> str | None:
    """Why a missing config is refused instead of offered, or None to offer one.

    pack and install FILE only refuse: a new default config could never
    match the build. A root a dry run could not look up refuses too, for
    every action, since nothing is known about it.
    """
    if build_dir is not None and build_dir.unreadable is not None:
        # Not knowing what the root is, never write a config for it.
        return (
            f"the build directory could not be looked up ({build_dir.unreadable}), "
            "so no config is created (pass -c FILE)"
        )
    if args.action == "pack":
        return "pack checks the build against the config it was built with (pass -c FILE)"
    if args.action == "install" and build_dir is not None and build_dir.is_file:
        return (
            "installing a bundle needs this server's config, which must match the "
            "build's (pass -c FILE)"
        )
    return None


def _container_refusal(args: argparse.Namespace) -> str | None:
    """Why --container cannot run with these arguments, or None."""
    if args.action != "build":
        return f"--container works only with the build action, not {args.action}"
    if args.build_dir is not None:
        return (
            "build --container takes no build directory: the build runs inside the "
            "container and writes a bundle file (pass -o FILE)"
        )
    if args.dry:
        return "build --container has no dry run"
    return None


def _offer_config(config_path: Path, quiet: bool) -> int:
    if quiet:
        return 1
    print(f"Config file {config_path} does not exist")
    user_input = input("Do you want to create it? [Y/n] ").strip() or "y"
    if user_input.lower() != "y":
        return 1
    try:
        write_private_yaml(config_path, Config())
    except OSError as exc:
        sys.stderr.write(f"Cannot create config file {config_path}: {exc.strerror}\n")
        return 1
    print(f"Config file {config_path} created")
    return 0


def _validate_prebuilt(
    active_gen: Generation, config: Config, meta: dict[str, Any] | None = None
) -> dict[str, Any]:
    if meta is None:
        meta = active_gen.load_meta()
    if meta.get("state") != "built":
        raise WorkspaceError(
            f"Workspace {active_gen.root} current generation state is "
            f"{meta.get('state')!r}, expected 'built'"
        )
    _check_build_compatibility(meta, config)
    staged_files = meta.get("staged_files")
    if not isinstance(staged_files, dict):
        raise WorkspaceError("Workspace generation is missing staged_files inventory")
    verify_staged_inventory(active_gen.stage_dir, staged_files)
    _verify_staged_nginx_binary(
        active_gen.stage_dir, staged_files, config.core.sbin_path
    )
    raw_rt_pkgs = meta.get("runtime_packages")
    if raw_rt_pkgs is not None:
        if not isinstance(raw_rt_pkgs, list):
            raise WorkspaceError("Workspace generation runtime_packages must be a list")
        for item in raw_rt_pkgs:
            if not isinstance(item, str):
                raise WorkspaceError(
                    f"Invalid runtime package entry in workspace metadata: {item!r}"
                )
            validate_runtime_package_name(item)
    return meta


def _packable_generation(
    root: Path, generation: Generation | None, config: Config
) -> Generation:
    """Require a published generation in state built that passes _validate_prebuilt.

    Pack never runs the server checks: in a container under emulation the
    host facts describe the machine running the container, not the target.
    """
    if generation is None:
        raise WorkspaceError(f"Workspace {root} has no published build to pack")
    meta = generation.load_meta()
    if meta.get("state") != "built":
        raise WorkspaceError(
            f"Workspace {root} current generation state is {meta.get('state')!r}; "
            "only a 'built' generation can be packed (run build first)"
        )
    _validate_prebuilt(generation, config, meta)
    return generation


def _unchecked_target_warning(generation: Generation, config: Config) -> str | None:
    """Warn when the server cannot check the CPU this build targets.

    CPU features are learned and checked for x86-64 only: a build for
    another machine records none, so an explicit target_cpu goes unchecked.
    A native build is still checked by machine type."""
    target = config.core.target_cpu
    env = generation.load_meta().get("build_env")
    machine = env.get("machine") if isinstance(env, dict) else None
    if target is None or not isinstance(machine, str) or machine in buildenv.ISA_CHECKED_MACHINES:
        return None
    return (
        f"Warning: this build is for {machine} with target_cpu {target!r}; its CPU "
        "compatibility cannot be checked on the server (ISA compatibility can be "
        "checked for x86-64 only)"
    )


def _check_bundle_output(out: Path, root: Path, config_path: Path | None = None) -> None:
    """Refuse an output path that is a symlink, whose directory is inside the
    workspace, or that is the config file in use (by any name).

    write_bundle creates "<out>.part" beside out and renames it over out's own
    directory entry, so both that entry and its real parent directory count.
    """
    try:
        st: os.stat_result | None = os.lstat(out)
    except FileNotFoundError:
        st = None
    mode = st.st_mode if st is not None else None
    if mode is not None and stat.S_ISLNK(mode):
        raise WorkspaceError(f"Refusing to write the bundle through a symlink: {out}")
    if config_path is not None and st is not None:
        try:
            cst = os.stat(config_path)
        except OSError:
            cst = None
        if cst is not None and (st.st_dev, st.st_ino) == (cst.st_dev, cst.st_ino):
            raise WorkspaceError(
                f"Refusing to write the bundle over the config file in use: {out}"
            )
    # The entry itself, under its real parent: catches out == the workspace root.
    if (Path(os.path.realpath(out.parent)) / out.name).is_relative_to(root):
        raise WorkspaceError(
            f"Refusing to write the bundle inside the workspace it packs: {out}"
        )
    if mode is not None and stat.S_ISDIR(mode):
        raise WorkspaceError(f"Refusing to write the bundle over a directory: {out}")


async def _validate_pack_plugins(args: argparse.Namespace, config: Config) -> None:
    """Validate external plugins as build and install do, before the
    fingerprints are compared.

    As root, plugin code is never imported: an enabled plugin is a proxy
    until the unprivileged worker validates it (and fills in its defaults),
    which the build's recorded fingerprint reflects."""
    external = [i for i in config.installers if isinstance(i, ExternalPluginInstaller)]
    if not external:
        return
    user = _resolve_build_user(args.user, require_non_root=True)
    await _validate_plugins(config, external, user)


async def _pack(
    args: argparse.Namespace, config: Config, build_dir: _BuildDir | None = None
) -> int:
    """Write the workspace's published build to one bundle file.

    The workspace is only read. pack holds the operation lock while it
    validates and packs, but opens both lock files without creating them: a
    workspace missing either is refused and left as it was. With --dry it
    validates without any lock and writes nothing. build_dir is main's one
    lookup of args.build_dir; without it, pack looks it up itself.
    """
    if args.build_dir is None:
        sys.stderr.write("No build directory specified for pack\n")
        return 1
    if not args.output:
        sys.stderr.write("No bundle file specified for pack; pass -o FILE\n")
        return 1
    out = Path(args.output)
    withheld = sorted(_withheld_secrets(config))  # redacted from every message
    forbidden = sorted(_refusal_secrets(config))  # refuse a bundle holding one
    accounts = sorted(_account_ids(config))  # refused, and hidden, after an account key
    lock: WorkspaceLock | None = None
    errors: list[str] = []
    try:
        if build_dir is None:
            build_dir = _lookup_build_dir(args)
        if build_dir is None:  # not reached: args.build_dir is set
            raise WorkspaceError("No build directory specified for pack")
        if build_dir.unreadable is not None:
            raise build_dir.unreadable  # a dry pack has nothing to preview
        root = build_dir.path
        try:
            current = read_current_generation(root)  # lock-free, writes nothing
        except WorkspaceMissingError as exc:
            raise WorkspaceError(
                f"Refusing to pack {root}: not a managed nginx_install workspace"
            ) from exc
        _check_bundle_output(out, root, Path(args.config))
        await _validate_pack_plugins(args, config)
        if args.dry:
            generation = _packable_generation(root, current, config)
            warning = _unchecked_target_warning(generation, config)
            if warning is not None:
                sys.stderr.write(redact_text(warning, withheld, accounts) + "\n")
            if not args.quiet:
                target = redact_text(str(out), withheld, accounts)
                print(f"[dry-run] Pack generation {generation.gen_id} into {target}")
            return 0
        workspace = Workspace.open_without_creating(root)
        lock = workspace.acquire_operation_lock()
        generation = _packable_generation(
            root, workspace.get_current_generation(), config
        )
        warning = _unchecked_target_warning(generation, config)
        if warning is not None:
            sys.stderr.write(redact_text(warning, withheld, accounts) + "\n")
        written = write_bundle(
            workspace, generation, out, forbidden_values=forbidden, account_ids=accounts
        )
    except (WorkspaceError, OSError) as exc:
        errors.append(str(exc))
    except (ValueError, TypeError, RuntimeError, CalledProcessError) as exc:
        # A plugin the worker refused (see _plugin_worker._raise_worker_error).
        errors.append(f"Invalid plugin configuration: {exc}")
    finally:
        if lock is not None:
            try:
                lock.release()
            except OSError as exc:
                errors.append(f"Could not release the workspace lock: {exc}")
    if errors:
        # write_bundle keeps secrets out of its own errors; this covers the rest.
        for error in errors:
            sys.stderr.write(f"An error occurred: {redact_text(error, withheld, accounts)}\n")
        return 1
    if not args.quiet:
        print(f"Wrote bundle {redact_text(str(written), withheld, accounts)}")
    return 0


def _legacy_version(
    src: Path, root: Path, config: Config, allow_unverified: bool
) -> str | None:
    detected = detect_legacy_nginx_version(src, config.core.flavor)
    requested = config.core.nginx_version.strip()
    if detected is None:
        if not allow_unverified:
            raise WorkspaceError(
                f"Legacy build directory {root} lacks verifiable version "
                "provenance; pass --allow-unverified-legacy to import "
                "with version recorded as 'unknown'"
            )
    elif requested in ("stable", "mainline", "latest"):
        if not allow_unverified:
            raise WorkspaceError(
                f"Legacy build version {detected!r} cannot be verified against "
                f"channel {requested!r}; specify an explicit nginx_version "
                "or pass --allow-unverified-legacy"
            )
    else:
        _check_version_compatibility(requested, detected, detected)
    return detected


def _matching_preparation(workspace: Workspace, config: Config) -> Generation | None:
    curr = workspace.get_current_generation()
    if curr is None:
        return None
    try:
        meta = curr.load_meta()
    except WorkspaceError:
        return None
    if (
        meta.get("state") == "prepared"
        and meta.get("config_fingerprint") == _config_fingerprint(config)
        and (meta.get("prepare_revisions") or {}) == _prepare_revisions(config)
        and curr.nginx_src_dir.is_dir()
    ):
        return curr
    return None


async def _validate_plugins(
    config: Config, external_plugins: list[ExternalPluginInstaller], build_user: str
) -> None:
    if external_plugins:
        py_paths = [str(p) for p in config.pymodule_paths]
        for plugin in external_plugins:
            resp = await run_plugin_validate_in_worker(
                py_paths,
                plugin.model_dump(mode="json"),
                build_user,
            )
            plugin.validated_dumped = dict(resp.get("dumped") or {})
            mod_dest = resp.get("module_dest")
            plugin.validated_module_dest = (
                str(mod_dest) if mod_dest is not None else None
            )
        config.check_enabled_module_destinations()


_DRY_SKIPPED = "prebuilt checks were skipped in the dry run"


def _remove_tree(path: Path) -> None:
    """Remove a directory tree. Entries already gone are fine; any other error raises."""

    def onexc(func: Callable[..., Any], failed: str, exc: BaseException) -> None:
        if not isinstance(exc, FileNotFoundError):
            raise exc

    shutil.rmtree(path, onexc=onexc)


class _WorkspaceSession:
    """Own the lock and temporary paths for the lifetime of one CLI action."""

    def __init__(
        self,
        args: argparse.Namespace,
        config: Config,
        build_dir: _BuildDir | None = None,
    ) -> None:
        self.args = args
        self.config = config
        # build_dir is main's one lookup of args.build_dir.
        self.build_dir = build_dir
        self.root = build_dir.path if build_dir is not None else None
        self.bundle: Path | None = None
        self.dry_checks_skipped = False
        if build_dir is not None and args.action == "install" and args.no_build:
            # A regular file is a bundle from pack, never a legacy build directory.
            if build_dir.is_file:
                self.bundle = build_dir.path
            # A dry run that may not look the path up skips the prebuilt checks.
            self.dry_checks_skipped = build_dir.unreadable is not None
        self.workspace: Workspace | None = None
        self.lock: WorkspaceLock | None = None
        self.generation: Generation | None = None
        self.created_root = False
        self.created_generation = False
        self.reused = False
        self.legacy_src: Path | None = None
        self.legacy_version: str | None = None
        self.prebuilt: dict[str, Any] | None = None
        self.retained: Path | None = None
        self.temporary: list[Path] = []
        self.cleanup_failures: list[str] = []
        self.log_dir: Path | None = None

    def needs_build_user(self) -> bool:
        if self.args.dry:
            return False
        if self.args.action != "install":
            return self.args.action in ("prepare", "build")
        if self.args.no_build and self.bundle is not None:
            return False  # a bundle is only installed, never built
        return not self.args.no_build or (
            self.root is not None and not is_managed_workspace(self.root)
        )

    def scratch(self, purpose: str, owner: str | None = None) -> Path:
        path = Path(tempfile.mkdtemp(prefix=f"nginx_install-{purpose}-"))
        self.temporary.append(path)
        if owner and owner != "root" and os.geteuid() == 0:
            _chown_tree_to_user(path, owner)
        return path

    def install_scratch(self, user: str) -> Path | None:
        """For an install that is not a dry run, a private directory for its
        downloads and their extraction, owned by user, the account that
        extracts. A bundle's own extraction stays root's alone."""
        if self.args.action != "install" or self.args.dry:
            return None
        return self.scratch("install", user)

    def discard(self, path: Path) -> None:
        """Remove a temp dir this session made: the one place that removes them.

        The path is unregistered first, so it is never removed twice. A
        failure, other than the directory being gone already, is recorded
        in cleanup_failures; close() reports it and the action fails.
        """
        with suppress(ValueError):
            self.temporary.remove(path)
        try:
            _remove_tree(path)
        except OSError as exc:
            self.cleanup_failures.append(
                f"Could not remove temporary directory {path}: {exc}"
            )

    def open_existing(self, root: Path) -> Path:
        # Hold the lock from generation selection through its last use, even
        # with --keep-build. Concurrent builds can prune old generations.
        self.workspace = Workspace.open_or_create(root, allow_create=False)
        self.lock = self.workspace.acquire_operation_lock()
        self.generation = self.workspace.get_current_generation()
        return self.generation.root if self.generation else self.workspace.root

    def for_clean(self, root: Path) -> Path | None:
        if not root.exists():
            if not self.args.quiet:
                print(f"Workspace {root} does not exist; nothing to clean")
            return None
        if not is_managed_workspace(root):
            raise WorkspaceError(
                f"Refusing to delete {root}: not a managed nginx_install workspace"
            )
        path = self.open_existing(root)
        self.log_dir = self.scratch("clean-log")
        return path

    def extract(self, bundle_path: Path, dest: Path) -> Path:
        """Extract a bundle into dest, a private temp dir, and return its workspace root.

        dest comes from scratch() (0700, from mkdtemp), so discard() or
        close() removes it whatever the outcome. The bundle file is only read.
        """
        root = extract_bundle(bundle_path, dest)
        # extract_bundle requires the marker; never let a bundle reach the
        # legacy build-directory path.
        if not is_managed_workspace(root):
            raise BundleError(f"Bundle {bundle_path} holds no managed workspace")
        return root

    def for_bundle(self, bundle_path: Path) -> Path:
        """Install from a bundle: extract it, then validate it as any prebuilt workspace."""
        return self.for_prebuilt(self.extract(bundle_path, self.scratch("bundle")))

    def dry_check_bundle(self, bundle_path: Path) -> None:
        """Run the bundle checks for --dry, writing only inside a private temp dir.

        Extracts, validates and runs the host check (dry host facts, so no
        subprocess) without any lock, then removes the extraction.
        """
        dest = self.scratch("bundle")
        try:
            root = self.extract(bundle_path, dest)
            self.check_prebuilt(root, read_current_generation(root))
        finally:
            self.discard(dest)

    def for_prebuilt(self, root: Path) -> Path:
        if not is_managed_workspace(root):
            self.legacy_src = validate_legacy_build_dir(root, self.config.core.flavor)
            self.legacy_version = _legacy_version(
                self.legacy_src, root, self.config, self.args.allow_unverified_legacy
            )
            return root

        path = self.open_existing(root)
        self.prebuilt = self.check_prebuilt(root, self.generation)
        return path

    def check_prebuilt(
        self,
        root: Path,
        generation: Generation | None,
        meta: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Validate the published build and refuse it if this server differs."""
        if generation is None:
            raise WorkspaceError(f"Workspace {root} has no published build generation")
        meta = _validate_prebuilt(generation, self.config, meta)
        dry = bool(self.args.dry)
        warnings = buildenv.check_host_matches_build(
            meta,
            _staged_path(generation.stage_dir, self.config.core.sbin_path),
            buildenv.current_host_facts(dry=dry),
            dry=dry,
        )
        for warning in warnings:
            self.warn(warning)
        return meta

    def dry_check_prebuilt(self, root: Path) -> None:
        """Run the prebuilt checks for --dry without any lock, write or subprocess.

        A directory without a workspace marker has nothing to check. Only a
        permission problem skips the checks with a warning. Everything else
        refuses as a real run would, -q or not: an invalid marker, an
        unrecorded current generation, a dangling generation, a missing or
        invalid meta.json, validation failures (including malformed,
        symlinked or overlong staged paths and missing staged files) and OS
        errors other than a permission error. Each file is classified on the
        one open that reads it, so a file that vanishes meanwhile counts as
        missing.
        """
        skipped = _DRY_SKIPPED
        try:
            try:
                generation = read_current_generation(root)
            except WorkspaceMissingError:
                return  # no marker: not a managed workspace
            meta = generation.load_meta() if generation is not None else None
        except (OSError, WorkspaceError) as exc:
            if _dry_read_refuses(exc):
                raise
            self.warn(f"{skipped}: {exc}")
            return
        try:
            self.check_prebuilt(root, generation, meta)
        except (PermissionError, WorkspaceReadError) as exc:
            self.warn(f"{skipped}: {exc}")

    def warn(self, message: str) -> None:
        if not self.args.quiet:
            safe = redact_text(
                message,
                sorted(_withheld_secrets(self.config)),
                sorted(_account_ids(self.config)),
            )
            sys.stderr.write(f"Warning: {safe}\n")

    def for_build(self, user: str) -> Path:
        root = self.root
        if root is None:
            self.created_root = True
            if self.args.keep_build:
                self.retained = Path(tempfile.mkdtemp(prefix="nginx_install-ws-"))
                root = self.retained
            else:
                root = self.scratch("ws")
        else:
            self.created_root = not root.exists()

        workspace = Workspace.open_or_create(root, allow_create=True)
        self.workspace = workspace
        self.lock = workspace.acquire_operation_lock()
        if self.args.action == "build":
            self.generation = _matching_preparation(workspace, self.config)
            self.reused = self.generation is not None
        if self.generation is None:
            self.generation = workspace.create_generation(
                initial_meta={"config_fingerprint": _config_fingerprint(self.config)}
            )
            self.created_generation = True
        self.assign_owner(user)
        return self.generation.root

    def assign_owner(self, user: str) -> None:
        if self.workspace and user and user != "root" and os.geteuid() == 0:
            _chown_managed_workspace_to_user(
                self.workspace, user, include_root=self.created_root
            )

    def select(self, user: str, plugins: bool) -> Path | None:
        owner = user if plugins else None
        root = self.root
        if self.args.dry:
            if self.dry_checks_skipped and self.build_dir is not None:
                self.warn(f"{_DRY_SKIPPED}: {self.build_dir.unreadable}")
            elif self.args.action == "install" and self.args.no_build and root is not None:
                if self.bundle is not None:
                    self.dry_check_bundle(self.bundle)
                else:
                    self.dry_check_prebuilt(root)
            return self.scratch("dry", owner)
        if self.args.action == "uninstall":
            scratch = self.scratch("uninstall", owner)
            self.log_dir = scratch / "logs"
            if root is not None and is_managed_workspace(root):
                return self.open_existing(root)
            return scratch
        if self.args.action == "clean" and root is not None:
            return self.for_clean(root)
        if self.args.action == "install" and self.args.no_build:
            if root is None:
                raise WorkspaceError(
                    "No build directory specified for --no-build install"
                )
            if self.bundle is not None:
                return self.for_bundle(self.bundle)
            return self.for_prebuilt(root)
        return self.for_build(user)

    def initialize(self, ctx: Context) -> None:
        ctx.workspace_lock = self.lock
        if self.prebuilt is not None:
            gen_meta = self.prebuilt
            ctx.staged_inventory = gen_meta.get("staged_files")
            ctx.needs_ldconfig = bool(gen_meta.get("needs_ldconfig", False))
            ctx.resolved_version = gen_meta.get("resolved_version")
            ctx.required_shared_libs = list(gen_meta.get("required_shared_libs") or [])
            ctx.runtime_packages = [
                validate_runtime_package_name(str(pkg))
                for pkg in (gen_meta.get("runtime_packages") or [])
            ]
        elif self.legacy_src is not None:
            ctx.resolved_version = self.legacy_version

    def close(self, failed: bool, user: str) -> None:
        """Release the lock and remove every temp dir, reporting what failed.

        Removal runs even when an earlier step raises, the lock release
        included. Failures go to stderr and stay in cleanup_failures, which
        makes the action fail.
        """
        try:
            if (
                failed
                and self.created_generation
                and self.workspace
                and self.generation
            ):
                # The logs outlive the failed generation: they are what
                # explains the failure (build --container --keep-failed-logs
                # copies them out). assign_owner below gives the build user
                # failed-logs/ and the recorded directories in it, nothing else.
                try:
                    self.workspace.preserve_failed_logs(self.generation.gen_id)
                except (OSError, WorkspaceError) as exc:
                    sys.stderr.write(f"Warning: could not keep the failed build's logs: {exc}\n")
                try:
                    self.workspace.remove_generation(self.generation.gen_id)
                except OSError:
                    pass
            # An extracted bundle is a temp dir about to be removed.
            if (
                self.workspace
                and self.bundle is None
                and is_managed_workspace(self.workspace.root)
            ):
                self.assign_owner(user)
        finally:
            try:
                if self.lock is not None:
                    self.lock.release()
            except OSError as exc:
                self.cleanup_failures.append(
                    f"Could not release the workspace lock: {exc}"
                )
            finally:
                if failed and self.retained is not None:
                    self.temporary.append(self.retained)
                for path in list(self.temporary):
                    self.discard(path)
                for message in self.cleanup_failures:
                    sys.stderr.write(f"Error: {message}\n")


def _active_extras(ctx: Context) -> list[BaseInstaller]:
    extras = [i for i in ctx.cfg.installers if i.enabled]
    ctx.active_owners = ["core", *(i.classname for i in extras)]
    return extras


async def _prepare(ctx: Context, session: _WorkspaceSession) -> None:
    config = ctx.cfg
    active_gen = session.generation
    workspace = session.workspace
    if session.reused and active_gen is not None:
        config.core.apply_flavor_constraints(ctx)
        _active_extras(ctx)
        prep_meta = active_gen.load_meta()
        if isinstance(prep_meta.get("configure_opts"), list):
            config.core.configure_opts = list(prep_meta["configure_opts"])
        if isinstance(prep_meta.get("cc_opts"), list):
            config.core.cc_opts = list(prep_meta["cc_opts"])
        if isinstance(prep_meta.get("ld_opts"), list):
            config.core.ld_opts = list(prep_meta["ld_opts"])
        ctx.resolved_version = prep_meta.get("resolved_version")
        ctx.needs_ldconfig = bool(prep_meta.get("needs_ldconfig", False))
        return

    await config.core.prepare(ctx)
    active_extras = _active_extras(ctx)
    scoped_pairs = [(inst, _ScopedPrepareContext(ctx)) for inst in active_extras]
    await _run_hooks_parallel(
        [inst.prepare(cast(Context, sc)) for inst, sc in scoped_pairs],
        ctx,
    )
    # Merge flags in configuration order, regardless of hook completion order.
    for _, sc in scoped_pairs:
        config.core.configure_opts.extend(sc.core.added_configure_opts)
        config.core.cc_opts.extend(sc.core.added_cc_opts)
        config.core.ld_opts.extend(sc.core.added_ld_opts)
        if sc.set_needs_ldconfig:
            ctx.needs_ldconfig = True
    if active_gen is not None and not session.args.dry:
        prep_meta = active_gen.load_meta()
        prep_meta["state"] = "prepared"
        prep_meta["prepare_revisions"] = _prepare_revisions(config)
        prep_meta["resolved_version"] = ctx.resolved_version
        prep_meta["needs_ldconfig"] = ctx.needs_ldconfig
        prep_meta["configure_opts"] = list(config.core.configure_opts)
        prep_meta["cc_opts"] = list(config.core.cc_opts)
        prep_meta["ld_opts"] = list(config.core.ld_opts)
        active_gen.save_meta(prep_meta)
        if session.args.action == "prepare" and workspace is not None:
            workspace.publish_generation(active_gen.gen_id, prune_previous=True)


async def _build(ctx: Context, session: _WorkspaceSession) -> None:
    config = ctx.cfg
    active_gen = session.generation
    workspace = session.workspace
    active_extras = [i for i in config.installers if i.enabled]
    await config.core.build(ctx)
    await _run_hooks_parallel([i.build(ctx) for i in active_extras], ctx)
    if active_gen is not None and not session.args.dry:
        inventory = collect_staged_inventory(active_gen.stage_dir)
        _verify_staged_nginx_binary(
            active_gen.stage_dir, inventory, config.core.sbin_path
        )
        rt_reqs = collect_runtime_requirements(
            active_gen.stage_dir,
            inventory,
            sbin_path=str(config.core.sbin_path),
            modules_path=str(config.core.modules_path),
            config_prefix=str(config.core.config_prefix),
        )
        ctx.staged_inventory = inventory
        ctx.required_shared_libs = rt_reqs["shared_libraries"]
        ctx.runtime_packages = rt_reqs["runtime_packages"]
        built_meta = active_gen.load_meta()
        built_meta["state"] = "built"
        built_meta["resolved_version"] = ctx.resolved_version
        built_meta["needs_ldconfig"] = ctx.needs_ldconfig
        built_meta["staged_files"] = inventory
        built_meta["required_shared_libs"] = rt_reqs["shared_libraries"]
        built_meta["runtime_packages"] = rt_reqs["runtime_packages"]
        built_meta["build_env"] = await ctx.run_in_thread(collect_build_env, ctx)
        active_gen.save_meta(built_meta)
        if workspace is not None:
            workspace.publish_generation(active_gen.gen_id, prune_previous=True)


async def _install(ctx: Context, session: _WorkspaceSession) -> int:
    config = ctx.cfg
    config.core.apply_flavor_constraints(ctx)
    active_extras = _active_extras(ctx)
    if session.legacy_src is not None:
        try:
            ctx.staged_inventory = await _stage_legacy_tree(ctx, session.legacy_src)
        finally:
            if ctx.stage_dir_override is not None:
                session.temporary.append(ctx.stage_dir_override)

    await config.core.install(ctx)
    await _run_hooks_parallel([i.install(ctx) for i in active_extras], ctx)

    if session.args.reload:
        reload_res = await ctx.run_host_action(
            "reload",
            {
                "sbin_path": str(config.core.sbin_path),
                "config_path": str(config.core.config_path),
            },
        )
        status = reload_res.get("status")
        if status == "test_failed":
            sys.stderr.write("Nginx configuration test failed\n")
            sys.stderr.write(str(reload_res.get("stderr", "")))
            return 1
        if status == "reload_failed":
            sys.stderr.write("Failed to reload Nginx\n")
            sys.stderr.write(str(reload_res.get("stderr", "")))
            return 1
    return 0


async def _clean(ctx: Context) -> None:
    # Let plugins use the generation before core removes it.
    await _run_hooks_parallel(
        [i.clean(ctx) for i in ctx.cfg.installers if i.enabled], ctx
    )
    await ctx.core.clean(ctx)


async def _run_build_stages(ctx: Context, session: _WorkspaceSession) -> None:
    args = session.args
    action = args.action
    if action in ("prepare", "build") or (action == "install" and not args.no_build):
        await _prepare(ctx, session)
    if action in ("build", "install") and not args.no_build:
        await _build(ctx, session)


async def _dispatch(ctx: Context, session: _WorkspaceSession) -> int:
    args = session.args
    action: ActionType = args.action
    await _run_build_stages(ctx, session)
    if action == "clean":
        ctx.core.apply_flavor_constraints(ctx)
        await _clean(ctx)
    if action == "install":
        if await _install(ctx, session):
            return 1
    elif action == "uninstall":
        extras = [i for i in ctx.cfg.installers if i.enabled]
        await ctx.core.uninstall(ctx)
        await _run_hooks_parallel([i.uninstall(ctx) for i in extras], ctx)
    if action in ("install", "uninstall"):
        await _clean_after_install(ctx, session)
    if session.retained is not None and session.retained.exists():
        ctx.print(f"Retained build workspace: {session.retained}")
    if ctx.configure_cpu_shim:
        ctx.print(
            "./configure used the CPU stand-in: this build machine lacks "
            f"{', '.join(ctx.configure_cpu_missing)}, which target_cpu "
            f"{ctx.core.effective_target_cpu} needs, so its test programs were "
            "built without them"
        )
    ctx.print(f"Completed {action} action")
    return 0


async def _clean_after_install(ctx: Context, session: _WorkspaceSession) -> None:
    workspace = session.workspace
    if session.args.keep_build or session.args.dry:
        return
    if workspace is not None and is_managed_workspace(workspace.root):
        await _clean(ctx)


def _report_failure(
    exc: Exception,
    ctx: Context | None,
    *,
    withheld: Sequence[str] = (),
    accounts: Sequence[str] = (),
) -> None:
    """Report exc on stderr (and in the log), with every secret hidden: the
    environment's, withheld and accounts (the loaded config's, which hold
    even before any Context exists), and all that ctx registered."""
    secret_set = set(withheld) | _env_secrets()
    account_set = set(accounts) | _account_ids(None)
    if ctx is not None:
        secret_set.update(ctx.get_registered_secrets())
        account_set.update(ctx.account_ids)
    registered_secrets, accounts = sorted(secret_set), sorted(account_set)
    if isinstance(exc, CalledProcessError):
        if isinstance(exc.cmd, (list, tuple)):
            safe_cmd: Any = redact_argv(
                [str(p) for p in exc.cmd], registered_secrets, accounts
            )
        else:
            safe_cmd = redact_text(str(exc.cmd), registered_secrets, accounts)
        safe_stderr = redact_text(str(exc.stderr or ""), registered_secrets, accounts)
        safe_output = redact_text(str(exc.output or ""), registered_secrets, accounts)
        err_msg = (
            f"Command {safe_cmd} returned status {exc.returncode}, "
            f"error: {safe_stderr}\n"
        )
        if ctx is not None:
            ctx.logger.critical(err_msg)
            ctx.logger.exception(exc)
            ctx.logger.debug("Error output: %s", safe_output)
        sys.stderr.write(err_msg)
    else:
        safe_err = redact_text(str(exc), registered_secrets, accounts)
        err_msg = f"An error occurred: {safe_err}\n"
        if ctx is not None:
            ctx.logger.critical(err_msg)
            ctx.logger.exception(exc)
        sys.stderr.write(err_msg)


async def _select_workspace(session: _WorkspaceSession) -> tuple[str, Path | None]:
    config = session.config
    enabled_installers = config.installers
    external_plugins = [
        i for i in enabled_installers if isinstance(i, ExternalPluginInstaller)
    ]
    has_enabled_external_plugins = bool(external_plugins) or any(
        not is_builtin_module(i.modulename) for i in enabled_installers
    )
    # An install step that extracts downloads as an unprivileged account
    # needs one: resolved here, before any host change, so that an install
    # that cannot work fails before nginx is deployed.
    install_reasons = [
        reason
        for reason in (
            i.install_account_reason() for i in [config.core, *enabled_installers]
        )
        if reason is not None
    ] if session.args.action == "install" else []
    needs_build_user = session.needs_build_user()
    require_non_root = (
        needs_build_user
        or bool(install_reasons)
        or (os.geteuid() == 0 and has_enabled_external_plugins)
    )
    why = install_reasons[0] if install_reasons and not needs_build_user else None
    user = _resolve_build_user(
        session.args.user, require_non_root=require_non_root, why=why
    )
    await _validate_plugins(config, external_plugins, user)
    return user, session.select(user, has_enabled_external_plugins)


async def _execute(
    args: argparse.Namespace, config: Config, build_dir: _BuildDir | None = None
) -> int:
    # Every secret of the whole config, disabled installers included, taken
    # before they are dropped: failures are redacted with these from the start.
    withheld = sorted(_withheld_secrets(config))
    accounts = sorted(_account_ids(config))
    all_installer_names = [i.classname for i in config.installers]
    enabled_installers = [i for i in config.installers if i.enabled]
    config.installers = enabled_installers
    enabled_installer_names = [i.classname for i in enabled_installers]

    session = _WorkspaceSession(args, config, build_dir)
    ctx: Context | None = None
    build_user = ""
    failed = False
    rc = 1
    try:
        build_user, path = await _select_workspace(session)
        if path is None:
            rc = 0
        else:
            # A bundle file is never a workspace root, so nothing looks it up again.
            root: Path | None
            if session.workspace is not None:
                root = session.workspace.root
            else:
                root = None if session.bundle is not None else session.root
            ctx = Context(
                config,
                path,
                args.dry,
                args.verbose,
                args.quiet,
                build_user,
                workspace_root=root or path,
                install_scratch=session.install_scratch(build_user),
                log_dir=session.log_dir,
            )
            ctx.register_secrets(withheld)
            ctx.register_account_ids(accounts)
            if args.jobs is not None:
                ctx.jobs = args.jobs
            ctx.active_owners = ["core", *enabled_installer_names]
            session.initialize(ctx)
            logger = ctx.logger
            logger.debug("All extra installers in config: %s", all_installer_names)
            logger.info("Enabled extra installers: %s", enabled_installer_names)
            rc = await _dispatch(ctx, session)
    except Exception as exc:
        failed = True
        _report_failure(exc, ctx, withheld=withheld, accounts=accounts)
        rc = 1
    finally:
        try:
            if ctx is not None:
                if failed:
                    ctx.stop_active_commands()
                await ctx.aclose()
        finally:
            session.close(failed, build_user)
    # A temp dir that could not be removed, or a lock that could not be
    # released, fails the action even when everything else succeeded.
    return 1 if session.cleanup_failures else rc


async def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(list(argv) if argv is not None else None)
    action: ActionType = args.action

    if args.container is not None:
        refusal = _container_refusal(args)
        if refusal is not None:
            sys.stderr.write(f"{refusal}\n")
            return 1

    if action == "install-helper":
        return _install_helper(args)

    if args.build_dir is None:
        if action == "clean":
            sys.stderr.write("No build directory specified\n")
            return 1
        if action == "install" and args.no_build and not args.dry:
            sys.stderr.write("No build directory specified for --no-build install\n")
            return 1

    # The one lookup of build_dir, before any config prompt: an error here
    # refuses before a config could be offered. No config is loaded yet, so
    # only the environment's secret can be redacted from these messages.
    env_secrets = sorted(_env_secrets())
    try:
        build_dir = _lookup_build_dir(args)
    except WorkspaceError as exc:
        sys.stderr.write(f"An error occurred: {redact_text(str(exc), env_secrets)}\n")
        return 1

    config_path = Path(args.config)
    try:
        os.stat(config_path)
    except (FileNotFoundError, NotADirectoryError):
        refusal = _missing_config_refusal(args, build_dir)
        if refusal is not None:
            message = f"Config file {config_path} does not exist; {refusal}"
            sys.stderr.write(f"{redact_text(message, env_secrets)}\n")
            return 1
        return _offer_config(config_path, args.quiet)
    except OSError as exc:
        sys.stderr.write(f"Cannot read config file {config_path}: {exc.strerror}\n")
        return 1

    # Validate declarative configuration BEFORE touching any workspace or elevating.
    try:
        config = _load_and_validate_config(config_path)
    except Exception as exc:
        err_msg = (
            f"Invalid configuration in {config_path}: {config_error_summary(exc)}\n"
        )
        sys.stderr.write(err_msg)
        return 1
    if action == "pack":
        return await _pack(args, config, build_dir)
    if args.container is not None:
        return container.run_container_build(
            config=config,
            config_path=config_path,
            image=args.container,
            output=Path(args.output) if args.output else None,
            platform=args.platform,
            engine=args.engine,
            jobs=args.jobs,
            keep_failed_logs=args.keep_failed_logs,
            quiet=args.quiet,
        )
    return await _execute(args, config, build_dir)


def run(argv: Sequence[str] | None = None) -> int:
    code = asyncio.run(main(argv))
    if argv is None:
        sys.exit(code)
    return code
