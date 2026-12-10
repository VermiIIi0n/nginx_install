from __future__ import annotations

import argparse
import asyncio
from getpass import getuser
import json
import os
from pathlib import Path
import pwd
import re
import shutil
from subprocess import CalledProcessError
import sys
import tempfile
from typing import Any, Literal, Sequence

from semantic_version import SimpleSpec, Version
import yaml

from . import __version__
from .config import Config, has_enabled_external_plugin
from .context import Context
from .installers.base import BaseInstaller
from .sources import normalize_git_url, redact_argv, redact_text, redact_url
from .utils import model_dump_yaml
from .workspace import (
    Generation,
    Workspace,
    WorkspaceError,
    WorkspaceLock,
    collect_runtime_requirements,
    collect_staged_inventory,
    is_managed_workspace,
    validate_legacy_build_dir,
    verify_staged_inventory,
)


ActionType = Literal["prepare", "build", "install", "uninstall", "clean"]

_OPENRESTY_FORBIDDEN_INSTALLERS = frozenset({
    "NginxDevKitInstaller",
    "HeadersMoreInstaller",
})
_OPENRESTY_DOT_VER_RE = re.compile(r"^(\d+\.\d+\.\d+)\.(\d+)$")
_SENSITIVE_FIELD_NAMES = frozenset({
    "license_key",
    "licensekey",
    "password",
    "passwd",
    "secret",
    "token",
    "access_token",
    "api_key",
    "apikey",
})
_GEOIP2_RUNTIME_ONLY_FIELDS = frozenset({
    "account_id",
    "license_key",
    "edition_ids",
    "conf_path",
    "database_dir",
    "enable_auto_update",
    "auto_update_cron",
    "auto_update_user",
    "geoipupdate_version",
    "geoipupdate_sha256",
})


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        "nginx_install",
        description="nginx installation script",
    )
    parser.add_argument(
        "action",
        type=str,
        help="Action to perform",
        choices=["prepare", "build", "install", "uninstall", "clean"],
    )
    parser.add_argument(
        "build_dir",
        type=str,
        help="Directory to build in",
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
        "--dry",
        action="store_true",
        help="Dry run, print planned commands without modifying host or build_dir",
    )
    parser.add_argument(
        "--verbose",
        action="store_true",
        help="Print debug information",
    )
    return parser


def _resolve_build_user(
    explicit_user: str | None,
    *,
    require_non_root: bool = True,
) -> str:
    if explicit_user:
        try:
            pw = pwd.getpwnam(explicit_user)
        except KeyError as exc:
            raise PermissionError(
                f"Specified build user {explicit_user!r} does not exist"
            ) from exc
        if require_non_root and pw.pw_uid == 0:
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
        raise PermissionError(
            "Refusing to run build stages directly as root without a non-root build account. "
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


def _installer_build_fingerprint(installer: BaseInstaller) -> dict[str, Any]:
    dumped = installer.model_dump(mode="json")
    excluded = set(_SENSITIVE_FIELD_NAMES) | {"enabled"}
    if installer.classname == "GeoIP2Installer":
        excluded |= _GEOIP2_RUNTIME_ONLY_FIELDS

    fp: dict[str, Any] = {
        "classname": installer.classname,
        "modulename": installer.modulename,
    }
    dest_attr = getattr(installer, "module_dest", None)
    if dest_attr is not None:
        fp["module_dest"] = Path(dest_attr).as_posix()

    for key in sorted(dumped):
        if key in excluded or key.lower() in _SENSITIVE_FIELD_NAMES:
            continue
        val = dumped[key]
        if key == "url" and isinstance(val, str) and val:
            fp[key] = redact_url(normalize_git_url(val))
        else:
            fp[key] = val
    return fp


def _config_fingerprint(config: Config) -> dict[str, Any]:
    effective_installers = [
        i
        for i in config.installers
        if i.enabled
        and not (
            config.core.flavor == "openresty"
            and i.classname in _OPENRESTY_FORBIDDEN_INSTALLERS
        )
    ]
    installer_fps = sorted(
        (_installer_build_fingerprint(i) for i in effective_installers),
        key=lambda item: json.dumps(item, sort_keys=True),
    )
    return {
        "flavor": config.core.flavor,
        "nginx_version": config.core.nginx_version.strip(),
        "sha256": config.core.sha256,
        "sbin_path": os.path.normpath(str(config.core.sbin_path)),
        "config_prefix": os.path.normpath(str(config.core.config_prefix)),
        "config_name": config.core.config_name,
        "modules_path": os.path.normpath(str(config.core.modules_path)),
        "error_log_path": os.path.normpath(str(config.core.error_log_path)),
        "http_log_path": os.path.normpath(str(config.core.http_log_path)),
        "pid_path": os.path.normpath(str(config.core.pid_path)),
        "lock_path": os.path.normpath(str(config.core.lock_path)),
        "cache_path": os.path.normpath(str(config.core.cache_path)),
        "user": config.core.user,
        "group": config.core.group,
        "configure_opts": list(config.core.configure_opts),
        "cc_opts": list(config.core.cc_opts),
        "ld_opts": list(config.core.ld_opts),
        "enabled_installers": sorted(i.classname for i in effective_installers),
        "installers": installer_fps,
    }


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
    rec_spec = str(recorded_version_spec).strip() if recorded_version_spec is not None else None
    res_ver = str(resolved_version).strip() if resolved_version is not None else None

    if req in ("stable", "mainline", "latest"):
        if rec_spec != req:
            raise WorkspaceError(
                f"Prebuilt artifact mismatch for nginx_version: "
                f"built with {rec_spec!r} (resolved {res_ver!r}), config requests {req!r}"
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
    )
    for key in core_keys:
        if recorded.get(key) != expected.get(key):
            raise WorkspaceError(
                f"Prebuilt artifact mismatch for {key}: "
                f"built with {recorded.get(key)!r}, config requests {expected.get(key)!r}"
            )

    if recorded.get("enabled_installers") != expected.get("enabled_installers"):
        raise WorkspaceError(
            "Prebuilt artifact mismatch for enabled_installers: "
            f"built with {recorded.get('enabled_installers')!r}, "
            f"config requests {expected.get('enabled_installers')!r}"
        )

    if recorded.get("installers") != expected.get("installers"):
        raise WorkspaceError(
            "Prebuilt artifact mismatch for enabled installer build settings: "
            f"built with {recorded.get('installers')!r}, "
            f"config requests {expected.get('installers')!r}"
        )


def _read_config(config_path: Path) -> dict[str, Any]:
    raw_text = config_path.read_text(encoding="utf-8")
    loaded = yaml.safe_load(raw_text)
    if loaded is None:
        loaded = {}
    if not isinstance(loaded, dict):
        raise ValueError(f"Config file {config_path} must contain a YAML mapping")
    return loaded


async def _run_as_plugin_user(argv: Sequence[str], explicit_user: str | None) -> int:
    """Start the CLI under its build account before importing third-party Python."""
    account = pwd.getpwnam(_resolve_build_user(explicit_user, require_non_root=True))
    child = await asyncio.create_subprocess_exec(
        sys.executable, "-m", "nginx_install", *argv,
        user=account.pw_uid,
        group=account.pw_gid,
        extra_groups=os.getgrouplist(account.pw_name, account.pw_gid),
        env={
            **os.environ,
            "HOME": account.pw_dir,
            "USER": account.pw_name,
            "LOGNAME": account.pw_name,
        },
    )
    return await child.wait()


def _inspect_staged_runtime(ctx: Context, inventory: dict[str, dict[str, Any]]) -> None:
    requirements = collect_runtime_requirements(
        ctx.stage_dir, inventory,
        sbin_path=str(ctx.core.sbin_path),
        modules_path=str(ctx.core.modules_path),
        config_prefix=str(ctx.core.config_prefix),
    )
    ctx.staged_inventory = inventory
    ctx.required_shared_libs = requirements["shared_libraries"]
    ctx.runtime_packages = requirements["runtime_packages"]


async def _stage_legacy_tree(ctx: Context, nginx_src_dir: Path) -> None:
    stage_dir = ctx.stage_dir
    if os.geteuid() == 0 and ctx.build_user != "root":
        _chown_tree_to_user(stage_dir, ctx.build_user)

    rs = await ctx.run_cmd(
        ["make", f"DESTDIR={stage_dir}", "install"],
        cwd=nginx_src_dir,
        user=ctx.build_user,
    )
    rs.raise_for_returncode()
    inventory = collect_staged_inventory(stage_dir)
    expected_sbin = os.path.normpath(str(ctx.core.sbin_path))
    if inventory.get(expected_sbin, {}).get("kind") != "file":
        raise WorkspaceError(
            f"Legacy build staged inventory does not contain expected binary {expected_sbin}"
        )
    binary = stage_dir / expected_sbin.lstrip("/")
    probe = await ctx.run_cmd([str(binary), "-v"], user=ctx.build_user)
    probe.raise_for_returncode()
    output = probe.get_error_str() + "\n" + probe.get_output_str()
    product = "nginx" if ctx.core.flavor == "vanilla" else "(?:ngx_)?openresty"
    match = re.search(rf"^(?:nginx|openresty) version: {product}/(\S+)", output, re.MULTILINE)
    if match is None:
        raise WorkspaceError(f"Cannot identify the staged binary as a {ctx.core.flavor} build")
    requested = ctx.core.nginx_version.strip()
    if requested in ("stable", "mainline", "latest"):
        releases = await ctx.core.get_versions(ctx.client)
        requested = str(releases.get_matching_version(requested))
    _check_version_compatibility(requested, None, match[1])
    ctx.resolved_version = _normalize_version_str(match[1])
    _inspect_staged_runtime(ctx, inventory)


async def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(list(argv) if argv is not None else None)
    action: ActionType = args.action

    if args.build_dir is None:
        if action == "clean":
            sys.stderr.write("No build directory specified\n")
            return 1
        if action == "install" and args.no_build and not args.dry:
            sys.stderr.write("No build directory specified for --no-build install\n")
            return 1

    config_path = Path(args.config)
    if not config_path.exists():
        if args.quiet:
            return 1
        print(f"Config file {config_path} does not exist")
        user_input = input("Do you want to create it? [Y/n] ").strip() or "y"
        if user_input.lower() != "y":
            return 1
        config = Config()
        config_path.write_text(model_dump_yaml(config), encoding="utf-8")
        print(f"Config file {config_path} created")
        return 0

    # Validate declarative configuration BEFORE touching any workspace or elevating.
    try:
        raw_config = _read_config(config_path)
        if os.geteuid() == 0 and has_enabled_external_plugin(raw_config):
            return await _run_as_plugin_user(sys.argv[1:] if argv is None else argv, args.user)
        config = Config.model_validate(raw_config)
    except Exception as exc:
        err_msg = f"Invalid configuration in {config_path}: {redact_text(str(exc))}\n"
        sys.stderr.write(err_msg)
        return 1

    all_installer_names = [i.classname for i in config.installers]
    enabled_installers = [i for i in config.installers if i.enabled]
    config.installers = enabled_installers
    enabled_installer_names = [i.classname for i in enabled_installers]

    ephemeral_dirs: list[Path] = []
    workspace: Workspace | None = None
    op_lock: WorkspaceLock | None = None
    active_gen: Generation | None = None
    reused_prepared_gen = False
    legacy_nginx_src: Path | None = None
    prebuilt_meta: dict[str, Any] | None = None
    retained_temp_ws: Path | None = None
    ctx_log_dir: Path | None = None
    explicit_build_dir = Path(args.build_dir).resolve() if args.build_dir else None

    needs_build_stage = (
        not args.dry
        and (
            action in ("prepare", "build")
            or (
                action == "install"
                and (
                    not args.no_build
                    or (
                        explicit_build_dir is not None
                        and not is_managed_workspace(explicit_build_dir)
                    )
                )
            )
        )
    )

    try:
        build_user = _resolve_build_user(args.user, require_non_root=needs_build_stage)

        # Set up workspace / scratch space safely according to action & dry-run mode.
        if args.dry:
            scratch = Path(tempfile.mkdtemp(prefix="nginx_install-dry-"))
            ephemeral_dirs.append(scratch)
            ctx_build_dir = scratch
            ctx_workspace_root = explicit_build_dir or scratch
        elif action == "clean":
            assert explicit_build_dir is not None
            if not explicit_build_dir.exists():
                if not args.quiet:
                    print(f"Workspace {explicit_build_dir} does not exist; nothing to clean")
                return 0
            if not is_managed_workspace(explicit_build_dir):
                raise WorkspaceError(
                    f"Refusing to delete {explicit_build_dir}: not a managed nginx_install workspace"
                )
            workspace = Workspace.open_or_create(explicit_build_dir, allow_create=False)
            op_lock = workspace.acquire_operation_lock()
            active_gen = workspace.get_current_generation()
            clean_logs = Path(tempfile.mkdtemp(prefix="nginx_install-clean-log-"))
            ephemeral_dirs.append(clean_logs)
            ctx_log_dir = clean_logs
            ctx_build_dir = active_gen.root if active_gen is not None else workspace.root
            ctx_workspace_root = workspace.root
        elif action == "uninstall":
            scratch = Path(tempfile.mkdtemp(prefix="nginx_install-uninstall-"))
            ephemeral_dirs.append(scratch)
            ctx_log_dir = scratch / "logs"
            if explicit_build_dir is not None and is_managed_workspace(explicit_build_dir):
                workspace = Workspace.open_or_create(explicit_build_dir, allow_create=False)
                op_lock = workspace.acquire_operation_lock()
                active_gen = workspace.get_current_generation()
                ctx_build_dir = active_gen.root if active_gen is not None else workspace.root
                ctx_workspace_root = workspace.root
            else:
                ctx_build_dir = scratch
                ctx_workspace_root = explicit_build_dir or scratch
        elif action == "install" and args.no_build:
            assert explicit_build_dir is not None
            if is_managed_workspace(explicit_build_dir):
                workspace = Workspace.open_or_create(explicit_build_dir, allow_create=False)
                op_lock = workspace.acquire_operation_lock()
                active_gen = workspace.get_current_generation()
                if active_gen is None:
                    raise WorkspaceError(
                        f"Workspace {explicit_build_dir} has no published build generation"
                    )
                meta = active_gen.load_meta()
                if meta.get("state") != "built":
                    raise WorkspaceError(
                        f"Workspace {explicit_build_dir} current generation state is "
                        f"{meta.get('state')!r}, expected 'built'"
                    )
                _check_build_compatibility(meta, config)
                staged_files = meta.get("staged_files")
                if not isinstance(staged_files, dict):
                    raise WorkspaceError("Workspace generation is missing staged_files inventory")
                verify_staged_inventory(active_gen.stage_dir, staged_files)
                prebuilt_meta = meta
                ctx_build_dir = active_gen.root
                ctx_workspace_root = workspace.root
            else:
                legacy_nginx_src = validate_legacy_build_dir(
                    explicit_build_dir, config.core.flavor
                )
                ctx_build_dir = explicit_build_dir
                ctx_workspace_root = explicit_build_dir
        else:
            # prepare, build, or fresh install
            if explicit_build_dir is None:
                temp_ws_root = Path(tempfile.mkdtemp(prefix="nginx_install-ws-"))
                if args.keep_build:
                    retained_temp_ws = temp_ws_root
                else:
                    ephemeral_dirs.append(temp_ws_root)
                ws_root = temp_ws_root
            else:
                ws_root = explicit_build_dir

            workspace = Workspace.open_or_create(ws_root, allow_create=True)
            op_lock = workspace.acquire_operation_lock()
            if os.geteuid() == 0 and build_user != "root":
                _chown_tree_to_user(workspace.root, build_user)

            # For `build`, reuse a matching published `prepared` generation if present.
            if action == "build":
                curr = workspace.get_current_generation()
                if curr is not None:
                    try:
                        curr_meta = curr.load_meta()
                    except WorkspaceError:
                        curr_meta = {}
                    if (
                        curr_meta.get("state") == "prepared"
                        and curr_meta.get("config_fingerprint") == _config_fingerprint(config)
                        and curr.nginx_src_dir.is_dir()
                    ):
                        active_gen = curr
                        reused_prepared_gen = True

            if active_gen is None:
                active_gen = workspace.create_generation(
                    initial_meta={"config_fingerprint": _config_fingerprint(config)}
                )
            if os.geteuid() == 0 and build_user != "root":
                _chown_tree_to_user(active_gen.root, build_user)

            ctx_build_dir = active_gen.root
            ctx_workspace_root = workspace.root

        ctx = Context(
            config, ctx_build_dir, args.dry, args.verbose, args.quiet, build_user,
            workspace_root=ctx_workspace_root, log_dir=ctx_log_dir,
        )
    except Exception as exc:
        if op_lock is not None:
            op_lock.release()
        if retained_temp_ws is not None:
            shutil.rmtree(retained_temp_ws, ignore_errors=True)
        for d in ephemeral_dirs:
            shutil.rmtree(d, ignore_errors=True)
        sys.stderr.write(f"An error occurred: {redact_text(str(exc))}\n")
        return 1

    ctx.active_owners = ["core", *enabled_installer_names]
    ctx.workspace_lock = op_lock

    logger = ctx.logger
    logger.debug("All extra installers in config: %s", all_installer_names)
    logger.info("Enabled extra installers: %s", enabled_installer_names)

    try:
        if prebuilt_meta is not None:
            ctx.needs_ldconfig = bool(prebuilt_meta.get("needs_ldconfig", False))
            ctx.resolved_version = prebuilt_meta.get("resolved_version")
            # Package selection belongs to the target host. A transferred manifest is build input.
            _inspect_staged_runtime(ctx, prebuilt_meta["staged_files"])

        if action == "clean":
            config.core.apply_flavor_constraints(ctx)
            active_extras = [i for i in config.installers if i.enabled]
            # Run enabled plugin clean hooks while their generation still exists.
            await asyncio.gather(*(i.clean(ctx) for i in active_extras))
            await config.core.clean(ctx)

        if action in ("prepare", "build") or (action == "install" and not args.no_build):
            if not reused_prepared_gen:
                await config.core.prepare(ctx)
                active_extras = [i for i in config.installers if i.enabled]
                ctx.active_owners = ["core", *(i.classname for i in active_extras)]
                await asyncio.gather(*(i.prepare(ctx) for i in active_extras))
                if active_gen is not None and not args.dry:
                    prep_meta = active_gen.load_meta()
                    prep_meta["state"] = "prepared"
                    prep_meta["resolved_version"] = ctx.resolved_version
                    prep_meta["needs_ldconfig"] = ctx.needs_ldconfig
                    prep_meta["configure_opts"] = list(config.core.configure_opts)
                    prep_meta["cc_opts"] = list(config.core.cc_opts)
                    prep_meta["ld_opts"] = list(config.core.ld_opts)
                    active_gen.save_meta(prep_meta)
                    if action == "prepare" and workspace is not None:
                        workspace.publish_generation(active_gen.gen_id, prune_previous=True)
            elif active_gen is not None:
                config.core.apply_flavor_constraints(ctx)
                active_extras = [i for i in config.installers if i.enabled]
                ctx.active_owners = ["core", *(i.classname for i in active_extras)]
                # Restore prepared configure/compiler/linker flags produced by prepare stage
                prep_meta = active_gen.load_meta()
                if isinstance(prep_meta.get("configure_opts"), list):
                    config.core.configure_opts = list(prep_meta["configure_opts"])
                if isinstance(prep_meta.get("cc_opts"), list):
                    config.core.cc_opts = list(prep_meta["cc_opts"])
                if isinstance(prep_meta.get("ld_opts"), list):
                    config.core.ld_opts = list(prep_meta["ld_opts"])
                ctx.resolved_version = prep_meta.get("resolved_version")
                ctx.needs_ldconfig = bool(prep_meta.get("needs_ldconfig", False))

        if action in ("build", "install") and not args.no_build:
            active_extras = [i for i in config.installers if i.enabled]
            await config.core.build(ctx)
            await asyncio.gather(*(i.build(ctx) for i in active_extras))
            if active_gen is not None and not args.dry:
                inventory = collect_staged_inventory(active_gen.stage_dir)
                _inspect_staged_runtime(ctx, inventory)
                built_meta = active_gen.load_meta()
                built_meta["state"] = "built"
                built_meta["resolved_version"] = ctx.resolved_version
                built_meta["needs_ldconfig"] = ctx.needs_ldconfig
                built_meta["staged_files"] = inventory
                built_meta["required_shared_libs"] = ctx.required_shared_libs
                built_meta["runtime_packages"] = ctx.runtime_packages
                active_gen.save_meta(built_meta)
                if workspace is not None:
                    workspace.publish_generation(active_gen.gen_id, prune_previous=True)

        if action == "install":
            config.core.apply_flavor_constraints(ctx)
            active_extras = [i for i in config.installers if i.enabled]
            ctx.active_owners = ["core", *(i.classname for i in active_extras)]
            if legacy_nginx_src is not None and not args.dry:
                ctx.stage_dir_override = Path(tempfile.mkdtemp(prefix="nginx_install-legacy-stage-"))
                ephemeral_dirs.append(ctx.stage_dir_override)
                await _stage_legacy_tree(ctx, legacy_nginx_src)

            await config.core.install(ctx)
            await asyncio.gather(*(i.install(ctx) for i in active_extras))

            if args.reload:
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

        if action == "uninstall":
            active_extras = [i for i in config.installers if i.enabled]
            await config.core.uninstall(ctx)
            await asyncio.gather(*(i.uninstall(ctx) for i in active_extras))

        if (
            action in ("install", "uninstall")
            and not args.keep_build
            and not args.dry
        ):
            # Only clean managed workspaces; never erase arbitrary user directories.
            # Run enabled plugin clean hooks BEFORE core.clean removes the generation.
            if (
                workspace is not None
                and is_managed_workspace(workspace.root)
            ):
                active_extras = [i for i in config.installers if i.enabled]
                await asyncio.gather(*(i.clean(ctx) for i in active_extras))
                await config.core.clean(ctx)

        if retained_temp_ws is not None and retained_temp_ws.exists():
            ctx.print(f"Retained build workspace: {retained_temp_ws}")
        ctx.print(f"Completed {action} action")

    except CalledProcessError as exc:
        registered_secrets = ctx.get_registered_secrets()
        if isinstance(exc.cmd, (list, tuple)):
            safe_cmd: Any = redact_argv([str(p) for p in exc.cmd], registered_secrets)
        else:
            safe_cmd = redact_text(str(exc.cmd), registered_secrets)
        safe_stderr = redact_text(str(exc.stderr or ""), registered_secrets)
        safe_output = redact_text(str(exc.output or ""), registered_secrets)
        err_msg = (
            f"Command {safe_cmd} returned status {exc.returncode}, "
            f"error: {safe_stderr}\n"
        )
        logger.critical(err_msg)
        sys.stderr.write(err_msg)
        logger.exception(exc)
        logger.debug("Error output: %s", safe_output)
        if (
            workspace is not None
            and active_gen is not None
            and not reused_prepared_gen
            and action in ("prepare", "build", "install")
            and not args.no_build
        ):
            workspace.remove_generation(active_gen.gen_id)
        return 1

    except Exception as exc:
        registered_secrets = ctx.get_registered_secrets()
        safe_err = redact_text(str(exc), registered_secrets)
        err_msg = f"An error occurred: {safe_err}\n"
        logger.critical(err_msg)
        sys.stderr.write(err_msg)
        logger.exception(exc)
        if (
            workspace is not None
            and active_gen is not None
            and not reused_prepared_gen
            and action in ("prepare", "build", "install")
            and not args.no_build
        ):
            workspace.remove_generation(active_gen.gen_id)
        return 1

    finally:
        try:
            await ctx.aclose()
            kept_ws = explicit_build_dir or retained_temp_ws
            if (
                kept_ws is not None
                and kept_ws.exists()
                and not args.dry
                and is_managed_workspace(kept_ws)
                and os.geteuid() == 0
                and build_user != "root"
            ):
                _chown_tree_to_user(kept_ws, build_user)
            for d in ephemeral_dirs:
                shutil.rmtree(d, ignore_errors=True)
        finally:
            if op_lock is not None:
                op_lock.release()

    return 0


def run(argv: Sequence[str] | None = None) -> int:
    code = asyncio.run(main(argv))
    if argv is None:
        sys.exit(code)
    return code
