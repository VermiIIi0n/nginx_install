"""The build fingerprint: the settings a built nginx depends on.

A generation records it when it is created; a prebuilt install, a bundle
and a container build's returned bundle are all compared against the
fingerprint of the config in hand. Sensitive settings (sensitive.py) are
left out at every depth, as sanitising removes them, so a sanitised copy of
a config has the same fingerprint.
"""

from __future__ import annotations

import os
from pathlib import Path
from typing import TYPE_CHECKING, Any

from .config import GEOIP2_RUNTIME_ONLY_FIELDS
from .installers.base import BaseInstaller, ExternalPluginInstaller
from .sensitive import is_sensitive_key, without_sensitive
from .sources import normalize_git_url, redact_url

if TYPE_CHECKING:
    from .config import Config

OPENRESTY_FORBIDDEN_INSTALLERS = frozenset(
    {
        "NginxDevKitInstaller",
        "HeadersMoreInstaller",
    }
)


def installer_build_fingerprint(installer: BaseInstaller) -> dict[str, Any]:
    """An installer's build settings, without enabled, GeoIP2's runtime-only
    settings and sensitive settings at any depth."""
    if (
        isinstance(installer, ExternalPluginInstaller)
        and installer.validated_dumped is not None
    ):
        dumped = dict(installer.validated_dumped)
    else:
        dumped = installer.model_dump(mode="json")
    # Sensitive settings (sensitive.py) are left out at every depth, as
    # sanitising removes them, so a sanitised copy has the same fingerprint.
    excluded = {"enabled"}
    if installer.classname == "GeoIP2Installer":
        excluded |= GEOIP2_RUNTIME_ONLY_FIELDS

    fp: dict[str, Any] = {
        "classname": installer.classname,
        "modulename": installer.modulename,
    }
    dest_attr = getattr(installer, "module_dest", None)
    if dest_attr is not None:
        fp["module_dest"] = Path(dest_attr).as_posix()

    for key in sorted(dumped):
        if key in excluded or is_sensitive_key(key):
            continue
        val = without_sensitive(dumped[key])
        if key == "url" and isinstance(val, str) and val:
            fp[key] = redact_url(normalize_git_url(val))
        else:
            fp[key] = val
    return fp


def effective_installers(config: Config) -> list[BaseInstaller]:
    return [
        i
        for i in config.installers
        if i.enabled
        and not (
            config.core.flavor == "openresty"
            and i.classname in OPENRESTY_FORBIDDEN_INSTALLERS
        )
    ]


def config_fingerprint(config: Config) -> dict[str, Any]:
    effective = effective_installers(config)
    # Preserve module order because it affects NGINX filter order.
    installer_fps = [installer_build_fingerprint(i) for i in effective]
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
        "target_cpu": config.core.target_cpu,
        "enabled_installers": [i.classname for i in effective],
        "installers": installer_fps,
    }
