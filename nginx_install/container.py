"""Preparation for container builds: config sanitising, refusals and the builder image context."""

from __future__ import annotations

from collections.abc import Sequence
from importlib import metadata
from pathlib import Path
import re
import shutil
from typing import Any

import nginx_install

from .config import (
    GEOIP2_RUNTIME_ONLY_FIELDS,
    SENSITIVE_FIELD_NAMES,
    Config,
)
from .installers import ExternalPluginInstaller, GeoIP2Installer
from .installers.base import is_builtin_module
from .installers.core import BUILD_APT_PACKAGES

BUILDER_PACKAGES: tuple[str, ...] = (
    *BUILD_APT_PACKAGES,
    "pkg-config",
    "python3",
    "python3-venv",
)

VENV = "/opt/nginx-install"
CONFIG_IN = "/opt/nginx-install-input/config.yaml"
WORK = "/work/build"
OUT_DIR = "/out"
BUILD_USER = "builder"

_STAGING = "/opt/nginx-install-src"
_REQ_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*")
_SAFE_VERSION_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._+!-]*$")
_SAFE_REQ_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*==[A-Za-z0-9._+!-]+$")
_SAFE_IMAGE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/@-]*$")


class ContainerConfigError(ValueError):
    """The config cannot be built reproducibly inside a container."""


def check_container_config(config: Config) -> None:
    if config.core.effective_target_cpu == "native":
        raise ContainerConfigError(
            "A container build needs an explicit target_cpu (for example "
            "x86-64-v2): 'native' would tune the binary for the build machine, "
            "not the deployment host."
        )
    for inst in config.installers:
        if not inst.enabled:
            continue
        if isinstance(inst, ExternalPluginInstaller) or not is_builtin_module(
            inst.modulename
        ):
            raise ContainerConfigError(
                f"External plugin {inst.classname!r} (module {inst.modulename!r}) "
                "is enabled; container builds support only built-in modules."
            )


def sanitize_config(config: Config) -> Config:
    """Return a deep copy with every credential field reset to its default."""
    clean = config.model_copy(deep=True)
    for inst in clean.installers:
        is_geo = isinstance(inst, GeoIP2Installer)
        for name, field in type(inst).model_fields.items():
            if name.lower() in SENSITIVE_FIELD_NAMES or (
                is_geo and name in GEOIP2_RUNTIME_ONLY_FIELDS
            ):
                if field.is_required():
                    raise ContainerConfigError(
                        f"Cannot sanitise required secret field {name!r} "
                        f"of {inst.classname}"
                    )
                setattr(inst, name, field.get_default(call_default_factory=True))
        extra = inst.model_extra
        if extra:
            for key in [k for k in extra if k.lower() in SENSITIVE_FIELD_NAMES]:
                del extra[key]
        dumped: Any = getattr(inst, "validated_dumped", None)
        if isinstance(dumped, dict):
            for key in [k for k in dumped if str(k).lower() in SENSITIVE_FIELD_NAMES]:
                del dumped[key]
    return clean


def pinned_requirements() -> list[str]:
    """Pin each runtime dependency to the version installed here.

    Extras and requirements with an environment marker that this environment
    does not satisfy (not installed) are skipped; markers are not evaluated.
    """
    pins: list[str] = []
    for raw in metadata.requires("nginx_install") or []:
        spec, _, marker = raw.partition(";")
        if "extra" in marker:
            continue
        name = _REQ_NAME_RE.match(spec.strip())
        if name is None:
            continue
        try:
            version = metadata.version(name.group(0))
        except metadata.PackageNotFoundError:
            if marker.strip():
                continue
            raise
        pin = f"{name.group(0)}=={version}"
        if pin not in pins:
            pins.append(pin)
    return pins


def render_dockerfile(base_image: str, version: str, requirements: Sequence[str]) -> str:
    if not _SAFE_IMAGE_RE.match(base_image):
        raise ValueError(f"Unsafe base image reference: {base_image!r}")
    if not _SAFE_VERSION_RE.match(version):
        raise ValueError(f"Unsafe version string: {version!r}")
    for req in requirements:
        if not _SAFE_REQ_RE.match(req):
            raise ValueError(f"Unsafe requirement pin: {req!r}")
    pkgs = " ".join(BUILDER_PACKAGES)
    pins = " ".join(f"'{r}'" for r in requirements)
    py = f"{VENV}/bin/python"
    purelib = "import sysconfig; print(sysconfig.get_paths()[\"purelib\"])"
    meta = f"Metadata-Version: 2.1\\nName: nginx_install\\nVersion: {version}\\n"
    return f"""FROM {base_image}
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update \\
    && apt-get install -y --no-install-recommends {pkgs} \\
    && rm -rf /var/lib/apt/lists/*
RUN useradd --create-home {BUILD_USER} \\
    && mkdir -p /opt/nginx-install-input /work {OUT_DIR} \\
    && chown {BUILD_USER}: /opt/nginx-install-input /work {OUT_DIR}
RUN python3 -m venv {VENV} \\
    && {VENV}/bin/pip install --no-cache-dir {pins}
COPY src/nginx_install {_STAGING}/nginx_install
RUN purelib="$({py} -c '{purelib}')" \\
    && cp -R {_STAGING}/nginx_install "$purelib/nginx_install" \\
    && mkdir -p "$purelib/nginx_install-{version}.dist-info" \\
    && printf '{meta}' > "$purelib/nginx_install-{version}.dist-info/METADATA" \\
    && rm -rf {_STAGING}
USER {BUILD_USER}
WORKDIR {WORK}
"""


def prepare_build_context(ctx_dir: Path, base_image: str) -> Path:
    pkg_dir = Path(nginx_install.__file__).resolve().parent
    ctx_dir.mkdir(parents=True, exist_ok=True)
    dockerfile = render_dockerfile(
        base_image, nginx_install.__version__, pinned_requirements()
    )
    dest = ctx_dir / "src" / "nginx_install"
    shutil.copytree(
        pkg_dir, dest, ignore=shutil.ignore_patterns("__pycache__", "*.pyc")
    )
    (ctx_dir / "Dockerfile").write_text(dockerfile, encoding="utf-8")
    return ctx_dir


def image_tag(base_image: str, platform: str) -> str:
    base = re.sub(r"[^a-z0-9_.-]", "-", base_image.lower())
    arch = re.sub(r"[^a-z0-9_.-]", "-", platform.lower().rsplit("/", 1)[-1])
    return f"nginx-install-builder:{base}-{arch}"
