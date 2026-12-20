from __future__ import annotations

from importlib import metadata
from pathlib import Path
import re

import pytest

from nginx_install import __version__, cli
from nginx_install.config import Config
from nginx_install.container import (
    BUILDER_PACKAGES,
    ContainerConfigError,
    check_container_config,
    image_tag,
    pinned_requirements,
    prepare_build_context,
    render_dockerfile,
    sanitize_config,
)
from nginx_install.installers import ExternalPluginInstaller, GeoIP2Installer
from nginx_install.utils import model_dump_yaml


def _cfg(**core: object) -> Config:
    cfg = Config()
    for k, v in core.items():
        setattr(cfg.core, k, v)
    return cfg


def test_native_target_refused() -> None:
    for cfg in (
        _cfg(),
        _cfg(target_cpu="native"),
        _cfg(cc_opts=["-O2", "-march=native"]),
    ):
        with pytest.raises(ContainerConfigError, match="target_cpu"):
            check_container_config(cfg)
    check_container_config(_cfg(target_cpu="x86-64-v2"))


def test_enabled_external_plugin_refused() -> None:
    cfg = _cfg(target_cpu="x86-64-v2")
    cfg.installers.append(
        ExternalPluginInstaller(
            enabled=True,
            plugin_classname="Plug",
            plugin_modulename="some_plugin",
        )
    )
    with pytest.raises(ContainerConfigError, match="plugin|module"):
        check_container_config(cfg)


def test_sanitized_config_has_no_maxmind_secrets_and_same_fingerprint() -> None:
    cfg = _cfg(target_cpu="x86-64-v2")
    cfg.installers = [
        i for i in cfg.installers if not isinstance(i, GeoIP2Installer)
    ] + [GeoIP2Installer(enabled=True, account_id="123456", license_key="sekrit-key")]
    clean = sanitize_config(cfg)
    dumped = model_dump_yaml(clean)
    assert "sekrit-key" not in dumped
    assert "123456" not in dumped
    assert cli._config_fingerprint(clean) == cli._config_fingerprint(cfg)
    geo = next(i for i in cfg.installers if isinstance(i, GeoIP2Installer))
    assert geo.license_key == "sekrit-key"
    assert geo.account_id == "123456"


def test_pinned_requirements_cover_runtime_deps() -> None:
    pins = pinned_requirements()
    names = set()
    for req in metadata.requires("nginx_install") or []:
        if "extra ==" in req:
            continue
        names.add(re.split(r"[ ;<>=!~\[(]", req, maxsplit=1)[0])
    assert names
    for name in names:
        assert f"{name}=={metadata.version(name)}" in pins


def test_dockerfile_has_no_config_and_installs_exact_version() -> None:
    reqs = ["pyyaml==6.0.2", "pydantic==2.10.0"]
    text = render_dockerfile("debian:13", "1.2.3", reqs)
    assert "FROM debian:13" in text
    assert "useradd" in text
    assert "--create-home builder" in text
    for req in reqs:
        assert req in text
    assert "Version: 1.2.3" in text
    assert not re.search(r"COPY.*config\.yaml", text)
    for pkg in BUILDER_PACKAGES:
        assert pkg in text
    assert {"pkg-config", "python3", "python3-venv"} <= set(BUILDER_PACKAGES)


def test_build_context_copies_package_without_pycache(tmp_path: Path) -> None:
    ctx = prepare_build_context(tmp_path / "ctx", "debian:13")
    assert (ctx / "Dockerfile").is_file()
    assert (ctx / "src/nginx_install/keys/nginx.asc").is_file()
    assert not list(ctx.rglob("__pycache__"))
    assert not list(ctx.rglob("*.pyc"))
    assert f"Version: {__version__}" in (ctx / "Dockerfile").read_text()


def test_image_tag() -> None:
    assert (
        image_tag("debian:13", "linux/amd64")
        == "nginx-install-builder:debian-13-amd64"
    )
    assert image_tag("Reg.io/Foo:1", "linux/arm64") == (
        "nginx-install-builder:reg.io-foo-1-arm64"
    )
