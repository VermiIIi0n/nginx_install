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
    assert "nginx_install-1.2.3.dist-info" in text
    assert "USER " not in text
    with pytest.raises(ValueError):
        render_dockerfile("debian:13\n", "1.2.3", reqs)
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
    meta = ctx / "src" / f"nginx_install-{__version__}.dist-info" / "METADATA"
    assert f"Version: {__version__}\n" in meta.read_text()
    assert "Name: nginx_install\n" in meta.read_text()


def test_image_tag() -> None:
    assert (
        image_tag("debian:13", "linux/amd64")
        == "nginx-install-builder:debian-13-amd64"
    )
    assert image_tag("Reg.io/Foo:1", "linux/arm64") == (
        "nginx-install-builder:reg.io-foo-1-arm64"
    )


def test_sanitize_scrubs_secret_keys_at_every_depth() -> None:
    cfg = Config.model_validate(
        {
            "token": "top-secret-token",
            "network": {
                "proxy": "http://proxy.example:3128",
                "extra": {"nested": [{"api_key": "deep-key"}], "api_key": "k2"},
            },
        }
    )
    clean = sanitize_config(cfg)
    dumped = model_dump_yaml(clean)
    assert "top-secret-token" not in dumped
    assert "deep-key" not in dumped
    assert "k2" not in dumped
    assert "http://proxy.example:3128" in dumped
    assert cli._config_fingerprint(clean) == cli._config_fingerprint(cfg)
    Config.model_validate(clean.model_dump(mode="json"))
    assert cfg.model_extra and cfg.model_extra["token"] == "top-secret-token"


def test_pinned_requirements_marker_handling(monkeypatch: pytest.MonkeyPatch) -> None:
    versions = {"a": "1.0"}
    monkeypatch.setattr(metadata, "version", lambda n: versions[n] if n in versions else (_ for _ in ()).throw(metadata.PackageNotFoundError(n)))
    monkeypatch.setattr(metadata, "requires", lambda _n: ['a (>=1)', 'b>=2; extra == "dev"'])
    assert pinned_requirements() == ["a==1.0"]
    monkeypatch.setattr(metadata, "requires", lambda _n: ["missing>=1"])
    with pytest.raises(ContainerConfigError, match="missing"):
        pinned_requirements()
    monkeypatch.setattr(metadata, "requires", lambda _n: ['a>=1; python_version < "3.13"'])
    with pytest.raises(ContainerConfigError, match="python_version"):
        pinned_requirements()


def test_sanitize_scrubs_tuples_and_account_id_but_keeps_other_extras() -> None:
    cfg = Config.model_validate(
        {
            "network": {
                "extra": {
                    "t": ({"token": "tuple-secret"}, [({"password": "pw-deep"},)]),
                    "inner": {"account_id": "987654", "conf_path": "/keep/me"},
                }
            },
        }
    )
    clean = sanitize_config(cfg)
    dumped = model_dump_yaml(clean)
    for gone in ("tuple-secret", "pw-deep", "987654"):
        assert gone not in dumped
    assert "/keep/me" in dumped
    assert cli._config_fingerprint(clean) == cli._config_fingerprint(cfg)
    Config.model_validate(clean.model_dump(mode="json"))
    assert cfg.network.extra["t"][0]["token"] == "tuple-secret"
