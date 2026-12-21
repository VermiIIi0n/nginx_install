"""One definition of sensitive settings and one place that discovers credentials
(final review C1 and I6)."""

from __future__ import annotations

import gzip
import json
from pathlib import Path
from typing import Any

import pytest

from nginx_install import cli, container, context, sources
from nginx_install.bundle import write_bundle
from nginx_install.config import Config
from nginx_install.context import Context
from nginx_install.installers import GeoIP2Installer
from nginx_install.utils import model_dump_yaml
from nginx_install.workspace import WorkspaceError

from tests.test_bundle import Built, _edit_config, _pack, _published_workspace, _stage_text

NESTED = "nested-Tok3n-value"


def _geoip2(cfg: Config) -> GeoIP2Installer:
    return next(i for i in cfg.installers if isinstance(i, GeoIP2Installer))


def _nested_token_config(**extra: Any) -> Config:
    """An enabled GeoIP2 with an extra setting that holds a token one level down."""
    cfg = Config()
    geo = _geoip2(cfg)
    geo.enabled = True
    cfg.installers = [
        GeoIP2Installer.model_validate(
            {**geo.model_dump(), "options": {"token": NESTED, "level": 1}, **extra}
        )
    ]
    return cfg


@pytest.fixture(autouse=True)
def _no_env_credentials(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("MAXMIND_KEY", raising=False)
    monkeypatch.delenv("MAXMIND_ID", raising=False)


# --- C1: one recursive definition -------------------------------------------


def test_nested_token_fingerprint_survives_sanitising() -> None:
    cfg = _nested_token_config()
    clean = container.sanitize_config(cfg)

    assert "token" not in json.dumps(clean.model_dump(mode="json"))
    assert cli._config_fingerprint(cfg) == cli._config_fingerprint(clean)
    assert NESTED not in json.dumps(cli._config_fingerprint(cfg))


def test_nested_account_id_is_left_out_of_the_fingerprint_and_sanitised() -> None:
    cfg = _nested_token_config(extra={"account_id": "777777", "keep": "x"})
    clean = container.sanitize_config(cfg)

    assert cli._config_fingerprint(cfg) == cli._config_fingerprint(clean)
    assert "777777" not in json.dumps(clean.model_dump(mode="json"))
    assert "777777" in context.account_ids(cfg)


@pytest.mark.parametrize("value", [NESTED, "abc"], ids=["long", "short"])
def test_nested_sensitive_values_are_secrets_at_any_length(value: str) -> None:
    cfg = Config()
    geo = _geoip2(cfg)
    cfg.installers = [
        GeoIP2Installer.model_validate(
            {**geo.model_dump(), "enabled": True, "deep": [{"x": {"Secret": value}}]}
        )
    ]

    assert value in context.withheld_secrets(cfg)
    assert value in context.refusal_secrets(cfg)


def test_nested_values_anywhere_in_the_config_are_secrets() -> None:
    cfg = Config.model_validate(
        {"network": {"extra": {"headers": {"api_key": "hdr-key-value"}}}}
    )
    assert "hdr-key-value" in context.withheld_secrets(cfg)
    assert "hdr-key-value" in context.refusal_secrets(cfg)


def _nested_built(tmp_path: Path) -> Built:
    built = _published_workspace(tmp_path)
    _edit_config(built, lambda cfg: setattr(cfg, "installers", _nested_token_config().installers))
    return built


async def test_nested_token_round_trip_keeps_the_value_out(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    built = _nested_built(tmp_path)
    assert NESTED in built.cfg_path.read_text()
    assert NESTED not in built.gen.meta_path.read_text()

    out = tmp_path / "server.tar.gz"
    assert await _pack(built, out) == 0
    assert NESTED.encode() not in gzip.decompress(out.read_bytes())

    # A server config that differs in another setting of the same installer:
    # the refusal names the installer and the key, never a value.
    def change_level(cfg: Config) -> None:
        geo = cfg.installers[0]
        assert geo.model_extra is not None
        geo.model_extra["options"] = {"token": NESTED, "level": 2}

    cfg = cli._load_and_validate_config(built.cfg_path)
    change_level(cfg)
    other = tmp_path / "other.yaml"
    other.write_text(model_dump_yaml(cfg), encoding="utf-8")
    capsys.readouterr()
    rc = await cli.main(["install", str(out), "--no-build", "-c", str(other), "-q", "--dry"])
    assert rc == 1
    err = capsys.readouterr().err
    assert "GeoIP2Installer" in err and "options" in err
    assert NESTED not in err and "level" not in err


async def test_pack_refuses_a_nested_token_found_in_the_build(tmp_path: Path) -> None:
    built = _nested_built(tmp_path)
    _stage_text(built, f"leaked {NESTED}\n")

    assert await _pack(built, tmp_path / "server.tar.gz") == 1


def test_compatibility_error_names_the_installer_and_key_only() -> None:
    recorded = {
        "flavor": "vanilla",
        "installers": [{"classname": "GeoIP2Installer", "options": {"pw-like": "built-value"}}],
    }
    cfg = Config()
    geo = _geoip2(cfg)
    cfg.installers = [
        GeoIP2Installer.model_validate(
            {**geo.model_dump(), "enabled": True, "options": {"pw-like": "server-value"}}
        )
    ]
    expected = cli._config_fingerprint(cfg)
    recorded = {**expected, "installers": [{**expected["installers"][0], **recorded["installers"][0]}]}

    with pytest.raises(WorkspaceError) as exc:
        cli._check_build_compatibility({"config_fingerprint": recorded}, cfg)

    message = str(exc.value)
    assert "GeoIP2Installer" in message and "'options'" in message
    assert "built-value" not in message and "server-value" not in message
    assert "pw-like" not in message


# --- I6: one place that discovers credentials --------------------------------


def test_query_values_keep_raw_unquote_and_unquote_plus_forms() -> None:
    url = "https://example.com/m.git?token=alpha+bravo&key=a%2Bb+c%21"

    found = set(sources.extract_url_secrets(url))
    assert {"alpha+bravo", "alpha bravo"} <= found
    assert {"a%2Bb+c%21", "a+b+c!", "a+b c!"} <= found
    refused = set(sources.extract_url_refusal_secrets(url))
    assert {"alpha+bravo", "alpha bravo", "a%2Bb+c%21", "a+b+c!", "a+b c!"} <= refused


def test_license_and_env_keys_are_refused_at_any_length(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("MAXMIND_KEY", "k7")
    cfg = Config()
    _geoip2(cfg).license_key = "lk-1"
    cfg.network.proxy = "http://u:short@proxy:3128"

    refused = context.refusal_secrets(cfg)
    assert {"lk-1", "k7"} <= refused
    # Only URL-derived values keep the 8-character threshold.
    assert "short" not in refused and "u:short" not in refused
    assert {"short", "u", "u:short"} <= context.withheld_secrets(cfg)


def test_secrets_are_matched_in_their_json_escaped_form() -> None:
    cfg = Config()
    _geoip2(cfg).license_key = 'lk-"quoted"-ключ'
    escaped = json.dumps('lk-"quoted"-ключ')[1:-1]

    assert escaped in context.refusal_secrets(cfg)
    assert escaped in context.withheld_secrets(cfg)


async def test_pack_refuses_a_secret_escaped_inside_meta_json(tmp_path: Path) -> None:
    built = _published_workspace(tmp_path)
    secret = "ключ-license-0001"
    _edit_config(built, lambda cfg: setattr(_geoip2_or_add(cfg), "license_key", secret))
    meta = built.gen.load_meta()
    meta["note"] = f"made with {secret}"
    built.gen.save_meta(meta)
    assert secret not in built.gen.meta_path.read_text()  # only its escaped form

    assert await _pack(built, tmp_path / "server.tar.gz") == 1


def _geoip2_or_add(cfg: Config) -> GeoIP2Installer:
    found = [i for i in cfg.installers if isinstance(i, GeoIP2Installer)]
    if found:
        return found[0]
    geo = GeoIP2Installer()
    cfg.installers = [*cfg.installers, geo]
    return geo


async def test_context_registers_every_secret_including_the_environment(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("MAXMIND_KEY", "env-key-0001")
    monkeypatch.setenv("MAXMIND_ID", "424242")
    cfg = _nested_token_config()
    ctx = Context(cfg, tmp_path, dry_run=True, verbose=False, quiet=True, user="nobody")
    try:
        registered = set(ctx.get_registered_secrets())
        assert registered == context.withheld_secrets(cfg)
        assert {"env-key-0001", NESTED} <= registered
        ctx.logger.error("AccountID 424242 with %s and %s", NESTED, "env-key-0001")
        for handler in ctx.logger.handlers:
            handler.flush()
    finally:
        await ctx.aclose()
    [log] = list((tmp_path / "logs").glob("*.log"))
    text = log.read_text()
    assert "AccountID ***" in text
    for value in ("424242", NESTED, "env-key-0001"):
        assert value not in text


async def test_failures_before_the_context_are_redacted_with_the_config(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    cfg = Config()
    cfg.installers = []
    secret = "Lk-before-context-1"
    cfg.core.configure_opts = [*cfg.core.configure_opts]
    geo = GeoIP2Installer(license_key=secret)
    cfg.installers = [geo]
    cfg_path = tmp_path / "config.yaml"
    cfg_path.write_text(model_dump_yaml(cfg), encoding="utf-8")

    # No such account: the error names it before any Context exists.
    rc = await cli.main(["build", str(tmp_path / "ws"), "-c", str(cfg_path), "-u", secret])

    assert rc == 1
    err = capsys.readouterr().err
    assert "does not exist" in err and secret not in err


async def test_standalone_pack_refuses_the_account_id_after_an_account_key(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("MAXMIND_ID", "424242")
    built = _published_workspace(tmp_path)
    _stage_text(built, "AccountID 424242\n")
    assert await _pack(built, tmp_path / "refused.tar.gz") == 1

    _stage_text(built, "build 424242 took 3 s\n")
    assert await _pack(built, tmp_path / "accepted.tar.gz") == 0


def test_write_bundle_refuses_an_account_value_in_meta_json(tmp_path: Path) -> None:
    built = _published_workspace(tmp_path)
    meta = built.gen.load_meta()
    meta["note"] = {"account_id": 424242}
    built.gen.save_meta(meta)

    with pytest.raises(Exception, match="Refusing to pack"):
        write_bundle(
            built.ws, built.gen, tmp_path / "b.tar.gz", forbidden_values=(), account_ids=["424242"]
        )


@pytest.mark.parametrize(
    ("text", "secrets", "accounts", "expected"),
    [
        (
            "https://user:hunter2-pw@example.com/x?token=t-1&ref=a with abcd, AccountID 42",
            ["https", "abcd"],
            ["42"],
            "***://***@example.com/x?token=***&ref=a with ***, AccountID ***",
        ),
        ("secret over account_id: 42", ["account"], ["42"], "secret over ***_id: ***"),
        ("nothing here", ["zzz"], ["1"], "nothing here"),
    ],
)
def test_one_redaction_finds_every_kind_on_the_original_text(
    text: str, secrets: list[str], accounts: list[str], expected: str
) -> None:
    assert sources.redact_text(text, secrets, accounts) == expected
    assert container._Redactor(secrets, accounts).text(text) == expected
