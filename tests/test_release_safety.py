from __future__ import annotations

import json
import os
from pathlib import Path
import stat
import subprocess

import pytest
import yaml

from nginx_install import cli, host
from nginx_install.workspace import collect_staged_inventory


@pytest.mark.parametrize(
    ("line", "hint"),
    [
        ("license_key: PRIVATE_TEST_VALUE: typo", "line 2"),
        ("license_key: [PRIVATE_TEST_VALUE]", "license_key"),
        ("license_key: PRIVATE_TEST_VALUE\n    geoipupdate_sha256: {amd64: bad}", "installers"),
        ("license_key: ok\n    auto_update_user: 'PRIVATE_TEST_VALUE!'", "auto_update_user"),
    ],
)
async def test_config_errors_do_not_echo_inputs(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], line: str, hint: str
) -> None:
    path = tmp_path / "config.yaml"
    path.write_text(f"installers:\n  - {line}\n    classname: GeoIP2Installer\n    enabled: true\n")
    assert await cli.main(["install", "--dry", "-c", str(path), "--verbose"]) == 1
    captured = capsys.readouterr()
    assert hint in captured.err
    assert "PRIVATE_TEST_VALUE" not in captured.out + captured.err
    assert "input_value" not in captured.err


async def test_config_creation_private_and_exclusive(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = tmp_path / "config.yaml"
    args = ["uninstall", "--dry", "-c", str(path)]
    monkeypatch.setattr("builtins.input", lambda _: "y")
    old_umask = os.umask(0)
    try:
        assert await cli.main(args) == 0
    finally:
        os.umask(old_umask)
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert yaml.safe_load(path.read_text())["core"]["nginx_version"] == "stable"

    path.unlink()
    target = tmp_path / "unrelated"

    def create_during_prompt(prompt: str) -> str:
        target.write_text("keep me")
        path.symlink_to(target)
        return "y"

    monkeypatch.setattr("builtins.input", create_during_prompt)
    assert await cli.main(args) == 1
    assert target.read_text() == "keep me"


UNIT = "/etc/systemd/system/nginx.service"


def test_reinstall_preserves_local_service_edits_and_original_backup(tmp_path: Path) -> None:
    unit = tmp_path / UNIT.lstrip("/")
    unit.parent.mkdir(parents=True)
    unit.write_text("original")
    payload = {"root_dir": str(tmp_path), "enable_service": False}

    def deploy(version: str) -> dict:
        return host.handle_deploy({
            **payload, "extra_files": [{"dest": UNIT, "content": version}],
        })

    deploy("first")
    assert unit.read_text() == "first"
    deploy("second")
    assert unit.read_text() == "second"
    unit.write_text("local edits")
    unit.chmod(0o640)
    for version in ("third", "fourth"):
        assert UNIT in deploy(version)["preserved_existing"]
        assert unit.read_text() == "local edits"
        assert stat.S_IMODE(unit.stat().st_mode) == 0o640
    result = host.handle_uninstall(payload)
    assert UNIT in result["preserved_modified"]
    assert unit.read_text() == "local edits"
    assert Path(result["recovery_records"][0]).read_text() == "original"


def test_geoip_directory_permissions_on_reinstall_rollback_and_uninstall(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    geo = "/usr/local/share/GeoIP"
    path = tmp_path / geo.lstrip("/")
    path.mkdir(parents=True, mode=0o700)
    private = path / "private"
    private.write_text("existing")
    payload = {
        "root_dir": str(tmp_path), "merge": True, "owner": "GeoIP2Installer",
        "ensure_dirs": [geo, "/new"],
        "dir_permissions": [
            {"path": geo, "mode": 0o755, "owner": "geoip"},
            {"path": "/new", "mode": 0o750},
        ],
        "extra_files": [{"dest": f"{geo}/example.mmdb", "content": "db"}],
    }
    original_write = host._write_private_json

    def fail_manifest(dest: Path, data: dict) -> None:
        if dest.name == host.MANIFEST_NAME:
            raise OSError("disk full")
        original_write(dest, data)

    with monkeypatch.context() as patch:
        patch.setattr(host, "_write_private_json", fail_manifest)
        with pytest.raises(OSError, match="disk full"):
            host.handle_deploy(payload)
    assert stat.S_IMODE(path.stat().st_mode) == 0o700
    assert not (tmp_path / "new").exists()
    assert not (path / "example.mmdb").exists()

    host.handle_deploy(payload)
    assert stat.S_IMODE(path.stat().st_mode) == 0o700
    created = tmp_path / "new"
    assert stat.S_IMODE(created.stat().st_mode) == 0o750
    created.chmod(0o700)
    host.handle_deploy(payload)
    assert stat.S_IMODE(created.stat().st_mode) == 0o700
    host.handle_uninstall({"root_dir": str(tmp_path)})
    assert stat.S_IMODE(path.stat().st_mode) == 0o700
    assert private.read_text() == "existing"
    assert not created.exists()


@pytest.mark.parametrize("failure", ["daemon-reload", "enable", "manifest", "reinstall", "retry"])
def test_service_failure_restores_files_manifest_and_enablement(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, failure: str
) -> None:
    root = tmp_path / "host"
    state = root / host.STATE_DIR_HOST.lstrip("/")
    manifest = state / host.MANIFEST_NAME
    stage = tmp_path / "stage"
    binary = root / "usr/sbin/nginx"
    unit = root / UNIT.lstrip("/")
    staged = stage / "usr/sbin/nginx"
    for file in (binary, unit, staged):
        file.parent.mkdir(parents=True, exist_ok=True)
        file.write_text("original")
    enabled = False
    calls: list[str] = []
    fail_at = ""

    def systemctl(argv: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
        nonlocal enabled, fail_at
        assert argv[0] == "fake-systemctl"
        action = argv[1]
        calls.append(action)
        if action == "is-enabled":
            return subprocess.CompletedProcess(argv, int(not enabled), "enabled" if enabled else "disabled", "")
        if action == "enable":
            enabled = True  # May change state even on an unsuccessful invocation.
        if action == "disable":
            enabled = False
        if fail_at == "retry" and action == "daemon-reload":
            return subprocess.CompletedProcess(argv, 1, "", "simulated failure")
        if action == fail_at:
            fail_at = ""
            return subprocess.CompletedProcess(argv, 1, "", "simulated failure")
        return subprocess.CompletedProcess(argv, 0, "", "")

    def deploy(version: str) -> None:
        staged.write_text(version)
        host.handle_deploy({
            "root_dir": str(root), "systemctl_bin": "fake-systemctl",
            "stage_dir": str(stage), "staged_files": collect_staged_inventory(stage),
            "extra_files": [{"dest": UNIT, "content": version}],
        })

    monkeypatch.setattr(host, "_run_argv", systemctl)
    if failure == "reinstall":
        deploy("first")
        assert enabled
        assert json.loads(manifest.read_text())["service"]["prior_was_enabled"] == "disabled"
    before = manifest.read_bytes() if manifest.exists() else None
    calls.clear()
    fail_at = "enable" if failure == "reinstall" else failure
    if failure == "manifest":
        original_write = host._write_private_json

        def fail_manifest(dest: Path, data: dict) -> None:
            if dest == manifest:
                raise OSError("simulated failure")
            original_write(dest, data)

        monkeypatch.setattr(host, "_write_private_json", fail_manifest)

    with pytest.raises((host.HostError, OSError), match="simulated failure"):
        deploy("replacement")
    assert binary.read_text() == unit.read_text() == ("first" if before else "original")
    assert (manifest.read_bytes() if manifest.exists() else None) == before
    assert enabled == (failure == "reinstall")
    assert calls.count("daemon-reload") == 2
    assert "stop" not in calls
    if failure == "retry":
        # Both the deploy and recovery reload failed. Fix systemd and retry recovery.
        assert (state / host.TRANSACTION_NAME).exists()
        fail_at = ""
        result = host.handle_uninstall({"root_dir": str(root), "systemctl_bin": "fake-systemctl"})
        assert result["rolled_back_transaction"]
        assert calls.count("daemon-reload") == 3
        assert binary.read_text() == unit.read_text() == "original"
    assert not (state / host.TRANSACTION_NAME).exists()
