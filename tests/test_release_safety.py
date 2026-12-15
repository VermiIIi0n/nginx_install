from __future__ import annotations

import json
from pathlib import Path
import stat
import struct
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
        (
            "license_key: PRIVATE_TEST_VALUE\n    geoipupdate_sha256: {amd64: bad}",
            "installers",
        ),
        (
            "license_key: ok\n    auto_update_user: 'PRIVATE_TEST_VALUE!'",
            "auto_update_user",
        ),
    ],
)
async def test_config_errors_do_not_echo_inputs(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], line: str, hint: str
) -> None:
    path = tmp_path / "config.yaml"
    path.write_text(
        f"installers:\n  - {line}\n    classname: GeoIP2Installer\n    enabled: true\n"
    )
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
    assert await cli.main(args) == 0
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


def test_reinstall_preserves_local_service_edits_and_original_backup(
    tmp_path: Path,
) -> None:
    unit = tmp_path / UNIT.lstrip("/")
    unit.parent.mkdir(parents=True)
    unit.write_text("original")
    payload = {"root_dir": str(tmp_path), "enable_service": False}

    def deploy(version: str) -> dict:
        return host.handle_deploy(
            {
                **payload,
                "extra_files": [{"dest": UNIT, "content": version}],
            }
        )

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
        "root_dir": str(tmp_path),
        "merge": True,
        "owner": "GeoIP2Installer",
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


class _FakeSystemctl:
    def __init__(self) -> None:
        self.enabled = False
        self.calls: list[str] = []
        self.fail_at = ""

    def __call__(
        self, argv: list[str], **kwargs: object
    ) -> subprocess.CompletedProcess[str]:
        assert argv[0] == "fake-systemctl"
        action = argv[1]
        self.calls.append(action)
        if action == "is-enabled":
            return subprocess.CompletedProcess(
                argv,
                int(not self.enabled),
                "enabled" if self.enabled else "disabled",
                "",
            )
        if action == "enable":
            self.enabled = True  # May change state even on an unsuccessful invocation.
        if action == "disable":
            self.enabled = False
        if self.fail_at == "retry" and action == "daemon-reload":
            return subprocess.CompletedProcess(argv, 1, "", "simulated failure")
        if action == self.fail_at:
            self.fail_at = ""
            return subprocess.CompletedProcess(argv, 1, "", "simulated failure")
        return subprocess.CompletedProcess(argv, 0, "", "")


@pytest.mark.parametrize(
    "failure", ["daemon-reload", "enable", "manifest", "reinstall", "retry"]
)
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
    systemctl = _FakeSystemctl()

    def deploy(version: str) -> None:
        staged.write_text(version)
        host.handle_deploy(
            {
                "root_dir": str(root),
                "systemctl_bin": "fake-systemctl",
                "stage_dir": str(stage),
                "staged_files": collect_staged_inventory(stage),
                "extra_files": [{"dest": UNIT, "content": version}],
            }
        )

    monkeypatch.setattr(host, "_run_argv", systemctl)
    if failure == "reinstall":
        deploy("first")
        assert systemctl.enabled
        assert (
            json.loads(manifest.read_text())["service"]["prior_was_enabled"]
            == "disabled"
        )
    before = manifest.read_bytes() if manifest.exists() else None
    systemctl.calls.clear()
    systemctl.fail_at = "enable" if failure == "reinstall" else failure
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
    assert systemctl.enabled == (failure == "reinstall")
    assert systemctl.calls.count("daemon-reload") == 2
    assert "stop" not in systemctl.calls
    if failure == "retry":
        _retry_service_recovery(root, state, binary, unit, systemctl)
    assert not (state / host.TRANSACTION_NAME).exists()


def _retry_service_recovery(
    root: Path, state: Path, binary: Path, unit: Path, systemctl: _FakeSystemctl
) -> None:
    # Both the deploy and recovery reload failed. Fix systemd and retry recovery.
    assert (state / host.TRANSACTION_NAME).exists()
    systemctl.fail_at = ""
    result = host.handle_uninstall(
        {"root_dir": str(root), "systemctl_bin": "fake-systemctl"}
    )
    assert result["rolled_back_transaction"]
    assert systemctl.calls.count("daemon-reload") == 3
    assert binary.read_text() == unit.read_text() == "original"


@pytest.mark.parametrize(
    ("created", "expected"),
    [(0o700, 0o711), (0o750, 0o751), (0o755, 0o755), (0o775, 0o755)],
)
def test_helper_directory_preserves_restricted_listing(
    created: int, expected: int
) -> None:
    assert host._helper_directory_mode(stat.S_IFDIR | created) == expected


@pytest.mark.parametrize("key", ["config_prefix", "modules_path", "perl_modules_path"])
def test_deploy_rejects_temporary_directory_prefix(tmp_path: Path, key: str) -> None:
    with pytest.raises(host.HostError, match="overly broad"):
        host.handle_deploy(
            {
                "root_dir": str(tmp_path),
                "staged_policy": {key: str(Path("/") / "tmp")},
            }
        )
    assert not (
        tmp_path / host.STATE_DIR_HOST.lstrip("/") / host.MANIFEST_NAME
    ).exists()


def _elf_fixture(bits: int, endian: str, stripped: bool) -> bytes:
    """Build a tiny ELF with a dynamic string table and two search paths."""
    strings = b"\0libtest.so\0$ORIGIN/lib:/opt/lib\0"
    entries = [(5, 0x1400), (10, len(strings)), (1, 1), (1, 1), (29, 12), (0, 0)]
    dynamic = b"".join(
        struct.pack(endian + ("qQ" if bits == 64 else "iI"), *entry)
        for entry in entries
    )
    data = bytearray(1024)
    data[:6] = b"\x7fELF" + bytes((2 if bits == 64 else 1, 1 if endian == "<" else 2))
    data[512 : 512 + len(dynamic)] = dynamic
    # Use full ELF header records so field layouts are independent of the reader.
    phoff, shoff = (64, 0) if stripped else (0, 64)
    if bits == 64:
        struct.pack_into(
            endian + "QQIHHHHH", data, 32, phoff, shoff, 0, 64, 56, 2, 64, 3
        )
        program = struct.Struct(endian + "IIQQQQQQ")
        section = struct.Struct(endian + "IIQQQQIIQQ")
        load = (1, 4, 0, 0x1000, 0, 1024 + len(strings), 2048, 1)
        dyn = (2, 4, 512, 0x1200, 0, len(dynamic), len(dynamic), 1)
    else:
        struct.pack_into(
            endian + "IIIHHHHH", data, 28, phoff, shoff, 0, 52, 32, 2, 40, 3
        )
        program = struct.Struct(endian + "8I")
        section = struct.Struct(endian + "10I")
        load = (1, 0, 0x1000, 0, 1024 + len(strings), 2048, 4, 1)
        dyn = (2, 512, 0x1200, 0, len(dynamic), len(dynamic), 4, 1)
    if stripped:
        program.pack_into(data, phoff, *load)
        program.pack_into(data, phoff + program.size, *dyn)
    else:
        dynamic_section = (0, 6, 0, 0, 512, len(dynamic), 2, 0, bits // 8, bits // 4)
        string_section = (0, 3, 0, 0, 1024, len(strings), 0, 0, 1, 0)
        section.pack_into(data, shoff + section.size, *dynamic_section)
        section.pack_into(data, shoff + section.size * 2, *string_section)
    return bytes(data) + strings


@pytest.mark.parametrize("bits", [32, 64])
@pytest.mark.parametrize("endian", ["<", ">"])
@pytest.mark.parametrize("stripped", [False, True])
def test_elf_library_detection(
    tmp_path: Path, bits: int, endian: str, stripped: bool
) -> None:
    data = _elf_fixture(bits, endian, stripped)
    expected = (["libtest.so"], ["$ORIGIN/lib", "/opt/lib"])
    path = tmp_path / "nginx"
    path.write_bytes(data)
    assert host._parse_elf_needed_libraries(data) == expected
    assert host._parse_elf_needed_libraries_from_file(path) == expected
    path.write_bytes(data[:-1])
    assert host._parse_elf_needed_libraries(data[:-1]) == ([], [])
    assert host._parse_elf_needed_libraries_from_file(path) == ([], [])
