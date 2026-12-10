from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
import stat
import subprocess
from threading import Event

import pytest

from nginx_install import host


@pytest.mark.parametrize("other_action", ["deploy", "uninstall"])
def test_host_operations_wait_for_manifest_commit(tmp_path: Path, monkeypatch, other_action: str):
    root = {"root_dir": str(tmp_path)}
    state = tmp_path / host.STATE_DIR_HOST.lstrip("/")
    first_file, second_file = "/etc/nginx/first.conf", "/etc/nginx/second.conf"
    first = {**root, "merge": True, "owner": "first", "extra_files": [{"dest": first_file}]}
    second = {**root, "merge": True, "owner": "second", "extra_files": [{"dest": second_file}]}
    before_commit, can_commit, waiting = Event(), Event(), Event()
    write_json = host._write_private_json
    flock = host.fcntl.flock

    def pause_before_commit(path, data):
        if path.name == host.MANIFEST_NAME and not before_commit.is_set():
            before_commit.set()
            assert can_commit.wait(10)
        write_json(path, data)

    def observe_lock(fd, operation):
        if before_commit.is_set():
            waiting.set()
        return flock(fd, operation)

    monkeypatch.setattr(host, "_write_private_json", pause_before_commit)
    monkeypatch.setattr(host.fcntl, "flock", observe_lock)
    with ThreadPoolExecutor(max_workers=2) as pool:
        deploying = pool.submit(host.handle_deploy, first)
        try:
            assert before_commit.wait(10)
            other = pool.submit(host.handle_request, other_action, second)
            assert waiting.wait(10)
            assert not other.done()
        finally:
            can_commit.set()
        assert deploying.result()["status"] == other.result()["status"] == "ok"

    if other_action == "deploy":
        manifest = json.loads((state / host.MANIFEST_NAME).read_text())
        assert set(manifest["files"]) == {first_file, second_file}
        assert set(host.handle_uninstall(root)["removed"]) == {first_file, second_file}
    assert not (state / host.TRANSACTION_NAME).exists()
    assert not (state / host.MANIFEST_NAME).exists()
    assert not (tmp_path / first_file.lstrip("/")).exists()
    assert not (tmp_path / second_file.lstrip("/")).exists()


def test_permission_only_config_edits_survive_reinstall_and_uninstall(tmp_path: Path):
    path = "/etc/nginx/private.conf"
    request = {
        "root_dir": str(tmp_path),
        "extra_files": [{"dest": path, "content": "private settings"}],
        "preserve_existing": [path],
    }
    host.handle_deploy(request)
    config = tmp_path / path.lstrip("/")
    config.chmod(0o600)
    assert host.handle_deploy(request)["preserved_existing"] == [path]
    assert host.handle_uninstall(request)["preserved_modified"] == [path]
    assert stat.S_IMODE(config.stat().st_mode) == 0o600


def test_rollback_restores_mode_when_bytes_match(tmp_path: Path, monkeypatch):
    binary = tmp_path / "usr/sbin/nginx"
    binary.parent.mkdir(parents=True)
    binary.write_text("same bytes")
    binary.chmod(0o700)
    write_json = host._write_private_json

    def fail_commit(path, data):
        if path.name == host.MANIFEST_NAME:
            assert stat.S_IMODE(binary.stat().st_mode) == 0o755
            raise OSError("manifest write failed")
        write_json(path, data)

    monkeypatch.setattr(host, "_write_private_json", fail_commit)
    with pytest.raises(OSError, match="manifest write failed"):
        host.handle_deploy({
            "root_dir": str(tmp_path),
            "extra_files": [{"dest": "/usr/sbin/nginx", "content": "same bytes", "mode": 0o755}],
        })
    assert binary.read_text() == "same bytes"
    assert stat.S_IMODE(binary.stat().st_mode) == 0o700


def test_host_directory_links_and_standard_system_aliases(tmp_path: Path):
    archive = tmp_path / "archive"
    archive.mkdir()
    config = tmp_path / "etc/nginx"
    config.parent.mkdir()
    config.symlink_to(archive, target_is_directory=True)
    with pytest.raises(host.HostError, match="symlink"):
        host.handle_deploy({
            "root_dir": str(tmp_path), "extra_files": [{"dest": "/etc/nginx/site.conf"}],
        })
    assert list(archive.iterdir()) == []

    (tmp_path / "run").mkdir()
    (tmp_path / "var/run").symlink_to("../run", target_is_directory=True)
    request = {"root_dir": str(tmp_path), "extra_files": [{"dest": "/var/run/nginx/site.conf"}]}
    host.handle_deploy(request)
    assert (tmp_path / "run/nginx/site.conf").is_file()
    host.handle_uninstall(request)
    assert (tmp_path / "var/run").is_symlink()
    assert not (tmp_path / "run/nginx").exists()


def test_package_helper_accepts_only_distribution_package_names(monkeypatch):
    calls = []

    def installed(argv, **kwargs):
        calls.append(argv)
        return subprocess.CompletedProcess(argv, 0, "install ok installed", "")

    monkeypatch.setattr(host.shutil, "which", lambda name: name)
    monkeypatch.setattr(host, "_run_argv", installed)
    for invalid in ("./package.deb", "/tmp/package.deb", "pkg/suite", "pkg=1", "pkg-", "lib*"):
        with pytest.raises(host.HostError, match="Invalid package name"):
            host.handle_install_packages({"packages": [invalid]})
    assert calls == []
    names = ["ca-certificates", "libstdc++6:amd64", "libperl5.38t64"]
    assert host.handle_install_packages({"packages": names})["skipped"] == names
