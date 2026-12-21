"""A credentialed GeoIP2 bundle install (final review I1): its downloads and
extraction use their own scratch directory, owned by the account that
extracts, and an install that cannot work fails before nginx is deployed."""

from __future__ import annotations

import io
import os
from pathlib import Path
import pwd
import shutil
import stat
import tarfile
import tempfile
from typing import Any

import httpx
import pytest

from nginx_install import cli, context
from nginx_install.bundle import write_bundle
from nginx_install.context import Context
from nginx_install.installers import GeoIP2Installer
from nginx_install.sources import safe_extract_tar
from nginx_install.utils import model_dump_yaml

from tests.test_bundle import Built, _published_workspace, _record_host_actions

ACCOUNT = "123456"
KEY = "geo-license-Zx81"
BUILDER = "geo-builder"
BUILDER_UID = 4242
MMDB = b"fake mmdb bytes"
DEB = b"fake deb"


def _mmdb_tarball(eid: str) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        info = tarfile.TarInfo(f"{eid}_20261220/{eid}.mmdb")
        info.size = len(MMDB)
        tf.addfile(info, io.BytesIO(MMDB))
    return buf.getvalue()


@pytest.fixture
def scratch_base(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """tempfile's directory, standing for /tmp: anyone may pass through it."""
    base = tmp_path / "systmp"
    base.mkdir()
    base.chmod(0o1777)
    monkeypatch.setattr(tempfile, "tempdir", str(base))
    return base


@pytest.fixture
def geo_bundle(tmp_path: Path) -> tuple[Built, Path]:
    """A bundle built with GeoIP2 enabled, and a server config with credentials;
    the workspace it came from is gone."""
    built = _published_workspace(tmp_path / "src")
    cfg = cli._load_and_validate_config(built.cfg_path)
    geo = GeoIP2Installer(enabled=True, account_id=ACCOUNT, license_key=KEY)
    geo.edition_ids = ["GeoLite2-City"]
    cfg.installers = [geo]
    built.cfg_path.write_text(model_dump_yaml(cfg), encoding="utf-8")
    meta = built.gen.load_meta()
    meta["config_fingerprint"] = cli._config_fingerprint(
        cli._load_and_validate_config(built.cfg_path)
    )
    built.gen.save_meta(meta)
    out = tmp_path / "server.tar.gz"
    write_bundle(built.ws, built.gen, out)
    shutil.rmtree(built.ws.root)
    return built, out


class _World:
    """What root would do with ownership, recorded instead of done."""

    def __init__(self, base: Path) -> None:
        self.base = base
        self.owner: dict[Path, int] = {}  # chowned paths
        self.extractions: list[tuple[Path, Path, str | None]] = []

    def chown(self, path: Any, uid: int, gid: int, *a: Any, **k: Any) -> None:
        self.owner[Path(path).absolute()] = uid

    def reachable_by(self, path: Path, uid: int) -> bool:
        """Whether uid may pass through every directory below base down to path."""
        path = path.absolute()
        for parent in [*reversed(path.parents), path]:
            if not parent.is_relative_to(self.base) or parent == self.base:
                continue
            if not parent.is_dir():
                break
            mode = stat.S_IMODE(parent.stat().st_mode)
            owned = self.owner.get(parent, 0) == uid
            if not (mode & 0o001 or (owned and mode & 0o100)):
                return False
        return True


def _fake_network(monkeypatch: pytest.MonkeyPatch, downloads: list[str]) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        downloads.append(url)
        if "download.maxmind.com" in url:
            assert request.headers.get("authorization", "").startswith("Basic ")
            return httpx.Response(200, content=_mmdb_tarball("GeoLite2-City"))
        if url.endswith(".deb"):
            return httpx.Response(200, content=DEB)
        return httpx.Response(404)

    real_client = httpx.AsyncClient

    def client(*args: Any, **kwargs: Any) -> httpx.AsyncClient:
        kwargs["transport"] = httpx.MockTransport(handler)
        return real_client(*args, **kwargs)

    monkeypatch.setattr(context.httpx, "AsyncClient", client)
    # The deb's digest is pinned; the fake's bytes stand in for it.
    monkeypatch.setattr(context, "verify_sha256", lambda path, digest: None)


def _as_root(monkeypatch: pytest.MonkeyPatch, world: _World) -> None:
    monkeypatch.setattr(os, "geteuid", lambda: 0)
    monkeypatch.setattr(os, "chown", world.chown)
    monkeypatch.setattr(os, "lchown", world.chown)
    real_getpwnam = pwd.getpwnam

    def getpwnam(name: str) -> Any:
        if name == BUILDER:
            return pwd.struct_passwd(
                (BUILDER, "x", BUILDER_UID, BUILDER_UID, "", "/home/b", "/bin/sh")
            )
        return real_getpwnam(name)

    monkeypatch.setattr(pwd, "getpwnam", getpwnam)

    async def run_cmd(self: Context, cmds: Any, cwd: Any = None, **kw: Any) -> Any:
        argv = [str(c) for c in cmds]
        assert argv[-3] == "extract", argv  # the only command a bundle install runs
        archive, dest = Path(argv[-2]), Path(argv[-1])
        user = kw.get("user")
        world.extractions.append((archive, dest, user))
        uid = BUILDER_UID if user == BUILDER else 0
        if user == "root" or not (
            world.reachable_by(archive, uid) and world.reachable_by(dest, uid)
        ):
            return context.Result(1, "", "Permission denied", argv)
        safe_extract_tar(archive, dest)
        return context.Result(0, "", "", argv)

    monkeypatch.setattr(Context, "run_cmd", run_cmd)


async def _install(built: Built, bundle: Path, *extra: str) -> int:
    return await cli.main(
        ["install", str(bundle), "--no-build", "-c", str(built.cfg_path), "-q", *extra]
    )


def _deployed_mmdb(host_actions: list[tuple[str, dict[str, Any]]]) -> list[bytes]:
    found = []
    for action, payload in host_actions:
        for item in payload.get("extra_files", []) if action == "deploy" else []:
            if str(item.get("dest", "")).endswith(".mmdb"):
                found.append(Path(item["src_path"]).read_bytes())
    return found


class _HostActions(list[tuple[str, dict[str, Any]]]):
    """The host actions run, and the database bytes each deploy would install."""

    def __init__(self) -> None:
        super().__init__()
        self.mmdb: list[bytes] = []


@pytest.fixture
def host_actions(monkeypatch: pytest.MonkeyPatch) -> _HostActions:
    _record_host_actions(monkeypatch)
    actions = _HostActions()

    async def record(self: Any, action: str, payload: dict[str, Any]) -> dict[str, Any]:
        actions.append((action, payload))
        actions.mmdb.extend(_deployed_mmdb([(action, payload)]))  # read before cleanup
        return {"status": "ok"}

    monkeypatch.setattr(Context, "run_host_action", record)
    return actions


@pytest.fixture(autouse=True)
def _no_env_credentials(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("MAXMIND_KEY", raising=False)
    monkeypatch.delenv("MAXMIND_ID", raising=False)


async def test_normal_user_bundle_install_with_geoip2(
    geo_bundle: tuple[Built, Path],
    scratch_base: Path,
    host_actions: _HostActions,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    built, bundle = geo_bundle
    downloads: list[str] = []
    _fake_network(monkeypatch, downloads)
    monkeypatch.setattr(os, "geteuid", lambda: 1000)

    assert await _install(built, bundle) == 0

    assert any("download.maxmind.com" in url for url in downloads)
    assert host_actions.mmdb == [MMDB]
    assert list(scratch_base.iterdir()) == []


@pytest.mark.parametrize("how", ["sudo", "root-with-user"])
async def test_root_bundle_install_extracts_as_the_account_in_its_own_scratch(
    geo_bundle: tuple[Built, Path],
    scratch_base: Path,
    host_actions: _HostActions,
    monkeypatch: pytest.MonkeyPatch,
    how: str,
) -> None:
    built, bundle = geo_bundle
    world = _World(scratch_base)
    _as_root(monkeypatch, world)
    downloads: list[str] = []
    _fake_network(monkeypatch, downloads)
    extra: tuple[str, ...] = ()
    if how == "sudo":
        monkeypatch.setenv("SUDO_USER", BUILDER)
    else:
        monkeypatch.delenv("SUDO_USER", raising=False)
        extra = ("--user", BUILDER)
    made: dict[str, Path] = {}  # the session's temp dirs, by purpose
    real_mkdtemp = tempfile.mkdtemp

    def mkdtemp(*args: Any, **kwargs: Any) -> str:
        path = real_mkdtemp(*args, **kwargs)
        name = Path(path).name
        if name.startswith("nginx_install-"):
            made[name.split("-")[1]] = Path(path)
        return path

    monkeypatch.setattr(tempfile, "mkdtemp", mkdtemp)

    assert await _install(built, bundle, *extra) == 0

    [(archive, dest, user)] = world.extractions
    assert user == BUILDER
    # The download and extraction ran in the install scratch, which the
    # account owns; the verified bundle's extraction stayed root's alone.
    install_scratch, bundle_dir = made["install"], made["bundle"]
    assert archive.is_relative_to(install_scratch) and dest.is_relative_to(install_scratch)
    assert world.owner.get(install_scratch) == BUILDER_UID
    assert bundle_dir not in world.owner
    assert host_actions.mmdb == [MMDB]
    deploys = [a for a, _ in host_actions]
    assert deploys.count("deploy") >= 2
    assert list(scratch_base.iterdir()) == []


@pytest.mark.parametrize("user", [None, "root"])
async def test_direct_root_bundle_install_without_an_account_fails_before_deploying(
    geo_bundle: tuple[Built, Path],
    scratch_base: Path,
    host_actions: _HostActions,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    user: str | None,
) -> None:
    built, bundle = geo_bundle
    world = _World(scratch_base)
    _as_root(monkeypatch, world)
    monkeypatch.delenv("SUDO_USER", raising=False)
    downloads: list[str] = []
    _fake_network(monkeypatch, downloads)

    rc = await _install(built, bundle, *(("--user", user) if user else ()))

    assert rc == 1
    err = capsys.readouterr().err
    assert "GeoIP2" in err and "--user" in err
    assert list(host_actions) == [] and downloads == [] and world.extractions == []
    assert KEY not in err
    assert list(scratch_base.iterdir()) == []


async def test_direct_root_bundle_install_without_credentials_needs_no_account(
    geo_bundle: tuple[Built, Path],
    scratch_base: Path,
    host_actions: _HostActions,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    built, bundle = geo_bundle
    cfg = cli._load_and_validate_config(built.cfg_path)
    geo = cfg.installers[0]
    assert isinstance(geo, GeoIP2Installer)
    geo.license_key = ""
    built.cfg_path.write_text(model_dump_yaml(cfg), encoding="utf-8")
    _as_root(monkeypatch, _World(scratch_base))
    monkeypatch.delenv("SUDO_USER", raising=False)
    monkeypatch.delenv("MAXMIND_KEY", raising=False)

    assert await _install(built, bundle) == 0
    assert "deploy" in [a for a, _ in host_actions]


def test_the_database_copy_refuses_a_symlink(tmp_path: Path) -> None:
    from nginx_install.installers.geoip2 import _copy_regular_file

    secret = tmp_path / "shadow"
    secret.write_text("root only\n")
    link = tmp_path / "GeoLite2-City.mmdb"
    link.symlink_to(secret)
    with pytest.raises(OSError):
        _copy_regular_file(link, tmp_path / "out.mmdb")
    assert not (tmp_path / "out.mmdb").exists()

    real = tmp_path / "real.mmdb"
    real.write_bytes(MMDB)
    _copy_regular_file(real, tmp_path / "out.mmdb")
    assert (tmp_path / "out.mmdb").read_bytes() == MMDB
