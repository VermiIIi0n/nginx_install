from __future__ import annotations

from collections.abc import Callable
import dataclasses
from dataclasses import dataclass
from datetime import datetime, timezone
import errno
import gzip
import hashlib
import io
import json
import os
import pwd
from pathlib import Path
import re
import shutil
import stat
import subprocess
import tarfile
import tempfile
from types import SimpleNamespace
from typing import Any

import pytest

from nginx_install import buildenv, bundle, cli, context, workspace
from nginx_install.bundle import (
    BUNDLE_FORMAT,
    BundleError,
    extract_bundle,
    read_bundle_manifest,
    read_bundle_meta,
    write_bundle,
)
from nginx_install.config import Config
from nginx_install.context import Context, config_secrets
from nginx_install.installers import GeoIP2Installer, NginxInstaller
from nginx_install.utils import model_dump_yaml
from tests.conftest import FAKE_ELF, synthetic_build_env
from nginx_install.workspace import (
    FORMAT_VERSION,
    WORKSPACE_LOCK,
    WORKSPACE_MARKER,
    WORKSPACE_OP_LOCK,
    Generation,
    Workspace,
    WorkspaceError,
    collect_staged_inventory,
)

Entry = tuple[tarfile.TarInfo, bytes | None]
Edit = Callable[[list[Entry]], list[Entry]]


@dataclass
class Built:
    ws: Workspace
    gen: Generation
    cfg: Config
    cfg_path: Path

    @property
    def prefix(self) -> str:
        """The generation's directory inside a bundle."""
        return f"workspace/generations/{self.gen.gen_id}"


def _published_workspace(tmp_path: Path) -> Built:
    """A published, built generation, set up as tests/test_installer.py's prebuilt test does."""
    ws = Workspace.open_or_create(tmp_path / "prebuilt_ws")
    cfg = Config()
    cfg.core.sbin_path = Path("/usr/sbin/nginx")
    cfg.installers = []
    cfg_path = tmp_path / "config.yaml"
    cfg_path.write_text(model_dump_yaml(cfg), encoding="utf-8")

    gen = ws.create_generation({"config_fingerprint": cli._config_fingerprint(cfg)})
    stage = gen.stage_dir
    nginx = stage / "usr" / "sbin" / "nginx"
    nginx.parent.mkdir(parents=True)
    nginx.write_bytes(FAKE_ELF + b"prebuilt-nginx")
    os.chmod(nginx, 0o755)
    bin_dir = stage / "etc" / "nginx" / "bin"
    bin_dir.mkdir(parents=True)
    os.symlink("/usr/sbin/nginx", bin_dir / "openresty")
    lib_dir = stage / "usr" / "local" / "lib"
    lib_dir.mkdir(parents=True)
    (lib_dir / "libx.so.1").write_bytes(b"libx")
    os.symlink("libx.so.1", lib_dir / "libx.so")
    (gen.logs_dir / "build.log").write_text("build ok\n", encoding="utf-8")

    meta = gen.load_meta()
    meta["state"] = "built"
    meta["staged_files"] = collect_staged_inventory(stage)
    gen.save_meta(meta)
    ws.publish_generation(gen.gen_id)
    ws.acquire_operation_lock().release()  # build leaves both lock files behind
    return Built(ws, gen, cfg, cfg_path)


@pytest.fixture
def built(tmp_path: Path) -> Built:
    return _published_workspace(tmp_path)


@pytest.fixture
def bundle_path(built: Built, tmp_path: Path) -> Path:
    out_dir = tmp_path / "out"
    out_dir.mkdir()
    return write_bundle(built.ws, built.gen, out_dir / "bundle.tar.gz")


@dataclass
class Sandbox:
    """dest is the extraction target. Nothing may appear beside it, or in outside."""

    root: Path
    dest: Path
    outside: Path

    def assert_untouched(self) -> None:
        assert sorted(p.name for p in self.root.iterdir()) == ["dest", "outside"]
        assert list(self.outside.iterdir()) == []


@pytest.fixture
def sandbox(tmp_path: Path) -> Sandbox:
    root = tmp_path / "sandbox"
    sb = Sandbox(root, root / "dest", root / "outside")
    sb.dest.mkdir(parents=True)
    sb.outside.mkdir()
    return sb


# --- building hostile bundles ------------------------------------------------


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _member(
    name: str,
    kind: bytes = tarfile.REGTYPE,
    *,
    data: bytes = b"",
    mode: int = 0o644,
    linkname: str = "",
) -> Entry:
    info = tarfile.TarInfo(name)
    info.type = kind
    info.mode = mode
    info.linkname = linkname
    return info, (data if kind == tarfile.REGTYPE else None)


def _read_entries(path: Path) -> list[Entry]:
    entries: list[Entry] = []
    with tarfile.open(path, "r:gz") as tf:
        for info in tf.getmembers():
            data = None
            if info.isreg():
                fileobj = tf.extractfile(info)
                assert fileobj is not None
                data = fileobj.read()
            entries.append((info, data))
    return entries


def _write_entries(path: Path, entries: list[Entry]) -> Path:
    with tarfile.open(path, "w:gz") as tf:
        for info, data in entries:
            if data is None:
                tf.addfile(info)
            else:
                info.size = len(data)
                tf.addfile(info, io.BytesIO(data))
    return path


def _data(entries: list[Entry], name: str) -> bytes:
    for info, data in entries:
        if info.name == name:
            assert data is not None
            return data
    raise KeyError(name)


def _replace(entries: list[Entry], name: str, data: bytes) -> list[Entry]:
    assert any(info.name == name for info, _ in entries)
    return [(info, data if info.name == name else old) for info, old in entries]


def _edit_json(entries: list[Entry], name: str, edit: Callable[[dict], None]) -> list[Entry]:
    payload = json.loads(_data(entries, name))
    edit(payload)
    return _replace(entries, name, json.dumps(payload).encode())


def _rehash(entries: list[Entry]) -> list[Entry]:
    """Point bundle.json's hashes at the meta.json and marker now in entries."""
    gen_id = json.loads(_data(entries, "bundle.json"))["generation"]
    meta = _data(entries, f"workspace/generations/{gen_id}/meta.json")
    marker = _data(entries, f"workspace/{WORKSPACE_MARKER}")

    def edit(manifest: dict) -> None:
        manifest["meta_sha256"] = _sha256(meta)
        manifest["marker_sha256"] = _sha256(marker)

    return _edit_json(entries, "bundle.json", edit)


def _tamper(src: Path, edit: Edit, *, rehash: bool = True) -> Path:
    entries = edit(_read_entries(src))
    if rehash:
        entries = _rehash(entries)
    return _write_entries(src.with_name("tampered.tar.gz"), entries)


def _add(*extra: Entry) -> Edit:
    return lambda entries: entries + list(extra)


def _add_inventory_symlink(built: Built, host_path: str, target: str) -> Edit:
    """Record a symlink in meta.json's staged_files, as a hostile builder could."""

    def edit(entries: list[Entry]) -> list[Entry]:
        def add(meta: dict) -> None:
            meta["staged_files"][host_path] = {"kind": "symlink", "link_target": target}

        return _edit_json(entries, f"{built.prefix}/meta.json", add)

    return edit


def _chain(*edits: Edit) -> Edit:
    def run(entries: list[Entry]) -> list[Entry]:
        for edit in edits:
            entries = edit(entries)
        return entries

    return run


def _assert_rejected(bad: Path, sandbox: Sandbox, match: str) -> None:
    with pytest.raises(BundleError, match=match):
        extract_bundle(bad, sandbox.dest)
    sandbox.assert_untouched()
    # Every rejection happens before the first write, even inside dest.
    assert list(sandbox.dest.iterdir()) == []


# --- writing -----------------------------------------------------------------


def test_round_trip_validates(built: Built, bundle_path: Path, sandbox: Sandbox) -> None:
    root = extract_bundle(bundle_path, sandbox.dest)

    assert root == sandbox.dest / "workspace"
    sandbox.assert_untouched()
    assert not (root / WORKSPACE_LOCK).exists()
    assert not (root / WORKSPACE_OP_LOCK).exists()
    gen_dir = root / "generations" / built.gen.gen_id
    nginx = gen_dir / "stage" / "usr" / "sbin" / "nginx"
    assert nginx.read_bytes() == FAKE_ELF + b"prebuilt-nginx"
    assert os.access(nginx, os.X_OK)
    assert stat.S_IMODE(nginx.stat().st_mode) == 0o755
    assert os.readlink(gen_dir / "stage" / "etc" / "nginx" / "bin" / "openresty") == (
        "/usr/sbin/nginx"
    )
    assert os.readlink(gen_dir / "stage" / "usr" / "local" / "lib" / "libx.so") == "libx.so.1"
    assert (gen_dir / "logs" / "build.log").read_text(encoding="utf-8") == "build ok\n"
    assert sorted(p.name for p in gen_dir.iterdir()) == ["logs", "meta.json", "stage"]

    generation = Workspace.open_or_create(root, allow_create=False).get_current_generation()
    assert generation is not None and generation.gen_id == built.gen.gen_id
    cli._validate_prebuilt(generation, built.cfg)


def test_bundle_layout_and_manifest(built: Built, bundle_path: Path) -> None:
    with tarfile.open(bundle_path, "r:gz") as tf:
        members = tf.getmembers()
    names = [m.name for m in members]

    assert names == sorted(names)
    assert names[0] == "bundle.json"
    assert all(
        (m.uid, m.gid, m.uname, m.gname) == (0, 0, "", "") for m in members
    )
    p = built.prefix
    assert set(names) == {
        "bundle.json",
        "workspace",
        f"workspace/{WORKSPACE_MARKER}",
        "workspace/generations",
        p,
        f"{p}/meta.json",
        f"{p}/logs",
        f"{p}/logs/build.log",
        f"{p}/stage",
        f"{p}/stage/etc",
        f"{p}/stage/etc/nginx",
        f"{p}/stage/etc/nginx/bin",
        f"{p}/stage/etc/nginx/bin/openresty",
        f"{p}/stage/usr",
        f"{p}/stage/usr/local",
        f"{p}/stage/usr/local/lib",
        f"{p}/stage/usr/local/lib/libx.so",
        f"{p}/stage/usr/local/lib/libx.so.1",
        f"{p}/stage/usr/sbin",
        f"{p}/stage/usr/sbin/nginx",
    }

    entries = _read_entries(bundle_path)
    manifest = read_bundle_manifest(bundle_path)
    assert manifest == json.loads(_data(entries, "bundle.json"))
    assert set(manifest) == {
        "format",
        "package_version",
        "created_at",
        "generation",
        "meta_sha256",
        "marker_sha256",
    }
    assert manifest["format"] == BUNDLE_FORMAT == 1
    assert manifest["generation"] == built.gen.gen_id
    marker_bytes = _data(entries, f"workspace/{WORKSPACE_MARKER}")
    meta_bytes = _data(entries, f"{p}/meta.json")
    assert manifest["marker_sha256"] == _sha256(marker_bytes)
    assert manifest["meta_sha256"] == _sha256(meta_bytes)
    assert meta_bytes == built.gen.meta_path.read_bytes()
    assert read_bundle_meta(bundle_path) == built.gen.load_meta()

    marker = json.loads(marker_bytes)
    assert marker == {
        "owner": "nginx_install",
        "format_version": FORMAT_VERSION,
        "created_at": manifest["created_at"],
        "current": built.gen.gen_id,
        "generations": [built.gen.gen_id],
    }


def test_bundle_file_mode_and_part_file(built: Built, tmp_path: Path) -> None:
    out = tmp_path / "bundle.tar.gz"
    out.write_bytes(b"stale bundle")
    old_umask = os.umask(0o077)
    try:
        assert write_bundle(built.ws, built.gen, out) == out
    finally:
        os.umask(old_umask)

    assert stat.S_IMODE(out.stat().st_mode) == 0o644
    assert list(tmp_path.glob("*.part")) == []
    assert read_bundle_manifest(out)["generation"] == built.gen.gen_id


def test_write_failure_removes_part_file(
    built: Built, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    out = tmp_path / "bundle.tar.gz"
    out.write_bytes(b"previous bundle")

    def fail(fd: int) -> None:
        part = tmp_path / "bundle.tar.gz.part"
        assert stat.S_IMODE(part.stat().st_mode) == 0o600
        raise OSError("disk full")

    monkeypatch.setattr(os, "fsync", fail)
    with pytest.raises(OSError, match="disk full"):
        write_bundle(built.ws, built.gen, out)

    assert out.read_bytes() == b"previous bundle"
    assert list(tmp_path.glob("*.part")) == []


@pytest.mark.parametrize("entry", ["fifo", "logs_symlink", "stray_stage_symlink"])
def test_write_refuses_unpackable_entries_and_removes_part(
    built: Built, tmp_path: Path, entry: str
) -> None:
    if entry == "fifo":
        os.mkfifo(built.gen.logs_dir / "pipe")
        match = "only regular files, directories and symlinks"
    elif entry == "logs_symlink":
        os.symlink("/etc/passwd", built.gen.logs_dir / "passwd")
        match = "outside stage"
    else:
        os.symlink("/etc/shadow", built.gen.stage_dir / "usr" / "sbin" / "shadow")
        match = "staged_files"
    out = tmp_path / "bundle.tar.gz"

    with pytest.raises(BundleError, match=match):
        write_bundle(built.ws, built.gen, out)

    assert not out.exists()
    assert list(tmp_path.glob("*.part")) == []


# --- extracting --------------------------------------------------------------


def test_tampered_file_rejected(built: Built, bundle_path: Path, sandbox: Sandbox) -> None:
    nginx = f"{built.prefix}/stage/usr/sbin/nginx"
    bad = _tamper(bundle_path, lambda entries: _replace(entries, nginx, b"evil-nginx"))

    root = extract_bundle(bad, sandbox.dest)

    generation = Workspace.open_or_create(root, allow_create=False).get_current_generation()
    assert generation is not None
    with pytest.raises(WorkspaceError, match="digest mismatch"):
        cli._validate_prebuilt(generation, built.cfg)


def test_setuid_bits_dropped(built: Built, bundle_path: Path, sandbox: Sandbox) -> None:
    nginx = f"{built.prefix}/stage/usr/sbin/nginx"

    def setuid(entries: list[Entry]) -> list[Entry]:
        for info, _ in entries:
            if info.name == nginx:
                info.mode = 0o4755
        return entries

    root = extract_bundle(_tamper(bundle_path, setuid), sandbox.dest)

    staged = root / "generations" / built.gen.gen_id / "stage" / "usr" / "sbin" / "nginx"
    assert stat.S_IMODE(staged.stat().st_mode) == 0o755


@pytest.mark.parametrize("variant", ["unlisted", "other_target"])
def test_symlink_not_in_inventory_rejected(
    built: Built, bundle_path: Path, sandbox: Sandbox, variant: str
) -> None:
    if variant == "unlisted":
        link = _member(
            f"{built.prefix}/stage/usr/sbin/shadow", tarfile.SYMTYPE, linkname="/etc/shadow"
        )
        edit = _add(link)
    else:
        # A listed symlink whose target differs from the inventory's.
        name = f"{built.prefix}/stage/usr/local/lib/libx.so"

        def edit(entries: list[Entry]) -> list[Entry]:
            for info, _ in entries:
                if info.name == name:
                    info.linkname = "/etc/shadow"
            return entries

    _assert_rejected(_tamper(bundle_path, edit), sandbox, "staged_files")


@pytest.mark.parametrize("where", ["logs/link", "link", "../../link"])
def test_symlink_outside_stage_rejected(
    built: Built, bundle_path: Path, sandbox: Sandbox, where: str
) -> None:
    # "link" sits in the generation directory, "../../link" in workspace/.
    name = os.path.normpath(f"{built.prefix}/{where}")
    link = _member(name, tarfile.SYMTYPE, linkname=str(sandbox.outside))
    bad = _tamper(bundle_path, _add(link))

    _assert_rejected(bad, sandbox, "is outside stage/")


@pytest.mark.parametrize(
    "name",
    [
        "workspace/../evil",
        "workspace/../../evil",
        "workspace/generations/{gen}/stage/../../../../../evil",
        "workspace/generations/{gen}/stage/./usr/evil",
        "workspace//evil",
    ],
)
def test_path_traversal_rejected(
    built: Built, bundle_path: Path, sandbox: Sandbox, name: str
) -> None:
    bad = _tamper(bundle_path, _add(_member(name.format(gen=built.gen.gen_id), data=b"x")))

    _assert_rejected(bad, sandbox, "unsafe member path")


def test_absolute_member_rejected(bundle_path: Path, sandbox: Sandbox) -> None:
    target = sandbox.outside / "evil"
    bad = _tamper(bundle_path, _add(_member(str(target), data=b"x")))
    assert any(info.name == str(target) for info, _ in _read_entries(bad))

    _assert_rejected(bad, sandbox, "absolute member path")


@pytest.mark.parametrize(
    "kind",
    [tarfile.CHRTYPE, tarfile.BLKTYPE, tarfile.FIFOTYPE, tarfile.LNKTYPE, tarfile.CONTTYPE],
)
def test_device_node_rejected(
    built: Built, bundle_path: Path, sandbox: Sandbox, kind: bytes
) -> None:
    info, _ = _member(f"{built.prefix}/stage/dev/node", kind)
    if kind == tarfile.LNKTYPE:
        info.linkname = f"{built.prefix}/stage/usr/sbin/nginx"
    bad = _tamper(bundle_path, _add((info, None)))
    assert any(i.name == info.name and i.type == kind for i, _ in _read_entries(bad))

    _assert_rejected(bad, sandbox, "only regular files, directories and symlinks")


@pytest.mark.parametrize("fmt", [2, True, "1"])
def test_unknown_format_rejected(bundle_path: Path, sandbox: Sandbox, fmt: object) -> None:
    def edit(entries: list[Entry]) -> list[Entry]:
        return _edit_json(entries, "bundle.json", lambda m: m.update(format=fmt))

    bad = _tamper(bundle_path, edit, rehash=False)

    with pytest.raises(BundleError, match="unsupported bundle format"):
        read_bundle_manifest(bad)
    with pytest.raises(BundleError, match="unsupported bundle format"):
        read_bundle_meta(bad)
    _assert_rejected(bad, sandbox, "unsupported bundle format")


def test_meta_hash_mismatch_rejected(built: Built, bundle_path: Path, sandbox: Sandbox) -> None:
    def edit(entries: list[Entry]) -> list[Entry]:
        return _edit_json(
            entries, f"{built.prefix}/meta.json", lambda meta: meta.update(state="evil")
        )

    bad = _tamper(bundle_path, edit, rehash=False)

    assert read_bundle_manifest(bad)["generation"] == built.gen.gen_id
    with pytest.raises(BundleError, match="meta_sha256"):
        read_bundle_meta(bad)
    _assert_rejected(bad, sandbox, "meta_sha256")


def test_marker_hash_mismatch_rejected(
    built: Built, bundle_path: Path, sandbox: Sandbox
) -> None:
    def edit(entries: list[Entry]) -> list[Entry]:
        return _edit_json(
            entries, f"workspace/{WORKSPACE_MARKER}", lambda m: m.update(created_at="x")
        )

    _assert_rejected(_tamper(bundle_path, edit, rehash=False), sandbox, "marker_sha256")


@pytest.mark.parametrize(
    "change",
    [{"current": "gen-other"}, {"generations": ["{gen}", "gen-other"]}, {"owner": "x"}],
)
def test_marker_must_publish_only_the_bundled_generation(
    built: Built, bundle_path: Path, sandbox: Sandbox, change: dict
) -> None:
    gen_id = built.gen.gen_id
    resolved = json.loads(json.dumps(change).replace("{gen}", gen_id))

    def edit(entries: list[Entry]) -> list[Entry]:
        return _edit_json(entries, f"workspace/{WORKSPACE_MARKER}", lambda m: m.update(resolved))

    _assert_rejected(_tamper(bundle_path, edit), sandbox, "marker")


def test_oversized_json_member_rejected(
    bundle_path: Path, sandbox: Sandbox, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(bundle, "_MAX_JSON_BYTES", 64)

    with pytest.raises(BundleError, match="too large"):
        read_bundle_manifest(bundle_path)
    _assert_rejected(bundle_path, sandbox, "too large")


def test_truncated_bundle_rejected(bundle_path: Path, sandbox: Sandbox, tmp_path: Path) -> None:
    raw = bundle_path.read_bytes()
    truncated = tmp_path / "truncated.tar.gz"
    truncated.write_bytes(raw[: len(raw) // 2])
    not_gzip = tmp_path / "plain.tar.gz"
    not_gzip.write_bytes(b"this is not a gzip file" * 100)

    for bad in (truncated, not_gzip):
        with pytest.raises(BundleError, match="corrupt or truncated"):
            read_bundle_manifest(bad)
        with pytest.raises(BundleError, match="corrupt or truncated"):
            read_bundle_meta(bad)
        _assert_rejected(bad, sandbox, "corrupt or truncated")


# --- extraction rulings: parents, duplicates and the layout --------------------


@pytest.mark.parametrize("variant", ["symlink_parent", "symlink_grandparent", "file_parent"])
def test_member_under_non_directory_rejected(
    built: Built, bundle_path: Path, sandbox: Sandbox, variant: str
) -> None:
    stage = f"{built.prefix}/stage"
    if variant == "file_parent":
        edit = _add(_member(f"{stage}/usr/sbin/nginx/evil", data=b"x"))
    else:
        # The symlink is listed in staged_files, as a hostile builder would
        # list it, and points outside dest; nothing may be written through it.
        under = "evil" if variant == "symlink_parent" else "sub/evil"
        edit = _chain(
            _add_inventory_symlink(built, "/usr/lib/escape", str(sandbox.outside)),
            _add(
                _member(f"{stage}/usr/lib/escape", tarfile.SYMTYPE, linkname=str(sandbox.outside)),
                _member(f"{stage}/usr/lib/escape/{under}", data=b"x"),
            ),
        )

    _assert_rejected(_tamper(bundle_path, edit), sandbox, "not a directory")


def test_directory_replaced_by_later_member_rejected(
    built: Built, bundle_path: Path, sandbox: Sandbox
) -> None:
    # The file implies the directory usr/lib/escape; the symlink then claims that name.
    stage = f"{built.prefix}/stage"
    edit = _chain(
        _add_inventory_symlink(built, "/usr/lib/escape", str(sandbox.outside)),
        _add(
            _member(f"{stage}/usr/lib/escape/evil", data=b"x"),
            _member(f"{stage}/usr/lib/escape", tarfile.SYMTYPE, linkname=str(sandbox.outside)),
        ),
    )

    _assert_rejected(_tamper(bundle_path, edit), sandbox, "replace the directory")


@pytest.mark.parametrize("variant", ["file", "manifest", "dir_then_symlink"])
def test_duplicate_member_rejected(
    built: Built, bundle_path: Path, sandbox: Sandbox, variant: str
) -> None:
    if variant == "file":
        edit = _add(_member(f"{built.prefix}/stage/usr/sbin/nginx", data=b"evil", mode=0o755))
    elif variant == "manifest":
        edit = lambda entries: entries + [
            (tarfile.TarInfo("bundle.json"), _data(entries, "bundle.json"))
        ]
    else:
        edit = _chain(
            _add_inventory_symlink(built, "/usr/local", str(sandbox.outside)),
            _add(
                _member(f"{built.prefix}/stage/usr/local", tarfile.SYMTYPE, linkname=str(sandbox.outside))
            ),
        )
    bad = _tamper(bundle_path, edit)

    if variant == "manifest":
        with pytest.raises(BundleError, match="duplicate"):
            read_bundle_manifest(bad)
    _assert_rejected(bad, sandbox, "duplicate")


_FOREIGN = "not to the bundled generation"
_UNEXPECTED = "unexpected bundle member"


@pytest.mark.parametrize(
    "name, kind, match",
    [
        ("workspace/generations/gen-other/stage/usr/sbin/nginx", tarfile.REGTYPE, _FOREIGN),
        ("workspace/generations/gen-other", tarfile.DIRTYPE, _FOREIGN),
        ("workspace/generations/evil", tarfile.REGTYPE, _FOREIGN),
        (f"workspace/{WORKSPACE_LOCK}", tarfile.REGTYPE, _UNEXPECTED),
        ("workspace/evil", tarfile.REGTYPE, _UNEXPECTED),
        ("workspace/generations/{gen}/nginx/objs/nginx", tarfile.REGTYPE, _UNEXPECTED),
        ("workspace/generations/{gen}/meta.json.bak", tarfile.REGTYPE, _UNEXPECTED),
        ("evil", tarfile.REGTYPE, _UNEXPECTED),
        ("workspace/generations/{gen}/stage", tarfile.REGTYPE, "must be a directory"),
        ("workspace/generations/{gen}/logs", tarfile.REGTYPE, "must be a directory"),
    ],
)
def test_member_outside_bundled_generation_rejected(
    built: Built, bundle_path: Path, sandbox: Sandbox, name: str, kind: bytes, match: str
) -> None:
    name = name.format(gen=built.gen.gen_id)
    entries = [e for e in _read_entries(bundle_path) if e[0].name != name]
    bad = _write_entries(
        bundle_path.with_name("tampered.tar.gz"), entries + [_member(name, kind, data=b"x")]
    )

    _assert_rejected(bad, sandbox, match)


def test_extract_refuses_to_overwrite(bundle_path: Path, sandbox: Sandbox) -> None:
    (sandbox.dest / "workspace").mkdir()

    with pytest.raises(BundleError, match="File exists"):
        extract_bundle(bundle_path, sandbox.dest)

    sandbox.assert_untouched()
    assert list((sandbox.dest / "workspace").iterdir()) == []


# --- fix round 1: secrets, the exception contract, gzip trailer, limits, .part --


SECRET = "mm-license-Zq7xK2pLw9"


def _exception_texts(exc: BaseException | None) -> list[str]:
    texts: list[str] = []
    while exc is not None:
        texts += [str(exc), repr(exc)]
        exc = exc.__cause__ or exc.__context__
    return texts


@pytest.mark.parametrize(
    "where",
    [
        "staged_file",
        "split_across_reads",
        "log_file",
        "symlink_target",
        "unlisted_symlink_target",
        "meta",
        "path",
    ],
)
def test_write_refuses_forbidden_values(built: Built, tmp_path: Path, where: str) -> None:
    gen, stage = built.gen, built.gen.stage_dir
    member = f"{built.prefix}/stage/etc/nginx/geoip.conf"
    if where == "staged_file":
        (stage / "etc" / "nginx" / "geoip.conf").write_text(f"LicenseKey {SECRET}\n")
    elif where == "split_across_reads":
        # tarfile copies a member in 16 KiB reads; the value straddles the first boundary.
        member = f"{built.prefix}/stage/usr/sbin/data.bin"
        (stage / "usr" / "sbin" / "data.bin").write_bytes(
            b"a" * (16 * 1024 - 5) + SECRET.encode() + b"b" * 100
        )
    elif where == "log_file":
        member = f"{built.prefix}/logs/configure.log"
        (gen.logs_dir / "configure.log").write_text(f"MAXMIND_LICENSE_KEY={SECRET}\n")
    elif where == "symlink_target":
        # Listed in staged_files, so meta.json holds the value too; the symlink is named.
        member = f"{built.prefix}/stage/usr/local/lib/libgeo.so"
        target = f"/opt/{SECRET}/libgeo.so"
        os.symlink(target, stage / "usr" / "local" / "lib" / "libgeo.so")
        meta = gen.load_meta()
        meta["staged_files"]["/usr/local/lib/libgeo.so"] = {
            "kind": "symlink",
            "link_target": target,
        }
        gen.save_meta(meta)
    elif where == "unlisted_symlink_target":
        # Not in staged_files: the inventory check must not quote the target.
        member = f"{built.prefix}/stage/usr/local/lib/libgeo.so"
        os.symlink(f"/opt/{SECRET}/libgeo.so", stage / "usr" / "local" / "lib" / "libgeo.so")
    elif where == "meta":
        member = f"{built.prefix}/meta.json"
        meta = gen.load_meta()
        meta["note"] = SECRET
        gen.save_meta(meta)
    else:
        member = f"{built.prefix}/stage/usr/sbin/"
        (stage / "usr" / "sbin" / f"{SECRET}.txt").write_text("x")
    out = tmp_path / "bundle.tar.gz"

    with pytest.raises(BundleError, match=re.escape(member)) as excinfo:
        write_bundle(
            built.ws, gen, out, forbidden_values=iter(["", "absent-value", SECRET])
        )

    assert not any(SECRET in text for text in _exception_texts(excinfo.value))
    assert not out.exists()
    assert list(tmp_path.glob("*.part")) == []


def test_write_ignores_empty_and_absent_forbidden_values(
    built: Built, tmp_path: Path, sandbox: Sandbox
) -> None:
    out = write_bundle(
        built.ws, built.gen, tmp_path / "b.tar.gz", forbidden_values=["", "absent-value"]
    )

    extract_bundle(out, sandbox.dest)


def test_scanning_reader_finds_a_value_split_across_small_reads() -> None:
    scanner = bundle._SecretScanner([SECRET])
    reader = bundle._ScanningReader(
        io.BytesIO(b"xx" + SECRET.encode() + b"yy"), scanner, "some/member"
    )

    with pytest.raises(BundleError, match="some/member"):
        while reader.read(3):
            pass
    clean = bundle._ScanningReader(io.BytesIO(SECRET.encode()[:-1] * 3), scanner, "m")
    assert clean.read(4) and clean.read() is not None


@pytest.mark.parametrize(
    "where",
    [
        "data",
        "split_across_reads",
        "path",
        "symlink_target",
        "hard_link_target",
        "pax_record",
        "owner_name",
    ],
)
def test_scan_bundle_for_secrets_names_the_member(tmp_path: Path, where: str) -> None:
    member = "workspace/generations/g/stage/etc/nginx/geoip.conf"
    entry = _member(member, data=b"no secret here\n")
    if where == "data":
        entry = _member(member, data=f"LicenseKey {SECRET}\n".encode())
    elif where == "split_across_reads":
        # The scan reads 1 MiB at a time; the value straddles the first boundary.
        data = b"a" * ((1 << 20) - 5) + SECRET.encode() + b"b" * 100
        entry = _member(member, data=data)
    elif where == "path":
        entry = _member(f"workspace/{SECRET}.conf", data=b"x")
        member = "workspace/***.conf"
    elif where == "symlink_target":
        entry = _member(member, tarfile.SYMTYPE, linkname=f"/opt/{SECRET}/geoip.conf")
    elif where == "hard_link_target":
        entry = _member(member, tarfile.LNKTYPE, linkname=f"workspace/{SECRET}")
    elif where == "pax_record":
        entry[0].pax_headers = {"comment": SECRET}
    else:
        entry[0].uname = SECRET
    bad = _write_entries(
        tmp_path / "bad.tar.gz", [_member("bundle.json", data=b"{}"), entry]
    )

    with pytest.raises(BundleError, match=re.escape(member)) as excinfo:
        bundle.scan_bundle_for_secrets(bad, forbidden_values=["", "absent-value", SECRET])

    assert not any(SECRET in text for text in _exception_texts(excinfo.value))


ACCOUNT_ID = "735193"


@pytest.mark.parametrize(
    "text",
    [
        f"AccountID {ACCOUNT_ID}\n",
        f"accountid\t{ACCOUNT_ID}\n",
        f"account_id: {ACCOUNT_ID}\n",
        f"account_id: '{ACCOUNT_ID}'\n",
        f'{{"account_id": "{ACCOUNT_ID}"}}',
        f'{{"Account_ID":{ACCOUNT_ID}}}',
        f"ACCOUNT_ID = {ACCOUNT_ID}\n",
        f"MAXMIND_ID={ACCOUNT_ID}\n",
        f'{{"account_id":\n    "{ACCOUNT_ID}"\n}}',
        f'"account_id":{" " * 1000}{ACCOUNT_ID}',
        f"geoip_account_id: {ACCOUNT_ID}",
        f"AccountID {ACCOUNT_ID}",  # at the very end of the file
        # The scan reads 1 MiB at a time; the boundary falls inside the value.
        "x" * ((1 << 20) - 13) + f"\nAccountID {ACCOUNT_ID}\n",
    ],
    ids=[
        "geoip_conf", "tab", "yaml", "yaml_quoted", "json_string", "json_number",
        "env_spaced", "maxmind_id", "json_newline", "thousand_spaces", "prefixed_key",
        "at_eof", "split_across_reads",
    ],
)
def test_scan_bundle_for_secrets_refuses_an_account_id_given_as_an_account_value(
    tmp_path: Path, text: str
) -> None:
    member = "workspace/generations/g/stage/etc/GeoIP.conf"
    bad = _write_entries(tmp_path / "bad.tar.gz", [_member(member, data=text.encode())])

    with pytest.raises(BundleError, match=re.escape(member)) as excinfo:
        bundle.scan_bundle_for_secrets(bad, forbidden_values=[], account_ids=["", ACCOUNT_ID])

    assert not any(ACCOUNT_ID in text for text in _exception_texts(excinfo.value))


def test_scan_bundle_for_secrets_accepts_the_account_digits_elsewhere(tmp_path: Path) -> None:
    text = (
        f"built {ACCOUNT_ID} objects in {ACCOUNT_ID} ms\n"
        f"AccountID {ACCOUNT_ID}0\n"  # another account
        f"AccountID 1{ACCOUNT_ID}\n"
        f"user_id: {ACCOUNT_ID}\n"
        f"account: {ACCOUNT_ID}\n"
        f"account_ids: [{ACCOUNT_ID}]\n"
        f"account_id:: {ACCOUNT_ID}\n"  # two separators
    )
    # A longer id, split before its last digit by the scan's 1 MiB read
    # boundary: the first read alone must not count as the account.
    line = f"AccountID {ACCOUNT_ID}"
    text += "x" * ((1 << 20) - len(text) - len(line) - 1) + "\n" + line + "9\n"
    clean = _write_entries(tmp_path / "clean.tar.gz", [_member("notes.txt", data=text.encode())])

    bundle.scan_bundle_for_secrets(clean, forbidden_values=[SECRET], account_ids=[ACCOUNT_ID])


def _account_matches(chunks: list[bytes], ids: list[str]) -> list[tuple[int, int]]:
    matcher = bundle.AccountMatcher(ids)
    found = [span for chunk in chunks for span in matcher.feed(chunk)]
    return found + matcher.close()


@pytest.mark.parametrize(
    "text",
    [
        f"AccountID {ACCOUNT_ID}\n",
        f'"account_id":\n\t "{ACCOUNT_ID}",',
        f"MaxMind_ID ={' ' * 1000}'{ACCOUNT_ID}'",
        f"x accountid{ACCOUNT_ID}",
    ],
    ids=["geoip_conf", "json_newline", "thousand_spaces", "no_separator"],
)
def test_account_matcher_finds_the_value_split_at_every_position(text: str) -> None:
    data = text.encode()
    start = data.index(ACCOUNT_ID.encode())
    for cut in range(len(data) + 1):
        assert _account_matches([data[:cut], data[cut:]], ["4", ACCOUNT_ID]) == [
            (start, start + len(ACCOUNT_ID))
        ], cut
    assert _account_matches([data[i : i + 1] for i in range(len(data))], [ACCOUNT_ID]) == [
        (start, start + len(ACCOUNT_ID))
    ]


@pytest.mark.parametrize(
    "text",
    [
        f"AccountID {ACCOUNT_ID}0\n",  # a longer, different id
        f"AccountID 1{ACCOUNT_ID}\n",
        f"{ACCOUNT_ID} AccountID\n",
        f"account_id:= {ACCOUNT_ID}\n",
        f"account_id: x{ACCOUNT_ID}\n",
        f"user_id: {ACCOUNT_ID}\n",
    ],
)
def test_account_matcher_ignores_other_numbers(text: str) -> None:
    data = text.encode()
    for cut in range(len(data) + 1):
        assert _account_matches([data[:cut], data[cut:]], [ACCOUNT_ID]) == [], cut


def test_account_matcher_waits_for_the_byte_after_the_digits() -> None:
    matcher = bundle.AccountMatcher([ACCOUNT_ID])

    assert matcher.feed(f"AccountID {ACCOUNT_ID}".encode()) == []
    assert matcher.pending == len("AccountID ")
    assert matcher.feed(b"0") == []  # 7351930: another account
    assert matcher.close() == []

    other = bundle.AccountMatcher([ACCOUNT_ID])
    assert other.feed(f"AccountID {ACCOUNT_ID}".encode()) == []
    assert other.feed(b"\n") == [(10, 16)]


def test_redact_account_ids() -> None:
    text = f"AccountID {ACCOUNT_ID}\nseen {ACCOUNT_ID} times\n\"account_id\":\n {ACCOUNT_ID}"
    assert bundle.redact_account_ids(text, [ACCOUNT_ID]) == (
        f"AccountID ***\nseen {ACCOUNT_ID} times\n\"account_id\":\n ***"
    )
    assert bundle.redact_account_ids(text, []) == text


def test_account_matcher_lets_go_of_a_run_too_long_to_be_an_id() -> None:
    matcher = bundle.AccountMatcher(["42", ACCOUNT_ID])

    assert matcher.feed(b"AccountID 735") == []
    assert matcher.pending == len("AccountID ")
    assert matcher.feed(b"1937") == []  # seven digits: longer than any id
    assert matcher.pending is None
    assert matcher.feed(b"0" * (1 << 20)) == []  # the rest of the run is skipped
    assert matcher.pending is None
    data = f"\nAccountID {ACCOUNT_ID}\n".encode()
    start = (1 << 20) + len("AccountID 7351937\nAccountID ")
    assert matcher.feed(data) == [(start, start + len(ACCOUNT_ID))]
    assert matcher.close() == []


# A value that overlaps the account key: replaced first, it would hide the key
# and leave the id after it on show.
_OVERLAPPING = "s3cr3t-Account"


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        (f"token {_OVERLAPPING}_ID: {ACCOUNT_ID} end", "token ***_ID: *** end"),
        ("xabcdefx", "x***x"),  # two values that overlap each other
        (f"{_OVERLAPPING}{_OVERLAPPING} AccountID {ACCOUNT_ID}", "****** AccountID ***"),
    ],
    ids=["value_over_the_key", "overlapping_values", "adjacent"],
)
def test_redaction_matches_values_and_account_ids_in_the_original_text(
    text: str, expected: str
) -> None:
    values = [_OVERLAPPING, "abcd", "cdef"]

    assert bundle.redact_secrets(text, values, [ACCOUNT_ID]) == expected


def test_refusal_naming_a_value_over_the_account_key_shows_neither(tmp_path: Path) -> None:
    name = f"{_OVERLAPPING}_ID={ACCOUNT_ID}.txt"
    path = _write_entries(tmp_path / "b.tar.gz", [_member(name, data=b"fine\n")])

    with pytest.raises(BundleError) as excinfo:
        bundle.scan_bundle_for_secrets(
            path, forbidden_values=[_OVERLAPPING], account_ids=[ACCOUNT_ID]
        )

    for text in (str(excinfo.value), repr(excinfo.value)):
        assert _OVERLAPPING not in text and ACCOUNT_ID not in text
    assert "***_ID=***.txt" in str(excinfo.value)


@pytest.mark.parametrize(
    "where", ["data", "split_across_reads", "path", "symlink_target", "account_value"]
)
def test_scan_tree_for_secrets_names_the_file(tmp_path: Path, where: str) -> None:
    root = tmp_path / "logs"
    (root / "g1").mkdir(parents=True)
    (root / "g1" / "other.log").write_text(f"fine, {ACCOUNT_ID} lines\n")
    target, shown = root / "g1" / "build.log", "g1/build.log"
    if where == "data":
        target.write_text(f"LicenseKey {SECRET}\n")
    elif where == "split_across_reads":
        target.write_bytes(b"a" * ((1 << 20) - 5) + SECRET.encode() + b"b" * 100)
    elif where == "path":
        (root / "g1" / f"{SECRET}.log").write_text("x")
        shown = "g1/***.log"
    elif where == "symlink_target":
        (root / "g1" / "link").symlink_to(f"/opt/{SECRET}/build.log")
        shown = "g1/link"
    else:
        target.write_text(f"AccountID {ACCOUNT_ID}\n")

    with pytest.raises(BundleError, match=re.escape(shown)) as excinfo:
        bundle.scan_tree_for_secrets(
            root, forbidden_values=["", SECRET], account_ids=[ACCOUNT_ID]
        )

    texts = _exception_texts(excinfo.value)
    assert "Refusing to keep" in texts[0]
    assert not any(SECRET in text or ACCOUNT_ID in text for text in texts)


def test_scan_tree_for_secrets_passes_a_clean_tree(tmp_path: Path) -> None:
    root = tmp_path / "logs"
    (root / "g1" / "deeper").mkdir(parents=True)
    (root / "g1" / "build.log").write_text(f"built {ACCOUNT_ID} objects\n")
    (root / "g1" / "deeper" / "make.log").write_bytes(b"\x00\xff binary\n")
    outside = tmp_path / "outside.txt"
    outside.write_text(f"LicenseKey {SECRET}\n")
    (root / "g1" / "link").symlink_to(outside)  # never followed

    bundle.scan_tree_for_secrets(root, forbidden_values=[SECRET], account_ids=[ACCOUNT_ID])
    bundle.scan_tree_for_secrets(tmp_path / "missing", forbidden_values=[])  # nothing to find
    with pytest.raises(BundleError, match="Cannot read"):
        bundle.scan_tree_for_secrets(tmp_path / "missing", forbidden_values=[SECRET])


def test_scan_bundle_for_secrets_passes_a_clean_bundle_and_refuses_garbage(
    bundle_path: Path, tmp_path: Path
) -> None:
    bundle.scan_bundle_for_secrets(bundle_path, forbidden_values=["", "absent-value"])
    bundle.scan_bundle_for_secrets(tmp_path / "missing", forbidden_values=[""])  # nothing to find

    garbage = tmp_path / "garbage.tar.gz"
    garbage.write_bytes(b"not a bundle")
    with pytest.raises(BundleError, match="corrupt or truncated"):
        bundle.scan_bundle_for_secrets(garbage, forbidden_values=[SECRET])
    with pytest.raises(BundleError, match="Cannot read bundle"):
        bundle.scan_bundle_for_secrets(tmp_path / "missing", forbidden_values=[SECRET])


# Deep enough to exhaust the parser's stack on 3.12 (a recursion limit) and on
# 3.14+ (a stack-size limit), and still far below the 64 MiB member limit.
_NESTED = b"[" * 2_000_000 + b"]" * 2_000_000


@pytest.fixture
def nested_json_overflows() -> None:
    try:
        json.loads(_NESTED)
    except RecursionError:
        return
    pytest.skip("this interpreter parses the nested JSON without a RecursionError")


@pytest.mark.usefixtures("nested_json_overflows")
@pytest.mark.parametrize("which", ["manifest", "meta", "marker"])
def test_deeply_nested_json_is_a_bundle_error(
    built: Built, bundle_path: Path, sandbox: Sandbox, which: str
) -> None:
    if which == "manifest":
        # Keep a valid format so the manifest itself is what fails to parse.
        bad = _tamper(
            bundle_path, lambda e: _replace(e, "bundle.json", _NESTED), rehash=False
        )
        reader = read_bundle_manifest
    else:
        name = f"{built.prefix}/meta.json" if which == "meta" else f"workspace/{WORKSPACE_MARKER}"
        bad = _tamper(bundle_path, lambda e: _replace(e, name, _NESTED))
        reader = read_bundle_meta if which == "meta" else read_bundle_manifest

    if which != "marker":
        with pytest.raises(BundleError, match="not valid JSON") as excinfo:
            reader(bad)
        assert isinstance(excinfo.value.__cause__, RecursionError)
    _assert_rejected(bad, sandbox, "not valid JSON")


@pytest.mark.usefixtures("nested_json_overflows")
def test_write_refuses_deeply_nested_meta(built: Built, tmp_path: Path) -> None:
    built.gen.meta_path.write_bytes(_NESTED)

    with pytest.raises(BundleError, match="Invalid generation metadata") as excinfo:
        write_bundle(built.ws, built.gen, tmp_path / "b.tar.gz")
    assert isinstance(excinfo.value.__cause__, RecursionError)


def test_deferred_close_error_is_a_bundle_error(
    bundle_path: Path, sandbox: Sandbox, monkeypatch: pytest.MonkeyPatch
) -> None:
    real_close = os.close

    def close_then_fail(fd: int) -> None:
        real_close(fd)
        raise OSError(errno.EIO, "deferred write error")

    monkeypatch.setattr(os, "close", close_then_fail)
    with pytest.raises(
        BundleError, match="Cannot extract bundle member .*deferred write error"
    ) as excinfo:
        extract_bundle(bundle_path, sandbox.dest)
    monkeypatch.undo()

    assert isinstance(excinfo.value.__cause__, OSError)
    assert excinfo.value.__cause__.errno == errno.EIO
    sandbox.assert_untouched()


@pytest.mark.parametrize("kind", ["missing", "directory"])
def test_unreadable_bundle_is_a_bundle_error(
    tmp_path: Path, sandbox: Sandbox, kind: str
) -> None:
    path = tmp_path / "bundle.tar.gz"
    if kind == "directory":
        path.mkdir()

    for call in (read_bundle_manifest, read_bundle_meta):
        with pytest.raises(BundleError, match="Cannot read bundle") as excinfo:
            call(path)
        assert isinstance(excinfo.value.__cause__, OSError)
    _assert_rejected(path, sandbox, "Cannot read bundle")


def test_read_error_inside_bundle_is_a_bundle_error(
    bundle_path: Path, sandbox: Sandbox, monkeypatch: pytest.MonkeyPatch
) -> None:
    class FailingReader(io.RawIOBase):
        def readable(self) -> bool:
            return True

        def readinto(self, buffer: object) -> int:
            raise OSError(errno.EIO, "media error")

    monkeypatch.setattr(tarfile.TarFile, "extractfile", lambda self, member: FailingReader())

    with pytest.raises(BundleError, match="Cannot read bundle.*media error") as excinfo:
        read_bundle_manifest(bundle_path)
    assert isinstance(excinfo.value.__cause__, OSError)
    _assert_rejected(bundle_path, sandbox, "Cannot read bundle")


@pytest.mark.parametrize("damage", ["no_trailer", "no_isize", "bad_crc"])
def test_damaged_gzip_trailer_rejected(
    bundle_path: Path, sandbox: Sandbox, tmp_path: Path, damage: str
) -> None:
    # An interrupted finalisation leaves complete tar data but no gzip trailer.
    raw = bytearray(bundle_path.read_bytes())
    if damage == "no_trailer":
        raw = raw[:-8]
    elif damage == "no_isize":
        raw = raw[:-4]
    else:
        raw[-8] ^= 0xFF
    bad = tmp_path / "damaged.tar.gz"
    bad.write_bytes(bytes(raw))
    with tarfile.open(bad, "r:gz") as tf:
        assert len(tf.getmembers()) == len(_read_entries(bundle_path))

    for call in (read_bundle_manifest, read_bundle_meta):
        with pytest.raises(BundleError, match="corrupt or truncated"):
            call(bad)
    _assert_rejected(bad, sandbox, "corrupt or truncated")


def test_writer_applies_the_reader_json_limit(
    built: Built, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    limit = len(built.gen.meta_path.read_bytes())
    assert limit > 2000  # meta.json is the largest JSON member

    monkeypatch.setattr(bundle, "_MAX_JSON_BYTES", limit)
    at_limit = write_bundle(built.ws, built.gen, tmp_path / "at-limit.tar.gz")
    assert read_bundle_meta(at_limit) == built.gen.load_meta()

    monkeypatch.setattr(bundle, "_MAX_JSON_BYTES", limit - 1)
    over = tmp_path / "over.tar.gz"
    with pytest.raises(BundleError, match="too large"):
        write_bundle(built.ws, built.gen, over)
    assert not over.exists()
    assert list(tmp_path.glob("*.part")) == []


def test_existing_part_file_is_refused(built: Built, tmp_path: Path) -> None:
    out = tmp_path / "bundle.tar.gz"
    part = tmp_path / "bundle.tar.gz.part"
    part.write_bytes(b"another pack's output")

    with pytest.raises(BundleError, match=re.escape(str(part))):
        write_bundle(built.ws, built.gen, out)

    assert part.read_bytes() == b"another pack's output"
    assert not out.exists()


@pytest.mark.parametrize("failing", ["fsync", "fdopen"])
def test_failure_cleanup_spares_a_part_file_it_did_not_create(
    built: Built, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, failing: str
) -> None:
    # The .part file is replaced after its identity was recorded (fdopen runs
    # right after the fstat that records it), then the step fails.
    out = tmp_path / "bundle.tar.gz"
    part = tmp_path / "bundle.tar.gz.part"
    real = getattr(os, failing)
    swapped: list[int] = []

    def swap_then_fail(fd: int, *args: object, **kwargs: object) -> object:
        if not part.exists() or swapped:
            return real(fd, *args, **kwargs)  # fdopen of the files being read
        swapped.append(fd)
        part.rename(tmp_path / "moved")
        part.write_bytes(b"someone else's file")
        raise OSError("disk full")

    monkeypatch.setattr(os, failing, swap_then_fail)
    with pytest.raises(OSError, match="disk full"):
        write_bundle(built.ws, built.gen, out)
    monkeypatch.undo()

    assert swapped
    assert part.read_bytes() == b"someone else's file"
    assert not out.exists()
    with pytest.raises(OSError):
        os.fstat(swapped[0])  # the descriptor was closed


# --- fix round 2: every write_bundle error is scrubbed; the .part file is owned ---


@pytest.mark.parametrize("source", ["message", "chained_cause"])
def test_write_scrubs_forbidden_values_from_its_errors(
    built: Built, tmp_path: Path, source: str
) -> None:
    # The value is in a path outside the bundle, so no member holds it and the
    # first-layer scan cannot refuse it; only the error text would leak it.
    value = "Zq7xK2pLw9-dir"
    if source == "message":
        # The workspace path is quoted by the "inside the generation" refusal.
        out = built.gen.logs_dir / "bundle.tar.gz"
        values = ["prebuilt_ws"]
        value = "prebuilt_ws"
    else:
        # The .part refusal quotes the path and chains the FileExistsError,
        # whose own text holds the path too.
        out_dir = tmp_path / value
        out_dir.mkdir()
        out = out_dir / "bundle.tar.gz"
        (out_dir / "bundle.tar.gz.part").write_bytes(b"another pack")
        values = [value]

    with pytest.raises(BundleError) as excinfo:
        write_bundle(built.ws, built.gen, out, forbidden_values=values)

    assert "***" in str(excinfo.value)
    assert not any(value in text for text in _exception_texts(excinfo.value))
    assert not any(
        value in text
        for link in (excinfo.value.__cause__, excinfo.value.__context__)
        for text in _exception_texts(link)
    )


def test_transient_fstat_failure_leaves_no_part_file(
    built: Built, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    out = tmp_path / "bundle.tar.gz"
    part = tmp_path / "bundle.tar.gz.part"
    real_fstat = os.fstat
    failures: list[int] = []

    def fstat_failing_once_on_part(fd: int) -> os.stat_result:
        # The first fstat after the .part file appears is the one that records it.
        if part.exists() and not failures:
            failures.append(fd)
            raise OSError(errno.EIO, "transient fstat failure")
        return real_fstat(fd)

    monkeypatch.setattr(os, "fstat", fstat_failing_once_on_part)
    with pytest.raises(OSError, match="transient fstat failure"):
        write_bundle(built.ws, built.gen, out)

    assert failures
    assert not part.exists()
    assert not out.exists()
    with pytest.raises(OSError):
        os.fstat(failures[0])  # the descriptor was closed
    assert write_bundle(built.ws, built.gen, out) == out
    assert read_bundle_manifest(out)["generation"] == built.gen.gen_id


# --- fix round 3: one complete secret scan before any other validation --------


@pytest.mark.parametrize("trap", ["fifo", "unlisted_symlink", "symlink_in_logs"])
def test_secret_refusal_precedes_other_diagnostics(
    built: Built, tmp_path: Path, trap: str
) -> None:
    # A staged regular file holds the secret, and another entry would make the
    # validation in _pending_tree refuse the bundle for a different reason.
    gen = built.gen
    (gen.stage_dir / "etc" / "nginx" / "geoip.conf").write_text(f"LicenseKey {SECRET}\n")
    if trap == "fifo":
        os.mkfifo(gen.logs_dir / "pipe")
    elif trap == "unlisted_symlink":
        os.symlink("/etc/shadow", gen.stage_dir / "usr" / "sbin" / "shadow")
    else:
        os.symlink("/etc/passwd", gen.logs_dir / "passwd")
    out = tmp_path / "bundle.tar.gz"
    member = f"{built.prefix}/stage/etc/nginx/geoip.conf"

    with pytest.raises(BundleError) as excinfo:
        write_bundle(built.ws, gen, out, forbidden_values=[SECRET])

    assert str(excinfo.value) == (
        f"Refusing to pack {member}: it contains a value that must not leave "
        "this machine (a secret from the config)"
    )
    assert not any(SECRET in text for text in _exception_texts(excinfo.value))
    assert not out.exists()
    assert list(tmp_path.glob("*.part")) == []


def test_secret_scan_reads_every_file_before_writing(
    built: Built, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    (built.gen.logs_dir / "configure.log").write_text(f"key={SECRET}\n")
    out = tmp_path / "bundle.tar.gz"
    real_open = os.open

    def no_part_before_the_scan(path: object, flags: int, *args: object) -> int:
        assert not str(path).endswith(".part"), "the .part file was opened before the scan"
        return real_open(path, flags, *args)

    monkeypatch.setattr(os, "open", no_part_before_the_scan)
    with pytest.raises(BundleError, match="configure.log: it contains"):
        write_bundle(built.ws, built.gen, out, forbidden_values=[SECRET])


# --- the pack action and install --no-build FILE -----------------------------


@pytest.fixture
def scratch_root(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """An empty directory that tempfile uses, so any leftover temp dir shows."""
    root = tmp_path / "t"
    root.mkdir()
    monkeypatch.setattr(tempfile, "tempdir", str(root))
    return root


def _record_host_actions(monkeypatch: pytest.MonkeyPatch) -> list[tuple[str, dict[str, Any]]]:
    host_actions: list[tuple[str, dict[str, Any]]] = []

    async def _fail_prepare(self: Any, ctx: Context) -> None:
        raise AssertionError("prepare() must not run for install --no-build")

    async def _fail_build(self: Any, ctx: Context) -> None:
        raise AssertionError("build() must not run for install --no-build")

    async def _fake_host_action(self: Any, action: str, payload: dict[str, Any]) -> dict[str, Any]:
        host_actions.append((action, payload))
        return {"status": "ok"}

    monkeypatch.setattr(NginxInstaller, "prepare", _fail_prepare)
    monkeypatch.setattr(NginxInstaller, "build", _fail_build)
    monkeypatch.setattr(Context, "run_host_action", _fake_host_action)
    return host_actions


def _file_state(path: Path) -> tuple[str, int, int, int]:
    st = path.stat()
    return (_sha256(path.read_bytes()), st.st_ino, st.st_mtime_ns, stat.S_IMODE(st.st_mode))


def _snapshot(root: Path, skip: Path | None = None) -> dict[str, tuple[int, int, int]]:
    state: dict[str, tuple[int, int, int]] = {}
    for path in sorted(root.rglob("*")):
        if skip is not None and path.is_relative_to(skip):
            continue
        st = path.lstat()
        state[str(path.relative_to(root))] = (st.st_size, st.st_mtime_ns, st.st_mode)
    return state


def _workspace_state(root: Path) -> dict[str, tuple[int, int, str]]:
    """Every path under root, itself included: its mode, mtime and content or link target."""
    paths = [root]
    for dirpath, dirnames, filenames in os.walk(root):
        paths += [Path(dirpath, name) for name in dirnames + filenames]
    state: dict[str, tuple[int, int, str]] = {}
    for path in paths:
        st = path.lstat()
        if stat.S_ISREG(st.st_mode):
            content = _sha256(path.read_bytes())
        elif stat.S_ISLNK(st.st_mode):
            content = os.readlink(path)
        else:
            content = ""
        state[str(path.relative_to(root))] = (st.st_mode, st.st_mtime_ns, content)
    return state


def _forbid(what: str) -> Callable[..., Any]:
    def forbidden(*args: Any, **kwargs: Any) -> Any:
        raise AssertionError(f"{what}: {args} {kwargs}")

    return forbidden


async def _pack(built: Built, out: Path, *extra: str) -> int:
    argv = ["pack", str(built.ws.root), "-c", str(built.cfg_path), "-o", str(out), *extra]
    return await cli.main(argv)


async def _install(bundle_file: Path, built: Built, *extra: str) -> int:
    argv = ["install", str(bundle_file), "--no-build", "-c", str(built.cfg_path), "-q", *extra]
    return await cli.main(argv)


def _set_build_env(built: Built, **env: Any) -> None:
    """Record the synthetic build machine's build_env, with env's changes."""
    meta = built.gen.load_meta()
    meta["build_env"] = {**synthetic_build_env_for(built.cfg), **env}
    built.gen.save_meta(meta)


def synthetic_build_env_for(cfg: Config) -> dict[str, Any]:
    return synthetic_build_env(SimpleNamespace(cfg=cfg))


async def test_pack_then_install_from_file(
    built: Built,
    tmp_path: Path,
    scratch_root: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    marker = built.ws.root / WORKSPACE_MARKER
    before = (marker.read_bytes(), built.gen.meta_path.read_bytes())
    workspace_before = _workspace_state(built.ws.root)
    out = tmp_path / "server.tar.gz"

    with monkeypatch.context() as m:
        # Inside a Rosetta container the host facts describe the wrong CPU.
        m.setattr(buildenv, "check_host_matches_build", _forbid("pack ran the server checks"))
        m.setattr(buildenv, "current_host_facts", _forbid("pack read the host facts"))
        assert await _pack(built, out) == 0
    assert str(out) in capsys.readouterr().out
    assert (marker.read_bytes(), built.gen.meta_path.read_bytes()) == before
    assert _workspace_state(built.ws.root) == workspace_before
    built.ws.acquire_operation_lock().release()  # pack released its lock
    assert stat.S_IMODE(out.stat().st_mode) == 0o644
    assert list(scratch_root.iterdir()) == []

    # The server has only the bundle: no workspace to fall back on.
    shutil.rmtree(built.ws.root)
    os.chmod(out, 0o444)  # the bundle is only ever read
    state = _file_state(out)
    host_actions = _record_host_actions(monkeypatch)
    modes: list[int] = []
    real_extract = cli.extract_bundle

    def spy(bundle_file: Path, dest: Path) -> Path:
        assert dest.parent == scratch_root and list(dest.iterdir()) == []
        modes.append(stat.S_IMODE(dest.stat().st_mode))
        return real_extract(bundle_file, dest)

    monkeypatch.setattr(cli, "extract_bundle", spy)

    assert await _install(out, built) == 0

    assert modes == [0o700]
    deploys = [payload for action, payload in host_actions if action == "deploy"]
    assert deploys
    assert all(Path(p["stage_dir"]).is_relative_to(scratch_root) for p in deploys)
    assert _file_state(out) == state
    assert list(scratch_root.iterdir()) == []


async def test_pack_requires_output_and_built_generation(
    built: Built, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    out = tmp_path / "server.tar.gz"
    cfg = str(built.cfg_path)

    assert await cli.main(["pack", str(built.ws.root), "-c", cfg]) == 1
    assert "-o" in capsys.readouterr().err
    assert await cli.main(["pack", "-c", cfg, "-o", str(out)]) == 1
    assert "No build directory" in capsys.readouterr().err

    plain = tmp_path / "plain"
    plain.mkdir()
    assert await cli.main(["pack", str(plain), "-c", cfg, "-o", str(out)]) == 1
    assert "not a managed nginx_install workspace" in capsys.readouterr().err
    assert list(plain.iterdir()) == []

    inside = built.ws.root / "server.tar.gz"
    assert await _pack(built, inside) == 1
    assert "inside the workspace" in capsys.readouterr().err
    assert not inside.exists()

    gen = built.ws.create_generation({"config_fingerprint": cli._config_fingerprint(built.cfg)})
    meta = gen.load_meta()
    meta["state"] = "prepared"
    gen.save_meta(meta)
    built.ws.publish_generation(gen.gen_id)
    assert await _pack(built, out) == 1
    err = capsys.readouterr().err
    assert "state is 'prepared'; only a 'built' generation can be packed" in err
    assert not out.exists()
    built.ws.acquire_operation_lock().release()  # released on refusal too
    assert list(tmp_path.glob("*.part")) == []


async def test_pack_dry_run_writes_nothing(
    built: Built,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    before = _snapshot(tmp_path)
    monkeypatch.setattr(workspace.fcntl, "flock", _forbid("pack --dry locked the workspace"))
    monkeypatch.setattr(workspace.WorkspaceLock, "acquire", _forbid("pack --dry took the lock"))
    out = tmp_path / "server.tar.gz"

    assert await _pack(built, out, "--dry") == 0

    assert "[dry-run]" in capsys.readouterr().out
    assert _snapshot(tmp_path) == before

    # The dry run validates as the real pack does.
    (built.gen.stage_dir / "usr" / "sbin" / "nginx").write_bytes(b"tampered-nginx")
    assert await _pack(built, out, "--dry") == 1
    assert "mismatch" in capsys.readouterr().err
    assert not out.exists()


def _use_geoip2_credentials(built: Built, *, license_key: str = "", account_id: str = "") -> None:
    """Enable GeoIP2 in the config, and record the new fingerprint in the build."""
    cfg = Config()
    cfg.core.sbin_path = Path("/usr/sbin/nginx")
    geoip2 = next(i for i in cfg.installers if isinstance(i, GeoIP2Installer))
    geoip2.enabled = True
    geoip2.license_key = license_key
    geoip2.account_id = account_id
    cfg.installers = [geoip2]
    built.cfg_path.write_text(model_dump_yaml(cfg), encoding="utf-8")
    meta = built.gen.load_meta()
    meta["config_fingerprint"] = cli._config_fingerprint(
        cli._load_and_validate_config(built.cfg_path)
    )
    built.gen.save_meta(meta)


def _stage_text(built: Built, text: str) -> None:
    (built.gen.stage_dir / "etc" / "nginx" / "geoip.conf").write_text(text, encoding="utf-8")
    meta = built.gen.load_meta()
    meta["staged_files"] = collect_staged_inventory(built.gen.stage_dir)
    built.gen.save_meta(meta)


@pytest.mark.parametrize("source", ["config_license_key", "env_maxmind_key"])
async def test_pack_refuses_a_staged_secret(
    built: Built,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    source: str,
) -> None:
    if source == "config_license_key":
        _use_geoip2_credentials(built, license_key=SECRET)
    else:
        monkeypatch.setenv("MAXMIND_KEY", SECRET)
    _stage_text(built, f"LicenseKey {SECRET}\n")
    out = tmp_path / "server.tar.gz"

    assert await _pack(built, out) == 1

    captured = capsys.readouterr()
    assert "Refusing to pack" in captured.err and "geoip.conf" in captured.err
    assert SECRET not in captured.err + captured.out
    assert not out.exists()
    assert list(tmp_path.glob("*.part")) == []


def _use_proxy(built: Built, proxy: str) -> None:
    """Set the config's proxy, and record the new fingerprint in the build."""
    _edit_config(built, lambda cfg: setattr(cfg.network, "proxy", proxy))


def _edit_config(built: Built, edit: Callable[[Config], None]) -> None:
    """Change the config, and record the new fingerprint in the build."""
    cfg = cli._load_and_validate_config(built.cfg_path)
    edit(cfg)
    built.cfg_path.write_text(model_dump_yaml(cfg), encoding="utf-8")
    meta = built.gen.load_meta()
    meta["config_fingerprint"] = cli._config_fingerprint(
        cli._load_and_validate_config(built.cfg_path)
    )
    built.gen.save_meta(meta)


@pytest.mark.parametrize(("staged", "refused"), [("admin", False), ("longpassword", True)])
async def test_pack_refuses_only_refusal_grade_secrets(
    built: Built,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    staged: str,
    refused: bool,
) -> None:
    # A bare URL user name is redacted from output but never refuses a bundle.
    monkeypatch.delenv("MAXMIND_KEY", raising=False)
    _use_proxy(built, "http://admin:longpassword@proxy:3128")
    _stage_text(built, f"user {staged}\n")
    out = tmp_path / "server.tar.gz"

    assert await _pack(built, out) == (1 if refused else 0)

    assert out.exists() is not refused
    if refused:
        captured = capsys.readouterr()
        assert "Refusing to pack" in captured.err
        assert "longpassword" not in captured.err + captured.out


_URL_TOKEN = "ghp_exampletoken123"


async def test_pack_refuses_a_token_from_a_source_url(
    built: Built,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    # A URL user part with no password is a token, not a user name.
    monkeypatch.delenv("MAXMIND_KEY", raising=False)

    def use_token_url(cfg: Config) -> None:
        cfg.installers = [GeoIP2Installer(url=f"https://{_URL_TOKEN}@github.com/x.tar.gz")]

    _edit_config(built, use_token_url)
    _stage_text(built, f"fetched with {_URL_TOKEN}\n")
    out = tmp_path / "server.tar.gz"

    assert await _pack(built, out) == 1

    assert not out.exists()
    captured = capsys.readouterr()
    assert "Refusing to pack" in captured.err
    assert _URL_TOKEN not in captured.err + captured.out


@pytest.mark.parametrize("source", ["config", "env"])
async def test_pack_refuses_the_maxmind_account_id_only_after_an_account_key(
    built: Built, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, source: str
) -> None:
    # The container scan's targeted matcher: a bare number would refuse
    # binaries that happen to contain it, so only "AccountID <id>" and the
    # like refuse.
    if source == "config":
        _use_geoip2_credentials(built, account_id="424242")
    else:
        monkeypatch.setenv("MAXMIND_ID", "424242")
    monkeypatch.delenv("MAXMIND_KEY", raising=False)
    _stage_text(built, "AccountID 424242\n")
    assert await _pack(built, tmp_path / "refused.tar.gz") == 1

    _stage_text(built, "build 424242 took 3 s\n")
    out = tmp_path / "server.tar.gz"
    assert await _pack(built, out) == 0
    assert read_bundle_manifest(out)["generation"] == built.gen.gen_id


async def test_config_secrets_is_the_list_context_registers(tmp_path: Path) -> None:
    cfg = Config()
    cfg.network.proxy = "http://proxy-user:proxy-pass@proxy.example:3128"
    geoip2 = next(i for i in cfg.installers if isinstance(i, GeoIP2Installer))
    geoip2.license_key = "lk-Zq7xK2"
    geoip2.account_id = "424242"

    secrets = config_secrets(cfg)

    assert {"lk-Zq7xK2", "proxy-pass"} <= secrets
    assert "424242" not in secrets
    assert "" not in secrets
    ctx = Context(cfg, tmp_path, dry_run=True, verbose=False, quiet=True, user="nobody")
    try:
        # Context registers the whole redaction set, the environment's included.
        assert secrets <= set(ctx.get_registered_secrets())
        assert set(ctx.get_registered_secrets()) == context.withheld_secrets(cfg)
    finally:
        await ctx.aclose()


def test_refusal_secrets_leave_out_user_names_and_short_values(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("MAXMIND_KEY", "env-key-1234")
    cfg = Config()
    cfg.network.proxy = "http://admin:longpassword@proxy:3128"
    geoip2 = next(i for i in cfg.installers if isinstance(i, GeoIP2Installer))
    geoip2.license_key = "license-key-0001"
    geoip2.account_id = "424242"
    geoip2.url = "https://gh-user@example.com/m.git?token=query-token-99&ref=main"

    refusal = context.refusal_secrets(cfg)

    assert refusal == {
        "longpassword",
        "admin:longpassword",
        "license-key-0001",
        "query-token-99",
        "env-key-1234",
    }
    # Output is still redacted with everything, user names included.
    assert {"admin", "gh-user"} <= context.withheld_secrets(cfg)
    assert "admin" not in refusal and "gh-user" not in refusal

    # Only values from URLs need 8 characters: "short" and "u:short" are too
    # short, but a license key and MAXMIND_KEY are refused at any length.
    cfg.network.proxy = "http://u:short@proxy:3128"
    geoip2.license_key = "lk-1234"
    monkeypatch.setenv("MAXMIND_KEY", "k" * 7)
    assert context.refusal_secrets(cfg) == {"query-token-99", "lk-1234", "k" * 7}


@pytest.mark.parametrize(
    ("url", "refused"),
    [
        (f"https://{_URL_TOKEN}@github.com/x.tar.gz", {_URL_TOKEN}),
        (f"https://{_URL_TOKEN}:@github.com/x.tar.gz", {_URL_TOKEN}),  # an empty password
        ("https://tok%2Ben-abcdef@example.com/m.git", {"tok%2Ben-abcdef", "tok+en-abcdef"}),
        ("https://gh-user@example.com/m.git", set()),  # too short to count
        ("https://long-user-name:pw-Kd7mR2x@example.com/m.git", {
            "pw-Kd7mR2x", "long-user-name:pw-Kd7mR2x"
        }),
    ],
    ids=["token", "token_empty_password", "quoted_token", "short", "user_with_password"],
)
def test_refusal_secrets_take_a_url_token_but_not_a_user_name_with_a_password(
    monkeypatch: pytest.MonkeyPatch, url: str, refused: set[str]
) -> None:
    monkeypatch.delenv("MAXMIND_KEY", raising=False)
    cfg = Config()
    geoip2 = next(i for i in cfg.installers if isinstance(i, GeoIP2Installer))
    geoip2.url = url

    assert context.refusal_secrets(cfg) == refused


@pytest.mark.parametrize(
    "url",
    [
        f"https://{_URL_TOKEN}@github.com/x.tar.gz",
        "https://ghp%5Fexampletoken123:@github.com/x.tar.gz",  # encoded, empty password
        "https://tok%2Ben-abcdef@example.com/m.git",
        "https://long-user-name:pw%2BKd7mR2x@example.com/m.git",
        "https://example.com/m.git?token=query%2Btoken-99",
        "git:long-password-1@example.com:repo.git",
    ],
)
def test_every_refusal_secret_is_hidden_in_output(
    monkeypatch: pytest.MonkeyPatch, url: str
) -> None:
    """Output is redacted with withheld_secrets: it must hold every value
    that refuses a bundle, in the same form."""
    monkeypatch.setenv("MAXMIND_KEY", "env-key-1234")
    cfg = Config()
    cfg.network.proxy = url
    geoip2 = next(i for i in cfg.installers if isinstance(i, GeoIP2Installer))
    geoip2.url = url
    geoip2.license_key = "license-key-0001"

    refusal = context.refusal_secrets(cfg)

    assert len(refusal) > 2
    assert refusal <= context.withheld_secrets(cfg)


@pytest.mark.parametrize("dry", [False, True])
@pytest.mark.parametrize("content", ["truncated", "not_a_bundle"])
async def test_install_from_truncated_bundle_fails_before_host_change(
    built: Built,
    bundle_path: Path,
    tmp_path: Path,
    scratch_root: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    content: str,
    dry: bool,
) -> None:
    data = bundle_path.read_bytes()
    bad = tmp_path / "bad.tar.gz"
    bad.write_bytes(data[: len(data) // 2] if content == "truncated" else b"keep")
    state = _file_state(bad)
    host_actions = _record_host_actions(monkeypatch)

    # --dry refuses it too: a regular file is never a legacy build directory.
    assert await _install(bad, built, *(["--dry"] if dry else [])) == 1

    assert host_actions == []
    assert "corrupt or truncated" in capsys.readouterr().err
    assert _file_state(bad) == state
    assert list(scratch_root.iterdir()) == []


@pytest.mark.parametrize("dry", [False, True])
@pytest.mark.parametrize("case", ["tampered_file", "other_os"])
async def test_refused_bundle_leaves_no_temp_files(
    built: Built,
    tmp_path: Path,
    scratch_root: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    case: str,
    dry: bool,
) -> None:
    # Both bundles extract cleanly, so the refusal comes with files in the temp dir.
    out_dir = tmp_path / "out"
    out_dir.mkdir()
    if case == "other_os":
        _set_build_env(built, os_id="ubuntu", os_version_id="24.04")
        bad = write_bundle(built.ws, built.gen, out_dir / "bundle.tar.gz")
        expected = "built on ubuntu 24.04"
    else:
        good = write_bundle(built.ws, built.gen, out_dir / "bundle.tar.gz")
        nginx = f"{built.prefix}/stage/usr/sbin/nginx"
        bad = _tamper(good, lambda entries: _replace(entries, nginx, b"evil-nginx"))
        expected = "mismatch"
    state = _file_state(bad)
    host_actions = _record_host_actions(monkeypatch)

    assert await _install(bad, built, *(["--dry"] if dry else [])) == 1

    assert expected in capsys.readouterr().err
    assert host_actions == []
    assert _file_state(bad) == state
    assert list(scratch_root.iterdir()) == []


async def test_bundle_install_needs_no_build_user(
    built: Built,
    bundle_path: Path,
    scratch_root: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    host_actions = _record_host_actions(monkeypatch)
    monkeypatch.setattr(os, "geteuid", lambda: 0)
    monkeypatch.delenv("SUDO_USER", raising=False)

    rc = await _install(bundle_path, built)

    assert "Refusing to run build stages directly as root" not in capsys.readouterr().err
    assert rc == 0
    assert any(action == "deploy" for action, _ in host_actions)
    assert list(scratch_root.iterdir()) == []


async def test_bundle_dry_run_writes_only_its_temp_dir(
    built: Built,
    tmp_path: Path,
    scratch_root: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    _set_build_env(built, os_id="debian", os_version_id="13")
    out_dir = tmp_path / "out"
    out_dir.mkdir()
    out = write_bundle(built.ws, built.gen, out_dir / "server.tar.gz")
    before = _snapshot(tmp_path, skip=scratch_root)

    host = buildenv.HostFacts(
        os_id="debian",
        os_version_id="13",
        dpkg_arch=None,
        machine="",
        cpu_flags=frozenset({"sse", "sse2"}),
    )
    calls: list[dict[str, Any]] = []

    def host_facts(**kwargs: Any) -> buildenv.HostFacts:
        calls.append(kwargs)
        return host

    monkeypatch.setattr(buildenv, "current_host_facts", host_facts)
    monkeypatch.setattr(os, "geteuid", lambda: 1000)
    monkeypatch.setattr(os, "execlpe", _forbid("Unexpected process execution during dry run"))
    monkeypatch.setattr(subprocess, "Popen", _forbid("Unexpected process execution during dry run"))
    monkeypatch.setattr(workspace.fcntl, "flock", _forbid("--dry locked a workspace"))
    monkeypatch.setattr(workspace.WorkspaceLock, "acquire", _forbid("--dry took a lock"))
    real_scratch = cli._WorkspaceSession.scratch
    left_at_dry: list[list[str]] = []

    def scratch(self: Any, purpose: str, owner: str | None = None) -> Path:
        if purpose == "dry":  # the extraction is gone before the dry run goes on
            left_at_dry.append([p.name for p in scratch_root.iterdir()])
        return real_scratch(self, purpose, owner)

    monkeypatch.setattr(cli._WorkspaceSession, "scratch", scratch)

    assert await _install(out, built, "--dry") == 0
    assert calls == [{"dry": True}]
    assert left_at_dry == [[]]
    assert list(scratch_root.iterdir()) == []

    # The host check really ran.
    host = dataclasses.replace(host, os_id="ubuntu", os_version_id="24.04")
    assert await _install(out, built, "--dry") == 1
    err = capsys.readouterr().err
    assert "built on debian 13, this server is ubuntu 24.04" in err
    assert "Unexpected process execution" not in err

    assert _snapshot(tmp_path, skip=scratch_root) == before
    assert list(scratch_root.iterdir()) == []


# --- fix round 1 --------------------------------------------------------------


def _fail_stat(monkeypatch: pytest.MonkeyPatch, path: Path, err: int) -> None:
    real_stat = os.stat

    def failing(p: Any, *args: Any, **kwargs: Any) -> os.stat_result:
        if os.fspath(p) == str(path):
            raise OSError(err, os.strerror(err), str(path))
        return real_stat(p, *args, **kwargs)

    monkeypatch.setattr(os, "stat", failing)


@pytest.mark.parametrize("dry", [False, True])
@pytest.mark.parametrize("error", ["too_long", "eio", "eacces"])
async def test_build_dir_lookup_errors_are_classified(
    built: Built,
    bundle_path: Path,
    tmp_path: Path,
    scratch_root: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    error: str,
    dry: bool,
) -> None:
    host_actions = _record_host_actions(monkeypatch)
    if error == "too_long":
        target = tmp_path / ("x" * 300)  # ENAMETOOLONG from a real lookup
        expected = "too long"
    else:
        target = bundle_path
        err = errno.EIO if error == "eio" else errno.EACCES
        _fail_stat(monkeypatch, bundle_path, err)
        expected = os.strerror(err)
    argv = ["install", str(target), "--no-build", "-c", str(built.cfg_path)]

    rc = await cli.main([*argv, *(["--dry"] if dry else [])])

    err_text = capsys.readouterr().err
    assert list(scratch_root.iterdir()) == []
    if error == "eacces" and dry:
        # Task 7's rule: a permission problem skips the dry run's checks. (The
        # dry run goes on; the fake replaces run_host_action's dry guard.)
        assert rc == 0
        assert "prebuilt checks were skipped in the dry run" in err_text
    else:
        assert rc == 1
        assert host_actions == []
        assert expected in err_text
        assert "skipped" not in err_text


@pytest.mark.parametrize("action", ["pack", "pack --dry", "install", "install --dry"])
async def test_missing_config_is_refused_without_offering_one(
    built: Built,
    bundle_path: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    action: str,
) -> None:
    monkeypatch.setattr("builtins.input", _forbid("offered to create a config"))
    monkeypatch.setattr(cli, "write_private_yaml", _forbid("wrote a config"))
    missing = tmp_path / "missing.yaml"
    name, *flags = action.split()
    if name == "pack":
        argv = ["pack", str(built.ws.root), "-o", str(tmp_path / "server.tar.gz")]
    else:
        argv = ["install", str(bundle_path), "--no-build"]

    assert await cli.main([*argv, *flags, "-c", str(missing)]) == 1

    assert f"Config file {missing} does not exist" in capsys.readouterr().err
    assert not missing.exists()
    assert not (tmp_path / "server.tar.gz").exists()


async def test_other_actions_still_offer_to_create_a_config(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    answers: list[str] = []

    def answer(prompt: str) -> str:
        answers.append(prompt)
        return "n"

    monkeypatch.setattr("builtins.input", answer)
    missing = tmp_path / "missing.yaml"
    assert await cli.main(["prepare", str(tmp_path / "ws"), "--dry", "-c", str(missing)]) == 1
    assert len(answers) == 1
    assert not missing.exists()


@pytest.mark.parametrize("where", ["link_in_workspace", "link_outside", "parent_in_workspace"])
async def test_pack_refuses_output_symlinks(
    built: Built, tmp_path: Path, capsys: pytest.CaptureFixture[str], where: str
) -> None:
    elsewhere = tmp_path / "elsewhere.tar.gz"
    if where == "link_in_workspace":
        out = built.ws.root / "server.tar.gz"
        out.symlink_to(elsewhere)
        expected = "symlink"
    elif where == "link_outside":
        out = tmp_path / "server.tar.gz"
        out.symlink_to(elsewhere)
        expected = "symlink"
    else:
        (tmp_path / "wslink").symlink_to(built.ws.root, target_is_directory=True)
        out = tmp_path / "wslink" / "server.tar.gz"
        expected = "inside the workspace"
    workspace_before = _workspace_state(built.ws.root)

    assert await _pack(built, out) == 1

    assert expected in capsys.readouterr().err
    if where != "parent_in_workspace":
        assert os.readlink(out) == str(elsewhere)
    assert not elsewhere.exists()
    assert _workspace_state(built.ws.root) == workspace_before
    assert list(tmp_path.glob("*.part")) == []


@pytest.mark.parametrize("lock_name", [WORKSPACE_LOCK, WORKSPACE_OP_LOCK])
async def test_pack_refuses_missing_lock_files(
    built: Built, tmp_path: Path, capsys: pytest.CaptureFixture[str], lock_name: str
) -> None:
    (built.ws.root / lock_name).unlink()
    workspace_before = _workspace_state(built.ws.root)
    out = tmp_path / "server.tar.gz"

    assert await _pack(built, out) == 1

    assert lock_name in capsys.readouterr().err
    assert _workspace_state(built.ws.root) == workspace_before
    assert not out.exists()


@pytest.mark.parametrize("bad", ["null_entry", "list_entry", "text_size", "null_size"])
async def test_pack_refuses_malformed_inventory_entries(
    built: Built, tmp_path: Path, capsys: pytest.CaptureFixture[str], bad: str
) -> None:
    meta = built.gen.load_meta()
    nginx = meta["staged_files"]["/usr/sbin/nginx"]
    if bad == "null_entry":
        meta["staged_files"]["/usr/local/lib/libx.so.1"] = None
        expected = "Invalid staged inventory entry for /usr/local/lib/libx.so.1"
    elif bad == "list_entry":
        meta["staged_files"]["/usr/local/lib/libx.so.1"] = ["file"]
        expected = "Invalid staged inventory entry for /usr/local/lib/libx.so.1"
    else:
        nginx["size"] = "abc" if bad == "text_size" else None
        expected = "invalid size"
    built.gen.save_meta(meta)
    out = tmp_path / "server.tar.gz"

    assert await _pack(built, out) == 1  # an error message, not a traceback

    assert expected in capsys.readouterr().err
    assert not out.exists()


async def test_pack_messages_redact_the_output_path(
    built: Built,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.setenv("MAXMIND_KEY", SECRET)
    out = tmp_path / f"{SECRET}.tar.gz"

    assert await _pack(built, out, "--dry") == 0
    assert await _pack(built, out) == 0

    captured = capsys.readouterr()
    assert SECRET not in captured.out + captured.err
    assert captured.out.count("***.tar.gz") == 2
    assert out.is_file()


def _spy_rmtree(monkeypatch: pytest.MonkeyPatch, fail: Callable[[Path], bool]) -> list[Path]:
    """Record every rmtree call; raise EACCES for paths where fail() is true."""
    calls: list[Path] = []
    real_rmtree = shutil.rmtree

    def rmtree(path: Any, *args: Any, **kwargs: Any) -> None:
        calls.append(Path(path))
        if fail(Path(path)):
            raise PermissionError(errno.EACCES, os.strerror(errno.EACCES), str(path))
        real_rmtree(path, *args, **kwargs)

    monkeypatch.setattr(shutil, "rmtree", rmtree)
    return calls


async def test_dry_run_removes_each_temp_dir_once(
    built: Built, bundle_path: Path, scratch_root: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    calls = _spy_rmtree(monkeypatch, lambda path: False)

    assert await _install(bundle_path, built, "--dry") == 0

    assert [p.name.split("-")[1] for p in calls] == ["bundle", "dry"]
    assert list(scratch_root.iterdir()) == []


@pytest.mark.parametrize("dry", [False, True])
async def test_extraction_removal_failure_is_reported(
    built: Built,
    bundle_path: Path,
    scratch_root: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    dry: bool,
) -> None:
    _record_host_actions(monkeypatch)
    _spy_rmtree(monkeypatch, lambda path: path.name.startswith("nginx_install-bundle-"))

    rc = await _install(bundle_path, built, *(["--dry"] if dry else []))

    err = capsys.readouterr().err
    left = [p.name for p in scratch_root.iterdir()]
    monkeypatch.undo()
    for name in left:
        shutil.rmtree(scratch_root / name)
    assert rc == 1
    assert len(left) == 1 and left[0].startswith("nginx_install-bundle-")
    assert f"Could not remove temporary directory {scratch_root / left[0]}" in err
    assert err.count("Could not remove temporary directory") == 1


async def test_lock_release_failure_still_removes_the_extraction(
    built: Built,
    bundle_path: Path,
    scratch_root: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    host_actions = _record_host_actions(monkeypatch)
    real_release = workspace.WorkspaceLock.release

    def release(self: workspace.WorkspaceLock) -> None:
        real_release(self)
        raise OSError(errno.EIO, os.strerror(errno.EIO))

    monkeypatch.setattr(workspace.WorkspaceLock, "release", release)

    # --keep-build: no workspace clean, so close() is the only release.
    assert await _install(bundle_path, built, "--keep-build") == 1

    assert any(action == "deploy" for action, _ in host_actions)
    assert "release the workspace lock" in capsys.readouterr().err
    assert list(scratch_root.iterdir()) == []


class _Escape(BaseException):
    """An exception _execute does not catch."""


@pytest.mark.parametrize("raised", [RuntimeError, _Escape])
async def test_unexpected_exception_still_removes_the_extraction(
    built: Built,
    bundle_path: Path,
    scratch_root: Path,
    monkeypatch: pytest.MonkeyPatch,
    raised: type[BaseException],
) -> None:
    host_actions = _record_host_actions(monkeypatch)

    def boom(self: Any, ctx: Context) -> None:
        raise raised("boom")

    monkeypatch.setattr(cli._WorkspaceSession, "initialize", boom)

    if raised is RuntimeError:
        assert await _install(bundle_path, built) == 1
    else:
        with pytest.raises(_Escape):
            await _install(bundle_path, built)

    assert host_actions == []
    assert list(scratch_root.iterdir()) == []


def test_an_already_removed_temp_dir_is_not_a_failure(
    scratch_root: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    args = cli.build_parser().parse_args(["install", "--dry"])
    session = cli._WorkspaceSession(args, Config())
    gone = session.scratch("gone")
    gone.rmdir()

    session.close(False, "")

    assert session.cleanup_failures == []
    assert capsys.readouterr().err == ""


@pytest.mark.parametrize("failure", ["eio", "vanished"])
def test_discard_reports_real_removal_errors_only(
    scratch_root: Path, monkeypatch: pytest.MonkeyPatch, failure: str
) -> None:
    args = cli.build_parser().parse_args(["install", "--dry"])
    session = cli._WorkspaceSession(args, Config())
    path = session.scratch("x")
    (path / "victim").write_bytes(b"x")
    real_unlink = os.unlink

    def unlink(p: Any, *a: Any, **k: Any) -> None:
        if os.path.basename(os.fspath(p)) == "victim":
            if failure == "vanished":  # someone else removed it first
                real_unlink(p, *a, **k)
                raise FileNotFoundError(errno.ENOENT, os.strerror(errno.ENOENT), "victim")
            raise OSError(errno.EIO, os.strerror(errno.EIO), "victim")
        real_unlink(p, *a, **k)

    monkeypatch.setattr(os, "unlink", unlink)
    session.discard(path)
    monkeypatch.undo()

    assert session.temporary == []
    if failure == "eio":
        assert len(session.cleanup_failures) == 1
        assert f"Could not remove temporary directory {path}" in session.cleanup_failures[0]
        assert "Input/output error" in session.cleanup_failures[0]
        shutil.rmtree(path)
    else:
        assert session.cleanup_failures == []
        assert not path.exists()


# --- fix round 2 --------------------------------------------------------------


def _count_stats(monkeypatch: pytest.MonkeyPatch, path: Path, fail: int | None = None) -> list[str]:
    """Count os.stat calls on path; with fail, the first one raises that errno."""
    calls: list[str] = []
    real_stat = os.stat

    def counting(p: Any, *args: Any, **kwargs: Any) -> os.stat_result:
        if isinstance(p, (str, os.PathLike)) and os.fspath(p) == str(path):
            calls.append(os.fspath(p))
            if fail is not None and len(calls) == 1:  # transient: only the first
                raise OSError(fail, os.strerror(fail), str(path))
        return real_stat(p, *args, **kwargs)

    monkeypatch.setattr(os, "stat", counting)
    return calls


@pytest.mark.parametrize("dry", [False, True])
async def test_bundle_root_is_looked_up_once(
    built: Built,
    bundle_path: Path,
    scratch_root: Path,
    monkeypatch: pytest.MonkeyPatch,
    dry: bool,
) -> None:
    host_actions = _record_host_actions(monkeypatch)
    calls = _count_stats(monkeypatch, bundle_path)

    assert await _install(bundle_path, built, *(["--dry"] if dry else [])) == 0

    assert len(calls) == 1
    if not dry:
        assert any(action == "deploy" for action, _ in host_actions)


@pytest.mark.parametrize("dry", [False, True])
async def test_transient_root_error_refuses_before_any_config_prompt(
    built: Built,
    bundle_path: Path,
    tmp_path: Path,
    scratch_root: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    dry: bool,
) -> None:
    monkeypatch.setattr("builtins.input", _forbid("offered to create a config"))
    monkeypatch.setattr(cli, "write_private_yaml", _forbid("wrote a config"))
    host_actions = _record_host_actions(monkeypatch)
    calls = _count_stats(monkeypatch, bundle_path, fail=errno.EIO)
    missing = tmp_path / "missing.yaml"
    argv = ["install", str(bundle_path), "--no-build", "-c", str(missing)]

    assert await cli.main([*argv, *(["--dry"] if dry else [])]) == 1

    assert len(calls) == 1  # the one lookup's error is not swallowed or retried
    assert "Input/output error" in capsys.readouterr().err
    assert not missing.exists()
    assert host_actions == []
    assert list(scratch_root.iterdir()) == []


@pytest.mark.parametrize("action", ["install", "install --dry", "pack", "build"])
async def test_symlink_loop_as_build_dir_refuses(
    built: Built,
    tmp_path: Path,
    scratch_root: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    action: str,
) -> None:
    host_actions = _record_host_actions(monkeypatch)
    loop = tmp_path / "loop"
    loop.symlink_to(loop)
    name, *flags = action.split()
    argv = [name, str(loop), "-c", str(built.cfg_path), *flags]
    if name == "install":
        argv.append("--no-build")
    elif name == "pack":
        argv += ["-o", str(tmp_path / "server.tar.gz")]

    assert await cli.main(argv) == 1  # not an uncaught RuntimeError on 3.12

    err = capsys.readouterr().err
    assert "symbolic links" in err or "Symlink loop" in err
    assert host_actions == []
    assert list(scratch_root.iterdir()) == []
    assert not (tmp_path / "server.tar.gz").exists()


@pytest.mark.parametrize("dry", [False, True])
async def test_pack_refuses_an_existing_directory_as_output(
    built: Built, tmp_path: Path, capsys: pytest.CaptureFixture[str], dry: bool
) -> None:
    workspace_before = _workspace_state(built.ws.root)
    other_dir = tmp_path / "some_dir"
    other_dir.mkdir()

    for out, expected in ((built.ws.root, "inside the workspace"), (other_dir, "directory")):
        assert await _pack(built, out, *(["--dry"] if dry else [])) == 1
        captured = capsys.readouterr()
        assert expected in captured.err
        assert "[dry-run]" not in captured.out

    assert _workspace_state(built.ws.root) == workspace_before
    assert list(other_dir.iterdir()) == []


async def test_pack_reports_a_lock_release_failure(
    built: Built,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    real_release = workspace.WorkspaceLock.release

    def release(self: workspace.WorkspaceLock) -> None:
        real_release(self)
        raise OSError(errno.EIO, os.strerror(errno.EIO))

    monkeypatch.setattr(workspace.WorkspaceLock, "release", release)

    assert await _pack(built, tmp_path / "server.tar.gz") == 1  # no traceback

    assert "release the workspace lock" in capsys.readouterr().err


# --- fix round 3 --------------------------------------------------------------


@pytest.mark.parametrize(
    "action", ["install --no-build --dry", "install --no-build", "build --dry", "pack --dry"]
)
async def test_unreadable_root_never_offers_a_config(
    bundle_path: Path,
    tmp_path: Path,
    scratch_root: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    action: str,
) -> None:
    monkeypatch.setattr("builtins.input", _forbid("offered to create a config"))
    monkeypatch.setattr(cli, "write_private_yaml", _forbid("wrote a config"))
    _fail_stat(monkeypatch, bundle_path, errno.EACCES)
    missing = tmp_path / "missing.yaml"
    name, *flags = action.split()
    argv = [name, str(bundle_path), *flags, "-c", str(missing)]
    if name == "pack":
        argv += ["-o", str(tmp_path / "server.tar.gz")]

    assert await cli.main(argv) == 1

    err = capsys.readouterr().err
    assert "Permission denied" in err
    assert "does not exist" in err or "Cannot look up build directory" in err
    assert not missing.exists()
    assert list(scratch_root.iterdir()) == []


@pytest.mark.parametrize("case", ["eio", "eacces_missing_config", "eacces_dry_warning"])
async def test_root_lookup_diagnostics_redact_the_maxmind_key(
    built: Built,
    bundle_path: Path,
    tmp_path: Path,
    scratch_root: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    case: str,
) -> None:
    monkeypatch.setattr("builtins.input", _forbid("offered to create a config"))
    monkeypatch.setenv("MAXMIND_KEY", SECRET)
    _record_host_actions(monkeypatch)
    secret_dir = tmp_path / f"keep-{SECRET}"
    secret_dir.mkdir()
    root = secret_dir / "server.tar.gz"
    shutil.copyfile(bundle_path, root)
    _fail_stat(monkeypatch, root, errno.EIO if case == "eio" else errno.EACCES)
    cfg = built.cfg_path if case == "eacces_dry_warning" else tmp_path / "missing.yaml"
    argv = ["install", str(root), "--no-build", "-c", str(cfg)]
    if case != "eio":
        argv.append("--dry")

    rc = await cli.main(argv)

    err = capsys.readouterr().err
    assert rc == (0 if case == "eacces_dry_warning" else 1)
    assert SECRET not in err
    assert "keep-***" in err


# --- final review I2: the general tests run the server checks -----------------


async def test_general_tests_record_and_check_a_complete_build_env(
    built: Built, bundle_path: Path, scratch_root: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # The conftest stubs are one coherent machine: what a build records
    # passes the checks against the host facts general tests see.
    env = cli.collect_build_env(SimpleNamespace(cfg=built.cfg))  # type: ignore[arg-type]
    assert buildenv.build_env_problems(env) == []
    host = buildenv.current_host_facts(dry=False)
    staged = built.gen.stage_dir / "usr" / "sbin" / "nginx"
    assert buildenv.check_host_matches_build({"build_env": env}, staged, host) == []

    # And an install through the CLI runs them: another CPU is refused.
    _set_build_env(built, required_cpu_features=["avx512f"])
    other = write_bundle(built.ws, built.gen, bundle_path.parent / "avx512.tar.gz")
    host_actions = _record_host_actions(monkeypatch)
    assert await _install(other, built) == 1
    assert host_actions == []


# --- final review I9: a root pack sees the plugins as the root build did ------


_PACK_PLUGIN = '''
from nginx_install.installers.base import BaseInstaller


class PackPlugin(BaseInstaller):
    enabled: bool = True
    flavour: str = "default-flavour"

    async def prepare(self, ctx):
        return None

    async def build(self, ctx):
        return None

    async def install(self, ctx):
        return None

    async def uninstall(self, ctx):
        return None

    async def clean(self, ctx):
        return None
'''


@pytest.mark.parametrize("dry", [False, True])
async def test_root_pack_validates_plugins_as_the_root_build_did(
    built: Built,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    dry: bool,
) -> None:
    import sys

    import yaml

    from nginx_install import _plugin_worker
    from nginx_install.installers import ExternalPluginInstaller

    plugin_dir = tmp_path / "plugins"
    plugin_dir.mkdir()
    (plugin_dir / "pack_plugin.py").write_text(_PACK_PLUGIN, encoding="utf-8")
    data = yaml.safe_load(built.cfg_path.read_text(encoding="utf-8"))
    data["pymodule_paths"] = [str(plugin_dir)]
    # flavour is omitted: only the plugin's own validation supplies it.
    data["installers"] = [
        {"enabled": True, "classname": "PackPlugin", "modulename": "pack_plugin"}
    ]
    built.cfg_path.write_text(yaml.safe_dump(data), encoding="utf-8")

    # The real worker, without the privilege drop this test process cannot make.
    workers: list[Any] = []
    real_popen = subprocess.Popen

    def popen(*args: Any, **kwargs: Any) -> Any:
        workers.append(kwargs.pop("user", None))
        kwargs.pop("group", None)
        kwargs.pop("extra_groups", None)
        return real_popen(*args, **kwargs)

    monkeypatch.setattr(_plugin_worker.subprocess, "Popen", popen)
    monkeypatch.setattr(os, "geteuid", lambda: 0)
    monkeypatch.delenv("SUDO_USER", raising=False)

    # What a root build records: the plugin as its worker validated it.
    cfg = cli._load_and_validate_config(built.cfg_path)
    [proxy] = cfg.installers
    assert isinstance(proxy, ExternalPluginInstaller)
    await cli._validate_plugins(cfg, [proxy], "nobody")
    assert (proxy.validated_dumped or {}).get("flavour") == "default-flavour"
    meta = built.gen.load_meta()
    meta["config_fingerprint"] = cli._config_fingerprint(cfg)
    built.gen.save_meta(meta)
    workers.clear()

    out = tmp_path / "server.tar.gz"
    rc = await _pack(built, out, "--user", "nobody", *(["--dry"] if dry else []))

    assert capsys.readouterr().err == ""
    assert rc == 0
    assert out.is_file() is not dry
    assert workers == [pwd.getpwnam("nobody").pw_uid]  # validated in the worker
    assert "pack_plugin" not in sys.modules  # never imported by root

    # Without an unprivileged account, root refuses to run plugin code at all.
    out.unlink(missing_ok=True)
    assert await _pack(built, out) == 1
    assert "non-root" in capsys.readouterr().err
    assert not out.exists()


async def test_root_pack_refuses_a_plugin_its_worker_rejects(
    built: Built,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    async def refuse(paths: Any, payload: dict[str, Any], user: str) -> dict[str, Any]:
        assert user == "nobody"
        raise ValueError("PackPlugin: flavour: Input should be a valid string")

    monkeypatch.setattr(cli, "run_plugin_validate_in_worker", refuse)
    monkeypatch.setattr(os, "geteuid", lambda: 0)
    monkeypatch.delenv("SUDO_USER", raising=False)
    import yaml

    data = yaml.safe_load(built.cfg_path.read_text(encoding="utf-8"))
    data["pymodule_paths"] = [str(tmp_path)]
    data["installers"] = [
        {"enabled": True, "classname": "PackPlugin", "modulename": "pack_plugin"}
    ]
    built.cfg_path.write_text(yaml.safe_dump(data), encoding="utf-8")
    out = tmp_path / "server.tar.gz"

    assert await _pack(built, out, "--user", "nobody") == 1

    err = capsys.readouterr().err
    assert "Invalid plugin configuration: PackPlugin: flavour" in err
    assert not out.exists()


# --- final review I5: a non-x86 build's target cannot be checked --------------


@pytest.mark.parametrize("dry", [False, True])
@pytest.mark.parametrize(
    "machine, target, warned",
    [
        ("aarch64", "neoverse-n1", True),
        ("aarch64", None, False),
        ("x86_64", "x86-64-v2", False),
    ],
)
async def test_pack_warns_that_a_non_x86_target_cannot_be_checked(
    built: Built,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    machine: str,
    target: str | None,
    warned: bool,
    dry: bool,
) -> None:
    built.cfg.core.target_cpu = target
    built.cfg_path.write_text(model_dump_yaml(built.cfg), encoding="utf-8")
    meta = built.gen.load_meta()
    meta["config_fingerprint"] = cli._config_fingerprint(built.cfg)
    built.gen.save_meta(meta)
    _set_build_env(built, machine=machine, dpkg_arch="arm64" if machine == "aarch64" else "amd64")
    out = tmp_path / "server.tar.gz"

    assert await _pack(built, out, *(["--dry"] if dry else [])) == 0

    err = capsys.readouterr().err
    message = "its CPU compatibility cannot be checked on the server"
    assert (message in err) is warned
    if warned:
        assert "aarch64" in err and "x86-64 only" in err


# --- final review M4: pack never writes over the config in use ----------------


@pytest.mark.parametrize("dry", [False, True])
@pytest.mark.parametrize("how", ["same", "relative", "dotdot", "symlinked_dir", "hard_link"])
async def test_pack_refuses_to_write_over_the_active_config(
    built: Built,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    how: str,
    dry: bool,
) -> None:
    cfg = built.cfg_path
    before = cfg.read_bytes()
    if how == "same":
        out = cfg
    elif how == "relative":
        monkeypatch.chdir(cfg.parent)
        out = Path(cfg.name)
    elif how == "dotdot":
        (tmp_path / "sub").mkdir()
        out = tmp_path / "sub" / ".." / cfg.name
    elif how == "symlinked_dir":
        (tmp_path / "alias").symlink_to(cfg.parent)
        out = tmp_path / "alias" / cfg.name
    else:
        out = tmp_path / "linked.yaml"
        os.link(cfg, out)

    assert await _pack(built, out, *(["--dry"] if dry else [])) == 1

    assert "Refusing to write the bundle over the config file" in capsys.readouterr().err
    assert cfg.read_bytes() == before


# --- final review hardening: an extracted bundle is at most 1 GiB -------------


def test_the_extracted_size_limit_is_one_gib() -> None:
    assert bundle.MAX_EXTRACTED_BYTES == 1 << 30


def test_a_bundle_extracting_to_more_than_the_limit_is_refused(
    built: Built, bundle_path: Path, sandbox: Sandbox, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(bundle, "MAX_EXTRACTED_BYTES", 50_000)
    extract_bundle(bundle_path, sandbox.dest)  # within the limit
    shutil.rmtree(sandbox.dest)
    sandbox.dest.mkdir()

    big = _member(f"{built.prefix}/logs/huge.log", data=b"x" * 50_001)
    bad = _tamper(bundle_path, _add(big))

    _assert_rejected(bad, sandbox, "would extract to more than 50000 bytes")
    with pytest.raises(BundleError, match="would extract to more than"):
        read_bundle_meta(bad)


def test_a_bundle_with_too_much_data_after_its_end_is_refused(
    built: Built, bundle_path: Path, sandbox: Sandbox, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(bundle, "MAX_EXTRACTED_BYTES", 50_000)
    with gzip.open(bundle_path, "rb") as f:
        raw = f.read()
    bad = bundle_path.with_name("padded.tar.gz")
    with gzip.open(bad, "wb") as f:
        f.write(raw + b"\0" * 60_000)  # zeros compress well: a gzip bomb's way

    _assert_rejected(bad, sandbox, "more than 50000 bytes of data after its end")


# --- final review N2: pack applies the extracted size limit too ----------------


@pytest.fixture
def fixed_pack_time(monkeypatch: pytest.MonkeyPatch) -> None:
    """bundle.json and the marker hold the pack time: fix it, so that every
    pack of a generation has members of the same sizes."""
    fixed = datetime(2026, 12, 20, 12, 0, 0, 123456, tzinfo=timezone.utc)

    class _Fixed(datetime):
        @classmethod
        def now(cls, tz: Any = None) -> Any:
            return fixed

    monkeypatch.setattr(bundle, "datetime", _Fixed)


def _unpacked_size(bundle_file: Path) -> int:
    """The regular members' sizes together, as _open_bundle counts them."""
    with tarfile.open(bundle_file, "r:gz") as tf:
        return sum(member.size for member in tf.getmembers() if member.isreg())


def _pad_logs_to(built: Built, tmp_path: Path, total: int) -> Path:
    """Add a log file that makes the generation's bundle unpack to total bytes."""
    probe = write_bundle(built.ws, built.gen, tmp_path / "probe.tar.gz")
    padding = built.gen.logs_dir / "padding.log"
    padding.write_bytes(b"x" * (total - _unpacked_size(probe)))
    probe.unlink()
    return padding


@pytest.mark.usefixtures("fixed_pack_time")
async def test_pack_refuses_a_generation_over_the_extracted_size_limit(
    built: Built,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    _pad_logs_to(built, tmp_path, 50_001)
    monkeypatch.setattr(bundle, "MAX_EXTRACTED_BYTES", 50_000)
    out = tmp_path / "server.tar.gz"
    opened: list[str] = []
    real_open = os.open

    def recording_open(path: Any, flags: int, *args: Any, **kwargs: Any) -> int:
        opened.append(str(path))
        return real_open(path, flags, *args, **kwargs)

    monkeypatch.setattr(os, "open", recording_open)
    assert await _pack(built, out) == 1

    assert (
        f"Cannot pack generation {built.gen.gen_id}: its files would unpack to more "
        "than 50000 bytes, the most a bundle may hold"
    ) in capsys.readouterr().err
    assert not out.exists()
    assert list(tmp_path.glob("*.part")) == []
    assert [path for path in opened if path.endswith(".part")] == []  # nothing written


@pytest.mark.usefixtures("fixed_pack_time")
def test_a_generation_at_the_extracted_size_limit_packs_and_extracts(
    built: Built, tmp_path: Path, sandbox: Sandbox, monkeypatch: pytest.MonkeyPatch
) -> None:
    _pad_logs_to(built, tmp_path, 50_000)
    monkeypatch.setattr(bundle, "MAX_EXTRACTED_BYTES", 50_000)

    out = write_bundle(built.ws, built.gen, tmp_path / "server.tar.gz")

    assert _unpacked_size(out) == 50_000
    root = extract_bundle(out, sandbox.dest)  # install's check, under the same limit
    padding = root / "generations" / built.gen.gen_id / "logs" / "padding.log"
    assert padding.stat().st_size == (built.gen.logs_dir / "padding.log").stat().st_size


@pytest.mark.usefixtures("fixed_pack_time")
def test_a_file_that_grows_past_the_limit_while_packing_is_refused(
    built: Built, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    padding = _pad_logs_to(built, tmp_path, 50_000)
    monkeypatch.setattr(bundle, "MAX_EXTRACTED_BYTES", 50_000)
    out = tmp_path / "server.tar.gz"
    part = tmp_path / "server.tar.gz.part"
    real_add_member = bundle._add_member
    grown: list[str] = []

    def grow_then_add(tf: Any, info: tarfile.TarInfo, source: Any, *args: Any) -> None:
        if isinstance(source, Path) and source.name == padding.name:
            assert part.exists()  # past the first check, while writing
            with padding.open("ab") as fh:
                fh.write(b"x")
            grown.append(info.name)
        real_add_member(tf, info, source, *args)

    monkeypatch.setattr(bundle, "_add_member", grow_then_add)
    with pytest.raises(BundleError, match="its files would unpack to more than 50000 bytes"):
        write_bundle(built.ws, built.gen, out)

    assert grown == [f"{built.prefix}/logs/padding.log"]
    assert not out.exists()
    assert not part.exists()
