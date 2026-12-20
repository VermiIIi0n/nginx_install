from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
import errno
import hashlib
import io
import json
import os
from pathlib import Path
import re
import stat
import tarfile

import pytest

from nginx_install import bundle, cli
from nginx_install.bundle import (
    BUNDLE_FORMAT,
    BundleError,
    extract_bundle,
    read_bundle_manifest,
    read_bundle_meta,
    write_bundle,
)
from nginx_install.config import Config
from nginx_install.utils import model_dump_yaml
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
    nginx.write_bytes(b"prebuilt-nginx")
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
    assert nginx.read_bytes() == b"prebuilt-nginx"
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
