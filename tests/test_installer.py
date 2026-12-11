from __future__ import annotations

import hashlib
import io
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile

import pytest
import yaml

import nginx_install
from nginx_install import cli, host
from nginx_install.config import Config
from nginx_install.context import Context
from nginx_install.installers import (
    DisabledPluginInstaller,
    GeneralGitInstaller,
    GeoIP2Installer,
    NginxInstaller,
    from_dict,
)
from nginx_install.installers.core import (
    VersionSheet,
    parse_openresty_download_html,
    parse_vanilla_download_html,
)
from nginx_install.installers.geoip2 import validate_cron_d_entry, validate_cron_schedule
from nginx_install.sources import (
    get_vendor_keyring_bytes,
    redact_url,
    safe_extract_tar,
    sha256_file,
    verify_pgp_signature,
    verify_sha256,
)
from nginx_install.utils import model_dump_yaml
from nginx_install.workspace import (
    Workspace,
    WorkspaceError,
    collect_staged_inventory,
    find_built_nginx_binary,
    validate_legacy_build_dir,
)
from semantic_version import Version


def _write_config(path: Path, cfg: Config | None = None) -> Path:
    path.write_text(model_dump_yaml(cfg or Config()), encoding="utf-8")
    return path


def _make_fake_systemctl(tmp_path: Path, *, initially_enabled: bool, initially_active: bool) -> tuple[Path, Path]:
    state_file = tmp_path / "systemctl_state.json"
    state_file.write_text(
        json.dumps(
            {
                "enabled": "enabled" if initially_enabled else "disabled",
                "active": initially_active,
                "calls": [],
            }
        ),
        encoding="utf-8",
    )
    script = tmp_path / "fake_systemctl.py"
    script.write_text(
        f"""#!{sys.executable}
import json, sys
from pathlib import Path

state_path = Path({str(state_file)!r})
state = json.loads(state_path.read_text(encoding="utf-8"))
args = sys.argv[1:]
state["calls"].append(args)

rc = 0
if args[:1] == ["is-enabled"]:
    print(state["enabled"])
    rc = 0 if state["enabled"] == "enabled" else 1
elif args[:2] == ["is-active", "--quiet"]:
    rc = 0 if state["active"] else 3
elif args[:1] == ["enable"]:
    state["enabled"] = "enabled"
elif args[:1] == ["disable"]:
    state["enabled"] = "disabled"
elif args[:1] == ["start"]:
    state["active"] = True
elif args[:1] == ["stop"]:
    state["active"] = False
elif args[:1] == ["daemon-reload"]:
    pass

state_path.write_text(json.dumps(state), encoding="utf-8")
sys.exit(rc)
""",
        encoding="utf-8",
    )
    os.chmod(script, 0o755)
    return script, state_file


# ---------------------------------------------------------------------------
# High 1: Config validation before workspace changes & safe cleanup
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_invalid_config_preserves_existing_directory(tmp_path: Path) -> None:
    existing_dir = tmp_path / "important_dir"
    existing_dir.mkdir()
    sentinel = existing_dir / "keep_me.txt"
    sentinel.write_text("precious user data", encoding="utf-8")

    bad_yaml = tmp_path / "bad.yaml"
    bad_yaml.write_text("core:\n  flavor: [unclosed\n", encoding="utf-8")
    rc = await cli.main(["build", str(existing_dir), "-c", str(bad_yaml), "-q"])
    assert rc == 1
    assert sentinel.read_text(encoding="utf-8") == "precious user data"

    bad_schema = tmp_path / "bad_schema.yaml"
    bad_schema.write_text("core:\n  flavor: invalid_flavor\n", encoding="utf-8")
    rc2 = await cli.main(["install", str(existing_dir), "-c", str(bad_schema), "-q"])
    assert rc2 == 1
    assert sentinel.read_text(encoding="utf-8") == "precious user data"


@pytest.mark.asyncio
async def test_keep_build_and_unowned_cleanup_safety(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    cfg_path = _write_config(tmp_path / "config.yaml")

    # 1. Unowned non-empty dir must NOT be erased by prepare/build/clean/uninstall --keep-build
    unowned = tmp_path / "unowned"
    unowned.mkdir()
    user_file = unowned / "notes.txt"
    user_file.write_text("do not delete", encoding="utf-8")

    assert await cli.main(["prepare", str(unowned), "-c", str(cfg_path), "-q"]) == 1
    assert user_file.exists()

    assert await cli.main(["clean", str(unowned), "-c", str(cfg_path), "-q"]) == 1
    assert user_file.exists()

    # 2. uninstall --keep-build preserves managed workspace completely
    ws_dir = tmp_path / "managed_ws"
    ws = Workspace.open_or_create(ws_dir)
    gen = ws.create_generation({"state": "built"})
    artifact = gen.stage_dir / "usr" / "sbin" / "nginx"
    artifact.parent.mkdir(parents=True, exist_ok=True)
    artifact.write_bytes(b"binary")
    ws.publish_generation(gen.gen_id)

    # Isolate host root so uninstall touches only tmp_path
    orig_init = Context.__init__

    def _patched_init(self, *args, **kwargs):
        kwargs["root_dir"] = tmp_path / "fake_root"
        orig_init(self, *args, **kwargs)

    monkeypatch.setattr(Context, "__init__", _patched_init)

    rc = await cli.main(["uninstall", str(ws_dir), "--keep-build", "-c", str(cfg_path), "-q"])
    assert rc == 0
    assert artifact.is_file()

    # 3. Workspace.clean removes only recorded generations and preserves unrelated files
    unrelated = ws_dir / "unrelated_note.txt"
    unrelated.write_text("survive clean", encoding="utf-8")
    assert Workspace.clean(ws_dir) is True
    assert not gen.root.exists()
    assert not (ws_dir / ".nginx_install_workspace.json").exists()
    assert unrelated.read_text(encoding="utf-8") == "survive clean"


@pytest.mark.asyncio
async def test_failed_rebuild_preserves_previous_generation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    ws_dir = tmp_path / "ws"
    ws = Workspace.open_or_create(ws_dir)
    gen1 = ws.create_generation({"state": "built"})
    good_bin = gen1.stage_dir / "usr" / "sbin" / "nginx"
    good_bin.parent.mkdir(parents=True, exist_ok=True)
    good_bin.write_bytes(b"good-v1")
    ws.publish_generation(gen1.gen_id)

    cfg_path = _write_config(tmp_path / "config.yaml")

    async def _boom(self, ctx: Context) -> None:
        raise RuntimeError("simulated build failure")

    monkeypatch.setattr(NginxInstaller, "prepare", _boom)

    rc = await cli.main(["build", str(ws_dir), "-c", str(cfg_path), "-q"])
    assert rc == 1

    reloaded = Workspace.open_or_create(ws_dir, allow_create=False)
    assert reloaded.current_id == gen1.gen_id
    assert good_bin.read_bytes() == b"good-v1"
    assert reloaded.generation_ids == [gen1.gen_id]


# ---------------------------------------------------------------------------
# High 2: Non-root dry run & zero mutations outside private scratch space
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_dry_run_no_root_no_subprocesses_no_host_or_build_writes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    existing_build = tmp_path / "existing_build"
    existing_build.mkdir()
    build_sentinel = existing_build / "keep.bin"
    build_sentinel.write_bytes(b"keep")

    log_dir = tmp_path / "nginx_logs"
    err_log = log_dir / "error.log"
    acc_log = log_dir / "access.log"

    db_dir = tmp_path / "geoip_db"
    db_dir.mkdir()
    dated_dir = db_dir / "GeoLite2-City_20261201"
    dated_dir.mkdir()
    (dated_dir / "GeoLite2-City.mmdb").write_bytes(b"new-dated-db")
    live_db = db_dir / "GeoLite2-City.mmdb"
    live_db.write_bytes(b"live-db-v1")

    geoip_conf = tmp_path / "GeoIP.conf"

    cfg = Config()
    cfg.core.error_log_path = err_log
    cfg.core.http_log_path = acc_log
    cfg.core.config_prefix = tmp_path / "etc_nginx"
    cfg.core.sbin_path = tmp_path / "sbin" / "nginx"
    cfg.core.modules_path = tmp_path / "modules"
    cfg.core.cache_path = tmp_path / "cache"
    for inst in cfg.installers:
        if isinstance(inst, GeoIP2Installer):
            inst.enabled = True
            inst.account_id = "99999"
            inst.license_key = "TOP_SECRET_DRY_KEY"
            inst.database_dir = db_dir
            inst.conf_path = geoip_conf
            inst.edition_ids = ["GeoLite2-City"]

    cfg_path = _write_config(tmp_path / "config.yaml", cfg)

    # Forbid sudo/execlpe and subprocess.Popen during dry runs
    def _forbid(*args, **kwargs):
        raise AssertionError(f"Unexpected process execution during dry run: {args} {kwargs}")

    monkeypatch.setattr(os, "execlpe", _forbid)
    monkeypatch.setattr(subprocess, "Popen", _forbid)
    monkeypatch.setattr(os, "geteuid", lambda: 1000)

    rc_install = await cli.main(
        ["install", str(existing_build), "--dry", "-c", str(cfg_path), "-q"]
    )
    assert rc_install == 0

    rc_uninstall = await cli.main(
        ["uninstall", str(existing_build), "--dry", "-c", str(cfg_path), "-q"]
    )
    assert rc_uninstall == 0

    # Verify zero side effects anywhere outside private scratch space
    assert build_sentinel.read_bytes() == b"keep"
    assert not log_dir.exists()
    assert not err_log.exists()
    assert not acc_log.exists()
    assert live_db.read_bytes() == b"live-db-v1"
    assert dated_dir.is_dir()
    assert not geoip_conf.exists()


# ---------------------------------------------------------------------------
# High 3 & Medium 3: Argument-vector execution, spaces, no pipe deadlock, -I -S
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_run_cmd_argv_handles_spaces_and_metacharacters(tmp_path: Path) -> None:
    cfg = Config()
    ws = tmp_path / "dir with spaces"
    ws.mkdir()
    ctx = Context(cfg, ws, dry_run=False, verbose=False, quiet=True, user="nobody")
    try:
        # String commands without shell=True must be rejected
        with pytest.raises(ValueError, match="shell=True"):
            await ctx.run_cmd("echo hi")

        pwn_marker = tmp_path / "pwned"
        tricky_arg = f"hello world $(touch {pwn_marker}) ; echo injected"
        rs = await ctx.run_cmd(
            [sys.executable, "-c", "import sys; print(sys.argv[1], end='')", tricky_arg],
            cwd=ws,
        )
        assert rs.ok
        assert rs.get_output_str() == tricky_arg
        assert not pwn_marker.exists()
    finally:
        await ctx.aclose()


@pytest.mark.asyncio
async def test_run_cmd_drains_large_stdout_and_stderr_without_deadlock(tmp_path: Path) -> None:
    cfg = Config()
    ctx = Context(cfg, tmp_path, dry_run=False, verbose=False, quiet=True, user="nobody")
    try:
        script = (
            "import sys; "
            "sys.stderr.write('E' * 200000); sys.stderr.flush(); "
            "sys.stdout.write('O' * 200000); sys.stdout.flush()"
        )
        rs = await ctx.run_cmd([sys.executable, "-c", script])
        assert rs.ok
        assert len(rs.get_output_str()) == 200000
        assert len(rs.get_error_str()) == 200000
    finally:
        await ctx.aclose()


def test_host_helper_isolated_mode_ignores_poisoned_pythonpath(tmp_path: Path) -> None:
    poison_dir = tmp_path / "poison"
    poison_dir.mkdir()
    (poison_dir / "sitecustomize.py").write_text("raise RuntimeError('poisoned!')\n")
    (poison_dir / "json.py").write_text("raise RuntimeError('shadowed stdlib!')\n")

    env = dict(os.environ)
    env["PYTHONPATH"] = str(poison_dir)

    host_script = Path(host.__file__).resolve()
    payload = json.dumps({"root_dir": str(tmp_path / "empty_host")})
    proc = subprocess.run(
        [sys.executable, "-I", "-S", str(host_script), "uninstall"],
        input=payload,
        capture_output=True,
        text=True,
        env=env,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    assert json.loads(proc.stdout)["status"] == "no_manifest"


# ---------------------------------------------------------------------------
# High 4: SHA-256, PGP signatures, safe tar extraction, pinned Git verification
# ---------------------------------------------------------------------------


def test_sha256_and_safe_tar_extraction(tmp_path: Path) -> None:
    sample = tmp_path / "file.bin"
    sample.write_bytes(b"verified content")
    digest = sha256_file(sample)
    assert verify_sha256(sample, digest) == digest
    with pytest.raises(ValueError, match="SHA-256 verification failed"):
        verify_sha256(sample, "0" * 64)

    # Path traversal archive must be rejected
    evil_tar = tmp_path / "evil.tar.gz"
    with tarfile.open(evil_tar, "w:gz") as tf:
        info = tarfile.TarInfo(name="../escape.txt")
        data = b"bad"
        info.size = len(data)
        tf.addfile(info, io.BytesIO(data))
    with pytest.raises(ValueError, match="Unsafe path traversal"):
        safe_extract_tar(evil_tar, tmp_path / "out1")

    # Symlink escape archive must be rejected
    evil_sym = tmp_path / "evil_sym.tar.gz"
    with tarfile.open(evil_sym, "w:gz") as tf:
        info = tarfile.TarInfo(name="dir/link")
        info.type = tarfile.SYMTYPE
        info.linkname = "../../../etc/passwd"
        tf.addfile(info)
    with pytest.raises(ValueError, match="Symlink escapes"):
        safe_extract_tar(evil_sym, tmp_path / "out2")


_TEST_PGP_PUBLIC_KEY = (
    b"-----BEGIN PGP PUBLIC KEY BLOCK-----\n\n"
    b"mDMEaxpCaxYJKwYBBAHaRw8BAQdAU40OX9+Q4Ba0J6NyOrGoHWk1lpGrMkDydp56\n"
    b"u/WINBa0KlRlc3QgRml4dHVyZSBLZXkgPGZpeHR1cmVAZXhhbXBsZS5pbnZhbGlk\n"
    b"PoivBBMWCgBXFiEE746o0D8QAo6sXGpQrOLod/qqgTIFAmsaQmsbFIAAAAAABAAO\n"
    b"bWFudTIsMi41KzEuMTIsMCwzAhsjBQsJCAcCAiICBhUKCQgLAgQWAgMBAh4HAheA\n"
    b"AAoJEKzi6Hf6qoEy3jMBANDyxuaeznNngiCxGO9HXc3wvUo1m6LL27FgYhBcnRRm\n"
    b"AQCFa6E82K+AtPH6OGQTT26sleVteO08fZJXz9Q4G4z3Aw==\n"
    b"=auqo\n"
    b"-----END PGP PUBLIC KEY BLOCK-----\n"
)

_TEST_PGP_SIGNATURE = (
    b"-----BEGIN PGP SIGNATURE-----\n\n"
    b"iJEEABYKADkWIQTvjqjQPxACjqxcalCs4uh3+qqBMgUCaxpCaxsUgAAAAAAEAA5t\n"
    b"YW51MiwyLjUrMS4xMiwwLDMACgkQrOLod/qqgTLDAQD+IG8c+XeLE840AHb5KY89\n"
    b"bHlBZIXuIAgGGjsxHPRA6O4A/1eAb4xRQUXsf63pSwZ8GamyYBmvy6Y6VegeRNaZ\n"
    b"7fMN\n"
    b"=TCUj\n"
    b"-----END PGP SIGNATURE-----\n"
)

_TEST_PGP_PAYLOAD = b"nginx_install pgp test payload\n"


def test_vendor_keyrings_bundled_and_pgp_signature_verification(tmp_path: Path) -> None:
    nginx_keys = get_vendor_keyring_bytes("vanilla")
    or_keys = get_vendor_keyring_bytes("openresty")
    ossl_keys = get_vendor_keyring_bytes("openssl")
    assert b"BEGIN PGP PUBLIC KEY BLOCK" in nginx_keys
    assert b"BEGIN PGP PUBLIC KEY BLOCK" in or_keys
    assert b"BEGIN PGP PUBLIC KEY BLOCK" in ossl_keys

    if shutil.which("gpg") is None:
        pytest.skip("gpg not available")

    archive = tmp_path / "release.tar.gz"
    archive.write_bytes(_TEST_PGP_PAYLOAD)
    sig = tmp_path / "release.tar.gz.asc"
    sig.write_bytes(_TEST_PGP_SIGNATURE)

    # Valid signature passes against matching public key
    verify_pgp_signature(archive, sig, _TEST_PGP_PUBLIC_KEY)

    # Wrong keyrings (official NGINX / OpenResty / OpenSSL keyrings) fail for test fixture signature
    for vendor_keys in (nginx_keys, or_keys, ossl_keys):
        with pytest.raises(ValueError, match="PGP signature verification failed"):
            verify_pgp_signature(archive, sig, vendor_keys)

    # Tampered archive fails even against matching public key
    archive.write_bytes(b"tampered payload\n")
    with pytest.raises(ValueError, match="PGP signature verification failed"):
        verify_pgp_signature(archive, sig, _TEST_PGP_PUBLIC_KEY)


def _hermetic_git_env() -> dict[str, str]:
    return {
        **os.environ,
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": "/dev/null",
        "GIT_AUTHOR_NAME": "Tester",
        "GIT_AUTHOR_EMAIL": "tester@example.invalid",
        "GIT_COMMITTER_NAME": "Tester",
        "GIT_COMMITTER_EMAIL": "tester@example.invalid",
    }


@pytest.mark.asyncio
async def test_git_clone_resolves_newest_tag_or_branch_and_verifies_reused_checkout(
    tmp_path: Path,
) -> None:
    from nginx_install import sources
    from nginx_install.installers import HeadersMoreInstaller

    assert not hasattr(sources, "PINNED_GIT_MODULES")

    # 1. Tagged repository: newest non-prerelease tag is preferred over rc tags and untagged HEAD
    tagged_repo = tmp_path / "tagged_repo"
    tagged_repo.mkdir()
    git_env = _hermetic_git_env()
    subprocess.run(["git", "init", "-b", "main", str(tagged_repo)], check=True, capture_output=True, env=git_env)
    (tagged_repo / "mod.c").write_text("int v = 1;\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(tagged_repo), "add", "."], check=True, capture_output=True, env=git_env)
    subprocess.run(
        ["git", "-C", str(tagged_repo), "-c", "commit.gpgsign=false", "commit", "-m", "v0.1.0"],
        check=True,
        capture_output=True,
        env=git_env,
    )
    subprocess.run(["git", "-C", str(tagged_repo), "tag", "v0.1.0"], check=True, capture_output=True, env=git_env)

    (tagged_repo / "mod.c").write_text("int v = 2;\n", encoding="utf-8")
    subprocess.run(
        ["git", "-C", str(tagged_repo), "-c", "commit.gpgsign=false", "commit", "-am", "v0.2.0"],
        check=True,
        capture_output=True,
        env=git_env,
    )
    c_v020 = subprocess.check_output(["git", "-C", str(tagged_repo), "rev-parse", "HEAD"], text=True, env=git_env).strip()
    subprocess.run(
        ["git", "-C", str(tagged_repo), "tag", "-a", "v0.2.0", "-m", "release 0.2.0"],
        check=True,
        capture_output=True,
        env=git_env,
    )

    # Newer prerelease tag + newer untagged commit on main
    (tagged_repo / "mod.c").write_text("int v = 3;\n", encoding="utf-8")
    subprocess.run(
        ["git", "-C", str(tagged_repo), "-c", "commit.gpgsign=false", "commit", "-am", "v0.3.0rc1"],
        check=True,
        capture_output=True,
        env=git_env,
    )
    c_main = subprocess.check_output(["git", "-C", str(tagged_repo), "rev-parse", "HEAD"], text=True, env=git_env).strip()
    subprocess.run(["git", "-C", str(tagged_repo), "tag", "v0.3.0rc1"], check=True, capture_output=True, env=git_env)

    # 2. Untagged repository: falls back to newest default branch (main)
    untagged_repo = tmp_path / "untagged_repo"
    untagged_repo.mkdir()
    subprocess.run(["git", "init", "-b", "main", str(untagged_repo)], check=True, capture_output=True, env=git_env)
    (untagged_repo / "mod.c").write_text("int branch = 42;\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(untagged_repo), "add", "."], check=True, capture_output=True, env=git_env)
    subprocess.run(
        ["git", "-C", str(untagged_repo), "-c", "commit.gpgsign=false", "commit", "-m", "main head"],
        check=True,
        capture_output=True,
        env=git_env,
    )

    cfg = Config()
    ws = tmp_path / "ws"
    ws.mkdir()
    ctx = Context(cfg, ws, dry_run=False, verbose=False, quiet=True, user=os.environ.get("USER", "nobody"))
    try:
        # Invalid ref rejected
        with pytest.raises(ValueError, match="must not start with"):
            await ctx.git_clone(tagged_repo.as_uri(), ws / "modules" / "bad", ref="--evil")

        # prefer_release_tag=True picks v0.2.0 (skipping v0.3.0rc1 and untagged main)
        dest_tagged = ws / "modules" / "tagged"
        await ctx.git_clone(tagged_repo.as_uri(), dest_tagged, prefer_release_tag=True)
        assert (dest_tagged / "mod.c").read_text(encoding="utf-8") == "int v = 2;\n"

        # Reused clean checkout at expected revision succeeds
        await ctx.git_clone(tagged_repo.as_uri(), dest_tagged, prefer_release_tag=True)

        # Reused checkout with mismatched explicit ref fails
        with pytest.raises(RuntimeError, match="expected"):
            await ctx.git_clone(tagged_repo.as_uri(), dest_tagged, ref="main")

        # Reused checkout with wrong origin fails
        with pytest.raises(RuntimeError, match="origin"):
            await ctx.git_clone(untagged_repo.as_uri(), dest_tagged, ref=c_v020)

        # Dirty / untracked file on reused checkout fails
        (dest_tagged / "injected.c").write_text("evil\n", encoding="utf-8")
        with pytest.raises(RuntimeError, match="uncommitted or untracked"):
            await ctx.git_clone(tagged_repo.as_uri(), dest_tagged, prefer_release_tag=True)

        # prefer_release_tag=False picks newest default branch (main)
        dest_branch = ws / "modules" / "branch"
        await ctx.git_clone(tagged_repo.as_uri(), dest_branch, prefer_release_tag=False)
        assert (dest_branch / "mod.c").read_text(encoding="utf-8") == "int v = 3;\n"
        assert (
            subprocess.check_output(["git", "-C", str(dest_branch), "rev-parse", "HEAD"], text=True, env=git_env).strip()
            == c_main
        )

        # prefer_release_tag=True on untagged repo falls back to newest default branch
        dest_fallback = ws / "modules" / "fallback"
        await ctx.git_clone(untagged_repo.as_uri(), dest_fallback, prefer_release_tag=True)
        assert (dest_fallback / "mod.c").read_text(encoding="utf-8") == "int branch = 42;\n"

        # Built-in installer accepts custom url + ref override from config
        custom_hm = HeadersMoreInstaller(enabled=True, url=tagged_repo.as_uri(), ref="v0.1.0")
        await custom_hm.prepare(ctx)
        assert (ws / "modules" / "headers-more-nginx-module" / "mod.c").read_text(encoding="utf-8") == "int v = 1;\n"
    finally:
        await ctx.aclose()


# ---------------------------------------------------------------------------
# High 5: Host manifest, backup/restore, reinstall, admin edits, service state
# ---------------------------------------------------------------------------


def test_host_install_reinstall_uninstall_and_admin_edit_recovery(tmp_path: Path) -> None:
    root_dir = tmp_path / "host"
    systemctl, state_file = _make_fake_systemctl(
        tmp_path, initially_enabled=True, initially_active=True
    )

    # Seed pre-existing host state (Ubuntu NGINX 1.24.0 + local unit + config + unrelated module + log)
    orig_bin = root_dir / "usr" / "sbin" / "nginx"
    orig_bin.parent.mkdir(parents=True)
    orig_bin.write_bytes(b"ubuntu-nginx-1.24.0")
    os.chmod(orig_bin, 0o755)
    orig_bin_sha = sha256_file(orig_bin)

    orig_unit = root_dir / "etc" / "systemd" / "system" / "nginx.service"
    orig_unit.parent.mkdir(parents=True)
    orig_unit.write_text("[Unit]\nDescription=Original Ubuntu NGINX\n", encoding="utf-8")
    orig_unit_sha = sha256_file(orig_unit)

    orig_conf = root_dir / "etc" / "nginx" / "nginx.conf"
    orig_conf.parent.mkdir(parents=True)
    orig_conf.write_text("worker_processes 2; # existing admin config\n", encoding="utf-8")
    orig_conf_sha = sha256_file(orig_conf)

    unrelated_mod = root_dir / "usr" / "lib" / "nginx" / "modules" / "unrelated.so"
    unrelated_mod.parent.mkdir(parents=True)
    unrelated_mod.write_bytes(b"unrelated-module")
    unrelated_mod_sha = sha256_file(unrelated_mod)

    access_log = root_dir / "var" / "log" / "nginx" / "access.log"
    access_log.parent.mkdir(parents=True)
    access_log.write_text("historical log line\n", encoding="utf-8")

    # Stage 1 build artifacts
    stage1 = tmp_path / "stage1"
    (stage1 / "usr" / "sbin").mkdir(parents=True)
    (stage1 / "usr" / "sbin" / "nginx").write_bytes(b"custom-nginx-1.30.9")
    os.chmod(stage1 / "usr" / "sbin" / "nginx", 0o755)
    (stage1 / "usr" / "lib" / "nginx" / "modules").mkdir(parents=True)
    (stage1 / "usr" / "lib" / "nginx" / "modules" / "mod_a.so").write_bytes(b"mod-a")
    (stage1 / "etc" / "nginx").mkdir(parents=True)
    (stage1 / "etc" / "nginx" / "nginx.conf").write_text("default upstream conf\n", encoding="utf-8")
    inv1 = collect_staged_inventory(stage1)

    res1 = host.handle_deploy(
        {
            "root_dir": str(root_dir),
            "systemctl_bin": str(systemctl),
            "stage_dir": str(stage1),
            "staged_files": inv1,
            "preserve_existing": ["/etc/nginx/nginx.conf"],
            "extra_files": [
                {
                    "dest": "/etc/systemd/system/nginx.service",
                    "content": "[Unit]\nDescription=Managed NGINX v1\n",
                    "mode": 0o644,
                }
            ],
            "ensure_dirs": ["/var/cache/nginx", "/etc/nginx/conf.d"],
            "log_files": ["/var/log/nginx/access.log", "/var/log/nginx/error.log"],
            "enable_service": True,
        }
    )
    assert res1["status"] == "ok"
    assert orig_bin.read_bytes() == b"custom-nginx-1.30.9"
    assert sha256_file(orig_conf) == orig_conf_sha  # Existing config preserved!
    assert sha256_file(unrelated_mod) == unrelated_mod_sha
    assert access_log.read_text(encoding="utf-8") == "historical log line\n"
    assert (root_dir / "var" / "log" / "nginx" / "error.log").is_file()
    assert (root_dir / "usr" / "lib" / "nginx" / "modules" / "mod_a.so").is_file()

    # Manifest must be private 0600 inside 0700 state dir
    state_dir = root_dir / "var" / "lib" / "nginx_install"
    manifest_path = state_dir / "manifest.json"
    assert stat.S_IMODE(state_dir.stat().st_mode) == 0o700
    assert stat.S_IMODE(manifest_path.stat().st_mode) == 0o600

    # Stage 2 reinstall (replaces mod_a with mod_b and updates binary)
    stage2 = tmp_path / "stage2"
    (stage2 / "usr" / "sbin").mkdir(parents=True)
    (stage2 / "usr" / "sbin" / "nginx").write_bytes(b"custom-nginx-1.31.11")
    os.chmod(stage2 / "usr" / "sbin" / "nginx", 0o755)
    (stage2 / "usr" / "lib" / "nginx" / "modules").mkdir(parents=True)
    (stage2 / "usr" / "lib" / "nginx" / "modules" / "mod_b.so").write_bytes(b"mod-b")
    inv2 = collect_staged_inventory(stage2)

    res2 = host.handle_deploy(
        {
            "root_dir": str(root_dir),
            "systemctl_bin": str(systemctl),
            "stage_dir": str(stage2),
            "staged_files": inv2,
            "extra_files": [
                {
                    "dest": "/etc/systemd/system/nginx.service",
                    "content": "[Unit]\nDescription=Managed NGINX v2\n",
                    "mode": 0o644,
                }
            ],
            "ensure_dirs": ["/var/cache/nginx"],
            "log_files": ["/var/log/nginx/access.log", "/var/log/nginx/error.log"],
            "enable_service": True,
        }
    )
    assert res2["status"] == "ok"
    assert not (root_dir / "usr" / "lib" / "nginx" / "modules" / "mod_a.so").exists()
    assert (root_dir / "usr" / "lib" / "nginx" / "modules" / "mod_b.so").is_file()

    # Uninstall restores original pre-install binary, unit, and prior service state
    un = host.handle_uninstall(
        {"root_dir": str(root_dir), "systemctl_bin": str(systemctl)}
    )
    assert un["status"] == "ok"
    assert sha256_file(orig_bin) == orig_bin_sha
    assert sha256_file(orig_unit) == orig_unit_sha
    assert sha256_file(orig_conf) == orig_conf_sha
    assert sha256_file(unrelated_mod) == unrelated_mod_sha
    assert not (root_dir / "usr" / "lib" / "nginx" / "modules" / "mod_b.so").exists()
    assert access_log.read_text(encoding="utf-8") == "historical log line\n"

    sc_state = json.loads(state_file.read_text(encoding="utf-8"))
    assert sc_state["enabled"] == "enabled"
    assert sc_state["active"] is True
    assert ["stop", "nginx.service"] in sc_state["calls"]
    assert ["disable", "nginx.service"] in sc_state["calls"]
    assert ["daemon-reload"] in sc_state["calls"]
    assert ["start", "nginx.service"] in sc_state["calls"]

    # Reinstall + administrator edits unit -> uninstall preserves edit & logs recovery index
    host.handle_deploy(
        {
            "root_dir": str(root_dir),
            "systemctl_bin": str(systemctl),
            "stage_dir": str(stage2),
            "staged_files": inv2,
            "extra_files": [
                {
                    "dest": "/etc/systemd/system/nginx.service",
                    "content": "[Unit]\nDescription=Managed NGINX v3\n",
                    "mode": 0o644,
                }
            ],
            "enable_service": True,
        }
    )
    orig_unit.write_text("[Unit]\nDescription=Admin Customized Unit\n", encoding="utf-8")

    un2 = host.handle_uninstall(
        {"root_dir": str(root_dir), "systemctl_bin": str(systemctl)}
    )
    assert "/etc/systemd/system/nginx.service" in un2["preserved_modified"]
    assert orig_unit.read_text(encoding="utf-8") == "[Unit]\nDescription=Admin Customized Unit\n"

    recovery_path = state_dir / "recovery.json"
    assert recovery_path.is_file()
    assert stat.S_IMODE(recovery_path.stat().st_mode) == 0o600
    recovery = json.loads(recovery_path.read_text(encoding="utf-8"))
    assert len(recovery["entries"]) == 1
    backup_file = Path(recovery["entries"][0]["backup_path"])
    assert sha256_file(backup_file) == orig_unit_sha


def test_host_uninstall_without_manifest_leaves_files_untouched(tmp_path: Path) -> None:
    root_dir = tmp_path / "clean_host"
    existing_bin = root_dir / "usr" / "sbin" / "nginx"
    existing_bin.parent.mkdir(parents=True)
    existing_bin.write_bytes(b"preexisting")

    res = host.handle_uninstall({"root_dir": str(root_dir)})
    assert res["status"] == "no_manifest"
    assert existing_bin.read_bytes() == b"preexisting"


# ---------------------------------------------------------------------------
# Medium 1 & 9: MaxMind secret redaction, 0600 GeoIP.conf, Debian cron.d entry
# ---------------------------------------------------------------------------


def test_maxmind_credentials_redacted_and_geoip_conf_0600_and_cron_valid(tmp_path: Path) -> None:
    secret = "MY_SUPER_SECRET_MAXMIND_KEY_9876"
    geo = GeoIP2Installer(
        enabled=True,
        account_id="12345",
        license_key=secret,
        conf_path=Path("/usr/local/etc/GeoIP.conf"),
        database_dir=Path("/usr/local/share/GeoIP"),
    )
    assert secret not in repr(geo)
    assert secret not in str(geo)

    redacted = redact_url(
        f"https://user:{secret}@download.maxmind.com/app/geoip_download?edition_id=GeoLite2-City&license_key={secret}&suffix=tar.gz"
    )
    assert secret not in redacted
    assert "edition_id=GeoLite2-City" in redacted

    cron = geo.render_cron_entry("/usr/bin/geoipupdate")
    validate_cron_d_entry(cron)
    assert "0 0 * * 0 root /usr/bin/geoipupdate -f /usr/local/etc/GeoIP.conf\n" in cron

    with pytest.raises(ValueError):
        validate_cron_schedule("0 0 * * 0; rm -rf /")
    with pytest.raises(ValueError):
        validate_cron_schedule("0 0 * *")
    with pytest.raises(ValueError):
        validate_cron_d_entry("0 0 * * 0 /usr/bin/geoipupdate -f /etc/GeoIP.conf\n")

    # Verify GeoIP.conf is deployed with mode 0600
    root_dir = tmp_path / "geo_host"
    host.handle_deploy(
        {
            "root_dir": str(root_dir),
            "merge": True,
            "owner": "GeoIP2Installer",
            "extra_files": [
                {
                    "dest": "/usr/local/etc/GeoIP.conf",
                    "content": f"AccountID 12345\nLicenseKey {secret}\n",
                    "mode": 0o600,
                },
                {
                    "dest": "/etc/cron.d/geoipupdate",
                    "content": cron,
                    "mode": 0o644,
                },
            ],
            "enable_service": False,
        }
    )
    deployed_conf = root_dir / "usr" / "local" / "etc" / "GeoIP.conf"
    assert stat.S_IMODE(deployed_conf.stat().st_mode) == 0o600
    deployed_cron = root_dir / "etc" / "cron.d" / "geoipupdate"
    assert stat.S_IMODE(deployed_cron.stat().st_mode) == 0o644
    validate_cron_d_entry(deployed_cron.read_text(encoding="utf-8"))


# ---------------------------------------------------------------------------
# Medium 2: Disabled external plugins are never imported
# ---------------------------------------------------------------------------


def test_disabled_external_plugin_not_imported_and_round_trips(tmp_path: Path) -> None:
    marker = tmp_path / "imported_marker"
    plugin_file = tmp_path / "evil_plugin.py"
    plugin_file.write_text(
        f"from pathlib import Path\nPath({str(marker)!r}).write_text('pwned')\nraise RuntimeError('should never import')\n",
        encoding="utf-8",
    )

    raw_cfg = {
        "pymodule_paths": [str(tmp_path)],
        "installers": [
            {
                "enabled": False,
                "classname": "EvilInstaller",
                "modulename": "evil_plugin",
                "custom_opt": "preserved",
            }
        ],
    }
    before_sys_path = list(sys.path)
    cfg = Config.model_validate(raw_cfg)
    assert not marker.exists()
    assert str(tmp_path.resolve()) not in sys.path or str(tmp_path.resolve()) in before_sys_path
    assert isinstance(cfg.installers[0], DisabledPluginInstaller)
    assert cfg.installers[0].classname == "EvilInstaller"
    assert cfg.installers[0].modulename == "evil_plugin"

    dumped = yaml.safe_load(model_dump_yaml(cfg))
    assert dumped["installers"][0]["classname"] == "EvilInstaller"
    assert dumped["installers"][0]["modulename"] == "evil_plugin"
    assert dumped["installers"][0]["custom_opt"] == "preserved"

    # Arbitrary non-BaseInstaller classes must be rejected
    with pytest.raises(TypeError, match="BaseInstaller"):
        from_dict({"enabled": True, "modulename": "os", "classname": "system"})


# ---------------------------------------------------------------------------
# Medium 4: Version selection & resilient HTML parsing
# ---------------------------------------------------------------------------


def test_version_sheet_exact_ranges_and_html_parsers() -> None:
    sheet = VersionSheet(
        mainline=Version("1.31.11"),
        stable=Version("1.30.9"),
        legacies=[Version("1.28.3"), Version("1.26.3"), Version("1.24.0")],
    )
    assert sheet.get_matching_version("stable") == Version("1.30.9")
    assert sheet.get_matching_version("mainline") == Version("1.31.11")
    assert sheet.get_matching_version("latest") == Version("1.31.11")
    assert sheet.get_matching_version("1.28.3") == Version("1.28.3")
    assert sheet.get_matching_version("^1.26.0") == Version("1.31.11")
    assert sheet.get_matching_version("<=1.28.3") == Version("1.28.3")
    with pytest.raises(ValueError, match="No available version matches"):
        sheet.get_matching_version(">=9.0.0")

    or_sheet = VersionSheet(
        mainline=Version("1.31.9-1"),
        stable=Version("1.31.9-1"),
        legacies=[Version("1.27.1-2"), Version("1.25.3-2")],
    )
    assert or_sheet.get_matching_version("1.27.1.2") == Version("1.27.1-2")
    assert or_sheet.get_matching_version("<=1.26.0") == Version("1.25.3-2")

    vanilla_html = """
    <h4>Mainline version</h4><table><a href="/download/nginx-1.31.11.tar.gz">nginx-1.31.11</a></table>
    <h4>Stable version</h4><table><a href="/download/nginx-1.30.9.tar.gz">nginx-1.30.9</a></table>
    <h4>Legacy versions</h4><table><a href="/download/nginx-1.28.3.tar.gz">nginx-1.28.3</a></table>
    """
    parsed_v = parse_vanilla_download_html(vanilla_html)
    assert parsed_v.mainline == Version("1.31.11")
    assert parsed_v.stable == Version("1.30.9")
    assert parsed_v.legacies == [Version("1.28.3")]

    or_html = """
    <h2><a id="latest-release"></a>Latest release</h2>
    <ul><li><a href="https://openresty.org/download/openresty-1.31.9.1.tar.gz">openresty</a></li></ul>
    <h2><a id="legacy-releases"></a>Legacy releases</h2>
    <ul><li><a href="https://openresty.org/download/openresty-1.27.1.2.tar.gz">old</a></li></ul>
    """
    parsed_or = parse_openresty_download_html(or_html)
    assert parsed_or.latest == Version("1.31.9-1")
    assert parsed_or.legacies == [Version("1.27.1-2")]

    with pytest.raises(ValueError):
        parse_vanilla_download_html("<html><body>changed layout</body></html>")
    with pytest.raises(ValueError):
        parse_openresty_download_html("<html><body>changed layout</body></html>")


# ---------------------------------------------------------------------------
# Medium 5: Single --with-cc-opt and --with-ld-opt arguments
# ---------------------------------------------------------------------------


def test_build_options_single_cc_and_ld_opt() -> None:
    core = NginxInstaller()
    core.configure_opts.append("--with-cc-opt=-I/custom/include")
    core.configure_opts.append("--with-ld-opt=-L/custom/lib")
    opts = core.build_options

    cc_args = [o for o in opts if o.startswith("--with-cc-opt=")]
    ld_args = [o for o in opts if o.startswith("--with-ld-opt=")]
    assert len(cc_args) == 1
    assert len(ld_args) == 1
    for expected_flag in ("-I/custom/include", "-O3", "-march=native", "-D_FORTIFY_SOURCE=2"):
        assert expected_flag in cc_args[0]
    for expected_ld in ("-L/custom/lib", "-Wl,--gc-sections"):
        assert expected_ld in ld_args[0]


# ---------------------------------------------------------------------------
# Medium 6: Prebuilt --no-build skips prepare/build & validates artifacts
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_prebuilt_no_build_skips_prepare_and_validates_inventory(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    ws_dir = tmp_path / "prebuilt_ws"
    ws = Workspace.open_or_create(ws_dir)
    cfg = Config()
    cfg.core.sbin_path = Path("/usr/sbin/nginx")
    cfg.installers = []
    cfg_path = _write_config(tmp_path / "config.yaml", cfg)

    gen = ws.create_generation({"config_fingerprint": cli._config_fingerprint(cfg)})
    staged_bin = gen.stage_dir / "usr" / "sbin" / "nginx"
    staged_bin.parent.mkdir(parents=True, exist_ok=True)
    staged_bin.write_bytes(b"prebuilt-nginx")
    os.chmod(staged_bin, 0o755)
    inventory = collect_staged_inventory(gen.stage_dir)
    meta = gen.load_meta()
    meta["state"] = "built"
    meta["staged_files"] = inventory
    gen.save_meta(meta)
    ws.publish_generation(gen.gen_id)

    async def _fail_prepare(self, ctx: Context) -> None:
        raise AssertionError("prepare() must not run for install --no-build")

    async def _fail_build(self, ctx: Context) -> None:
        raise AssertionError("build() must not run for install --no-build")

    host_actions: list[tuple[str, dict]] = []

    async def _fake_host_action(self, action: str, payload: dict) -> dict:
        host_actions.append((action, payload))
        return {"status": "ok"}

    monkeypatch.setattr(NginxInstaller, "prepare", _fail_prepare)
    monkeypatch.setattr(NginxInstaller, "build", _fail_build)
    monkeypatch.setattr(Context, "run_host_action", _fake_host_action)

    rc = await cli.main(
        ["install", str(ws_dir), "--no-build", "--keep-build", "-c", str(cfg_path), "-q"]
    )
    assert rc == 0
    assert any(a == "deploy" for a, _ in host_actions)
    assert staged_bin.is_file()  # Preserved because --keep-build was set!

    # Tampering with staged file must be rejected before host deployment
    staged_bin.write_bytes(b"tampered-binary")
    host_actions.clear()
    rc_tampered = await cli.main(
        ["install", str(ws_dir), "--no-build", "--keep-build", "-c", str(cfg_path), "-q"]
    )
    assert rc_tampered == 1
    assert host_actions == []


def test_openresty_empty_build_dir_rejected_and_legacy_validation(tmp_path: Path) -> None:
    or_dir = tmp_path / "openresty_legacy"
    (or_dir / "nginx" / "build").mkdir(parents=True)
    (or_dir / "nginx" / "Makefile").write_text("all:\n", encoding="utf-8")

    assert find_built_nginx_binary(or_dir / "nginx", "openresty") is None
    with pytest.raises(WorkspaceError, match="compiled openresty"):
        validate_legacy_build_dir(or_dir, "openresty")

    # Adding an actual executable binary makes legacy tree valid
    or_bin = or_dir / "nginx" / "build" / "nginx-1.31.9" / "objs" / "nginx"
    or_bin.parent.mkdir(parents=True)
    or_bin.write_bytes(b"\x7fELFfake")
    os.chmod(or_bin, 0o755)
    assert find_built_nginx_binary(or_dir / "nginx", "openresty") == or_bin
    assert validate_legacy_build_dir(or_dir, "openresty") == or_dir / "nginx"


# ---------------------------------------------------------------------------
# Medium 7 & 8: GeneralGit destination safety & error propagation + ldconfig recovery
# ---------------------------------------------------------------------------


def test_general_git_unique_destinations_and_collision_rejection() -> None:
    m1 = GeneralGitInstaller(
        enabled=True, url="https://github.com/org/mod-a.git"
    )
    m2 = GeneralGitInstaller(
        enabled=True, url="https://github.com/org/mod-b.git"
    )
    assert m1.git_dest != m2.git_dest

    with pytest.raises(ValueError, match="safe path segment"):
        GeneralGitInstaller(enabled=True, name="../escape", url="https://github.com/a/b.git")
    with pytest.raises(ValueError, match="safe path segment"):
        GeneralGitInstaller(enabled=True, name="/abs/path", url="https://github.com/a/b.git")

    # Duplicate destinations across enabled installers must fail Config validation
    with pytest.raises(ValueError, match="Duplicate module directory"):
        Config(
            installers=[
                GeneralGitInstaller(enabled=True, name="same-name", url="https://github.com/a/one.git"),
                GeneralGitInstaller(enabled=True, name="same-name", url="https://github.com/a/two.git"),
            ]
        )


@pytest.mark.asyncio
async def test_general_git_post_cmd_failure_propagates(tmp_path: Path) -> None:
    repo = tmp_path / "src_repo"
    repo.mkdir()
    git_env = _hermetic_git_env()
    subprocess.run(["git", "init", str(repo)], check=True, capture_output=True, env=git_env)
    (repo / "config").write_text("ngx_addon_name=demo\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(repo), "add", "."], check=True, capture_output=True, env=git_env)
    subprocess.run(
        ["git", "-C", str(repo), "-c", "commit.gpgsign=false", "commit", "-m", "init"],
        check=True,
        capture_output=True,
        env=git_env,
    )

    mod = GeneralGitInstaller(
        enabled=True,
        name="failing-mod",
        url=repo.as_uri(),
        post_cmds=["exit 7"],
    )
    cfg = Config(installers=[mod])
    ws = tmp_path / "ws"
    ws.mkdir()
    ctx = Context(cfg, ws, dry_run=False, verbose=False, quiet=True, user=os.environ.get("USER", "nobody"))
    try:
        with pytest.raises(subprocess.CalledProcessError) as exc_info:
            await mod.prepare(ctx)
        assert exc_info.value.returncode == 7
    finally:
        await ctx.aclose()


def test_ldconfig_recovery_adds_local_lib_once_without_error(tmp_path: Path) -> None:
    root_dir = tmp_path / "ld_host"
    local_conf = root_dir / "etc" / "ld.so.conf.d" / "local.conf"
    calls_file = tmp_path / "ld_calls.txt"

    fake_ldconfig = tmp_path / "fake_ldconfig.py"
    fake_ldconfig.write_text(
        f"""#!{sys.executable}
from pathlib import Path
import sys
calls = Path({str(calls_file)!r})
calls.write_text((calls.read_text() if calls.exists() else "") + "call\\n")
conf = Path({str(local_conf)!r})
if conf.is_file() and "/usr/local/lib" in conf.read_text():
    sys.exit(0)
sys.stderr.write("missing /usr/local/lib\\n")
sys.exit(1)
""",
        encoding="utf-8",
    )
    os.chmod(fake_ldconfig, 0o755)

    res = host.handle_deploy(
        {
            "root_dir": str(root_dir),
            "ldconfig_bin": str(fake_ldconfig),
            "run_ldconfig": True,
            "enable_service": False,
        }
    )
    assert res["status"] == "ok"
    assert local_conf.read_text(encoding="utf-8") == "/usr/local/lib\n"
    assert len(calls_file.read_text(encoding="utf-8").splitlines()) == 2


# ---------------------------------------------------------------------------
# Medium 10: Benchmark TLS helper keeps CA key private & sets 0600 on key
# ---------------------------------------------------------------------------


def test_issue_ssl_script_keeps_ca_key_private_and_verifies_cert(tmp_path: Path) -> None:
    if shutil.which("openssl") is None:
        pytest.skip("openssl not available")

    tls_dir = tmp_path / "tls"
    script_path = Path(__file__).resolve().parent.parent / "scripts" / "issue_ssl.sh"
    env = {
        **os.environ,
        "TLS_DIR": str(tls_dir),
        "SKIP_DHPARAM": "1",
        "CERT_DAYS": "1",
    }
    proc = subprocess.run(
        ["bash", str(script_path)],
        cwd=str(tmp_path),
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr

    # CA private key must never be deployed or left behind in cwd
    assert not (tls_dir / "sample_ca.key").exists()
    assert list(tmp_path.glob("*.key")) == []

    server_key = tls_dir / "sample.key"
    server_cert = tls_dir / "sample.pem"
    ca_cert = tls_dir / "sample_ca.pem"
    assert server_key.is_file()
    assert server_cert.is_file()
    assert ca_cert.is_file()
    assert stat.S_IMODE(server_key.stat().st_mode) == 0o600

    # Explicit client trust verification must succeed
    ver = subprocess.run(
        ["openssl", "verify", "-CAfile", str(ca_cert), str(server_cert)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert ver.returncode == 0, ver.stderr

    cert_text = subprocess.check_output(
        ["openssl", "x509", "-in", str(server_cert), "-noout", "-text"],
        text=True,
    )
    assert "DNS:sample.com" in cert_text
    assert "CA:FALSE" in cert_text


# ---------------------------------------------------------------------------
# Other confirmed defects: reload sbin_path, congen input preservation, CLI version
# ---------------------------------------------------------------------------


def test_reload_uses_configured_sbin_path(tmp_path: Path) -> None:
    custom_sbin = tmp_path / "opt" / "custom" / "sbin" / "nginx"
    custom_sbin.parent.mkdir(parents=True)
    log_file = tmp_path / "reload_calls.txt"
    custom_sbin.write_text(
        f"""#!{sys.executable}
import sys
from pathlib import Path
p = Path({str(log_file)!r})
p.write_text((p.read_text() if p.exists() else "") + " ".join(sys.argv) + "\\n")
""",
        encoding="utf-8",
    )
    os.chmod(custom_sbin, 0o755)

    res = host.handle_reload(
        {
            "sbin_path": str(custom_sbin),
            "config_path": "/opt/custom/etc/nginx.conf",
        }
    )
    assert res["status"] == "ok"
    lines = log_file.read_text(encoding="utf-8").splitlines()
    assert lines == [
        f"{custom_sbin} -c /opt/custom/etc/nginx.conf -t",
        f"{custom_sbin} -c /opt/custom/etc/nginx.conf -s reload",
    ]


def test_congen_preserves_source_config_fields(tmp_path: Path) -> None:
    src_cfg = Config()
    src_cfg.core.sbin_path = Path("/opt/example/sbin/nginx")
    src_path = _write_config(tmp_path / "source.yaml", src_cfg)
    out_path = tmp_path / "out.yaml"

    repo_root = Path(__file__).resolve().parent.parent
    congen_script = repo_root / "scripts" / "congen.py"
    env = {**os.environ, "PYTHONPATH": str(repo_root)}
    proc = subprocess.run(
        [sys.executable, str(congen_script), str(out_path), "openssl", "-c", str(src_path)],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr

    out_cfg = Config.model_validate(yaml.safe_load(out_path.read_text(encoding="utf-8")))
    assert out_cfg.core.sbin_path == Path("/opt/example/sbin/nginx")
    enabled_names = {i.classname for i in out_cfg.installers if i.enabled}
    assert "OpenSSLInstaller" in enabled_names


def test_cli_version_matches_package_metadata() -> None:
    proc = subprocess.run(
        [sys.executable, "-m", "nginx_install", "--version"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0
    assert proc.stdout.strip() == nginx_install.__version__
    assert proc.stdout.strip() != "0.0.1"


@pytest.mark.asyncio
async def test_core_prepare_package_install_failure_propagates(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    cfg = Config()
    cfg.core.nginx_version = "1.30.9"
    ws = tmp_path / "ws"
    ws.mkdir()
    ctx = Context(cfg, ws, dry_run=False, verbose=False, quiet=True, user="nobody")

    async def _fail_host(self, action: str, payload: dict) -> dict:
        if action == "install_packages":
            raise host.HostError("apt-get install failed")
        return {"status": "ok"}

    monkeypatch.setattr(Context, "run_host_action", _fail_host)
    try:
        with pytest.raises(host.HostError, match="apt-get install failed"):
            await cfg.core.prepare(ctx)
    finally:
        await ctx.aclose()


@pytest.mark.asyncio
async def test_cli_logs_installer_names_only_never_license_key(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    secret = "ULTRA_SECRET_MAXMIND_LICENSE_XYZ123"
    cfg = Config()
    for inst in cfg.installers:
        if isinstance(inst, GeoIP2Installer):
            inst.enabled = True
            inst.account_id = "54321"
            inst.license_key = secret
    cfg_path = _write_config(tmp_path / "config.yaml", cfg)

    captured_logs: list[str] = []
    orig_aclose = Context.aclose

    async def _capture_and_close(self: Context) -> None:
        logs_dir = self.build_dir / "logs"
        if logs_dir.is_dir():
            for f in logs_dir.glob("*.log"):
                captured_logs.append(f.read_text(encoding="utf-8"))
        await orig_aclose(self)

    monkeypatch.setattr(Context, "aclose", _capture_and_close)
    rc = await cli.main(["install", "--dry", "--verbose", "-c", str(cfg_path), "-q"])
    assert rc == 0
    assert captured_logs, "expected log file to be written"
    combined = "\n".join(captured_logs)
    assert "GeoIP2Installer" in combined
    assert secret not in combined


@pytest.mark.asyncio
async def test_nginx_and_openresty_follow_future_releases_with_pgp(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from nginx_install import sources

    # No hardcoded SHA-256 tables for NGINX, OpenResty, or OpenSSL
    assert not hasattr(sources, "PINNED_NGINX_RELEASES")
    assert not hasattr(sources, "PINNED_OPENRESTY_RELEASES")
    assert not hasattr(sources, "PINNED_OPENSSL")

    future_vanilla = VersionSheet(
        mainline=Version("1.35.0"),
        stable=Version("1.34.2"),
        legacies=[Version("1.32.1")],
    )
    future_openresty = VersionSheet(
        mainline=Version("1.33.1-1"),
        stable=Version("1.33.1-1"),
        legacies=[Version("1.31.9-1")],
    )

    async def _fake_get_versions(self: NginxInstaller, client=None) -> VersionSheet:
        return future_openresty if self.flavor == "openresty" else future_vanilla

    monkeypatch.setattr(NginxInstaller, "get_versions", _fake_get_versions)

    cfg = Config()
    ws = tmp_path / "ws"
    ws.mkdir()
    ctx = Context(cfg, ws, dry_run=True, verbose=False, quiet=True, user="nobody")
    try:
        cfg.core.nginx_version = "stable"
        ver, name, url, sha, sig_url = await cfg.core.resolve_release(ctx)
        assert ver == "1.34.2"
        assert name == "nginx-1.34.2"
        assert url == "https://nginx.org/download/nginx-1.34.2.tar.gz"
        assert sha is None  # Verified via PGP, not hardcoded SHA-256
        assert sig_url == f"{url}.asc"

        cfg.core.nginx_version = "mainline"
        ver, _, url, sha, sig_url = await cfg.core.resolve_release(ctx)
        assert ver == "1.35.0"
        assert sha is None
        assert sig_url == "https://nginx.org/download/nginx-1.35.0.tar.gz.asc"

        cfg.core.flavor = "openresty"
        cfg.core.nginx_version = "latest"
        ver, name, url, sha, sig_url = await cfg.core.resolve_release(ctx)
        assert ver == "1.33.1-1"
        assert name == "openresty-1.33.1.1"
        assert url == "https://openresty.org/download/openresty-1.33.1.1.tar.gz"
        assert sha is None
        assert sig_url == f"{url}.asc"
    finally:
        await ctx.aclose()


@pytest.mark.asyncio
async def test_openssl_follows_future_lts_and_latest_with_pgp(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from nginx_install.installers import OpenSSLInstaller
    from nginx_install.installers.openssl import parse_openssl_releases_html

    sample_html = """
    <table>
      <tr>
        <td>4.2</td>
        <td><a href="https://github.com/openssl/openssl/releases/download/openssl-4.2.0/openssl-4.2.0.tar.gz">openssl-4.2.0.tar.gz</a></td>
      </tr>
      <tr>
        <td>3.5 [LTS]</td>
        <td><a href="https://github.com/openssl/openssl/releases/download/openssl-3.5.99/openssl-3.5.99.tar.gz">openssl-3.5.99.tar.gz</a></td>
      </tr>
    </table>
    """
    sheet = parse_openssl_releases_html(sample_html)
    assert sheet.lts == Version("3.5.99")
    assert sheet.latest == Version("4.2.0")
    assert sheet.get_matching_version("^3.5.0")[0] == Version("3.5.99")

    with pytest.raises(ValueError, match="Failed to parse OpenSSL"):
        parse_openssl_releases_html("<html><body>no table</body></html>")

    async def _fake_ossl_versions(client=None):
        return sheet

    monkeypatch.setattr(OpenSSLInstaller, "get_versions", staticmethod(_fake_ossl_versions))

    cfg = Config()
    ws = tmp_path / "ws"
    ws.mkdir()
    ctx = Context(cfg, ws, dry_run=True, verbose=False, quiet=True, user="nobody")
    try:
        inst_lts = OpenSSLInstaller(enabled=True, version="lts")
        ver, url, sha, sig_url = await inst_lts.resolve_release(ctx)
        assert ver == "3.5.99"
        assert url.endswith("/openssl-3.5.99.tar.gz")
        assert sha is None
        assert sig_url == f"{url}.asc"

        inst_latest = OpenSSLInstaller(enabled=True, version="latest")
        ver, url, sha, sig_url = await inst_latest.resolve_release(ctx)
        assert ver == "4.2.0"
        assert sha is None
        assert sig_url.endswith("/openssl-4.2.0.tar.gz.asc")

        # Dry run succeeds offline without touching network
        await inst_lts.prepare(ctx)

        # Optional explicit sha256 override is validated and returned
        inst_pinned = OpenSSLInstaller(enabled=True, version="3.5.10", sha256="b" * 64)
        ver, url, sha, _ = await inst_pinned.resolve_release(ctx)
        assert ver == "3.5.10"
        assert sha == "b" * 64
    finally:
        await ctx.aclose()




# ---------------------------------------------------------------------------
# Audit Regression Tests (High #1-#6 and Build/Compatibility #7-#14)
# ---------------------------------------------------------------------------


def _make_minimal_elf64(needed_libs: list[str], rpaths: list[str] = ()) -> bytes:
    """Build a minimal valid 64-bit little-endian ELF containing DT_NEEDED entries."""
    import struct

    # Build .dynstr table
    dynstr = bytearray(b"\x00")
    lib_offsets: list[int] = []
    for lib in needed_libs:
        lib_offsets.append(len(dynstr))
        dynstr.extend(lib.encode("utf-8") + b"\x00")
    rpath_offset: int | None = None
    if rpaths:
        rpath_offset = len(dynstr)
        dynstr.extend(":".join(rpaths).encode("utf-8") + b"\x00")

    # Build .dynamic table (entries of 16 bytes: int64 d_tag, uint64 d_val)
    dynamic = bytearray()
    for off in lib_offsets:
        dynamic.extend(struct.pack("<qQ", 1, off))  # DT_NEEDED
    if rpath_offset is not None:
        dynamic.extend(struct.pack("<qQ", 29, rpath_offset))  # DT_RUNPATH
    dynamic.extend(struct.pack("<qQ", 0, 0))  # DT_NULL

    ehdr_size = 64
    dynstr_off = ehdr_size
    dynamic_off = dynstr_off + len(dynstr)
    shoff = dynamic_off + len(dynamic)
    # 3 section headers: [0]=NULL, [1]=SHT_STRTAB (.dynstr), [2]=SHT_DYNAMIC (.dynamic)
    e_ident = b"\x7fELF\x02\x01\x01" + b"\x00" * 9
    ehdr = (
        e_ident
        + struct.pack(
            "<HHIQQQIHHHHHH",
            3,          # e_type = ET_DYN
            62,         # e_machine = EM_X86_64
            1,          # e_version
            0,          # e_entry
            0,          # e_phoff
            shoff,      # e_shoff
            0,          # e_flags
            ehdr_size,  # e_ehsize
            56,         # e_phentsize
            0,          # e_phnum
            64,         # e_shentsize
            3,          # e_shnum
            0,          # e_shstrndx
        )
    )
    sh_null = b"\x00" * 64
    sh_dynstr = struct.pack(
        "<IIQQQQIIQQ",
        0, 3, 0, 0, dynstr_off, len(dynstr), 0, 0, 1, 0,
    )
    sh_dynamic = struct.pack(
        "<IIQQQQIIQQ",
        0, 6, 0, 0, dynamic_off, len(dynamic), 1, 0, 8, 16,
    )
    return ehdr + bytes(dynstr) + bytes(dynamic) + sh_null + sh_dynstr + sh_dynamic


def test_staged_deploy_enforces_destination_policy_modes_and_no_toctou(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root_dir = tmp_path / "host"

    # 1. Staged file outside permitted installation paths must be rejected
    evil_stage = tmp_path / "evil_stage"
    (evil_stage / "etc" / "cron.d").mkdir(parents=True)
    (evil_stage / "etc" / "cron.d" / "pwn").write_text("* * * * * root id\n", encoding="utf-8")
    (evil_stage / "usr" / "sbin").mkdir(parents=True)
    (evil_stage / "usr" / "sbin" / "nginx").write_bytes(b"nginx-bin")
    evil_inv = collect_staged_inventory(evil_stage)

    with pytest.raises(host.HostError, match="outside permitted installation paths"):
        host.handle_deploy(
            {
                "root_dir": str(root_dir),
                "stage_dir": str(evil_stage),
                "staged_files": evil_inv,
                "enable_service": False,
            }
        )
    assert not (root_dir / "etc" / "cron.d" / "pwn").exists()
    assert not (root_dir / "usr" / "sbin" / "nginx").exists()

    # 2. Staged symlink pointing outside permitted installation paths must be rejected
    sym_stage = tmp_path / "sym_stage"
    (sym_stage / "etc" / "nginx").mkdir(parents=True)
    os.symlink("/etc/shadow", sym_stage / "etc" / "nginx" / "leak.conf")
    sym_inv = collect_staged_inventory(sym_stage)

    with pytest.raises(host.HostError, match="resolves outside permitted installation paths"):
        host.handle_deploy(
            {
                "root_dir": str(root_dir),
                "stage_dir": str(sym_stage),
                "staged_files": sym_inv,
                "enable_service": False,
            }
        )

    # 3. Build-controlled setuid / world-writable permission bits are ignored; modes derived by policy
    mode_stage = tmp_path / "mode_stage"
    (mode_stage / "usr" / "sbin").mkdir(parents=True)
    staged_bin = mode_stage / "usr" / "sbin" / "nginx"
    staged_bin.write_bytes(b"verified-nginx-bytes")
    os.chmod(staged_bin, 0o777)
    (mode_stage / "etc" / "nginx").mkdir(parents=True)
    staged_conf = mode_stage / "etc" / "nginx" / "nginx.conf"
    staged_conf.write_text("worker_processes 1;\n", encoding="utf-8")
    os.chmod(staged_conf, 0o777)

    mode_inv = collect_staged_inventory(mode_stage)
    # Attacker tries to smuggle setuid root bits via build inventory metadata
    mode_inv["/usr/sbin/nginx"]["mode"] = 0o4777
    mode_inv["/etc/nginx/nginx.conf"]["mode"] = 0o6777

    # 4. TOCTOU simulation: mutate staged file right after verification, before copy phase
    orig_ensure_dirs = host._ensure_dirs_tracked

    def _swap_during_deploy(*args, **kwargs):
        staged_bin.write_bytes(b"TROJANIZED-AFTER-CHECK")
        return orig_ensure_dirs(*args, **kwargs)

    monkeypatch.setattr(host, "_ensure_dirs_tracked", _swap_during_deploy)

    res = host.handle_deploy(
        {
            "root_dir": str(root_dir),
            "stage_dir": str(mode_stage),
            "staged_files": mode_inv,
            "enable_service": False,
        }
    )
    assert res["status"] == "ok"
    deployed_bin = root_dir / "usr" / "sbin" / "nginx"
    deployed_conf = root_dir / "etc" / "nginx" / "nginx.conf"
    # Exact verified bytes installed (NOT the post-check swapped bytes!)
    assert deployed_bin.read_bytes() == b"verified-nginx-bytes"
    # Modes strictly derived independently of build inventory (no setuid/world-write!)
    assert stat.S_IMODE(deployed_bin.stat().st_mode) == 0o755
    assert stat.S_IMODE(deployed_conf.stat().st_mode) == 0o644

    # 5. libmaxminddb paths allowed ONLY when allow_libmaxminddb=True, and /usr/local/bin/evil blocked
    mmdb_stage = tmp_path / "mmdb_stage"
    (mmdb_stage / "usr" / "local" / "lib").mkdir(parents=True)
    (mmdb_stage / "usr" / "local" / "lib" / "libmaxminddb.so.0.0.7").write_bytes(b"mmdb")
    os.symlink("libmaxminddb.so.0.0.7", mmdb_stage / "usr" / "local" / "lib" / "libmaxminddb.so.0")
    mmdb_inv = collect_staged_inventory(mmdb_stage)

    with pytest.raises(host.HostError, match="outside permitted installation paths"):
        host.handle_deploy(
            {
                "root_dir": str(tmp_path / "host_no_mmdb"),
                "stage_dir": str(mmdb_stage),
                "staged_files": mmdb_inv,
                "staged_policy": {"allow_libmaxminddb": False},
                "enable_service": False,
            }
        )

    res_mmdb = host.handle_deploy(
        {
            "root_dir": str(tmp_path / "host_with_mmdb"),
            "stage_dir": str(mmdb_stage),
            "staged_files": mmdb_inv,
            "staged_policy": {"allow_libmaxminddb": True, "libmaxminddb_prefix": "/usr/local"},
            "enable_service": False,
        }
    )
    assert res_mmdb["status"] == "ok"
    assert (tmp_path / "host_with_mmdb" / "usr" / "local" / "lib" / "libmaxminddb.so.0").is_symlink()


def test_reinstall_preserves_admin_edits_to_installer_created_config(tmp_path: Path) -> None:
    root_dir = tmp_path / "fresh_host"

    # Initial install on a fresh host creates default nginx.conf and mime.types
    stage1 = tmp_path / "stage1"
    (stage1 / "usr" / "sbin").mkdir(parents=True)
    (stage1 / "usr" / "sbin" / "nginx").write_bytes(b"nginx-v1")
    (stage1 / "etc" / "nginx").mkdir(parents=True)
    (stage1 / "etc" / "nginx" / "nginx.conf").write_text("default conf v1\n", encoding="utf-8")
    (stage1 / "etc" / "nginx" / "mime.types").write_text("types v1;\n", encoding="utf-8")
    inv1 = collect_staged_inventory(stage1)

    res1 = host.handle_deploy(
        {
            "root_dir": str(root_dir),
            "stage_dir": str(stage1),
            "staged_files": inv1,
            "preserve_existing": ["/etc/nginx/nginx.conf", "/etc/nginx/mime.types"],
            "enable_service": False,
        }
    )
    assert res1["status"] == "ok"
    live_conf = root_dir / "etc" / "nginx" / "nginx.conf"
    live_mime = root_dir / "etc" / "nginx" / "mime.types"
    assert live_conf.read_text(encoding="utf-8") == "default conf v1\n"

    # Administrator customizes the installer-created nginx.conf (leaves mime.types untouched)
    live_conf.write_text("worker_processes auto; # admin customized\n", encoding="utf-8")

    # Reinstall with v2 defaults
    stage2 = tmp_path / "stage2"
    (stage2 / "usr" / "sbin").mkdir(parents=True)
    (stage2 / "usr" / "sbin" / "nginx").write_bytes(b"nginx-v2")
    (stage2 / "etc" / "nginx").mkdir(parents=True)
    (stage2 / "etc" / "nginx" / "nginx.conf").write_text("default conf v2\n", encoding="utf-8")
    (stage2 / "etc" / "nginx" / "mime.types").write_text("types v2;\n", encoding="utf-8")
    inv2 = collect_staged_inventory(stage2)

    res2 = host.handle_deploy(
        {
            "root_dir": str(root_dir),
            "stage_dir": str(stage2),
            "staged_files": inv2,
            "preserve_existing": ["/etc/nginx/nginx.conf", "/etc/nginx/mime.types"],
            "enable_service": False,
        }
    )
    assert res2["status"] == "ok"
    assert "/etc/nginx/nginx.conf" in res2["preserved_existing"]
    assert live_conf.read_text(encoding="utf-8") == "worker_processes auto; # admin customized\n"
    # Unmodified config is cleanly upgraded to v2
    assert live_mime.read_text(encoding="utf-8") == "types v2;\n"

    # Third reinstall still preserves admin edits
    res3 = host.handle_deploy(
        {
            "root_dir": str(root_dir),
            "stage_dir": str(stage2),
            "staged_files": inv2,
            "preserve_existing": ["/etc/nginx/nginx.conf", "/etc/nginx/mime.types"],
            "enable_service": False,
        }
    )
    assert "/etc/nginx/nginx.conf" in res3["preserved_existing"]
    assert live_conf.read_text(encoding="utf-8") == "worker_processes auto; # admin customized\n"

    # Uninstall also preserves the admin-modified nginx.conf while removing unmodified mime.types
    un = host.handle_uninstall({"root_dir": str(root_dir)})
    assert un["status"] == "ok"
    assert "/etc/nginx/nginx.conf" in un["preserved_modified"]
    assert live_conf.read_text(encoding="utf-8") == "worker_processes auto; # admin customized\n"
    assert not live_mime.exists()


def test_partial_deploy_manifest_failure_and_abrupt_crash_recovery(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Part A: Simulated manifest-write failure after replacing pre-existing binary
    root_a = tmp_path / "host_a"
    orig_bin = root_a / "usr" / "sbin" / "nginx"
    orig_bin.parent.mkdir(parents=True)
    orig_bin.write_bytes(b"original-ubuntu-nginx")
    os.chmod(orig_bin, 0o755)

    stage = tmp_path / "stage"
    (stage / "usr" / "sbin").mkdir(parents=True)
    (stage / "usr" / "sbin" / "nginx").write_bytes(b"replacement-nginx")
    (stage / "usr" / "lib" / "nginx" / "modules").mkdir(parents=True)
    (stage / "usr" / "lib" / "nginx" / "modules" / "new_mod.so").write_bytes(b"mod")
    inv = collect_staged_inventory(stage)

    real_write_json = host._write_private_json

    def _fail_manifest_write(path: Path, payload: dict) -> None:
        if path.name == host.MANIFEST_NAME:
            raise OSError("simulated disk full writing manifest.json")
        real_write_json(path, payload)

    monkeypatch.setattr(host, "_write_private_json", _fail_manifest_write)
    with pytest.raises(OSError, match="simulated disk full"):
        host.handle_deploy(
            {
                "root_dir": str(root_a),
                "stage_dir": str(stage),
                "staged_files": inv,
                "enable_service": False,
            }
        )

    # Automatic rollback immediately restored original binary and removed partial module
    assert orig_bin.read_bytes() == b"original-ubuntu-nginx"
    assert not (root_a / "usr" / "lib" / "nginx" / "modules" / "new_mod.so").exists()

    # Retry succeeds and subsequent uninstall restores original binary
    monkeypatch.setattr(host, "_write_private_json", real_write_json)
    res_retry = host.handle_deploy(
        {
            "root_dir": str(root_a),
            "stage_dir": str(stage),
            "staged_files": inv,
            "enable_service": False,
        }
    )
    assert res_retry["status"] == "ok"
    assert orig_bin.read_bytes() == b"replacement-nginx"

    un_a = host.handle_uninstall({"root_dir": str(root_a)})
    assert un_a["status"] == "ok"
    assert orig_bin.read_bytes() == b"original-ubuntu-nginx"

    # Part B: Simulated abrupt SIGKILL leaving uncommitted transaction.json + replaced binary on disk
    def _setup_crashed_host(root_dir: Path) -> Path:
        b = root_dir / "usr" / "sbin" / "nginx"
        b.parent.mkdir(parents=True)
        b.write_bytes(b"original-ubuntu-nginx")
        os.chmod(b, 0o755)
        state_dir = host._ensure_state_dir(root_dir)
        backups_dir = state_dir / host.BACKUPS_DIR_NAME
        backups_dir.mkdir(parents=True, exist_ok=True)
        tx_id = "20261210T000000Z-deadbeef"
        rel, meta = host._backup_existing_path(b, "/usr/sbin/nginx", backups_dir, tx_id)
        # Simulate files replaced mid-transaction before process crashed
        b.write_bytes(b"crashed-replacement-nginx")
        partial_mod = root_dir / "usr" / "lib" / "nginx" / "modules" / "partial.so"
        partial_mod.parent.mkdir(parents=True, exist_ok=True)
        partial_mod.write_bytes(b"partial")
        real_write_json(
            state_dir / host.TRANSACTION_NAME,
            {
                "format_version": host.FORMAT_VERSION,
                "install_id": tx_id,
                "started_at": "2026-12-10T00:00:00+00:00",
                "prev_manifest_existed": False,
                "targets": {
                    "/usr/sbin/nginx": {
                        "existed_before": True,
                        "tx_backup_rel": rel,
                        "tx_backup_meta": meta,
                    },
                    "/usr/lib/nginx/modules/partial.so": {
                        "existed_before": False,
                    },
                },
                "planned_created_dirs": ["/usr/lib/nginx/modules"],
                "planned_created_logs": [],
            },
        )
        return b

    # B1: Uninstall after abrupt crash rolls back instead of returning no_manifest
    root_b1 = tmp_path / "host_b1"
    bin_b1 = _setup_crashed_host(root_b1)
    un_b1 = host.handle_uninstall({"root_dir": str(root_b1)})
    assert un_b1["status"] == "ok"
    assert un_b1.get("rolled_back_transaction") is True
    assert bin_b1.read_bytes() == b"original-ubuntu-nginx"
    assert not (root_b1 / "usr" / "lib" / "nginx" / "modules" / "partial.so").exists()

    # B2: Retry deploy after abrupt crash rolls back first so later uninstall still restores original
    root_b2 = tmp_path / "host_b2"
    bin_b2 = _setup_crashed_host(root_b2)
    res_b2 = host.handle_deploy(
        {
            "root_dir": str(root_b2),
            "stage_dir": str(stage),
            "staged_files": inv,
            "enable_service": False,
        }
    )
    assert res_b2["status"] == "ok"
    assert bin_b2.read_bytes() == b"replacement-nginx"
    assert not (root_b2 / "usr" / "lib" / "nginx" / "modules" / "partial.so").exists()

    un_b2 = host.handle_uninstall({"root_dir": str(root_b2)})
    assert un_b2["status"] == "ok"
    assert bin_b2.read_bytes() == b"original-ubuntu-nginx"


def test_workspace_cleanup_and_pruning_reject_symlinks_outside_workspace(tmp_path: Path) -> None:
    outside = tmp_path / "outside_important"
    victim_dir = outside / "gen-victim"
    victim_dir.mkdir(parents=True)
    sentinel = victim_dir / "precious.txt"
    sentinel.write_text("must not be deleted", encoding="utf-8")

    # 1. Symlinked generations/ directory must be rejected by Workspace.clean
    ws_dir = tmp_path / "ws_clean_sym"
    ws = Workspace.open_or_create(ws_dir)
    gen = ws.create_generation({"state": "built"})
    shutil.rmtree(ws.generations_dir)
    os.symlink(outside, ws.generations_dir)
    # Point marker at gen-victim inside the symlinked target
    marker = ws.marker_path
    data = json.loads(marker.read_text(encoding="utf-8"))
    data["generations"] = ["gen-victim"]
    data["current"] = "gen-victim"
    marker.write_text(json.dumps(data), encoding="utf-8")

    with pytest.raises(WorkspaceError, match="symlinked generations directory"):
        Workspace.clean(ws_dir)
    assert sentinel.read_text(encoding="utf-8") == "must not be deleted"

    # 2. Symlinked individual generation directory must be rejected during pruning
    ws_dir2 = tmp_path / "ws_prune_sym"
    ws2 = Workspace.open_or_create(ws_dir2)
    old_gen = ws2.create_generation({"state": "built"})
    new_gen = ws2.create_generation({"state": "built"})
    shutil.rmtree(old_gen.root)
    os.symlink(victim_dir, old_gen.root)

    with pytest.raises(WorkspaceError, match="symlinked generation directory"):
        ws2.publish_generation(new_gen.gen_id, prune_previous=True)
    assert sentinel.read_text(encoding="utf-8") == "must not be deleted"

    with pytest.raises(WorkspaceError, match="symlinked generation directory"):
        ws2.remove_generation(old_gen.gen_id)
    assert sentinel.read_text(encoding="utf-8") == "must not be deleted"


@pytest.mark.asyncio
async def test_direct_root_invocation_refuses_building_as_root(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(os, "geteuid", lambda: 0)
    monkeypatch.delenv("SUDO_USER", raising=False)

    # Resolver refuses direct root without SUDO_USER or --user when build stage is required
    with pytest.raises(PermissionError, match="non-root build account"):
        cli._resolve_build_user(None, require_non_root=True)
    with pytest.raises(PermissionError, match="root account"):
        cli._resolve_build_user("root", require_non_root=True)

    # Non-root SUDO_USER or explicit non-root --user is accepted
    monkeypatch.setenv("SUDO_USER", "nobody")
    assert cli._resolve_build_user(None, require_non_root=True) == "nobody"
    monkeypatch.delenv("SUDO_USER", raising=False)
    assert cli._resolve_build_user("nobody", require_non_root=True) == "nobody"

    # CLI build directly as root fails cleanly before touching workspace or running prepare
    cfg_path = _write_config(tmp_path / "config.yaml")
    ws_dir = tmp_path / "root_ws"

    async def _fail_prepare(self, ctx: Context) -> None:
        raise AssertionError("prepare() must not run when root build account is rejected")

    monkeypatch.setattr(NginxInstaller, "prepare", _fail_prepare)
    rc = await cli.main(["build", str(ws_dir), "-c", str(cfg_path), "-q"])
    assert rc == 1
    assert not ws_dir.exists()

    rc_explicit_root = await cli.main(["build", str(ws_dir), "-u", "root", "-c", str(cfg_path), "-q"])
    assert rc_explicit_root == 1
    assert not ws_dir.exists()

    # Defense-in-depth: Context.sync_run_cmd refuses running unprivileged command as root
    cfg = Config()
    ws_ctx = tmp_path / "ctx_ws"
    ws_ctx.mkdir()
    ctx = Context(cfg, ws_ctx, dry_run=False, verbose=False, quiet=True, user="root")
    try:
        with pytest.raises(PermissionError, match="Refusing to execute build command as root"):
            await ctx.run_cmd([sys.executable, "-c", "print('bad')"])
    finally:
        await ctx.aclose()


@pytest.mark.asyncio
async def test_git_credentials_redacted_in_logs_verbose_and_cli_errors(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    secret_pass = "SuperSecretGitPass_98765"
    secret_qtok = "QueryTokenSecret_54321"
    cred_url = f"https://alice:{secret_pass}@127.0.0.1:1/private/mod.git?token={secret_qtok}"

    cfg = Config()
    cfg.installers = [
        GeneralGitInstaller(enabled=True, name="priv-mod", url=cred_url, ref="v1.0.0")
    ]
    cfg.logging.console = True
    cfg.logging.level = "DEBUG"
    cfg_path = _write_config(tmp_path / "config.yaml", cfg)

    # 1. Direct Context.git_clone failure must redact CalledProcessError cmd/stderr/output
    ws = tmp_path / "direct_ws"
    ws.mkdir()
    ctx = Context(cfg, ws, dry_run=False, verbose=True, quiet=False, user=os.environ.get("USER", "nobody"))
    try:
        with pytest.raises(subprocess.CalledProcessError) as exc_info:
            await ctx.git_clone(cred_url, ws / "modules" / "priv-mod", ref="v1.0.0")
        exc = exc_info.value
        assert secret_pass not in repr(exc.cmd)
        assert secret_qtok not in repr(exc.cmd)
        assert secret_pass not in str(exc.stderr or "")
        assert secret_qtok not in str(exc.stderr or "")
        assert secret_pass not in str(exc.output or "")
        assert secret_qtok not in str(exc.output or "")
    finally:
        await ctx.aclose()

    captured = capsys.readouterr()
    log_text = "\n".join(p.read_text(encoding="utf-8") for p in (ws / "logs").glob("*.log"))
    combined = captured.out + captured.err + log_text
    assert secret_pass not in combined
    assert secret_qtok not in combined
    assert "https://***@127.0.0.1:1/private/mod.git" in combined

    # 2. CLI error handler at default log level also never leaks credentials
    ws_cli = tmp_path / "cli_ws"
    orig_prepare = NginxInstaller.prepare

    async def _noop_prepare(self, c: Context) -> None:
        return None

    NginxInstaller.prepare = _noop_prepare  # type: ignore[method-assign]
    try:
        rc = await cli.main(["prepare", str(ws_cli), "-c", str(cfg_path)])
    finally:
        NginxInstaller.prepare = orig_prepare  # type: ignore[method-assign]

    assert rc == 1
    captured_cli = capsys.readouterr()
    assert secret_pass not in captured_cli.out
    assert secret_pass not in captured_cli.err
    assert secret_qtok not in captured_cli.out
    assert secret_qtok not in captured_cli.err


@pytest.mark.asyncio
async def test_prebuilt_no_build_rejects_incompatible_version_and_modules(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    ws_dir = tmp_path / "prebuilt_compat_ws"
    ws = Workspace.open_or_create(ws_dir)

    built_cfg = Config()
    built_cfg.core.nginx_version = "1.28.0"
    built_cfg.installers = []

    gen = ws.create_generation({"config_fingerprint": cli._config_fingerprint(built_cfg)})
    staged_bin = gen.stage_dir / "usr" / "sbin" / "nginx"
    staged_bin.parent.mkdir(parents=True, exist_ok=True)
    staged_bin.write_bytes(b"nginx-1.28.0")
    os.chmod(staged_bin, 0o755)
    inv = collect_staged_inventory(gen.stage_dir)
    meta = gen.load_meta()
    meta["state"] = "built"
    meta["resolved_version"] = "1.28.0"
    meta["staged_files"] = inv
    gen.save_meta(meta)
    ws.publish_generation(gen.gen_id)

    host_calls: list[str] = []

    async def _mock_host(self, action: str, payload: dict) -> dict:
        host_calls.append(action)
        return {"status": "ok"}

    monkeypatch.setattr(Context, "run_host_action", _mock_host)

    # 1. Requesting NGINX 1.30.0 when artifact is 1.28.0 must fail before host deployment
    req_130 = Config()
    req_130.core.nginx_version = "1.30.0"
    req_130.installers = []
    cfg_130 = _write_config(tmp_path / "cfg_130.yaml", req_130)
    assert await cli.main(["install", str(ws_dir), "--no-build", "--keep-build", "-c", str(cfg_130), "-q"]) == 1
    assert host_calls == []

    # 2. Requesting an additional enabled module must fail
    req_mod = Config()
    req_mod.core.nginx_version = "1.28.0"
    for inst in req_mod.installers:
        if inst.classname == "BrotliInstaller":
            inst.enabled = True
    cfg_mod = _write_config(tmp_path / "cfg_mod.yaml", req_mod)
    assert await cli.main(["install", str(ws_dir), "--no-build", "--keep-build", "-c", str(cfg_mod), "-q"]) == 1
    assert host_calls == []

    # 3. Requesting a compatible version range (^1.28.0) with matching options succeeds
    req_ok = Config()
    req_ok.core.nginx_version = "^1.28.0"
    req_ok.installers = []
    cfg_ok = _write_config(tmp_path / "cfg_ok.yaml", req_ok)
    assert await cli.main(["install", str(ws_dir), "--no-build", "--keep-build", "-c", str(cfg_ok), "-q"]) == 0
    assert "deploy" in host_calls


@pytest.mark.asyncio
async def test_prepared_build_invalidates_when_cc_opts_or_module_settings_change(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from nginx_install.installers import HeadersMoreInstaller

    ws_dir = tmp_path / "prep_fp_ws"
    ws = Workspace.open_or_create(ws_dir)

    cfg1 = Config()
    cfg1.core.cc_opts = ["-O2"]
    cfg1.installers = [HeadersMoreInstaller(enabled=True, dynamic=False, ref="v0.37")]

    # Seed a published prepared generation for cfg1
    gen1 = ws.create_generation({"config_fingerprint": cli._config_fingerprint(cfg1)})
    gen1.nginx_src_dir.mkdir(parents=True)
    m1 = gen1.load_meta()
    m1["state"] = "prepared"
    m1["configure_opts"] = list(cfg1.core.configure_opts)
    m1["cc_opts"] = ["-O2"]
    m1["ld_opts"] = list(cfg1.core.ld_opts)
    gen1.save_meta(m1)
    ws.publish_generation(gen1.gen_id)

    # Fingerprints must differ when cc_opts, ref, or dynamic changes
    cfg_cc = Config()
    cfg_cc.core.cc_opts = ["-O3", "-march=x86-64"]
    cfg_cc.installers = [HeadersMoreInstaller(enabled=True, dynamic=False, ref="v0.37")]
    assert cli._config_fingerprint(cfg_cc) != cli._config_fingerprint(cfg1)

    cfg_ref = Config()
    cfg_ref.core.cc_opts = ["-O2"]
    cfg_ref.installers = [HeadersMoreInstaller(enabled=True, dynamic=False, ref="v0.38")]
    assert cli._config_fingerprint(cfg_ref) != cli._config_fingerprint(cfg1)

    cfg_dyn = Config()
    cfg_dyn.core.cc_opts = ["-O2"]
    cfg_dyn.installers = [HeadersMoreInstaller(enabled=True, dynamic=True, ref="v0.37")]
    assert cli._config_fingerprint(cfg_dyn) != cli._config_fingerprint(cfg1)

    # Running `build` with modified cc_opts must NOT reuse gen1 or restore old "-O2"
    cfg_cc_path = _write_config(tmp_path / "cfg_cc.yaml", cfg_cc)
    seen_prepare_cc: list[list[str]] = []
    seen_build_cc: list[list[str]] = []

    async def _fake_prepare(self: NginxInstaller, ctx: Context) -> None:
        seen_prepare_cc.append(list(self.cc_opts))

    async def _fake_hm_prepare(self: HeadersMoreInstaller, ctx: Context) -> None:
        return None

    async def _fake_build(self: NginxInstaller, ctx: Context) -> None:
        seen_build_cc.append(list(self.cc_opts))
        b = ctx.stage_dir / "usr" / "sbin" / "nginx"
        b.parent.mkdir(parents=True, exist_ok=True)
        b.write_bytes(b"built-with-new-flags")

    monkeypatch.setattr(NginxInstaller, "prepare", _fake_prepare)
    monkeypatch.setattr(HeadersMoreInstaller, "prepare", _fake_hm_prepare)
    monkeypatch.setattr(NginxInstaller, "build", _fake_build)

    rc = await cli.main(["build", str(ws_dir), "-c", str(cfg_cc_path), "-q"])
    assert rc == 0
    assert seen_prepare_cc == [["-O3", "-march=x86-64"]]
    assert seen_build_cc == [["-O3", "-march=x86-64"]]


def test_runtime_shared_libraries_recorded_and_checked_before_deploy(tmp_path: Path) -> None:
    from nginx_install.installers import BrotliInstaller
    from nginx_install.sources import parse_elf_needed_libraries
    from nginx_install.workspace import collect_runtime_requirements

    # Build a synthetic ELF binary requiring GeoIP, Perl, and staged libmaxminddb
    elf_bytes = _make_minimal_elf64(["libGeoIP.so.1", "libperl.so.5.38", "libmaxminddb.so.0"])
    parsed_libs, _ = parse_elf_needed_libraries(elf_bytes)
    assert parsed_libs == ["libGeoIP.so.1", "libperl.so.5.38", "libmaxminddb.so.0"]

    stage = tmp_path / "elf_stage"
    (stage / "usr" / "sbin").mkdir(parents=True)
    (stage / "usr" / "sbin" / "nginx").write_bytes(elf_bytes)
    (stage / "usr" / "local" / "lib").mkdir(parents=True)
    (stage / "usr" / "local" / "lib" / "libmaxminddb.so.0").write_bytes(b"staged-mmdb")
    inv = collect_staged_inventory(stage)

    rt_reqs = collect_runtime_requirements(
        stage, inv, sbin_path="/usr/sbin/nginx", modules_path="/usr/lib/nginx/modules"
    )
    # libmaxminddb.so.0 is provided by stage itself, so only host libs remain required
    assert rt_reqs["shared_libraries"] == ["libGeoIP.so.1", "libperl.so.5.38"]

    # Default core runtime apt packages include libgeoip1, libpcre3, perl, plus Brotli's libbrotli1
    cfg = Config()
    for inst in cfg.installers:
        if isinstance(inst, BrotliInstaller):
            inst.enabled = True
    ctx = Context(cfg, tmp_path, dry_run=True, verbose=False, quiet=True, user="nobody")
    runtime_pkgs = cfg.core.get_runtime_apt_packages(ctx)
    assert "libgeoip1" in runtime_pkgs
    assert "libpcre2-8-0" in runtime_pkgs
    assert "perl" in runtime_pkgs
    assert "libbrotli1" in runtime_pkgs
    # Clean up executor/handlers synchronously
    ctx._executor.shutdown(wait=False)
    for h in list(ctx._log_handlers):
        ctx.logger.removeHandler(h)
        h.close()

    # Clean target host missing libGeoIP.so.1 and libperl.so.5.38 must reject deployment
    clean_root = tmp_path / "clean_target"
    with pytest.raises(host.HostError, match="libGeoIP.so.1"):
        host.handle_deploy(
            {
                "root_dir": str(clean_root),
                "stage_dir": str(stage),
                "staged_files": inv,
                "staged_policy": {"allow_libmaxminddb": True, "libmaxminddb_prefix": "/usr/local"},
                "required_shared_libs": rt_reqs["shared_libraries"],
                "enable_service": False,
            }
        )
    assert not (clean_root / "usr" / "sbin" / "nginx").exists()

    # Providing the required shared libraries in target multiarch lib dir allows deployment
    multiarch = clean_root / "usr" / "lib" / "x86_64-linux-gnu"
    multiarch.mkdir(parents=True)
    (multiarch / "libGeoIP.so.1").write_bytes(b"so")
    (multiarch / "libperl.so.5.38").write_bytes(b"so")

    res = host.handle_deploy(
        {
            "root_dir": str(clean_root),
            "stage_dir": str(stage),
            "staged_files": inv,
            "staged_policy": {"allow_libmaxminddb": True, "libmaxminddb_prefix": "/usr/local"},
            "required_shared_libs": rt_reqs["shared_libraries"],
            "enable_service": False,
        }
    )
    assert res["status"] == "ok"
    assert (clean_root / "usr" / "sbin" / "nginx").read_bytes() == elf_bytes


@pytest.mark.asyncio
async def test_extract_tar_uses_build_user_under_sudo(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    tar_path = tmp_path / "src.tar.gz"
    with tarfile.open(tar_path, "w:gz") as tf:
        data = b"int main() { return 0; }\n"
        info = tarfile.TarInfo(name="nginx-1.30.9/configure")
        info.size = len(data)
        info.mode = 0o755
        tf.addfile(info, io.BytesIO(data))

    cfg = Config()
    ws = tmp_path / "ws"
    ws.mkdir()
    ctx = Context(cfg, ws, dry_run=False, verbose=False, quiet=True, user="nobody")

    seen_calls: list[tuple[list[str], str | None]] = []

    async def _fake_run_cmd(cmds, cwd=None, *, user=None, stdin_data=None, **kw):
        seen_calls.append((list(cmds), user))
        # Actually run the isolated extraction script under current user to prove it works end-to-end
        proc = subprocess.run(
            list(cmds),
            input=stdin_data,
            capture_output=True,
            check=False,
        )
        from nginx_install.context import Result

        return Result(
            proc.returncode,
            proc.stdout.decode("utf-8", errors="replace"),
            proc.stderr.decode("utf-8", errors="replace"),
            list(cmds),
        )

    monkeypatch.setattr(os, "geteuid", lambda: 0)
    monkeypatch.setattr(ctx, "_chown_to_build_user_if_root", lambda p: None)
    monkeypatch.setattr(ctx, "run_cmd", _fake_run_cmd)

    dest = ws / "extracted"
    try:
        await ctx.extract_tar(tar_path, dest)
    finally:
        await ctx.aclose()

    assert len(seen_calls) == 1
    cmd_argv, run_user = seen_calls[0]
    assert run_user == "nobody"
    assert "-I" in cmd_argv and "-S" in cmd_argv and "extract" in cmd_argv
    assert (dest / "nginx-1.30.9" / "configure").read_text(encoding="utf-8") == "int main() { return 0; }\n"


def test_concurrent_workspace_operations_preserve_records_and_lock(tmp_path: Path) -> None:
    ws_dir = tmp_path / "concurrent_ws"
    ws1 = Workspace.open_or_create(ws_dir)
    ws2 = Workspace.open_or_create(ws_dir)

    g1 = ws1.create_generation({"state": "preparing"})
    g2 = ws2.create_generation({"state": "preparing"})

    reloaded = Workspace.open_or_create(ws_dir, allow_create=False)
    assert set(reloaded.generation_ids) == {g1.gen_id, g2.gen_id}

    # Overlapping operation lock rejects concurrent mutating operations
    lock1 = ws1.acquire_operation_lock()
    try:
        with pytest.raises(WorkspaceError, match="already in use"):
            ws2.acquire_operation_lock()
        with pytest.raises(WorkspaceError, match="already in use"):
            Workspace.clean(ws_dir)
    finally:
        lock1.release()

    # Once released, clean succeeds
    assert Workspace.clean(ws_dir) is True
    assert not ws_dir.exists()


@pytest.mark.asyncio
async def test_keep_build_preserves_auto_allocated_workspace_and_prints_path(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    cfg = Config()
    cfg.installers = []
    cfg_path = _write_config(tmp_path / "config.yaml", cfg)

    async def _mock_prepare(self: NginxInstaller, ctx: Context) -> None:
        ctx.resolved_version = "1.30.9"

    async def _mock_build(self: NginxInstaller, ctx: Context) -> None:
        b = ctx.stage_dir / "usr" / "sbin" / "nginx"
        b.parent.mkdir(parents=True, exist_ok=True)
        b.write_bytes(b"built-nginx")

    async def _mock_host(self: Context, action: str, payload: dict) -> dict:
        return {"status": "ok"}

    monkeypatch.setattr(NginxInstaller, "prepare", _mock_prepare)
    monkeypatch.setattr(NginxInstaller, "build", _mock_build)
    monkeypatch.setattr(Context, "run_host_action", _mock_host)

    rc = await cli.main(["install", "--keep-build", "-c", str(cfg_path)])
    assert rc == 0

    out = capsys.readouterr().out
    retained_line = [line for line in out.splitlines() if line.startswith("Retained build workspace: ")]
    assert len(retained_line) == 1
    retained_path = Path(retained_line[0].removeprefix("Retained build workspace: ").strip())
    try:
        assert retained_path.is_dir()
        ws = Workspace.open_or_create(retained_path, allow_create=False)
        gen = ws.get_current_generation()
        assert gen is not None
        assert (gen.stage_dir / "usr" / "sbin" / "nginx").read_bytes() == b"built-nginx"
    finally:
        shutil.rmtree(retained_path, ignore_errors=True)


def test_quoted_false_plugin_not_imported_or_added_to_sys_path(tmp_path: Path) -> None:
    marker = tmp_path / "quoted_false_imported"
    plugin_file = tmp_path / "quoted_evil_plugin.py"
    plugin_file.write_text(
        f"from pathlib import Path\nPath({str(marker)!r}).write_text('pwned')\nraise RuntimeError('must not import')\n",
        encoding="utf-8",
    )

    for false_val in ("false", "False", "FALSE", "0", "no", "off", "n", "f", 0, False):
        before_sys_path = list(sys.path)
        raw_cfg = {
            "pymodule_paths": [str(tmp_path)],
            "installers": [
                {
                    "enabled": false_val,
                    "classname": "EvilInstaller",
                    "modulename": "quoted_evil_plugin",
                }
            ],
        }
        cfg = Config.model_validate(raw_cfg)
        assert not marker.exists()
        assert str(tmp_path.resolve()) not in sys.path or str(tmp_path.resolve()) in before_sys_path
        assert isinstance(cfg.installers[0], DisabledPluginInstaller)
        assert cfg.installers[0].enabled is False

    # Invalid string must fail validation without touching sys.path or importing
    from pydantic import ValidationError

    before_sys_path = list(sys.path)
    with pytest.raises(ValidationError):
        Config.model_validate(
            {
                "pymodule_paths": [str(tmp_path)],
                "installers": [
                    {
                        "enabled": "not-a-boolean",
                        "classname": "EvilInstaller",
                        "modulename": "quoted_evil_plugin",
                    }
                ],
            }
        )
    assert not marker.exists()
    assert str(tmp_path.resolve()) not in sys.path or str(tmp_path.resolve()) in before_sys_path


@pytest.mark.asyncio
async def test_explicit_clean_invokes_enabled_plugin_hooks_while_generation_exists(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    plugin_dir = tmp_path / "plugins"
    plugin_dir.mkdir()
    artifact_file = tmp_path / "plugin_owned_artifact.tmp"
    artifact_file.write_text("owned by plugin", encoding="utf-8")
    hook_record = tmp_path / "hook_record.json"

    (plugin_dir / "clean_hook_plugin.py").write_text(
        f"""from __future__ import annotations
import json
from pathlib import Path
from nginx_install.installers.base import BaseInstaller

class CleanHookPlugin(BaseInstaller):
    enabled: bool = True

    async def prepare(self, ctx):
        return None

    async def build(self, ctx):
        return None

    async def install(self, ctx):
        return None

    async def uninstall(self, ctx):
        return None

    async def clean(self, ctx):
        Path({str(hook_record)!r}).write_text(
            json.dumps({{
                "build_dir": str(ctx.build_dir),
                "build_dir_exists": ctx.build_dir.is_dir(),
                "marker_exists": (ctx.build_dir / "sentinel.txt").is_file(),
            }}),
            encoding="utf-8",
        )
        Path({str(artifact_file)!r}).unlink(missing_ok=True)
""",
        encoding="utf-8",
    )

    ws_dir = tmp_path / "clean_hook_ws"
    ws = Workspace.open_or_create(ws_dir)
    gen = ws.create_generation({"state": "built"})
    (gen.root / "sentinel.txt").write_text("present during clean hook", encoding="utf-8")
    ws.publish_generation(gen.gen_id)

    cfg_path = tmp_path / "plugin_clean_config.yaml"
    cfg_path.write_text(
        yaml.safe_dump(
            {
                "pymodule_paths": [str(plugin_dir)],
                "installers": [
                    {
                        "enabled": True,
                        "classname": "CleanHookPlugin",
                        "modulename": "clean_hook_plugin",
                    }
                ],
            }
        ),
        encoding="utf-8",
    )

    before_sys_path = list(sys.path)
    try:
        rc = await cli.main(["clean", str(ws_dir), "-c", str(cfg_path), "-q"])
        assert rc == 0
        assert hook_record.is_file()
        recorded = json.loads(hook_record.read_text(encoding="utf-8"))
        assert recorded["build_dir"] == str(gen.root.resolve())
        assert recorded["build_dir_exists"] is True
        assert recorded["marker_exists"] is True
        assert not artifact_file.exists()
        assert not ws_dir.exists()
    finally:
        sys.path[:] = before_sys_path
        sys.modules.pop("clean_hook_plugin", None)


# ---------------------------------------------------------------------------
# Follow-up Audit Regression Tests
# ---------------------------------------------------------------------------


def test_concurrent_host_deployments_preserve_uninstall_record(tmp_path: Path) -> None:
    from concurrent.futures import ThreadPoolExecutor

    # 1. Two concurrent non-merge deployments to the same host root via threads
    root_threads = tmp_path / "host_threads"
    stage_a = tmp_path / "stage_a"
    (stage_a / "usr" / "sbin").mkdir(parents=True)
    (stage_a / "usr" / "sbin" / "nginx").write_bytes(b"nginx-a")
    (stage_a / "usr" / "lib" / "nginx" / "modules").mkdir(parents=True)
    (stage_a / "usr" / "lib" / "nginx" / "modules" / "mod_a.so").write_bytes(b"mod-a")
    inv_a = collect_staged_inventory(stage_a)

    stage_b = tmp_path / "stage_b"
    (stage_b / "usr" / "sbin").mkdir(parents=True)
    (stage_b / "usr" / "sbin" / "nginx").write_bytes(b"nginx-b")
    (stage_b / "usr" / "lib" / "nginx" / "modules").mkdir(parents=True)
    (stage_b / "usr" / "lib" / "nginx" / "modules" / "mod_b.so").write_bytes(b"mod-b")
    inv_b = collect_staged_inventory(stage_b)

    payload_a = {
        "root_dir": str(root_threads),
        "stage_dir": str(stage_a),
        "staged_files": inv_a,
        "enable_service": False,
    }
    payload_b = {
        "root_dir": str(root_threads),
        "stage_dir": str(stage_b),
        "staged_files": inv_b,
        "enable_service": False,
    }

    with ThreadPoolExecutor(max_workers=2) as pool:
        fa = pool.submit(host.handle_deploy, payload_a)
        fb = pool.submit(host.handle_deploy, payload_b)
        res_a = fa.result()
        res_b = fb.result()

    assert res_a["status"] == "ok"
    assert res_b["status"] == "ok"

    un = host.handle_uninstall({"root_dir": str(root_threads)})
    assert un["status"] == "ok"
    assert not (root_threads / "usr" / "sbin" / "nginx").exists()
    assert not (root_threads / "usr" / "lib" / "nginx" / "modules" / "mod_a.so").exists()
    assert not (root_threads / "usr" / "lib" / "nginx" / "modules" / "mod_b.so").exists()

    # 2. Two concurrent merge deployments in separate host.py processes must keep BOTH records
    root_procs = tmp_path / "host_procs"
    host_script = Path(host.__file__).resolve()
    p1_payload = json.dumps(
        {
            "root_dir": str(root_procs),
            "merge": True,
            "owner": "PluginA",
            "extra_files": [
                {"dest": "/usr/local/etc/plugin_a.conf", "content": "a=1\n", "mode": 0o600}
            ],
            "enable_service": False,
        }
    )
    p2_payload = json.dumps(
        {
            "root_dir": str(root_procs),
            "merge": True,
            "owner": "PluginB",
            "extra_files": [
                {"dest": "/usr/local/etc/plugin_b.conf", "content": "b=2\n", "mode": 0o600}
            ],
            "enable_service": False,
        }
    )

    proc1 = subprocess.Popen(
        [sys.executable, "-I", "-S", str(host_script), "deploy"],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    proc2 = subprocess.Popen(
        [sys.executable, "-I", "-S", str(host_script), "deploy"],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    out1, err1 = proc1.communicate(p1_payload)
    out2, err2 = proc2.communicate(p2_payload)
    assert proc1.returncode == 0, err1
    assert proc2.returncode == 0, err2
    assert json.loads(out1)["status"] == "ok"
    assert json.loads(out2)["status"] == "ok"

    manifest = json.loads(
        (root_procs / "var" / "lib" / "nginx_install" / "manifest.json").read_text(encoding="utf-8")
    )
    assert "/usr/local/etc/plugin_a.conf" in manifest["files"]
    assert "/usr/local/etc/plugin_b.conf" in manifest["files"]

    un2 = host.handle_uninstall({"root_dir": str(root_procs)})
    assert un2["status"] == "ok"
    assert not (root_procs / "usr" / "local" / "etc" / "plugin_a.conf").exists()
    assert not (root_procs / "usr" / "local" / "etc" / "plugin_b.conf").exists()


@pytest.mark.asyncio
async def test_privileged_install_rejects_local_package_paths_and_parent_symlinks(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # 1. Host package installer rejects local .deb paths, APT modifiers, globs, and flags
    for bad_pkg in (
        "/tmp/evil.deb",
        "./evil.deb",
        "../evil.deb",
        "dir/evil.deb",
        "evil.deb",
        "nginx-",
        "libpcre3=1.0",
        "libpcre3*",
        "libpcre3/unstable",
        "-oAPT::Update::Pre-Invoke=id",
    ):
        with pytest.raises(host.HostError, match="Invalid package name"):
            host.handle_install_packages({"packages": [bad_pkg]})

    # 2. Imported workspace metadata with local package path or non-library package is rejected
    ws_dir = tmp_path / "ws_bad_pkg"
    ws = Workspace.open_or_create(ws_dir)
    cfg = Config()
    cfg.installers = []
    cfg_path = _write_config(tmp_path / "cfg.yaml", cfg)

    gen = ws.create_generation({"config_fingerprint": cli._config_fingerprint(cfg)})
    staged_bin = gen.stage_dir / "usr" / "sbin" / "nginx"
    staged_bin.parent.mkdir(parents=True)
    staged_bin.write_bytes(b"prebuilt")
    os.chmod(staged_bin, 0o755)
    inv = collect_staged_inventory(gen.stage_dir)
    meta = gen.load_meta()
    meta["state"] = "built"
    meta["staged_files"] = inv
    meta["runtime_packages"] = ["/tmp/backdoor.deb"]
    gen.save_meta(meta)
    ws.publish_generation(gen.gen_id)

    host_calls: list[str] = []

    async def _mock_host(self: Context, action: str, payload: dict) -> dict:
        host_calls.append(action)
        return {"status": "ok"}

    monkeypatch.setattr(Context, "run_host_action", _mock_host)

    rc = await cli.main(["install", str(ws_dir), "--no-build", "--keep-build", "-c", str(cfg_path), "-q"])
    assert rc == 1
    assert host_calls == []

    # Non-library package name in workspace metadata is also rejected
    meta["runtime_packages"] = ["openssh-server"]
    gen.save_meta(meta)
    rc2 = await cli.main(["install", str(ws_dir), "--no-build", "--keep-build", "-c", str(cfg_path), "-q"])
    assert rc2 == 1
    assert host_calls == []

    # 3. Existing symlink in destination's parent directory cannot redirect write outside prefix
    root_dir = tmp_path / "sym_host"
    outside_dir = tmp_path / "outside_victim"
    outside_dir.mkdir()
    (root_dir / "etc" / "nginx").mkdir(parents=True)
    (root_dir / "etc" / "cron.d").mkdir(parents=True)
    # Symlink inside /etc/nginx redirecting to /etc/cron.d (still inside root_dir!)
    os.symlink(root_dir / "etc" / "cron.d", root_dir / "etc" / "nginx" / "conf.d")

    stage = tmp_path / "stage_sym_parent"
    (stage / "usr" / "sbin").mkdir(parents=True)
    (stage / "usr" / "sbin" / "nginx").write_bytes(b"nginx")
    (stage / "etc" / "nginx" / "conf.d").mkdir(parents=True)
    (stage / "etc" / "nginx" / "conf.d" / "redirected.conf").write_text("pwn\n", encoding="utf-8")
    stage_inv = collect_staged_inventory(stage)

    with pytest.raises(host.HostError, match="symlinked parent directory"):
        host.handle_deploy(
            {
                "root_dir": str(root_dir),
                "stage_dir": str(stage),
                "staged_files": stage_inv,
                "enable_service": False,
            }
        )
    assert not (root_dir / "etc" / "cron.d" / "redirected.conf").exists()
    assert not (root_dir / "usr" / "sbin" / "nginx").exists()

    # Symlink in extra_files parent directory redirecting outside root_dir is also rejected
    root_dir2 = tmp_path / "sym_host2"
    (root_dir2 / "etc" / "systemd").mkdir(parents=True)
    os.symlink(outside_dir, root_dir2 / "etc" / "systemd" / "system")

    with pytest.raises(host.HostError, match="symlinked parent directory"):
        host.handle_deploy(
            {
                "root_dir": str(root_dir2),
                "extra_files": [
                    {
                        "dest": "/etc/systemd/system/nginx.service",
                        "content": "[Unit]\n",
                        "mode": 0o644,
                    }
                ],
                "enable_service": False,
            }
        )
    assert not (outside_dir / "nginx.service").exists()


def test_temporary_host_root_never_invokes_system_systemctl(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    recording_systemctl, state_file = _make_fake_systemctl(
        tmp_path, initially_enabled=True, initially_active=True
    )

    orig_which = shutil.which

    def _fake_which(name: str, *args, **kwargs):
        if name == "systemctl":
            return str(recording_systemctl)
        return orig_which(name, *args, **kwargs)

    monkeypatch.setattr(host.shutil, "which", _fake_which)

    root_dir = tmp_path / "temp_host_root"
    stage = tmp_path / "stage"
    (stage / "usr" / "sbin").mkdir(parents=True)
    (stage / "usr" / "sbin" / "nginx").write_bytes(b"nginx-bin")
    inv = collect_staged_inventory(stage)

    # Deploy and uninstall against a temporary root_dir without explicit systemctl_bin
    res = host.handle_deploy(
        {
            "root_dir": str(root_dir),
            "stage_dir": str(stage),
            "staged_files": inv,
            "enable_service": True,
        }
    )
    assert res["status"] == "ok"

    un = host.handle_uninstall({"root_dir": str(root_dir)})
    assert un["status"] == "ok"

    # Also verify the recovery test itself makes zero systemctl calls when systemctl is on PATH
    test_partial_deploy_manifest_failure_and_abrupt_crash_recovery(
        tmp_path / "recovery_subtest", monkeypatch
    )

    # System systemctl on PATH must NEVER be invoked for a non-'/' temporary root
    sc_state = json.loads(state_file.read_text(encoding="utf-8"))
    assert sc_state["calls"] == []
    assert sc_state["enabled"] == "enabled"
    assert sc_state["active"] is True


def test_reinstall_and_rollback_do_not_widen_permissions(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # 1. Reinstall must not widen an administrator's 0600 config to 0644
    root_reinstall = tmp_path / "host_perm_reinstall"
    stage1 = tmp_path / "stage_perm_1"
    (stage1 / "usr" / "sbin").mkdir(parents=True)
    (stage1 / "usr" / "sbin" / "nginx").write_bytes(b"nginx-v1")
    (stage1 / "etc" / "nginx").mkdir(parents=True)
    (stage1 / "etc" / "nginx" / "nginx.conf").write_text("worker_processes 1;\n", encoding="utf-8")
    inv1 = collect_staged_inventory(stage1)

    res1 = host.handle_deploy(
        {
            "root_dir": str(root_reinstall),
            "stage_dir": str(stage1),
            "staged_files": inv1,
            "preserve_existing": ["/etc/nginx/nginx.conf"],
            "enable_service": False,
        }
    )
    assert res1["status"] == "ok"

    live_conf = root_reinstall / "etc" / "nginx" / "nginx.conf"
    os.chmod(live_conf, 0o600)

    res2 = host.handle_deploy(
        {
            "root_dir": str(root_reinstall),
            "stage_dir": str(stage1),
            "staged_files": inv1,
            "preserve_existing": ["/etc/nginx/nginx.conf"],
            "enable_service": False,
        }
    )
    assert res2["status"] == "ok"
    assert "/etc/nginx/nginx.conf" in res2["preserved_existing"]
    assert stat.S_IMODE(live_conf.stat().st_mode) == 0o600

    # Uninstall also preserves the administrator's tightened 0600 config
    un_reinstall = host.handle_uninstall({"root_dir": str(root_reinstall)})
    assert "/etc/nginx/nginx.conf" in un_reinstall["preserved_modified"]
    assert stat.S_IMODE(live_conf.stat().st_mode) == 0o600

    # 2. Failed deployment rollback restores 0700 binary even when bytes match the backup
    root_rollback = tmp_path / "host_perm_rollback"
    orig_bin = root_rollback / "usr" / "sbin" / "nginx"
    orig_bin.parent.mkdir(parents=True)
    orig_bin.write_bytes(b"identical-nginx-binary")
    os.chmod(orig_bin, 0o700)

    stage_same = tmp_path / "stage_same_bytes"
    (stage_same / "usr" / "sbin").mkdir(parents=True)
    (stage_same / "usr" / "sbin" / "nginx").write_bytes(b"identical-nginx-binary")
    inv_same = collect_staged_inventory(stage_same)

    real_write_json = host._write_private_json

    def _fail_manifest(path: Path, payload: dict) -> None:
        if path.name == host.MANIFEST_NAME:
            raise OSError("simulated manifest write failure")
        real_write_json(path, payload)

    monkeypatch.setattr(host, "_write_private_json", _fail_manifest)
    with pytest.raises(OSError, match="simulated manifest write failure"):
        host.handle_deploy(
            {
                "root_dir": str(root_rollback),
                "stage_dir": str(stage_same),
                "staged_files": inv_same,
                "enable_service": False,
            }
        )

    assert orig_bin.read_bytes() == b"identical-nginx-binary"
    assert stat.S_IMODE(orig_bin.stat().st_mode) == 0o700


def test_verify_pgp_signature_tolerates_non_utf8_status_notation_bytes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    archive = tmp_path / "openssl-3.5.10.tar.gz"
    archive.write_bytes(b"tarball")
    sig = tmp_path / "openssl-3.5.10.tar.gz.asc"
    sig.write_bytes(b"sig")

    fake_gpgv = tmp_path / "fake_gpgv.py"
    fake_gpgv.write_text(
        f"""#!{sys.executable}
import sys
sys.stdout.buffer.write(
    b"[GNUPG:] NOTATION_NAME salt@notations.sequoia-pgp.org\\n"
    b"[GNUPG:] NOTATION_DATA !\\xc5\\x09\\xe3\\xf8binarysalt\\n"
    b"[GNUPG:] GOODSIG 1234 OpenSSL <openssl@openssl.org>\\n"
    b"[GNUPG:] VALIDSIG ABCD 2026-12-10 1796860800 0 4 0 1 10 00 ABCD\\n"
)
sys.stdout.buffer.flush()
sys.exit(0)
""",
        encoding="utf-8",
    )
    os.chmod(fake_gpgv, 0o755)

    monkeypatch.setattr(shutil, "which", lambda name: str(fake_gpgv) if name == "gpgv" else None)
    verify_pgp_signature(archive, sig, b"raw-binary-keyring")

