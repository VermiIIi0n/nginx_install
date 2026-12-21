from __future__ import annotations

import asyncio
import os
from os.path import relpath
from pathlib import Path
import re
import shlex
import shutil
import stat
import tempfile

import httpx
from pydantic import Field, field_validator, model_validator

from ..context import Context
from ..sources import (
    GIT_MODULES,
    PINNED_GEOIPUPDATE_DEBS,
    PINNED_LIBMAXMINDDB,
    normalize_sha256,
    validate_git_ref,
    validate_git_url,
)
from .base import BuiltinInstaller


_CRON_FIELD_RE = re.compile(r"^[0-9A-Za-z*,/-]+$")
_EDITION_ID_RE = re.compile(r"^[A-Za-z0-9._-]+$")
_POSIX_ACCOUNT_RE = re.compile(r"^[a-z_][a-z0-9_.-]*[$]?$")


def _copy_regular_file(src: Path, dest: Path) -> None:
    """Copy src, which the extracting account wrote, to dest; refuse a
    symbolic link or anything but a regular file in its place."""
    fd = os.open(src, os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_NONBLOCK", 0))
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise RuntimeError(f"{src.name} in the downloaded archive is not a regular file")
        with os.fdopen(fd, "rb", closefd=False) as source, open(dest, "wb") as target:
            shutil.copyfileobj(source, target)
    finally:
        os.close(fd)


def validate_cron_schedule(schedule: str) -> str:
    if any(ch in schedule for ch in ("\n", "\r", "\x00", ";", "|", "&", "`", "$", ">", "<")):
        raise ValueError(f"Cron schedule contains forbidden characters: {schedule!r}")
    fields = schedule.strip().split()
    if len(fields) != 5:
        raise ValueError(
            f"Cron schedule must contain exactly 5 fields, got {len(fields)}: {schedule!r}"
        )
    for f in fields:
        if not _CRON_FIELD_RE.match(f):
            raise ValueError(f"Invalid cron schedule field {f!r} in {schedule!r}")
    return " ".join(fields)


def validate_cron_d_entry(entry: str) -> str:
    """Validate a generated /etc/cron.d file entry (Debian 7-field format)."""
    if not entry.endswith("\n"):
        raise ValueError("Cron entry must end with a newline")
    job_lines = [
        line
        for line in entry.splitlines()
        if line.strip() and not line.strip().startswith("#") and "=" not in line.split()[0]
    ]
    if len(job_lines) != 1:
        raise ValueError(f"Expected exactly 1 cron job line, found {len(job_lines)}")
    parts = job_lines[0].split()
    if len(parts) < 7:
        raise ValueError(
            f"Debian /etc/cron.d entry requires 5 schedule fields, a user, and a command: {job_lines[0]!r}"
        )
    validate_cron_schedule(" ".join(parts[:5]))
    user = parts[5]
    if not _POSIX_ACCOUNT_RE.match(user):
        raise ValueError(f"Invalid cron execution user {user!r}")
    executable = parts[6]
    if not executable.startswith("/"):
        raise ValueError(f"Cron command must use an absolute executable path: {executable!r}")
    return entry


class GeoIP2Installer(BuiltinInstaller):
    enabled: bool = False
    dynamic: bool = False
    account_id: str = ""
    license_key: str = Field(default="", repr=False)
    edition_ids: list[str] = Field(
        default_factory=lambda: [
            "GeoLite2-ASN",
            "GeoLite2-City",
            "GeoLite2-Country",
        ]
    )
    conf_path: Path = Path("/usr/local/etc/GeoIP.conf")
    database_dir: Path = Path("/usr/local/share/GeoIP")
    enable_auto_update: bool = True
    auto_update_cron: str = "0 0 * * 0"
    auto_update_user: str = "root"
    configure_opts: list[str] = Field(default_factory=list)
    url: str = GIT_MODULES["geoip2"].url
    ref: str | None = None
    prefer_release_tag: bool = GIT_MODULES["geoip2"].prefer_release_tag
    libmaxminddb_version: str = PINNED_LIBMAXMINDDB.version
    libmaxminddb_sha256: str = PINNED_LIBMAXMINDDB.sha256
    geoipupdate_version: str = PINNED_GEOIPUPDATE_DEBS["amd64"].version
    geoipupdate_sha256: dict[str, str] = Field(
        default_factory=lambda: {
            arch: pkg.sha256 for arch, pkg in PINNED_GEOIPUPDATE_DEBS.items()
        }
    )

    @field_validator("auto_update_cron")
    @classmethod
    def check_cron(cls, v: str) -> str:
        return validate_cron_schedule(v)

    @field_validator("auto_update_user")
    @classmethod
    def check_cron_user(cls, v: str) -> str:
        if not _POSIX_ACCOUNT_RE.match(v):
            raise ValueError(f"Invalid auto_update_user: {v!r}")
        return v

    @field_validator("edition_ids")
    @classmethod
    def check_edition_ids(cls, v: list[str]) -> list[str]:
        for eid in v:
            if not _EDITION_ID_RE.match(eid) or ".." in eid:
                raise ValueError(f"Invalid MaxMind edition ID: {eid!r}")
        return v

    @field_validator("conf_path", "database_dir")
    @classmethod
    def check_abs_paths(cls, v: Path) -> Path:
        raw = str(v)
        if not raw.startswith("/") or any(c in raw for c in ("\n", "\r", "\x00")):
            raise ValueError(f"Path must be a clean absolute path: {raw!r}")
        if ".." in v.parts:
            raise ValueError(f"Path must not contain '..': {raw!r}")
        return v

    @model_validator(mode="after")
    def check_pinned_digests(self) -> GeoIP2Installer:
        self.libmaxminddb_sha256 = normalize_sha256(self.libmaxminddb_sha256)
        if (
            self.libmaxminddb_version != PINNED_LIBMAXMINDDB.version
            and self.libmaxminddb_sha256 == PINNED_LIBMAXMINDDB.sha256
        ):
            raise ValueError(
                "Custom libmaxminddb_version requires an explicit libmaxminddb_sha256 digest"
            )
        for arch, digest in list(self.geoipupdate_sha256.items()):
            self.geoipupdate_sha256[arch] = normalize_sha256(digest)
        return self

    @field_validator("url")
    @classmethod
    def check_url(cls, v: str) -> str:
        return validate_git_url(v)

    @field_validator("ref")
    @classmethod
    def check_ref(cls, v: str | None) -> str | None:
        if v is None or v.strip() == "":
            return None
        return validate_git_ref(v)

    @property
    def ngx_modulenames(self) -> tuple[str, ...]:
        return ("ngx_http_geoip2_module",)

    @property
    def module_dest(self) -> Path:
        return Path(GIT_MODULES["geoip2"].name)

    @property
    def libmaxminddb_prefix(self) -> str:
        prefix = "/usr/local"
        idx = 0
        while idx < len(self.configure_opts):
            opt = self.configure_opts[idx]
            if opt.startswith("--prefix="):
                val = opt.removeprefix("--prefix=").strip()
                if val.startswith("/") and ".." not in Path(val).parts:
                    prefix = os.path.normpath(val)
            elif opt == "--prefix" and idx + 1 < len(self.configure_opts):
                val = self.configure_opts[idx + 1].strip()
                if val.startswith("/") and ".." not in Path(val).parts:
                    prefix = os.path.normpath(val)
                idx += 1
            idx += 1
        return prefix

    def render_cron_entry(self, geoipupdate_bin: str = "/usr/bin/geoipupdate") -> str:
        if not geoipupdate_bin.startswith("/") or any(
            ch in geoipupdate_bin for ch in (" ", "\t", "\n", "\r", "\x00")
        ):
            raise ValueError(f"Invalid geoipupdate executable path: {geoipupdate_bin!r}")
        schedule = validate_cron_schedule(self.auto_update_cron)
        conf_quoted = shlex.quote(str(self.conf_path))
        entry = (
            "SHELL=/bin/sh\n"
            "PATH=/usr/local/sbin:/usr/local/bin:/sbin:/bin:/usr/sbin:/usr/bin\n"
            f"{schedule} {self.auto_update_user} {geoipupdate_bin} -f {conf_quoted}\n"
        )
        return validate_cron_d_entry(entry)

    async def _build_maxminddb(self, ctx: Context) -> None:
        logger = ctx.logger
        ver = self.libmaxminddb_version
        url = (
            "https://github.com/maxmind/libmaxminddb/releases/download/"
            f"{ver}/libmaxminddb-{ver}.tar.gz"
        )
        tar_path = ctx.deps_dir / f"libmaxminddb-{ver}.tar.gz"
        logger.debug("%s: Downloading libmaxminddb %s", self, ver)
        await ctx.download(
            url,
            tar_path,
            title="Get libmaxminddb source",
            expected_sha256=self.libmaxminddb_sha256,
        )

        src_dir = ctx.deps_dir / f"libmaxminddb-{ver}"
        if not ctx.dry_run:
            if src_dir.exists():
                shutil.rmtree(src_dir)
            await ctx.extract_tar(tar_path, ctx.deps_dir)
            if not src_dir.is_dir():
                raise RuntimeError(f"{self}: Expected extracted directory {src_dir}")

        rs = await ctx.run_cmd(
            ["./configure", "--prefix=/usr/local", *self.configure_opts],
            cwd=src_dir,
            user=ctx.build_user,
        )
        rs.raise_for_returncode()

        rs = await ctx.run_cmd(
            ["make", "-j", str(ctx.jobs)],
            cwd=src_dir,
            user=ctx.build_user,
        )
        rs.raise_for_returncode()

        rs = await ctx.run_cmd(
            ["make", "check"],
            cwd=src_dir,
            user=ctx.build_user,
        )
        rs.raise_for_returncode()

        if not ctx.dry_run:
            ctx.ensure_build_dir_owned(ctx.stage_dir)
        rs = await ctx.run_cmd(
            ["make", f"DESTDIR={ctx.stage_dir}", "install"],
            cwd=src_dir,
            user=ctx.build_user,
        )
        rs.raise_for_returncode()

        prefix_rel = self.libmaxminddb_prefix.lstrip("/")
        staged_include = ctx.stage_dir / prefix_rel / "include"
        staged_lib = ctx.stage_dir / prefix_rel / "lib"
        ctx.core.cc_opts.append(f"-I{staged_include}")
        ctx.core.ld_opts.append(f"-L{staged_lib}")
        ctx.needs_ldconfig = True

    def _credentials(self) -> tuple[str, str]:
        """The MaxMind account id and license key: the environment's, else the config's."""
        return (
            os.environ.get("MAXMIND_ID", self.account_id),
            os.environ.get("MAXMIND_KEY", self.license_key),
        )

    def install_account_reason(self) -> str | None:
        account_id, license_key = self._credentials()
        if account_id and license_key:
            return (
                f"{self.classname} downloads its databases and extracts them as an "
                "unprivileged account"
            )
        return None

    async def _download_databases_to_staging(
        self, ctx: Context, account_id: str, license_key: str
    ) -> list[tuple[str, Path]]:
        logger = ctx.logger
        if not account_id or not license_key:
            logger.warning(
                "%s: Account ID and License Key are not set, "
                "skipping downloading GeoIP2 databases",
                self,
            )
            return []

        if ctx.dry_run:
            ctx.print(
                f"[dry-run] Would download GeoIP2 databases ({', '.join(self.edition_ids)}) "
                f"and deploy them into {self.database_dir}"
            )
            return []

        # Downloaded and extracted in the install scratch directory, which the
        # extracting account owns; a bundle's extraction stays root's alone.
        work = ctx.install_scratch if ctx.install_scratch is not None else ctx.deps_dir
        ctx.ensure_build_dir_owned(work)
        dl_dir = Path(tempfile.mkdtemp(prefix="geoip-dl-", dir=str(work)))
        ctx.ensure_build_dir_owned(dl_dir)
        staged_mmdb: list[tuple[str, Path]] = []
        auth = httpx.BasicAuth(account_id, license_key)

        async def _fetch_one(eid: str) -> tuple[str, Path]:
            tar_path = dl_dir / f"{eid}.tar.gz"
            url = f"https://download.maxmind.com/geoip/databases/{eid}/download?suffix=tar.gz"
            await ctx.download(
                url,
                tar_path,
                title=f"Get {eid}",
                auth=auth,
            )
            extract_dir = dl_dir / f"extract-{eid}"
            await ctx.extract_tar(tar_path, extract_dir)
            matches = sorted(extract_dir.rglob(f"{eid}.mmdb"), reverse=True)
            if not matches:
                raise RuntimeError(
                    f"{self}: Could not find {eid}.mmdb inside downloaded archive"
                )
            dest_mmdb = ctx.deps_dir / "geoip_mmdb" / f"{eid}.mmdb"
            dest_mmdb.parent.mkdir(parents=True, exist_ok=True)
            await ctx.run_in_thread(_copy_regular_file, matches[0], dest_mmdb)
            return eid, dest_mmdb

        try:
            tasks = [asyncio.create_task(_fetch_one(eid)) for eid in self.edition_ids]
            if tasks:
                done, pending = await asyncio.wait(
                    tasks, return_when=asyncio.FIRST_EXCEPTION
                )
                errors = [
                    t.exception()
                    for t in done
                    if not t.cancelled() and t.exception() is not None
                ]
                if errors:
                    for t in pending:
                        t.cancel()
                    if pending:
                        await asyncio.gather(*pending, return_exceptions=True)
                    err = errors[0]
                    assert err is not None
                    raise err
                for t in tasks:
                    staged_mmdb.append(t.result())
        finally:
            shutil.rmtree(dl_dir, ignore_errors=True)

        return staged_mmdb

    async def _install_geoipupdate_pkg(self, ctx: Context) -> str:
        machine = os.uname().machine
        if machine == "x86_64":
            arch = "amd64"
        elif machine in ("aarch64", "arm64"):
            arch = "arm64"
        else:
            raise RuntimeError(f"{self}: Unsupported architecture {machine!r}")

        expected_sha = self.geoipupdate_sha256.get(arch)
        if not expected_sha:
            raise RuntimeError(
                f"{self}: Missing geoipupdate SHA-256 digest for architecture {arch!r}"
            )

        ver = self.geoipupdate_version
        fname = f"geoipupdate_{ver}_linux_{arch}.deb"
        url = (
            f"https://github.com/maxmind/geoipupdate/releases/download/v{ver}/{fname}"
        )
        deb_path = ctx.deps_dir / fname
        await ctx.download(
            url,
            deb_path,
            title="Get geoipupdate package",
            expected_sha256=expected_sha,
        )
        await ctx.run_host_action(
            "install_deb",
            {"deb_path": str(deb_path), "expected_sha256": expected_sha},
        )
        return shutil.which("geoipupdate") or "/usr/bin/geoipupdate"

    async def prepare(self, ctx: Context) -> None:
        logger = ctx.logger
        logger.debug("%s: Preparing GeoIP2 installer", self)
        task = ctx.progress.add_task("Prepare GeoIP2", total=2)

        await self._build_maxminddb(ctx)
        ctx.progress.update(task, advance=1)

        repo = GIT_MODULES["geoip2"]
        path = ctx.modules_dir / repo.name
        logger.debug("%s: Cloning GeoIP2 module into %s", self, path)
        await ctx.git_clone(
            self.url,
            path,
            ref=self.ref,
            prefer_release_tag=self.prefer_release_tag,
            title="Clone GeoIP2 module",
        )

        ctx.core.configure_opts.append(
            f"--add{'-dynamic' if self.dynamic else ''}-module="
            f"{relpath(path, ctx.nginx_src_dir)}"
        )
        ctx.progress.update(task, advance=1)

    async def build(self, ctx: Context) -> None:
        return None

    async def install(self, ctx: Context) -> None:
        logger = ctx.logger
        account_id, license_key = self._credentials()
        task = ctx.progress.add_task("Install GeoIP2", total=2)

        if not account_id or not license_key:
            logger.warning(
                "%s: Account ID and License Key are not set; "
                "skipping GeoIP2 database downloads and reconciling managed GeoIP2 files",
                self,
            )
            ctx.progress.update(task, advance=1)
            await ctx.run_host_action(
                "deploy",
                {
                    "merge": True,
                    "owner": self.classname,
                    "ensure_dirs": [],
                    "extra_files": [],
                    "enable_service": False,
                },
            )
            ctx.progress.update(task, advance=1)
            return

        update_user = self.auto_update_user
        update_group: str | None = "root" if update_user == "root" else None

        staged_dbs = await self._download_databases_to_staging(
            ctx, account_id, license_key
        )
        ctx.progress.update(task, advance=1)

        extra_files: list[dict[str, object]] = []
        for eid, local_mmdb in staged_dbs:
            extra_files.append(
                {
                    "dest": str(self.database_dir / f"{eid}.mmdb"),
                    "src_path": str(local_mmdb),
                    "mode": 0o644,
                    "owner": update_user,
                    "group": update_group,
                }
            )

        if self.enable_auto_update:
            geoipupdate_bin = await self._install_geoipupdate_pkg(ctx)
            conf_content = (
                f"AccountID {account_id}\n"
                f"LicenseKey {license_key}\n"
                f"EditionIDs {' '.join(self.edition_ids)}\n"
                f"DatabaseDirectory {self.database_dir}\n"
            )
            extra_files.append(
                {
                    "dest": str(self.conf_path),
                    "content": conf_content,
                    "mode": 0o600,
                    "owner": update_user,
                    "group": update_group,
                }
            )
            cron_content = self.render_cron_entry(geoipupdate_bin)
            extra_files.append(
                {
                    "dest": "/etc/cron.d/geoipupdate",
                    "content": cron_content,
                    "mode": 0o644,
                    "owner": "root",
                    "group": "root",
                }
            )

        dir_permissions: list[dict[str, object]] = []
        ensure_dirs: list[str] = []
        if extra_files or ctx.dry_run:
            ensure_dirs.append(str(self.database_dir))
            dir_permissions.append(
                {
                    "path": str(self.database_dir),
                    "mode": 0o755,
                    "owner": update_user,
                    "group": update_group,
                }
            )

        await ctx.run_host_action(
            "deploy",
            {
                "merge": True,
                "owner": self.classname,
                "ensure_dirs": ensure_dirs,
                "dir_permissions": dir_permissions,
                "extra_files": extra_files,
                "enable_service": False,
            },
        )
        ctx.progress.update(task, advance=1)

    async def uninstall(self, ctx: Context) -> None:
        task = ctx.progress.add_task("Uninstall GeoIP2", total=1)
        ctx.logger.info(
            "%s: Managed GeoIP2 libraries, databases, config, and cron files "
            "are handled by the installation manifest",
            self,
        )
        ctx.progress.update(task, advance=1)

    async def clean(self, ctx: Context) -> None:
        return None
