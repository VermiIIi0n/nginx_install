from __future__ import annotations

from pathlib import Path
import re

from pydantic import field_validator
from semantic_version import Version

from ..context import Context
from ..sources import GIT_MODULES, validate_git_ref, validate_git_url
from .base import BuiltinInstaller


ver_re = re.compile(r"^nginx__dynamic_tls_records_(\d+\.\d+\.\d+)\+?\.patch$")
_REPO = GIT_MODULES["http_tls_dyn_size"]


class DynamicResizeTLSInstaller(BuiltinInstaller):
    enabled: bool = False
    url: str = _REPO.url
    ref: str | None = None
    prefer_release_tag: bool = _REPO.prefer_release_tag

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
    def module_dest(self) -> Path:
        return Path(_REPO.name)

    async def prepare(self, ctx: Context) -> None:
        logger = ctx.logger
        task = ctx.progress.add_task("Prepare DRR TLS", total=2)

        if await ctx.has_core_built():
            logger.debug("%s: Core already built", self)
            ctx.progress.update(task, advance=2)
            return

        path = ctx.modules_dir / _REPO.name
        logger.debug("%s: Cloning DRR TLS into %s", self, path)

        await ctx.git_clone(
            self.url,
            path,
            ref=self.ref,
            prefer_release_tag=self.prefer_release_tag,
            title="Clone DRR TLS",
        )
        ctx.progress.update(task, advance=1)

        if ctx.dry_run:
            ctx.print(
                f"[dry-run] Would select and apply dynamic TLS record patch from {path} "
                f"to {ctx.nginx_src_dir}"
            )
            ctx.progress.update(task, advance=1)
            return

        resolved_ver_str = ctx.resolved_version
        if not resolved_ver_str:
            semver_str, _, _, _, _ = await ctx.core.resolve_release(ctx)
            resolved_ver_str = semver_str
        target_v = Version(resolved_ver_str)

        versions: list[tuple[Version, str]] = []
        for entry in path.iterdir():
            m = ver_re.match(entry.name)
            if m:
                versions.append((Version(m.group(1)), entry.name))

        matching = [v for v in versions if v[0] <= target_v]
        if not matching:
            raise RuntimeError(
                f"{self}: No dynamic TLS patch found for target version {target_v}"
            )
        _, pname = max(matching)

        patch_file = path / pname
        logger.debug("%s: Applying patch %s", self, patch_file)

        anchor = ctx.nginx_src_dir
        if ctx.core.flavor == "openresty":
            bundle_dir = anchor / "bundle"
            found_bundle: Path | None = None
            if bundle_dir.is_dir():
                for child in sorted(bundle_dir.iterdir()):
                    if child.is_dir() and re.match(r"^nginx-\d+\.\d+\.\d+$", child.name):
                        found_bundle = child
                        break
            if found_bundle is None:
                raise RuntimeError(
                    f"{self}: Could not locate bundled nginx directory under {bundle_dir}"
                )
            anchor = found_bundle

        patch_bytes = patch_file.read_bytes()
        rs = await ctx.run_cmd(
            ["patch", "-f", "-p1"],
            cwd=anchor,
            user=ctx.build_user,
            stdin_data=patch_bytes,
        )
        rs.raise_for_returncode()
        ctx.progress.update(task, advance=1)

    async def build(self, ctx: Context) -> None:
        return None

    async def install(self, ctx: Context) -> None:
        return None

    async def uninstall(self, ctx: Context) -> None:
        return None

    async def clean(self, ctx: Context) -> None:
        return None
