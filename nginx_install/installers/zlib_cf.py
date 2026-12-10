from __future__ import annotations

from os.path import relpath
from pathlib import Path

from pydantic import field_validator

from ..context import Context
from ..sources import GIT_MODULES, validate_git_ref, validate_git_url
from .base import BuiltinInstaller


_REPO = GIT_MODULES["zlib_cf"]


class ZlibCFInstaller(BuiltinInstaller):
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
        logger.debug("%s: Preparing Zlib Cloudflare installer", self)
        task = ctx.progress.add_task("Prepare Zlib Cloudflare", total=2)

        path = ctx.modules_dir / _REPO.name

        await ctx.git_clone(
            self.url,
            path,
            ref=self.ref,
            prefer_release_tag=self.prefer_release_tag,
            title="Clone Zlib Cloudflare",
        )
        ctx.progress.update(task, advance=1)

        rs = await ctx.run_cmd(
            ["./configure"],
            cwd=path,
            user=ctx.build_user,
        )
        rs.raise_for_returncode()

        ctx.core.configure_opts.append(
            f"--with-zlib={relpath(path, ctx.nginx_src_dir)}"
        )
        ctx.progress.update(task, advance=1)

    async def build(self, ctx: Context) -> None:
        return None

    async def install(self, ctx: Context) -> None:
        return None

    async def uninstall(self, ctx: Context) -> None:
        return None

    async def clean(self, ctx: Context) -> None:
        return None
