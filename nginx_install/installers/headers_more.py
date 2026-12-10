from __future__ import annotations

from os.path import relpath
from pathlib import Path

from pydantic import field_validator

from ..context import Context
from ..sources import GIT_MODULES, validate_git_ref, validate_git_url
from .base import BuiltinInstaller


_REPO = GIT_MODULES["headers_more"]


class HeadersMoreInstaller(BuiltinInstaller):
    enabled: bool = False
    dynamic: bool = False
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
    def ngx_modulenames(self) -> tuple[str, ...]:
        return ("ngx_http_headers_more_filter_module",)

    @property
    def module_dest(self) -> Path:
        return Path(_REPO.name)

    async def prepare(self, ctx: Context) -> None:
        logger = ctx.logger
        path = ctx.modules_dir / _REPO.name
        logger.debug("%s: Cloning Headers More into %s", self, path)
        task = ctx.progress.add_task("Prepare Headers More", total=1)

        await ctx.git_clone(
            self.url,
            path,
            ref=self.ref,
            prefer_release_tag=self.prefer_release_tag,
            title="Clone Headers More",
        )

        ctx.core.configure_opts.append(
            f"--add{'-dynamic' if self.dynamic else ''}-module="
            f"{relpath(path, ctx.nginx_src_dir)}"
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
