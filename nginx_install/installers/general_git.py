from __future__ import annotations

import hashlib
from os.path import relpath
from pathlib import Path
import re
from urllib.parse import urlparse

from pydantic import Field, field_validator, model_validator

from ..context import Context
from ..sources import normalize_git_url, validate_git_ref, validate_git_url
from .base import BuiltinInstaller


_SAFE_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*$")
_SLUG_STRIP_RE = re.compile(r"[^A-Za-z0-9._-]+")


class GeneralGitInstaller(BuiltinInstaller):
    """
    # GeneralGitInstaller
    Many modules simply require a git clone and adding `--add-module`
    (or `--add-dynamic-module`) to the `configure` options.

    By default, pulls the newest non-prerelease release tag when available or
    falls back to the remote default branch (`main`/`master`/`HEAD`), unless
    `ref` is explicitly configured.

    ## Key fields
    - `name`: Optional safe single directory name under the workspace modules dir.
    - `url`: The git URL to clone.
    - `ref`: Optional tag, branch, or commit SHA to check out.
    - `prefer_release_tag`: When `ref` is unset, prefer newest release tag before default branch.
    - `post_cmds`: Optional list of shell hook commands to run after checkout.
    - `ngx_modulenames`: Optional dynamic `*.so` module names.
    """

    enabled: bool = False
    dynamic: bool = False
    name: str = ""
    url: str = ""
    ref: str | None = None
    prefer_release_tag: bool = True
    post_cmds: list[str] = Field(default_factory=list)
    ngx_modulenames: list[str] = Field(default_factory=list)

    @field_validator("name")
    @classmethod
    def validate_module_name(cls, v: str) -> str:
        if v == "":
            return ""
        if not _SAFE_NAME_RE.match(v) or ".." in v:
            raise ValueError(
                f"Invalid module directory name {v!r}: must be a single safe path segment"
            )
        return v

    @field_validator("ref")
    @classmethod
    def validate_optional_ref(cls, v: str | None) -> str | None:
        if v is None or v.strip() == "":
            return None
        return validate_git_ref(v)

    @model_validator(mode="after")
    def validate_when_enabled(self) -> GeneralGitInstaller:
        if self.enabled:
            validate_git_url(self.url)
        return self

    @property
    def git_dest(self) -> Path:
        if self.name:
            return Path(self.name)
        normalized = normalize_git_url(self.url)
        parsed = urlparse(normalized)
        path_tail = Path(parsed.path.rstrip("/")).name if parsed.path else ""
        slug = _SLUG_STRIP_RE.sub("-", path_tail).strip("-.") or "git-module"
        digest = hashlib.sha256(normalized.encode("utf-8")).hexdigest()[:10]
        return Path(f"{slug}-{digest}")

    @property
    def module_dest(self) -> Path:
        return self.git_dest

    def _resolve_module_path(self, ctx: Context) -> Path:
        build_root = ctx.build_dir.resolve()
        if ctx.modules_dir.is_symlink():
            raise ValueError(
                f"{self}: modules directory {ctx.modules_dir} must not be a symlink"
            )
        modules_root = ctx.modules_dir.resolve()
        if modules_root != build_root and not modules_root.is_relative_to(build_root):
            raise ValueError(
                f"{self}: modules directory {ctx.modules_dir} escapes {build_root}"
            )
        dest_path = modules_root / self.git_dest
        if dest_path.is_symlink():
            raise ValueError(
                f"{self}: module destination {dest_path} must not be a symlink"
            )
        path = dest_path.resolve()
        if path == modules_root or not path.is_relative_to(modules_root):
            raise ValueError(
                f"{self}: module destination {self.git_dest!r} escapes {modules_root}"
            )
        return path

    async def prepare(self, ctx: Context) -> None:
        logger = ctx.logger
        clean_url = validate_git_url(self.url)

        task = ctx.progress.add_task(
            f"Prepare {self.git_dest}",
            total=1 + len(self.post_cmds),
        )
        logger.debug("%s: Preparing git module %s", self, self.git_dest)

        path = self._resolve_module_path(ctx)

        await ctx.git_clone(
            clean_url,
            path,
            ref=self.ref,
            prefer_release_tag=self.prefer_release_tag,
        )

        for cmd in self.post_cmds:
            logger.debug("%s: Running post command", self)
            rs = await ctx.run_cmd(
                cmd,
                cwd=path,
                shell=True,
                user=ctx.build_user,
            )
            rs.raise_for_returncode()
            ctx.progress.update(task, advance=1)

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
