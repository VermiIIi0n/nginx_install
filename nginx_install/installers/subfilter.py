from __future__ import annotations

from typing import ClassVar

from pydantic import Field

from ..context import Context
from ..sources import GIT_MODULES
from .general_git import GeneralGitInstaller


_REPO = GIT_MODULES["subfilter"]

# Upstream yaoweibin/ngx_http_substitutions_filter_module passes `const void *l`
# to memchr() inside subs_memmem() (which returns `void *`). Under ISO C23 /
# glibc 2.43+ (e.g. Ubuntu 26.04), memchr() preserves `const` on its input
# pointer, triggering `-Werror=discarded-qualifiers` under vanilla NGINX builds.
_C23_MEMCHR_PATCH = (
    "--- a/ngx_http_subs_filter_module.c\n"
    "+++ b/ngx_http_subs_filter_module.c\n"
    "@@ -822,7 +822,7 @@ subs_memmem(const void *l, size_t l_len, const void *s, size_t s_len)\n"
    " \n"
    "     /* special case where s_len == 1 */\n"
    "     if (s_len == 1) {\n"
    "-        return memchr(l, (int)*cs, l_len);\n"
    "+        return (void *) memchr(l, (int)*cs, l_len);\n"
    "     }\n"
    " \n"
    "     /* the last position where its possible to find \"s\" in \"l\" */\n"
)


class SubFilterInstaller(GeneralGitInstaller):
    """Substitution Filter Module."""

    prepare_revision: ClassVar[int] = 1

    enabled: bool = False
    dynamic: bool = False
    name: str = Field(default=_REPO.name, exclude=True)
    post_cmds: list[str] = Field(default_factory=list, exclude=True)
    url: str = _REPO.url
    ref: str | None = None
    prefer_release_tag: bool = _REPO.prefer_release_tag
    ngx_modulenames: list[str] = Field(
        default_factory=lambda: ["ngx_http_subs_filter_module"],
        exclude=True,
    )

    async def prepare(self, ctx: Context) -> None:
        await super().prepare(ctx)
        if ctx.dry_run:
            return

        path = self._resolve_module_path(ctx)
        src_file = path / "ngx_http_subs_filter_module.c"
        if src_file.is_symlink() or not src_file.is_file():
            ctx.logger.warning(
                "%s: Skipping C23 memchr compatibility patch; %s is not a regular file",
                self,
                src_file,
            )
            return

        check_rs = await ctx.run_cmd(
            [
                "git",
                "-C",
                str(path),
                "apply",
                "--check",
                "--whitespace=nowarn",
                "-p1",
                "-",
            ],
            user=ctx.build_user,
            stdin_data=_C23_MEMCHR_PATCH,
            mirror_output=False,
        )
        if check_rs.failed:
            if check_rs.returncode != 1:
                check_rs.raise_for_returncode()
            # git apply returns exit code 1 for both unreadable files and hunk mismatches;
            # confirm the file is readable under build_user before treating this as drift.
            read_rs = await ctx.run_cmd(
                [
                    "git",
                    "-C",
                    str(path),
                    "hash-object",
                    "--",
                    src_file.name,
                ],
                user=ctx.build_user,
                mirror_output=False,
            )
            read_rs.raise_for_returncode()
            rev_rs = await ctx.run_cmd(
                [
                    "git",
                    "-C",
                    str(path),
                    "apply",
                    "--reverse",
                    "--check",
                    "--whitespace=nowarn",
                    "-p1",
                    "-",
                ],
                user=ctx.build_user,
                stdin_data=_C23_MEMCHR_PATCH,
                mirror_output=False,
            )
            if not rev_rs.failed:
                ctx.logger.debug(
                    "%s: C23 memchr compatibility patch already applied to %s",
                    self,
                    src_file.name,
                )
                return
            if rev_rs.returncode != 1:
                rev_rs.raise_for_returncode()
            ctx.logger.warning(
                "%s: C23 memchr compatibility patch did not match %s; leaving upstream source unchanged",
                self,
                src_file.name,
            )
            return

        apply_rs = await ctx.run_cmd(
            [
                "git",
                "-C",
                str(path),
                "apply",
                "--whitespace=nowarn",
                "-p1",
                "-",
            ],
            user=ctx.build_user,
            stdin_data=_C23_MEMCHR_PATCH,
            mirror_output=False,
        )
        apply_rs.raise_for_returncode()
        ctx.logger.debug(
            "%s: Applied C23 memchr compatibility patch to %s",
            self,
            src_file.name,
        )
