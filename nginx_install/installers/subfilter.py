from __future__ import annotations

from pydantic import Field

from ..sources import GIT_MODULES
from .general_git import GeneralGitInstaller


_REPO = GIT_MODULES["subfilter"]


class SubFilterInstaller(GeneralGitInstaller):
    """Substitution Filter Module."""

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
