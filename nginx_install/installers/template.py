from __future__ import annotations

from ..context import Context
from .base import BuiltinInstaller


class TempInstaller(BuiltinInstaller):
    enabled: bool = False

    async def prepare(self, ctx: Context) -> None:
        return None

    async def build(self, ctx: Context) -> None:
        return None

    async def install(self, ctx: Context) -> None:
        return None

    async def uninstall(self, ctx: Context) -> None:
        return None

    async def clean(self, ctx: Context) -> None:
        return None
