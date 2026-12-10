from __future__ import annotations

from abc import ABC, abstractmethod
from importlib import import_module
import inspect
import os
from typing import Any

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    SerializationInfo,
    SerializerFunctionWrapHandler,
    TypeAdapter,
    model_serializer,
)

from ..context import Context


BUILTIN_MODULE_ROOT = "nginx_install.installers"
_BOOL_ADAPTER: TypeAdapter[bool] = TypeAdapter(bool)


def parse_enabled_flag(data: dict[str, Any]) -> bool:
    """Parse an installer's `enabled` flag consistently with Pydantic bool validation."""
    if "enabled" not in data:
        return False
    return _BOOL_ADAPTER.validate_python(data["enabled"])


def is_builtin_module(modulename: str | None) -> bool:
    if modulename in (None, BUILTIN_MODULE_ROOT):
        return True
    from . import NginxInstaller, _non_core_installer_types

    return any(modulename == cls.__module__ for cls in (NginxInstaller, *_non_core_installer_types))


def get_cls_from_dict(data: dict[str, Any]) -> type[BaseInstaller]:
    modulename = data.get("modulename", BUILTIN_MODULE_ROOT)
    classname = data.get("classname")
    if not isinstance(modulename, str) or not modulename:
        raise ValueError(f"Invalid installer modulename: {modulename!r}")
    if not isinstance(classname, str) or not classname:
        raise ValueError(f"Invalid installer classname: {classname!r}")

    if os.geteuid() == 0 and not is_builtin_module(modulename):
        raise ValueError("External Python installers must be loaded as a non-root user")
    mod = import_module(modulename)
    cls = getattr(mod, classname)
    if not isinstance(cls, type) or not issubclass(cls, BaseInstaller):
        raise TypeError(
            f"{modulename}.{classname} is not a BaseInstaller subclass"
        )
    return cls


def from_dict(data: dict[str, Any]) -> BaseInstaller:
    modulename = data.get("modulename", BUILTIN_MODULE_ROOT)
    enabled = parse_enabled_flag(data)
    if not enabled and not is_builtin_module(modulename):
        classname = str(data.get("classname", "UnknownInstaller"))
        extras = {
            k: v
            for k, v in data.items()
            if k not in ("enabled", "classname", "modulename")
        }
        return DisabledPluginInstaller(
            enabled=False,
            plugin_classname=classname,
            plugin_modulename=str(modulename) if modulename is not None else None,
            **extras,
        )

    real_cls = get_cls_from_dict(data)
    return real_cls.model_validate(data)


class BaseInstaller(ABC, BaseModel):
    model_config = ConfigDict(extra="allow")
    enabled: bool = False

    @property
    def classname(self) -> str:
        return self.__class__.__name__

    @property
    def modulename(self) -> str | None:
        mod = inspect.getmodule(self.__class__)
        if mod is None:
            return None
        return mod.__name__

    @model_serializer(mode="wrap")
    def _serialize_installer(
        self,
        hdlr: SerializerFunctionWrapHandler,
        info: SerializationInfo,
    ) -> dict[str, Any]:
        data: dict[str, Any] = hdlr(self)
        data["classname"] = self.classname
        if not (isinstance(self, BuiltinInstaller) and info.mode == "json"):
            data["modulename"] = self.modulename
        return data

    @abstractmethod
    async def prepare(self, ctx: Context) -> None:
        ...

    @abstractmethod
    async def build(self, ctx: Context) -> None:
        ...

    @abstractmethod
    async def install(self, ctx: Context) -> None:
        ...

    @abstractmethod
    async def uninstall(self, ctx: Context) -> None:
        ...

    @abstractmethod
    async def clean(self, ctx: Context) -> None:
        ...

    def runtime_apt_packages(self, ctx: Context) -> list[str]:
        """Return runtime Debian/Ubuntu packages required on the target host."""
        _ = ctx
        return []

    def __str__(self) -> str:
        return f"{self.classname}()"


class DisabledPluginInstaller(BaseInstaller):
    """Placeholder for disabled external plugins so they are never imported."""

    enabled: bool = False
    plugin_classname: str = Field(exclude=True)
    plugin_modulename: str | None = Field(default=None, exclude=True)

    @property
    def classname(self) -> str:
        return self.plugin_classname

    @property
    def modulename(self) -> str | None:
        return self.plugin_modulename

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


class BuiltinInstaller(BaseInstaller):
    @property
    def modulename(self) -> str:
        return BUILTIN_MODULE_ROOT
