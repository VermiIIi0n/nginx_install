from __future__ import annotations

from abc import ABC, abstractmethod
from importlib import import_module
import inspect
import os
from pathlib import Path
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
    if modulename is None:
        return True
    return modulename == BUILTIN_MODULE_ROOT or modulename.startswith(f"{BUILTIN_MODULE_ROOT}.")


def get_cls_from_dict(data: dict[str, Any]) -> type[BaseInstaller]:
    modulename = data.get("modulename", BUILTIN_MODULE_ROOT)
    classname = data.get("classname")
    if not isinstance(modulename, str) or not modulename:
        raise ValueError(f"Invalid installer modulename: {modulename!r}")
    if not isinstance(classname, str) or not classname:
        raise ValueError(f"Invalid installer classname: {classname!r}")

    mod = import_module(modulename)
    cls = getattr(mod, classname)
    if not isinstance(cls, type) or not issubclass(cls, BaseInstaller):
        raise TypeError(
            f"{modulename}.{classname} is not a BaseInstaller subclass"
        )
    return cls


def from_dict(data: dict[str, Any], *, defer_external: bool | None = None) -> BaseInstaller:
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

    should_defer = (os.geteuid() == 0) if defer_external is None else defer_external
    if enabled and not is_builtin_module(modulename) and should_defer:
        raw_classname: Any = data.get("classname")
        if not isinstance(modulename, str) or not modulename:
            raise ValueError(f"Invalid installer modulename: {modulename!r}")
        if not isinstance(raw_classname, str) or not raw_classname:
            raise ValueError(f"Invalid installer classname: {raw_classname!r}")
        extras = {
            k: v
            for k, v in data.items()
            if k not in ("enabled", "classname", "modulename")
        }
        return ExternalPluginInstaller(
            enabled=True,
            plugin_classname=raw_classname,
            plugin_modulename=modulename,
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

    def install_account_reason(self) -> str | None:
        """Why install needs an unprivileged account (one that is not root),
        or None if it does not. Checked before any host change, so that an
        install that cannot work fails before nginx is deployed."""
        return None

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


class ExternalPluginInstaller(BaseInstaller):
    """Deferred proxy for enabled external plugins when running as root.

    Prevents importing untrusted plugin code in the root process; validation and
    hooks are executed inside an unprivileged worker dropped to ``build_user``.
    """

    enabled: bool = True
    plugin_classname: str = Field(exclude=True)
    plugin_modulename: str = Field(exclude=True)
    validated_module_dest: str | None = Field(default=None, exclude=True)
    validated_dumped: dict[str, Any] | None = Field(default=None, exclude=True)

    @property
    def classname(self) -> str:
        return self.plugin_classname

    @property
    def modulename(self) -> str:
        return self.plugin_modulename

    @property
    def module_dest(self) -> Path | None:
        if self.validated_module_dest is not None:
            return Path(self.validated_module_dest)
        return None

    def _plugin_payload(self) -> dict[str, Any]:
        if self.validated_dumped is not None:
            return dict(self.validated_dumped)
        return self.model_dump(mode="json")

    def _pymodule_paths(self, ctx: Any) -> list[str]:
        real_ctx = getattr(ctx, "_ctx", ctx)
        return [str(p) for p in real_ctx.cfg.pymodule_paths]

    async def prepare(self, ctx: Context) -> None:
        from .._plugin_worker import run_plugin_hook_in_worker

        await run_plugin_hook_in_worker(
            "prepare", self._pymodule_paths(ctx), self._plugin_payload(), ctx
        )

    async def build(self, ctx: Context) -> None:
        from .._plugin_worker import run_plugin_hook_in_worker

        await run_plugin_hook_in_worker(
            "build", self._pymodule_paths(ctx), self._plugin_payload(), ctx
        )

    async def install(self, ctx: Context) -> None:
        from .._plugin_worker import run_plugin_hook_in_worker

        await run_plugin_hook_in_worker(
            "install", self._pymodule_paths(ctx), self._plugin_payload(), ctx
        )

    async def uninstall(self, ctx: Context) -> None:
        from .._plugin_worker import run_plugin_hook_in_worker

        await run_plugin_hook_in_worker(
            "uninstall", self._pymodule_paths(ctx), self._plugin_payload(), ctx
        )

    async def clean(self, ctx: Context) -> None:
        from .._plugin_worker import run_plugin_hook_in_worker

        await run_plugin_hook_in_worker(
            "clean", self._pymodule_paths(ctx), self._plugin_payload(), ctx
        )

    def runtime_apt_packages(self, ctx: Context) -> list[str]:
        from .._plugin_worker import run_plugin_runtime_packages_in_worker

        return run_plugin_runtime_packages_in_worker(
            self._pymodule_paths(ctx), self._plugin_payload(), ctx
        )


class BuiltinInstaller(BaseInstaller):
    @property
    def modulename(self) -> str:
        return BUILTIN_MODULE_ROOT
