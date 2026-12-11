from __future__ import annotations

import logging
import os
from pathlib import Path
import sys
from typing import Any
from warnings import warn

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    SerializationInfo,
    ValidationInfo,
    field_serializer,
    field_validator,
    model_validator,
)

from .installers import (
    BaseInstaller,
    NginxInstaller,
    _non_core_installer_types,
    from_dict,
)
from .installers.base import is_builtin_module, parse_enabled_flag


_VALID_LOG_LEVELS = frozenset({
    "CRITICAL",
    "FATAL",
    "ERROR",
    "WARNING",
    "WARN",
    "INFO",
    "DEBUG",
    "NOTSET",
})


def _should_defer_external_plugins(info: ValidationInfo) -> bool:
    ctx = info.context
    if isinstance(ctx, dict) and "defer_external_plugins" in ctx:
        return bool(ctx["defer_external_plugins"])
    return os.geteuid() == 0


class BaseConfig(BaseModel):
    model_config = ConfigDict(validate_assignment=True, extra="allow")


class Config(BaseConfig):
    class LoggingConfig(BaseConfig):
        level: str = "INFO"
        format: str = "%(asctime)s - %(name)s - %(levelname)s - %(message)s"
        console: bool = False

        @field_validator("level")
        @classmethod
        def validate_level(cls, v: str) -> str:
            cleaned = v.strip().upper()
            if cleaned not in _VALID_LOG_LEVELS:
                raise ValueError(
                    f"Invalid logging level {v!r}; expected one of {sorted(_VALID_LOG_LEVELS)}"
                )
            return cleaned

        @field_validator("format")
        @classmethod
        def validate_format(cls, v: str) -> str:
            if not v:
                raise ValueError("Logging format must be a non-empty string")
            try:
                formatter = logging.Formatter(v, validate=True)
                dummy = logging.LogRecord(
                    "nginx_install",
                    logging.INFO,
                    "config.py",
                    1,
                    "validation check",
                    (),
                    None,
                )
                formatter.format(dummy)
            except Exception as exc:
                raise ValueError(f"Invalid logging format {v!r}: {exc}") from exc
            return v

    class NetworkConfig(BaseConfig):
        proxy: str | None = None
        user_agent: str = (
            "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
            "(KHTML, like Gecko) Chrome/122.0.0.0 Safari/537.36"
        )
        extra: dict[str, Any] = Field(default_factory=dict)

    version: str = "0.2.0"
    network: NetworkConfig = Field(default_factory=NetworkConfig)
    logging: LoggingConfig = Field(default_factory=LoggingConfig)
    pymodule_paths: list[Path] = Field(default_factory=list)
    core: NginxInstaller = Field(default_factory=NginxInstaller)
    installers: list[BaseInstaller] = Field(
        default_factory=lambda: [t() for t in _non_core_installer_types]
    )

    @model_validator(mode="before")
    @classmethod
    def prepare_plugin_paths_for_enabled_plugins(
        cls, data: Any, info: ValidationInfo
    ) -> Any:
        """Only append pymodule_paths to sys.path when an enabled external plugin is present
        and plugins are being loaded directly in a non-root process."""
        if not isinstance(data, dict):
            return data

        if _should_defer_external_plugins(info):
            return data

        raw_installers = data.get("installers")
        raw_paths = data.get("pymodule_paths")
        if not isinstance(raw_installers, list) or not isinstance(raw_paths, list):
            return data

        has_enabled_external = any(
            isinstance(item, dict)
            and parse_enabled_flag(item)
            and not is_builtin_module(item.get("modulename"))
            for item in raw_installers
        )
        if not has_enabled_external:
            return data

        for raw_path in raw_paths:
            path = Path(raw_path).resolve()
            if not path.exists():
                warn(f"Path {path} may not exist", UserWarning, stacklevel=2)
            path_str = str(path)
            if path_str not in sys.path:
                sys.path.append(path_str)
        return data

    @field_validator("installers", mode="before")
    @classmethod
    def check_installers(cls, v: Any, info: ValidationInfo) -> Any:
        if not isinstance(v, list):
            return v
        defer_external = _should_defer_external_plugins(info)
        out: list[Any] = []
        for item in v:
            if isinstance(item, dict):
                out.append(from_dict(item, defer_external=defer_external))
            else:
                out.append(item)
        return out

    def check_enabled_module_destinations(self) -> None:
        seen: dict[str, str] = {}
        for installer in self.installers:
            if not installer.enabled:
                continue
            dest_attr = getattr(installer, "module_dest", None)
            if dest_attr is None:
                dest_attr = getattr(installer, "git_dest", None)
            if dest_attr is None:
                continue
            dest_key = Path(dest_attr).as_posix()
            if dest_key in seen:
                raise ValueError(
                    f"Duplicate module directory {dest_key!r} claimed by both "
                    f"{seen[dest_key]} and {installer.classname}"
                )
            seen[dest_key] = installer.classname

    @model_validator(mode="after")
    def validate_enabled_module_destinations(self) -> Config:
        self.check_enabled_module_destinations()
        return self

    @field_serializer("installers", when_used="always")
    @staticmethod
    def serialize_installers(
        v: list[BaseInstaller], info: SerializationInfo
    ) -> list[dict[str, Any]]:
        return [i.model_dump(mode=info.mode) for i in v]
