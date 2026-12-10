from __future__ import annotations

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


def has_enabled_external_plugin(data: dict[str, Any]) -> bool:
    installers = data.get("installers")
    return isinstance(installers, list) and any(
        isinstance(item, dict)
        and parse_enabled_flag(item)
        and not is_builtin_module(item.get("modulename"))
        for item in installers
    )


class BaseConfig(BaseModel):
    model_config = ConfigDict(validate_assignment=True, extra="allow")


class Config(BaseConfig):
    class LoggingConfig(BaseConfig):
        level: str = "INFO"
        format: str = "%(asctime)s - %(name)s - %(levelname)s - %(message)s"
        console: bool = False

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
    def prepare_plugin_paths_for_enabled_plugins(cls, data: Any) -> Any:
        """Only append pymodule_paths to sys.path when an enabled external plugin is present."""
        if not isinstance(data, dict):
            return data

        raw_paths = data.get("pymodule_paths")
        if not isinstance(raw_paths, list) or not has_enabled_external_plugin(data):
            return data
        if os.geteuid() == 0:
            raise ValueError("External Python installers must be loaded as a non-root user")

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
    def check_installers(cls, v: Any) -> Any:
        if not isinstance(v, list):
            return v
        out: list[Any] = []
        for item in v:
            if isinstance(item, dict):
                out.append(from_dict(item))
            else:
                out.append(item)
        return out

    @model_validator(mode="after")
    def validate_enabled_module_destinations(self) -> Config:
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
        return self

    @field_serializer("installers", when_used="always")
    @staticmethod
    def serialize_installers(
        v: list[BaseInstaller], info: SerializationInfo
    ) -> list[dict[str, Any]]:
        return [i.model_dump(mode=info.mode) for i in v]
