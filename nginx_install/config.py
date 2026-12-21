from __future__ import annotations

import logging
import os
from pathlib import Path
import sys
from typing import Any
from warnings import warn

import yaml
from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    SerializationInfo,
    ValidationError,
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
from .installers.core import SAFE_MESSAGE_ERRORS
from .sensitive import SENSITIVE_FIELD_NAMES as SENSITIVE_FIELD_NAMES


_VALID_LOG_LEVELS = frozenset(
    {
        "CRITICAL",
        "FATAL",
        "ERROR",
        "WARNING",
        "WARN",
        "INFO",
        "DEBUG",
        "NOTSET",
    }
)


GEOIP2_RUNTIME_ONLY_FIELDS = frozenset(
    {
        "account_id",
        "license_key",
        "edition_ids",
        "conf_path",
        "database_dir",
        "enable_auto_update",
        "auto_update_cron",
        "auto_update_user",
        "geoipupdate_version",
        "geoipupdate_sha256",
    }
)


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
                    f"Invalid logging level {v!r}; expected one of "
                    f"{sorted(_VALID_LOG_LEVELS)}"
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

    version: str = "0.2.1"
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
        """Add search paths only for enabled plugins loaded directly without root."""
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


def config_error_summary(exc: Exception) -> str:
    """Describe validation failures without including sensitive input."""
    if isinstance(exc, yaml.YAMLError):
        mark = getattr(exc, "problem_mark", None)
        if mark is not None:
            return f"Invalid YAML at line {mark.line + 1}, column {mark.column + 1}"
        return "Invalid YAML"
    if isinstance(exc, ValidationError):
        # Locations may also contain arbitrary mapping keys. Only expose schema names.
        models: list[type[BaseModel]] = [
            Config,
            Config.NetworkConfig,
            Config.LoggingConfig,
            NginxInstaller,
            *_non_core_installer_types,
        ]
        fields = {field for model in models for field in model.model_fields}
        problems = []
        for error in exc.errors(
            include_input=False, include_context=False, include_url=False
        ):
            location = ".".join(
                str(part) if isinstance(part, int) or part in fields else "?"
                for part in error["loc"]
            )
            problem = f"{location or 'config'} ({error['type']})"
            if error["type"] in SAFE_MESSAGE_ERRORS:
                # Written to name an option and what to do, never a value.
                problem += f": {error['msg']}"
            problems.append(problem)
        return ", ".join(problems)
    if isinstance(exc, OSError):
        return "Could not read the configuration file"
    if isinstance(exc, UnicodeDecodeError):
        return "Configuration must be UTF-8"
    return "Check the YAML mapping and installer definitions"
