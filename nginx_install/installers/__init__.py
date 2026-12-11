from __future__ import annotations

from .base import (
    BaseInstaller,
    BuiltinInstaller,
    DisabledPluginInstaller,
    ExternalPluginInstaller,
    from_dict,
)
from .brotli import BrotliInstaller
from .core import NginxInstaller
from .fancyindex import FancyIndexInstaller
from .general_git import GeneralGitInstaller
from .geoip2 import GeoIP2Installer
from .headers_more import HeadersMoreInstaller
from .http_tls_dyn_size import DynamicResizeTLSInstaller
from .ndk import NginxDevKitInstaller
from .openssl import OpenSSLInstaller
from .subfilter import SubFilterInstaller
from .zlib_cf import ZlibCFInstaller

_non_core_installer_types: list[type[BaseInstaller]] = [
    OpenSSLInstaller,
    HeadersMoreInstaller,
    FancyIndexInstaller,
    DynamicResizeTLSInstaller,
    BrotliInstaller,
    GeoIP2Installer,
    ZlibCFInstaller,
    GeneralGitInstaller,
    SubFilterInstaller,
    NginxDevKitInstaller,
]

__all__ = [
    "BaseInstaller",
    "BuiltinInstaller",
    "DisabledPluginInstaller",
    "ExternalPluginInstaller",
    "NginxInstaller",
    "OpenSSLInstaller",
    "ZlibCFInstaller",
    "HeadersMoreInstaller",
    "FancyIndexInstaller",
    "DynamicResizeTLSInstaller",
    "BrotliInstaller",
    "GeoIP2Installer",
    "GeneralGitInstaller",
    "SubFilterInstaller",
    "NginxDevKitInstaller",
    "from_dict",
    "_non_core_installer_types",
]
