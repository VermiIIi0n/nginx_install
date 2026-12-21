from __future__ import annotations

from html.parser import HTMLParser
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any, Iterable, Literal

import httpx
from pydantic import Field, field_validator, model_validator
from pydantic_core import PydanticCustomError
from semantic_version import SimpleSpec, Version

from .. import cpu
from ..context import Context
from ..sources import (
    get_vendor_keyring_bytes,
    normalize_sha256,
    verify_pgp_signature,
)
from ..workspace import Workspace, validate_runtime_package_name
from .base import BuiltinInstaller


_NGINX_TAR_RE = re.compile(r"(?:^|/)nginx-(\d+\.\d+\.\d+)\.tar\.gz$")
_OPENRESTY_TAR_RE = re.compile(
    r"(?:^|/)(?:ngx_)?openresty-(\d+\.\d+\.\d+)\.(\d+)\.tar\.gz$"
)
_EXACT_VANILLA_RE = re.compile(r"^(\d+\.\d+\.\d+)$")
_EXACT_OPENRESTY_DOT_RE = re.compile(r"^(\d+\.\d+\.\d+)\.(\d+)$")
_EXACT_OPENRESTY_DASH_RE = re.compile(r"^(\d+\.\d+\.\d+)-(\d+)$")
_POSIX_ACCOUNT_RE = re.compile(r"^[a-z_][a-z0-9_.-]*[$]?$")
_LEGACY_IGNORE_QUALIFIERS_RE = re.compile(r"(?<!\S)-Wno-ignore-qualifiers(?!\S)")
_TARGET_CPU_RE = re.compile(r"^[A-Za-z0-9_.+-]+$")
_MARCH_CHECKED_OPTS = ("--with-cc-opt=", "--with-zlib-opt=", "--with-openssl-opt=")
_OPT_PREFIXES = (*_MARCH_CHECKED_OPTS, "--with-ld-opt=")
_LINK_OPTS = ("ld_opts", "--with-ld-opt")
# Validation error types whose messages hold no config value: the CLI shows
# their messages (config_error_summary), as it does no other.
TARGET_CPU_CONFLICT_ERROR = "target_cpu_conflict"
COMPILER_OPTIONS_ERROR = "compiler_options"
SAFE_MESSAGE_ERRORS = frozenset({TARGET_CPU_CONFLICT_ERROR, COMPILER_OPTIONS_ERROR})


def _tokens(opt: str) -> list[str]:
    """opt's words (cpu.split_options); text the shell cannot split, which
    validation refuses, is split on whitespace so that nothing here raises."""
    try:
        return cpu.split_options(opt)
    except ValueError:
        return opt.split()


def march_from_opts(opts: Iterable[str]) -> str | None:
    """Return the value of the last ``-march=`` word in ``opts``, split as the
    shell splits them (so ``-march="native"`` is ``native``)."""
    found: str | None = None
    for opt in opts:
        for token in _tokens(opt):
            if token.startswith("-march="):
                found = token.removeprefix("-march=")
    return found


def normalize_cc_opt(opt: str) -> str:
    return _LEGACY_IGNORE_QUALIFIERS_RE.sub("-Wno-ignored-qualifiers", opt)


# Features ./configure finds on every glibc Linux server. Several are found by
# running a test program, so a test that crashes on the build machine (target
# instructions it lacks) silently drops the feature, e.g. epoll falls back to poll.
REQUIRED_NGINX_FEATURES: tuple[str, ...] = (
    "NGX_HAVE_EPOLL",
    "NGX_HAVE_SENDFILE",
    "NGX_HAVE_GCC_ATOMIC",
    "NGX_HAVE_MAP_ANON",
    "NGX_HAVE_SYSVSHM",
    "NGX_HAVE_POSIX_SEM",
)
_HEADER_DEFINE_RE = re.compile(
    r"^[ \t]*#[ \t]*define[ \t]+(\w+)[ \t]*(\S*)", re.MULTILINE
)
_AUTOCONF_ERR_TAIL = 40
_BARE_COMPILER_RE = re.compile(r"^[A-Za-z0-9_.+-]+$")
# A compiler word the shells that run the compiler (configure's eval, make's
# sh) pass through unchanged: no expansion, quoting or globbing.
_PLAIN_COMPILER_WORD_RE = re.compile(r"^[A-Za-z0-9_.+/=:,@%-]+$")
# Prints the PATH, then CC, then the absolute path of compiler "$1", as the
# build user: the environment ./configure gets, which runs ${CC:-cc}.
_RESOLVE_CC_SCRIPT = 'printf "%s\\n" "$PATH" "${CC-}"; command -v "$1"'
# Prints where each name resolves; fails if one is missing or not executable.
_VERIFY_SHIM_SCRIPT = (
    'for c; do p=$(command -v "$c") || exit 1; echo "$p"; '
    'test -x "$p" || exit 1; done'
)


@dataclass(frozen=True)
class _CompilerChoice:
    """The compiler command ./configure runs, as the build user resolved it."""

    words: tuple[str, ...]  # as configure runs them; the first unresolved
    source: str  # what selected it, for messages: "--with-cc=...", "CC=..."
    path: str  # the absolute path the first word resolves to
    user_path: str  # the build user's PATH

    @property
    def command(self) -> tuple[str, ...]:
        """What the probes run: the resolved path, then any wrapper arguments."""
        return (self.path, *self.words[1:])


def _check_compiler_words(words: list[str], source: str) -> list[str]:
    """words, if they name a compiler the probes can run as configure does."""
    if not words:
        raise RuntimeError(f"{source} names no compiler")
    for word in words:
        if not _PLAIN_COMPILER_WORD_RE.match(word):
            raise RuntimeError(
                f"{source} cannot be probed reliably: the shells that run the "
                "compiler would expand or re-split it; name the compiler (and "
                "any wrapper) with plain words"
            )
    first = words[0]
    if "/" in first and not first.startswith("/"):
        raise RuntimeError(
            f"{source} names the compiler by a relative path, which depends on "
            "the working directory; use a name on the build user's PATH or an "
            "absolute path"
        )
    return words


def find_auto_config_header(nginx_src_dir: Path, flavor: str) -> Path:
    """Return the ``ngx_auto_config.h`` that nginx's ./configure generated."""
    if flavor == "vanilla":
        header = nginx_src_dir / "objs" / "ngx_auto_config.h"
        if header.is_file():
            return header
        raise RuntimeError(f"./configure did not generate {header}")
    if flavor == "openresty":
        matches = sorted(
            (nginx_src_dir / "build").glob("nginx-*/objs/ngx_auto_config.h")
        )
        if len(matches) == 1:
            return matches[0]
        raise RuntimeError(
            "Expected exactly one build/nginx-*/objs/ngx_auto_config.h under "
            f"{nginx_src_dir}, found {len(matches)}"
        )
    raise RuntimeError(f"Unknown nginx flavor: {flavor}")


def missing_nginx_features(header_text: str) -> list[str]:
    """Required features that ``header_text`` does not define (or defines to 0)."""
    defined = {
        name for name, value in _HEADER_DEFINE_RE.findall(header_text) if value != "0"
    }
    return [f for f in REQUIRED_NGINX_FEATURES if f not in defined]


BUILD_APT_PACKAGES: tuple[str, ...] = (
    "build-essential",
    "ca-certificates",
    "curl",
    "libpcre2-8-0",
    "libpcre2-dev",
    "autoconf",
    "unzip",
    "automake",
    "libtool",
    "tar",
    "git",
    "libssl-dev",
    "zlib1g-dev",
    "uuid-dev",
    "lsb-release",
    "libgeoip-dev",
    "cmake",
    "libperl-dev",
    "patch",
    "gnupg",
)

RUNTIME_APT_PACKAGES: tuple[str, ...] = (
    "ca-certificates",
    "zlib1g",
)

_DEFAULT_TEMP_PATH_OPTS: tuple[tuple[str, str], ...] = (
    ("--http-client-body-temp-path", "client_temp"),
    ("--http-proxy-temp-path", "proxy_temp"),
    ("--http-fastcgi-temp-path", "fastcgi_temp"),
    ("--http-scgi-temp-path", "scgi_temp"),
    ("--http-uwsgi-temp-path", "uwsgi_temp"),
)

_OPENRESTY_CONFIG_SUBDIRS: tuple[str, ...] = (
    "nginx/conf/",
    "conf/",
    "nginx/html/",
    "html/",
    "conf.d/",
    "sites-available/",
    "sites-enabled/",
    "nginx/conf.d/",
    "nginx/sites-available/",
    "nginx/sites-enabled/",
)


class _NginxDownloadParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self._in_heading = False
        self._heading_buf: list[str] = []
        self._section: str | None = None
        self.mainline: list[Version] = []
        self.stable: list[Version] = []
        self.legacies: list[Version] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        tag_l = tag.lower()
        if tag_l in ("h1", "h2", "h3", "h4"):
            self._in_heading = True
            self._heading_buf = []
        elif tag_l == "a" and self._section is not None:
            attr_map = dict(attrs)
            href = attr_map.get("href") or ""
            m = _NGINX_TAR_RE.search(href)
            if m:
                ver = Version(m.group(1))
                if self._section == "mainline":
                    self.mainline.append(ver)
                elif self._section == "stable":
                    self.stable.append(ver)
                elif self._section == "legacy":
                    self.legacies.append(ver)

    def handle_endtag(self, tag: str) -> None:
        if tag.lower() in ("h1", "h2", "h3", "h4") and self._in_heading:
            self._in_heading = False
            heading = "".join(self._heading_buf).strip().lower()
            if heading == "mainline version":
                self._section = "mainline"
            elif heading == "stable version":
                self._section = "stable"
            elif heading == "legacy versions":
                self._section = "legacy"
            else:
                self._section = None

    def handle_data(self, data: str) -> None:
        if self._in_heading:
            self._heading_buf.append(data)


class _OpenRestyDownloadParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self._section: str | None = None
        self.latest: list[Version] = []
        self.legacies: list[Version] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        tag_l = tag.lower()
        attr_map = dict(attrs)
        self._select_section(tag_l, attr_map)
        if tag_l == "a" and self._section is not None:
            href = attr_map.get("href") or ""
            m = _OPENRESTY_TAR_RE.search(href)
            if m:
                ver = Version(f"{m.group(1)}-{m.group(2)}")
                if self._section == "latest":
                    self.latest.append(ver)
                elif self._section == "legacy":
                    self.legacies.append(ver)

    def _select_section(self, tag_l: str, attr_map: dict[str, str | None]) -> None:
        elem_id = (attr_map.get("id") or "").strip().lower()
        if elem_id in ("latest-release", "lastest-release"):
            self._section = "latest"
        elif elem_id == "legacy-releases":
            self._section = "legacy"
        elif elem_id and tag_l in ("h1", "h2", "h3", "a") and self._section is not None:
            # Another top-level section anchor ends the release list.
            if tag_l in ("h1", "h2") or "header-anchor" in (
                attr_map.get("class") or ""
            ):
                self._section = None


def parse_vanilla_download_html(html: str) -> VersionSheet:
    parser = _NginxDownloadParser()
    parser.feed(html)
    parser.close()
    if not parser.mainline:
        raise ValueError("Failed to parse NGINX mainline version from download page")
    if not parser.stable:
        raise ValueError("Failed to parse NGINX stable version from download page")
    return VersionSheet(parser.mainline[0], parser.stable[0], parser.legacies)


def parse_openresty_download_html(html: str) -> VersionSheet:
    parser = _OpenRestyDownloadParser()
    parser.feed(html)
    parser.close()
    if not parser.latest:
        raise ValueError("Failed to parse OpenResty latest release from download page")
    latest = parser.latest[0]
    return VersionSheet(latest, latest, parser.legacies)


class VersionSheet:
    def __init__(self, mainline: Version, stable: Version, legacies: list[Version]):
        self.mainline = mainline
        self.stable = stable
        self.legacies = legacies

    @property
    def all(self) -> list[Version]:
        return [self.mainline, self.stable, *self.legacies]

    @property
    def latest(self) -> Version:
        return max(self.all)

    def get_latest_matching(self, spec: SimpleSpec | None = None) -> Version:
        if spec is None:
            return max(self.all)
        selected = spec.select(self.all)
        if selected is None:
            raise ValueError(
                f"No available version matches specification {str(spec)!r}"
            )
        return selected

    def get_matching_version(self, v_spec_str: str) -> Version:
        cleaned = v_spec_str.strip()
        if not cleaned:
            raise ValueError("Version specification must not be empty")
        if cleaned == "latest":
            return self.latest
        if cleaned == "mainline":
            return self.mainline
        if cleaned == "stable":
            return self.stable

        # Normalize 4-part OpenResty versions like 1.27.1.2 -> 1.27.1-2
        m_or = _EXACT_OPENRESTY_DOT_RE.match(cleaned)
        if m_or:
            cleaned = f"{m_or.group(1)}-{m_or.group(2)}"

        v_spec = SimpleSpec(cleaned)
        return self.get_latest_matching(v_spec)


def _systemd_quote(value: str) -> str:
    if any(ch in value for ch in (" ", "\t", '"', "'", "\\")):
        escaped = value.replace("\\", "\\\\").replace('"', '\\"')
        return f'"{escaped}"'
    return value


def _query_perl_install_dirs() -> tuple[list[str], list[str]]:
    perl_bin = shutil.which("perl")
    if not perl_bin:
        return [], []
    try:
        proc = subprocess.run(
            [
                perl_bin,
                "-MConfig",
                "-e",
                (
                    "for my $k (qw(installsitearch "
                    "installarchlib installsitelib installprivlib)) "
                    '{ print "LIB:$Config{$k}\\n" if '
                    "defined $Config{$k} && length $Config{$k}; } "
                    "for my $k (qw(installsiteman3dir installman3dir)) "
                    '{ print "MAN:$Config{$k}\\n" if '
                    "defined $Config{$k} && length $Config{$k}; }"
                ),
            ],
            capture_output=True,
            text=True,
            stdin=subprocess.DEVNULL,
            check=False,
        )
    except OSError:
        return [], []
    if proc.returncode != 0:
        return [], []
    lib_dirs: list[str] = []
    man_dirs: list[str] = []
    for line in proc.stdout.splitlines():
        if line.startswith("LIB:"):
            val = line.removeprefix("LIB:").strip()
            if val.startswith("/") and val not in lib_dirs:
                lib_dirs.append(os.path.normpath(val))
        elif line.startswith("MAN:"):
            val = line.removeprefix("MAN:").strip()
            if val.startswith("/") and val not in man_dirs:
                man_dirs.append(os.path.normpath(val))
    return lib_dirs, man_dirs


class NginxInstaller(BuiltinInstaller):
    enabled: Literal[True] = Field(default=True, exclude=True)

    nginx_version: Literal["stable", "mainline", "latest"] | str = "stable"
    flavor: Literal["vanilla", "openresty"] = "vanilla"
    sha256: str | None = None
    config_prefix: Path = Path("/etc/nginx")
    config_name: str = "nginx.conf"
    sbin_path: Path = Path("/usr/sbin/nginx")
    modules_path: Path = Path("/usr/lib/nginx/modules")
    error_log_path: Path = Path("/var/log/nginx/error.log")
    http_log_path: Path = Path("/var/log/nginx/access.log")
    pid_path: Path = Path("/run/nginx.pid")
    lock_path: Path = Path("/run/nginx.lock")
    cache_path: Path = Path("/var/cache/nginx")
    user: str = "www-data"
    group: str = "www-data"
    configure_opts: list[str] = Field(
        default_factory=lambda: [
            "--with-pcre-jit",
            "--with-threads",
            "--with-file-aio",
            "--with-http_ssl_module",
            "--with-http_v2_module",
            "--with-http_v3_module",
            "--with-http_mp4_module",
            "--with-http_auth_request_module",
            "--with-http_slice_module",
            "--with-http_stub_status_module",
            "--with-http_realip_module",
            "--with-http_addition_module",
            "--with-http_sub_module",
            "--with-http_random_index_module",
            "--with-http_secure_link_module",
            "--with-http_degradation_module",
            "--with-http_gunzip_module",
            "--with-http_gzip_static_module",
            "--with-http_perl_module",
            "--with-http_geoip_module",
            "--with-stream",
            "--with-stream_ssl_module",
            "--with-stream_realip_module",
            "--with-mail=dynamic",
            "--with-mail_ssl_module",
        ]
    )
    cc_opts: list[str] = Field(
        default_factory=lambda: [
            "-Wno-deprecated-declarations",
            "-Wno-ignored-qualifiers",
            "-O3",
            "-Wdate-time",
            "-D_FORTIFY_SOURCE=2",
            "-ffunction-sections",
            "-fdata-sections",
        ]
    )
    ld_opts: list[str] = Field(default_factory=lambda: ["-Wl,--gc-sections"])
    target_cpu: str | None = None

    @field_validator("target_cpu")
    @classmethod
    def validate_target_cpu(cls, v: str | None) -> str | None:
        if v is None:
            return None
        v = v.strip()
        if not v:
            return None
        if not _TARGET_CPU_RE.match(v):
            raise ValueError(f"Invalid target_cpu {v!r}")
        return v

    def _compiler_option_texts(self) -> list[tuple[str, str]]:
        """(where, text) of each compiler or linker option string the build
        passes on: cc_opts, ld_opts and the --with-*-opt configure options."""
        found = [("cc_opts", o) for o in self.cc_opts]
        found += [("ld_opts", o) for o in self.ld_opts]
        for opt in self.configure_opts:
            for prefix in _OPT_PREFIXES:
                if opt.startswith(prefix):
                    found.append((prefix.removesuffix("="), opt.removeprefix(prefix)))
        return found

    def march_words(self) -> list[tuple[str, str]]:
        """(where, word) of each -march= or -mcpu= word in the compiler and
        linker options, split as the shell splits them."""
        return [
            (where, word)
            for where, text in self._compiler_option_texts()
            for word in _tokens(text)
            if word.startswith(("-march=", "-mcpu="))
        ]

    @model_validator(mode="after")
    def check_compiler_options(self) -> NginxInstaller:
        """Compiler options must split as the shell splits them, and name a
        target in each -march= (an empty one is no target)."""
        for where, text in self._compiler_option_texts():
            try:
                cpu.split_options(text)
            except ValueError:
                raise PydanticCustomError(
                    COMPILER_OPTIONS_ERROR,
                    f"an option in {where} cannot be parsed (an unbalanced quote?); "
                    "fix its quoting",
                ) from None
        for where, word in self.march_words():
            flag, _, value = word.partition("=")
            if not value:
                raise PydanticCustomError(
                    COMPILER_OPTIONS_ERROR,
                    f"empty {flag}= in {where}; give a target or remove it",
                )
        return self

    @model_validator(mode="after")
    def check_target_cpu_conflicts(self) -> NginxInstaller:
        """One target CPU for all the code: target_cpu, when set, is the only
        -march for the compiler options, and a -march= or -mcpu= in the link
        options must name the target the code is compiled for.

        The messages name the option and say what to do, never a value, so
        the CLI can show them (see config_error_summary)."""
        words = self.march_words()
        if self.target_cpu is not None:
            for where, word in words:
                if where not in _LINK_OPTS and word.startswith("-march="):
                    raise PydanticCustomError(
                        TARGET_CPU_CONFLICT_ERROR,
                        f"core.target_cpu is set, but -march also appears in {where}; "
                        "remove it from there (target_cpu sets the target for all the code)",
                    )
        target = self.effective_target_cpu
        for where, word in words:
            flag, _, value = word.partition("=")
            if where in _LINK_OPTS and value != target:
                raise PydanticCustomError(
                    TARGET_CPU_CONFLICT_ERROR,
                    f"{flag}= names another CPU than the code is compiled for in "
                    f"{where}; remove it from there (a link with -flto gets the "
                    "target CPU automatically)",
                )
        return self

    def _ordered_cc_parts(self) -> list[str]:
        """Compiler option parts in emitted order: configure_opts, then cc_opts."""
        parts: list[str] = []
        for opt in self.configure_opts:
            if opt.startswith("--with-cc-opt="):
                val = normalize_cc_opt(opt.removeprefix("--with-cc-opt=").strip())
                if val:
                    parts.append(val)
        for copt in self.cc_opts:
            cleaned = normalize_cc_opt(copt.strip())
            if cleaned:
                parts.append(cleaned)
        return parts

    @property
    def effective_target_cpu(self) -> str:
        if self.target_cpu:
            return self.target_cpu
        found = march_from_opts(self._ordered_cc_parts())
        return found if found is not None else "native"

    @field_validator("user", "group")
    @classmethod
    def validate_account_name(cls, v: str) -> str:
        if not _POSIX_ACCOUNT_RE.match(v):
            raise ValueError(f"Invalid POSIX account or group name: {v!r}")
        return v

    @field_validator("config_name")
    @classmethod
    def validate_config_name(cls, v: str) -> str:
        if (
            not v
            or "/" in v
            or "\\" in v
            or ".." in v
            or any(c in v for c in ("\n", "\r", "\x00"))
        ):
            raise ValueError(f"Invalid config_name: {v!r}")
        return v

    @field_validator(
        "config_prefix",
        "sbin_path",
        "modules_path",
        "error_log_path",
        "http_log_path",
        "pid_path",
        "lock_path",
        "cache_path",
    )
    @classmethod
    def validate_abs_path(cls, v: Path) -> Path:
        raw = str(v)
        if not raw.startswith("/") or any(c in raw for c in ("\n", "\r", "\x00")):
            raise ValueError(f"Path must be a clean absolute path: {raw!r}")
        if ".." in v.parts:
            raise ValueError(f"Path must not contain '..': {raw!r}")
        return v

    @field_validator("sha256")
    @classmethod
    def validate_optional_sha256(cls, v: str | None) -> str | None:
        if v is None or v == "":
            return None
        return normalize_sha256(v)

    @property
    def config_path(self) -> Path:
        return self.config_prefix / self.config_name

    @property
    def build_options(self) -> list[str]:
        ret: list[str] = []
        cc_parts = self._ordered_cc_parts()
        ld_parts: list[str] = []

        # Derive omitted HTTP temp paths from cache_path.
        for flag, subdir in _DEFAULT_TEMP_PATH_OPTS:
            if not any(opt.startswith(f"{flag}=") for opt in self.configure_opts):
                ret.append(f"{flag}={self.cache_path / subdir}")

        zlib_user: list[str] = []
        openssl_user: list[str] = []
        for opt in self.configure_opts:
            if opt.startswith("--with-cc-opt="):
                continue
            if opt.startswith("--with-zlib-opt="):
                zlib_user.append(opt.removeprefix("--with-zlib-opt="))
            elif opt.startswith("--with-openssl-opt="):
                openssl_user.append(opt.removeprefix("--with-openssl-opt="))
            elif opt.startswith("--with-ld-opt="):
                val = opt.removeprefix("--with-ld-opt=").strip()
                if val:
                    ld_parts.append(val)
            else:
                ret.append(opt)

        for lopt in self.ld_opts:
            cleaned = lopt.strip()
            if cleaned:
                ld_parts.append(cleaned)

        if march_from_opts(cc_parts) is None:
            cc_parts.append(f"-march={self.effective_target_cpu}")

        cc_tokens = [t for p in cc_parts for t in _tokens(p)]
        ld_tokens = [t for p in ld_parts for t in _tokens(p)]
        if any(t.startswith("-flto") for t in cc_tokens + ld_tokens):
            if not any(t.startswith("-march=") for t in ld_tokens):
                ld_parts.append(f"-march={self.effective_target_cpu}")
            if not any(t.startswith("-O") for t in ld_tokens):
                o_tokens = [t for t in cc_tokens if t.startswith("-O")]
                if o_tokens:
                    ld_parts.append(o_tokens[-1])

        # nginx builds a bundled zlib with CFLAGS="$ZLIB_OPT" only, and
        # Cloudflare zlib's configure adds no -O for set-but-empty or -g-only
        # CFLAGS, so it would compile at -O0; hence the -O3 prefix. nginx keeps
        # only the last occurrence of an option, so the user's values are
        # merged after the derived prefix, where they win on conflicts.
        for with_flag, opt_flag, prefix, user_vals in (
            ("--with-zlib=", "--with-zlib-opt=", "-O3", zlib_user),
            ("--with-openssl=", "--with-openssl-opt=", "no-tests", openssl_user),
        ):
            if any(o.startswith(with_flag) for o in self.configure_opts):
                vals = [f"{prefix} -march={self.effective_target_cpu}", *user_vals]
            else:
                vals = user_vals
            if vals:
                ret.append(f"{opt_flag}{' '.join(vals)}")

        if cc_parts:
            ret.append(f"--with-cc-opt={' '.join(cc_parts)}")
        if ld_parts:
            ret.append(f"--with-ld-opt={' '.join(ld_parts)}")

        ret.append(f"--prefix={self.config_prefix}")
        ret.append(f"--sbin-path={self.sbin_path}")
        ret.append(f"--conf-path={self.config_path}")
        ret.append(f"--modules-path={self.modules_path}")
        ret.append(f"--error-log-path={self.error_log_path}")
        ret.append(f"--http-log-path={self.http_log_path}")
        ret.append(f"--pid-path={self.pid_path}")
        ret.append(f"--lock-path={self.lock_path}")
        ret.append(f"--user={self.user}")
        ret.append(f"--group={self.group}")
        return ret

    async def get_versions(
        self, client: httpx.AsyncClient | None = None
    ) -> VersionSheet:
        if self.flavor == "vanilla":
            return await self.get_vanilla_versions(client)
        if self.flavor == "openresty":
            return await self.get_openresty_versions(client)
        raise ValueError(f"Unknown nginx flavor: {self.flavor}")

    @staticmethod
    async def get_openresty_versions(
        client: httpx.AsyncClient | None = None,
    ) -> VersionSheet:
        openresty_release_page = "https://openresty.org/en/download.html"
        owns_client = client is None
        if client is None:
            client = httpx.AsyncClient()
        try:
            r = await client.get(openresty_release_page, follow_redirects=True)
            r.raise_for_status()
            return parse_openresty_download_html(r.text)
        finally:
            if owns_client:
                await client.aclose()

    @staticmethod
    async def get_vanilla_versions(
        client: httpx.AsyncClient | None = None,
    ) -> VersionSheet:
        nginx_release_page = "https://nginx.org/en/download.html"
        owns_client = client is None
        if client is None:
            client = httpx.AsyncClient()
        try:
            r = await client.get(nginx_release_page, follow_redirects=True)
            r.raise_for_status()
            return parse_vanilla_download_html(r.text)
        finally:
            if owns_client:
                await client.aclose()

    def get_init_script(self) -> str:
        sbin_q = _systemd_quote(str(self.sbin_path))
        conf_q = _systemd_quote(str(self.config_path))
        return (
            "[Unit]\n"
            "Description=The NGINX HTTP and reverse proxy server\n"
            "After=syslog.target network-online.target "
            "remote-fs.target nss-lookup.target\n"
            "Wants=network-online.target\n"
            "\n"
            "[Service]\n"
            "Type=forking\n"
            f"PIDFile={self.pid_path}\n"
            f"ExecStartPre={sbin_q} -t -c {conf_q}\n"
            f"ExecStart={sbin_q} -c {conf_q}\n"
            f"ExecReload={sbin_q} -s reload -c {conf_q}\n"
            "ExecStop=/bin/kill -s QUIT $MAINPID\n"
            "TimeoutStopSec=15\n"
            "PrivateTmp=true\n"
            "\n"
            "[Install]\n"
            "WantedBy=multi-user.target\n"
        )

    def apply_flavor_constraints(self, ctx: Context) -> None:
        if self.flavor != "openresty":
            return
        forbidden = {
            "NginxDevKitInstaller": "OpenResty already includes ngx_devel_kit",
            "HeadersMoreInstaller": (
                "OpenResty already includes headers-more-nginx-module"
            ),
        }
        kept = []
        for mod in ctx.cfg.installers:
            if mod.enabled and mod.classname in forbidden:
                ctx.logger.warning(
                    "%s: %s is disabled because %s",
                    self,
                    mod.classname,
                    forbidden[mod.classname],
                )
                mod.enabled = False
                continue
            kept.append(mod)
        ctx.cfg.installers[:] = kept

    async def resolve_release(
        self, ctx: Context
    ) -> tuple[str, str, str, str | None, str]:
        """Resolve the release URL and verification metadata."""
        spec_str = self.nginx_version.strip()

        if self.flavor == "vanilla":
            m_exact = _EXACT_VANILLA_RE.match(spec_str)
            if m_exact:
                ver_str = m_exact.group(1)
            else:
                v_sheet = await self.get_versions(ctx.client)
                ver_str = str(v_sheet.get_matching_version(spec_str))

            url = f"https://nginx.org/download/nginx-{ver_str}.tar.gz"
            return (ver_str, f"nginx-{ver_str}", url, self.sha256, f"{url}.asc")

        if self.flavor == "openresty":
            normalized_dot = spec_str
            m_dash = _EXACT_OPENRESTY_DASH_RE.match(spec_str)
            if m_dash:
                normalized_dot = f"{m_dash.group(1)}.{m_dash.group(2)}"

            m_dot = _EXACT_OPENRESTY_DOT_RE.match(normalized_dot)
            if m_dot:
                semversion = Version(f"{m_dot.group(1)}-{m_dot.group(2)}")
            else:
                v_sheet = await self.get_versions(ctx.client)
                semversion = v_sheet.get_matching_version(spec_str)

            ver_dot = str(semversion).replace("-", ".")
            if semversion <= Version("1.9.7-2"):
                archive_name = f"ngx_openresty-{ver_dot}"
            else:
                archive_name = f"openresty-{ver_dot}"
            url = f"https://openresty.org/download/{archive_name}.tar.gz"
            return (str(semversion), archive_name, url, self.sha256, f"{url}.asc")

        raise ValueError(f"Unknown nginx flavor: {self.flavor}")

    async def prepare(self, ctx: Context) -> None:
        ctx.logger.info("Start preparing nginx")
        task = ctx.progress.add_task(f"Prepare {self.flavor} core", total=3)

        self.apply_flavor_constraints(ctx)

        if ctx.dry_run:
            ctx.print(
                f"[dry-run] Would resolve {self.flavor} version {self.nginx_version!r} "
                "from upstream release page and verify "
                + (
                    "SHA-256 digest"
                    if self.sha256
                    else "PGP signature against bundled vendor keyring"
                )
            )
            ctx.progress.update(task, advance=1)
            await ctx.run_host_action(
                "install_packages", {"packages": self.get_build_apt_packages(ctx)}
            )
            ctx.progress.update(task, advance=2)
            ctx.logger.info("Nginx dry-run preparation completed")
            return

        (
            semver_str,
            archive_name,
            download_url,
            expected_sha256,
            sig_url,
        ) = await self.resolve_release(ctx)
        ctx.resolved_version = semver_str
        ctx.logger.info(
            "%s: Selected %s version %s (%s)",
            self,
            self.flavor,
            semver_str,
            download_url,
        )
        ctx.progress.update(task, advance=1)

        ctx.logger.debug("%s: Checking required build packages", self)
        await ctx.run_host_action(
            "install_packages", {"packages": self.get_build_apt_packages(ctx)}
        )
        ctx.progress.update(task, advance=1)

        tar_path = ctx.build_dir / f"{archive_name}.tar.gz"
        await ctx.download(
            download_url,
            tar_path,
            title="Get nginx source",
            expected_sha256=expected_sha256,
        )

        if expected_sha256 is None:
            sig_path = ctx.build_dir / f"{archive_name}.tar.gz.asc"
            await ctx.download(sig_url, sig_path, title="Get nginx signature")
            keyring = get_vendor_keyring_bytes(self.flavor)
            await ctx.run_in_thread(verify_pgp_signature, tar_path, sig_path, keyring)

        if ctx.nginx_src_dir.exists():
            shutil.rmtree(ctx.nginx_src_dir)
        ctx.ensure_build_dir_owned(ctx.build_dir)
        extract_tmp = Path(tempfile.mkdtemp(prefix="extract-", dir=str(ctx.build_dir)))
        try:
            await ctx.extract_tar(tar_path, extract_tmp)
            extracted_src = extract_tmp / archive_name
            if not extracted_src.is_dir():
                subdirs = [p for p in extract_tmp.iterdir() if p.is_dir()]
                if len(subdirs) != 1:
                    raise RuntimeError(f"Unexpected archive layout in {tar_path.name}")
                extracted_src = subdirs[0]
            shutil.move(str(extracted_src), str(ctx.nginx_src_dir))
        finally:
            shutil.rmtree(extract_tmp, ignore_errors=True)

        ctx.logger.info("Nginx preparation completed")
        ctx.progress.update(task, advance=1)

    async def build(self, ctx: Context) -> None:
        ctx.logger.info("Start building nginx")
        task = ctx.progress.add_task("Build core", total=3)

        opts = self.build_options
        configure_argv = ["./configure", *opts]
        ctx.configure_cpu_shim = False
        ctx.configure_cpu_missing = []
        shim_dir: Path | None = None
        try:
            if not ctx.dry_run:
                # Resolve the compiler as the build user sees it (the same
                # environment configure and make get), so the probes and the
                # stand-ins use the command the build will run.
                selected = await self._select_build_compiler(ctx, opts)
                ctx.build_compiler = selected.command
                missing = await self._missing_target_features(
                    ctx, opts, selected.command
                )
                if missing:
                    self._check_shim_compiler(selected, missing)
                    shim_dir, shimmed = self._make_cpu_shim(
                        selected, missing, selected.user_path
                    )
                    user_path = selected.user_path
                    await self._verify_cpu_shim(ctx, shim_dir, shimmed, user_path)
                    # An argv prefix, not env=: commands may run through
                    # `sudo -u`, which resets the environment. make keeps the
                    # build user's normal PATH.
                    configure_argv = [
                        "env",
                        f"PATH={shim_dir}:{user_path}",
                        *configure_argv,
                    ]
                    ctx.configure_cpu_shim = True
                    ctx.configure_cpu_missing = list(missing)
                    ctx.logger.warning(
                        "%s: target CPU %s needs instructions this machine lacks "
                        "(%s); ./configure test programs are built without them",
                        self,
                        self.effective_target_cpu,
                        ", ".join(missing),
                    )

            rs = await ctx.run_cmd(
                configure_argv,
                cwd=ctx.nginx_src_dir,
                user=ctx.build_user,
            )
        finally:
            if shim_dir is not None:
                shutil.rmtree(shim_dir, ignore_errors=True)
        ctx.progress.update(task, advance=1)
        rs.raise_for_returncode()
        if not ctx.dry_run:
            await ctx.run_in_thread(self._check_configure_results, ctx)

        rs = await ctx.run_cmd(
            ["make", "-j", str(ctx.jobs)],
            cwd=ctx.nginx_src_dir,
            user=ctx.build_user,
        )
        ctx.progress.update(task, advance=1)
        rs.raise_for_returncode()

        if not ctx.dry_run:
            ctx.ensure_build_dir_owned(ctx.stage_dir)
        rs = await ctx.run_cmd(
            ["make", f"DESTDIR={ctx.stage_dir}", "install"],
            cwd=ctx.nginx_src_dir,
            user=ctx.build_user,
        )
        rs.raise_for_returncode()

        ctx.logger.info("Nginx build completed")
        ctx.progress.update(task, advance=1)

    @staticmethod
    def _with_cc_words(opts: Iterable[str]) -> tuple[list[str], str] | None:
        """The words of the last ``--with-cc=`` (the one configure uses), and
        that option; None without one. Refuses a form that cannot be probed
        reliably."""
        found: str | None = None
        for opt in opts:
            if opt.startswith("--with-cc="):
                found = opt
        if found is None:
            return None
        try:
            words = cpu.split_options(found.removeprefix("--with-cc="))
        except ValueError:
            raise RuntimeError(
                f"{found} cannot be parsed (an unbalanced quote?)"
            ) from None
        return _check_compiler_words(words, found), found

    async def _lookup_compiler(
        self, ctx: Context, name: str
    ) -> tuple[str, str, str | None]:
        """The build user's PATH and CC, and the absolute path ``name``
        resolves to there (None if it does not)."""
        rs = await ctx.run_cmd(
            ["sh", "-c", _RESOLVE_CC_SCRIPT, "sh", name],
            cwd=ctx.nginx_src_dir,
            user=ctx.build_user,
            mirror_output=False,
        )
        lines = rs.get_output_str().splitlines()
        user_path = lines[0] if lines else ""
        cc_env = lines[1] if len(lines) > 1 else ""
        found = lines[2].strip() if rs.ok and len(lines) > 2 else ""
        return user_path, cc_env, found if found.startswith("/") else None

    async def _select_build_compiler(
        self, ctx: Context, opts: list[str]
    ) -> _CompilerChoice:
        """The compiler command ./configure will run, as the build user sees it.

        configure runs the last ``--with-cc=``, else ``${CC:-cc}`` from the
        build user's environment (the one run_cmd gives the build). The
        command's first word is resolved to an absolute path there; the
        probes run that path with the rest of the words (a wrapper such as
        ``ccache gcc``). A form that cannot be probed reliably is refused.
        """
        with_cc = self._with_cc_words(opts)
        words, source = with_cc if with_cc is not None else (["cc"], "the default cc")
        user_path, cc_env, found = await self._lookup_compiler(ctx, words[0])
        if with_cc is None:
            if cc_env:
                # configure splits $CC as the shell splits an unquoted word.
                words = _check_compiler_words(cc_env.split(), f"CC={cc_env}")
                source = f"CC={cc_env}"
                if words[0] != "cc":
                    user_path, _, found = await self._lookup_compiler(ctx, words[0])
        if found is None:
            raise RuntimeError(
                f"C compiler {words[0]!r} not found on the PATH of build user "
                f"{ctx.build_user} ({user_path or 'empty'}); selected by {source}"
            )
        return _CompilerChoice(
            words=tuple(words), source=source, path=found, user_path=user_path
        )

    async def _missing_target_features(
        self, ctx: Context, opts: list[str], cc: Sequence[str]
    ) -> list[str]:
        """Instruction-set extensions the compile flags enable but this CPU lacks.

        Both probes run as the build user (Context.probe_compiler)."""
        cc_opt = ""
        for opt in opts:
            if opt.startswith("--with-cc-opt="):
                cc_opt = opt.removeprefix("--with-cc-opt=")
        flags = cpu.split_options(cc_opt)
        target = await ctx.run_in_thread(
            cpu.compiler_isa_features, cc, flags, ctx.probe_compiler
        )
        host = await ctx.run_in_thread(cpu.host_isa_features, cc, ctx.probe_compiler)
        return sorted(target - host)

    def _check_shim_compiler(self, selected: _CompilerChoice, missing: list[str]) -> None:
        """Refuse a foreign build whose stand-in cannot apply or might exec
        another compiler.

        The stand-ins look the compiler up again from this process, so the
        lookup must not depend on the working directory, and it must find the
        executable the build user's shell resolved and the probes used.
        """
        why = (
            f"target CPU {self.effective_target_cpu} needs instructions this "
            f"machine lacks ({', '.join(missing)}), so ./configure must use a "
            "compiler stand-in"
        )
        cc_name, cc_path, user_path = selected.words[0], selected.path, selected.user_path
        if len(selected.words) > 1:
            raise RuntimeError(
                f"{why}, but {selected.source} is a wrapper command, which a "
                "stand-in on PATH cannot replace; name the compiler alone, or "
                "build on a machine with those instructions"
            )
        if "/" in cc_name:
            raise RuntimeError(
                f"{why}, but {selected.source} names the compiler by path, which a "
                "stand-in on PATH cannot replace; use a compiler name found "
                "on PATH, or build on a machine with those instructions"
            )
        relative = [e for e in user_path.split(os.pathsep) if not e.startswith("/")]
        if relative:
            raise RuntimeError(
                f"{why}, but the build user's PATH ({user_path}) has empty or "
                f"relative entries {relative}, which make the compiler "
                "ambiguous; use only absolute directories in the build user's PATH"
            )
        found = shutil.which(cc_name, path=user_path)
        try:
            same = found is not None and os.path.samefile(found, cc_path)
        except OSError:
            same = False
        if not same:
            raise RuntimeError(
                f"{why}, but {cc_name!r} on the build user's PATH is {cc_path} "
                f"while this process finds {found or 'nothing'}; the stand-in "
                "would run a different compiler than the one probed"
            )

    def _make_cpu_shim(
        self, selected: _CompilerChoice, missing: list[str], search_path: str
    ) -> tuple[Path, list[str]]:
        """Write the configure stand-ins to a new private directory.

        Returns the directory, which the caller removes, and the names written.
        """
        compilers = ["cc", "gcc"]
        name = selected.words[0]
        if _BARE_COMPILER_RE.match(name) and name not in (".", "..", *compilers):
            compilers.append(name)
        # Owned by this process (root when the CLI runs as root) outside the
        # build tree; 0755 so the build user can run, but not change, the
        # stand-ins.
        shim_dir = Path(tempfile.mkdtemp(prefix="nginx-install-cpu-"))
        try:
            shim_dir.chmod(0o755)
            cpu.write_configure_shim(
                shim_dir, missing, compilers=compilers, search_path=search_path
            )
        except BaseException:
            shutil.rmtree(shim_dir, ignore_errors=True)
            raise
        return shim_dir, [c for c in compilers if (shim_dir / c).is_file()]

    async def _verify_cpu_shim(
        self, ctx: Context, shim_dir: Path, names: list[str], user_path: str
    ) -> None:
        """Check, as the build user, that each name resolves to its stand-in."""
        rs = await ctx.run_cmd(
            [
                "env",
                f"PATH={shim_dir}:{user_path}",
                "sh",
                "-c",
                _VERIFY_SHIM_SCRIPT,
                "sh",
                *names,
            ],
            cwd=ctx.nginx_src_dir,
            user=ctx.build_user,
            mirror_output=False,
        )
        expected = [str(shim_dir / n) for n in names]
        found = rs.get_output_str().splitlines()
        if rs.ok and found == expected:
            return
        raise RuntimeError(
            f"build user {ctx.build_user} cannot run the configure stand-ins in "
            f"{shim_dir}: PATH lookup gave {found or 'nothing'}, expected "
            f"{expected}. Set TMPDIR to a directory the build user can "
            "traverse, or run nginx-install as root"
        )

    def _check_configure_results(self, ctx: Context) -> None:
        header = find_auto_config_header(ctx.nginx_src_dir, self.flavor)
        missing = missing_nginx_features(header.read_text(errors="replace"))
        if not missing:
            return
        err_log = header.parent / "autoconf.err"
        try:
            lines = err_log.read_text(errors="replace").splitlines()
            tail = "\n".join(lines[-_AUTOCONF_ERR_TAIL:])
        except OSError as exc:
            tail = f"(cannot read {err_log}: {exc})"
        raise RuntimeError(
            f"./configure did not detect {', '.join(missing)}, which every "
            "supported Linux server has; a configure test program probably "
            f"failed. Last {_AUTOCONF_ERR_TAIL} lines of {err_log}:\n{tail}"
        )

    def build_staged_policy(self, ctx: Context) -> dict[str, Any]:
        """Derive permitted destinations independently of build artifacts."""
        allow_libmaxminddb = False
        libmaxminddb_prefix = "/usr/local"
        for inst in ctx.cfg.installers:
            if inst.enabled and inst.classname == "GeoIP2Installer":
                allow_libmaxminddb = True
                prefix_val = getattr(inst, "libmaxminddb_prefix", "/usr/local")
                if isinstance(prefix_val, str) and prefix_val.startswith("/"):
                    libmaxminddb_prefix = prefix_val
                break

        allow_perl_module = any(
            opt in ("--with-http_perl_module", "--with-http_perl_module=dynamic")
            for opt in self.configure_opts
        )
        perl_modules_path: str | None = None
        for opt in self.configure_opts:
            if opt.startswith("--with-perl_modules_path="):
                val = opt.removeprefix("--with-perl_modules_path=").strip()
                if val.startswith("/") and ".." not in Path(val).parts:
                    perl_modules_path = os.path.normpath(val)

        perl_dirs: list[str] = []
        perl_man_dirs: list[str] = []
        if allow_perl_module and not ctx.dry_run:
            perl_dirs, perl_man_dirs = _query_perl_install_dirs()

        return {
            "sbin_path": os.path.normpath(str(self.sbin_path)),
            "config_prefix": os.path.normpath(str(self.config_prefix)),
            "modules_path": os.path.normpath(str(self.modules_path)),
            "flavor": self.flavor,
            "allow_libmaxminddb": allow_libmaxminddb,
            "libmaxminddb_prefix": libmaxminddb_prefix,
            "allow_perl_module": allow_perl_module,
            "perl_modules_path": perl_modules_path,
            "perl_dirs": perl_dirs,
            "perl_man_dirs": perl_man_dirs,
        }

    def _pcre_requirement(
        self, resolved_version: str | None = None
    ) -> Literal["none", "pcre1", "pcre2"]:
        has_pcre_disabled = any(
            opt == "--without-pcre" or opt.startswith("--with-pcre=")
            for opt in self.configure_opts
        )
        if has_pcre_disabled:
            return "none"
        if any(opt == "--without-pcre2" for opt in self.configure_opts):
            return "pcre1"
        ver_candidate = resolved_version or self.nginx_version.strip()
        if self.flavor == "vanilla" and _EXACT_VANILLA_RE.match(ver_candidate):
            try:
                if Version(ver_candidate) < Version("1.21.5"):
                    return "pcre1"
            except ValueError:
                pass
        return "pcre2"

    def get_build_apt_packages(self, ctx: Context) -> list[str]:
        """Select build dependencies before module preparation runs in parallel."""
        pcre_pkgs = {"libpcre2-8-0", "libpcre2-dev", "libpcre3", "libpcre3-dev"}
        pkgs = [pkg for pkg in BUILD_APT_PACKAGES if pkg not in pcre_pkgs]
        # libmaxminddb's configure script requires pkg-config on minimal hosts.
        if any(
            inst.enabled and inst.classname == "GeoIP2Installer"
            for inst in ctx.cfg.installers
        ):
            pkgs.append("pkg-config")
        pcre_req = self._pcre_requirement(ctx.resolved_version)
        if pcre_req == "pcre1":
            pkgs.extend(["libpcre3", "libpcre3-dev"])
        elif pcre_req == "pcre2":
            pkgs.extend(["libpcre2-8-0", "libpcre2-dev"])
        return pkgs

    def _is_preservable_config_path(self, host_path: str) -> bool:
        """Identify administrator content, excluding binaries and Lua."""
        norm = os.path.normpath(host_path)
        prefix = os.path.normpath(str(self.config_prefix))
        sbin = os.path.normpath(str(self.sbin_path))
        modules = os.path.normpath(str(self.modules_path))
        conf_file = os.path.normpath(str(self.config_path))

        if norm.endswith(".default"):
            return False
        if norm == sbin or norm == modules or norm.startswith(f"{modules}/"):
            return False
        if not norm.startswith(f"{prefix}/"):
            return False

        rel = norm[len(prefix) + 1 :]
        if self.flavor == "openresty":
            return norm == conf_file or rel.startswith(_OPENRESTY_CONFIG_SUBDIRS)
        return not rel.startswith("sbin/")

    def _temp_path_parent_dirs(self) -> list[str]:
        """List parent directories of HTTP temporary path overrides."""
        temp_flags = tuple(f"{flag}=" for flag, _ in _DEFAULT_TEMP_PATH_OPTS)
        parents: list[str] = []
        for opt in self.configure_opts:
            for prefix in temp_flags:
                if opt.startswith(prefix):
                    raw_val = opt[len(prefix) :].strip()
                    if raw_val.startswith("/") and ".." not in Path(raw_val).parts:
                        parent = os.path.dirname(os.path.normpath(raw_val))
                        if parent and parent != "/" and parent not in parents:
                            parents.append(parent)
                    break
        return parents

    def _default_runtime_packages(
        self, ctx: Context, recorded_lower: set[str]
    ) -> list[str]:
        """Supply defaults for libraries absent from the build record."""
        pkgs = list(RUNTIME_APT_PACKAGES)
        if not any(p.startswith("libpcre") for p in recorded_lower):
            pcre_req = self._pcre_requirement(ctx.resolved_version)
            if pcre_req == "pcre1":
                pkgs.append("libpcre3")
            elif pcre_req == "pcre2":
                pkgs.append("libpcre2-8-0")

        has_geoip = any(
            opt
            in (
                "--with-http_geoip_module",
                "--with-http_geoip_module=dynamic",
                "--with-stream_geoip_module",
                "--with-stream_geoip_module=dynamic",
            )
            for opt in self.configure_opts
        )
        if has_geoip and not any(p.startswith("libgeoip") for p in recorded_lower):
            pkgs.append("libgeoip1")

        has_perl = any(
            opt in ("--with-http_perl_module", "--with-http_perl_module=dynamic")
            for opt in self.configure_opts
        )
        if has_perl and not any(p.startswith("libperl") for p in recorded_lower):
            pkgs.append("perl")
        return pkgs

    def get_runtime_apt_packages(self, ctx: Context) -> list[str]:
        """Select runtime packages for the configured build."""
        recorded = [validate_runtime_package_name(str(p)) for p in ctx.runtime_packages]
        recorded_lower = {p.lower() for p in recorded}
        pkgs = self._default_runtime_packages(ctx, recorded_lower)
        pkgs.extend(recorded)
        for inst in ctx.cfg.installers:
            if inst.enabled:
                pkgs.extend(inst.runtime_apt_packages(ctx))

        deduped: list[str] = []
        seen: set[str] = set()
        for pkg in pkgs:
            clean = pkg.strip()
            if clean and clean not in seen:
                deduped.append(clean)
                seen.add(clean)
        return deduped

    async def install(self, ctx: Context) -> None:
        ctx.logger.info("Start installing nginx")
        task = ctx.progress.add_task("Install core", total=3)

        runtime_pkgs = self.get_runtime_apt_packages(ctx)
        await ctx.run_host_action("install_packages", {"packages": runtime_pkgs})
        ctx.progress.update(task, advance=1)

        staged_files = ctx.staged_inventory or {}
        preserve_existing = [
            p for p in staged_files if self._is_preservable_config_path(p)
        ]

        ensure_dirs = [
            str(self.modules_path),
            str(self.cache_path),
            *self._temp_path_parent_dirs(),
            str(self.config_prefix / "sites-available"),
            str(self.config_prefix / "sites-enabled"),
            str(self.config_prefix / "conf.d"),
        ]
        # Deduplicate while preserving order
        ensure_dirs = list(dict.fromkeys(ensure_dirs))

        extra_files = [
            {
                "dest": "/etc/systemd/system/nginx.service",
                "content": self.get_init_script(),
                "mode": 0o644,
                "owner": "root",
                "group": "root",
            }
        ]

        deploy_payload = {
            "owner": "core",
            "active_owners": list(ctx.active_owners),
            "stage_dir": str(ctx.stage_dir),
            "staged_files": staged_files,
            "staged_policy": self.build_staged_policy(ctx),
            "require_core_binary": True,
            "required_shared_libs": list(ctx.required_shared_libs),
            "preserve_existing": preserve_existing,
            "extra_files": extra_files,
            "ensure_dirs": ensure_dirs,
            "log_files": [str(self.error_log_path), str(self.http_log_path)],
            "service_user": self.user,
            "service_group": self.group,
            "unit_name": "nginx.service",
            "unit_path": "/etc/systemd/system/nginx.service",
            "enable_service": True,
            "run_ldconfig": ctx.needs_ldconfig,
            "core_meta": {
                "flavor": self.flavor,
                "version": ctx.resolved_version or "unknown",
                "sbin_path": str(self.sbin_path),
                "config_prefix": str(self.config_prefix),
                "config_path": str(self.config_path),
                "modules_path": str(self.modules_path),
                "cache_path": str(self.cache_path),
                "error_log_path": str(self.error_log_path),
                "http_log_path": str(self.http_log_path),
                "user": self.user,
                "group": self.group,
            },
        }
        ctx.progress.update(task, advance=1)

        res = await ctx.run_host_action("deploy", deploy_payload)
        if deploy_payload["unit_path"] in (res.get("preserved_existing") or []):
            ctx.print(
                "Preserved the locally modified nginx.service. "
                "Check its paths before restarting."
            )
        ctx.logger.info("Nginx deployment result: %s", res.get("status"))
        ctx.progress.update(task, advance=1)

    async def uninstall(self, ctx: Context) -> None:
        ctx.logger.info("Start uninstalling nginx")
        task = ctx.progress.add_task("Uninstall core", total=1)

        res = await ctx.run_host_action("uninstall", {})
        if res.get("status") == "no_manifest":
            ctx.logger.warning(
                "No nginx_install installation manifest found; "
                "skipping host file deletion"
            )
            ctx.print("No nginx_install manifest found; no host files were removed.")
        else:
            preserved = res.get("preserved_modified") or []
            if preserved:
                ctx.logger.warning(
                    "Preserved administrator-modified files during uninstall: %s",
                    preserved,
                )
            ctx.logger.info(
                "Uninstallation summary: removed=%d restored=%d preserved=%d",
                len(res.get("removed") or []),
                len(res.get("restored") or []),
                len(preserved),
            )

        ctx.progress.update(task, advance=1)

    async def clean(self, ctx: Context) -> None:
        ctx.logger.info("Start cleaning nginx workspace")
        task = ctx.progress.add_task("Clean core", total=1)
        if ctx.dry_run:
            ctx.print(f"[dry-run] Clean managed workspace {ctx.workspace_root}")
        else:
            Workspace.clean(ctx.workspace_root, lock_token=ctx.workspace_lock)
        ctx.logger.info("Nginx workspace cleaning completed")
        ctx.progress.update(task, advance=1)
