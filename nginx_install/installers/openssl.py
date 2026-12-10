from __future__ import annotations

import asyncio
from html.parser import HTMLParser
from os.path import relpath
import re
import shutil
from typing import Literal

import httpx
from pydantic import field_validator
from semantic_version import SimpleSpec, Version

from ..context import Context
from ..sources import (
    get_vendor_keyring_bytes,
    normalize_sha256,
    verify_pgp_signature,
)
from .base import BuiltinInstaller


OPENSSL_SOURCE_PAGE = "https://openssl-library.org/source/index.html"
_OPENSSL_TAR_RE = re.compile(r"openssl-(\d+\.\d+\.\d+)\.tar\.gz$")
_EXACT_VERSION_RE = re.compile(r"^(\d+\.\d+\.\d+)$")


class OpenSSLVersionSheet:
    def __init__(
        self,
        releases: dict[Version, str],
        lts_versions: list[Version],
    ):
        self.releases = releases
        self.lts_versions = lts_versions

    @property
    def all(self) -> list[Version]:
        return sorted(self.releases.keys())

    @property
    def latest(self) -> Version:
        if not self.releases:
            raise ValueError("No OpenSSL releases available")
        return max(self.releases.keys())

    @property
    def lts(self) -> Version:
        if not self.lts_versions:
            raise ValueError("No OpenSSL LTS release found")
        return max(self.lts_versions)

    def get_matching_version(self, spec_str: str) -> tuple[Version, str]:
        cleaned = spec_str.strip()
        if not cleaned:
            raise ValueError("OpenSSL version specification must not be empty")
        if cleaned == "lts":
            ver = self.lts
            return ver, self.releases[ver]
        if cleaned == "latest":
            ver = self.latest
            return ver, self.releases[ver]

        spec = SimpleSpec(cleaned)
        selected = spec.select(self.all)
        if selected is None:
            raise ValueError(
                f"No available OpenSSL version matches specification {spec_str!r}"
            )
        return selected, self.releases[selected]


class _OpenSSLSourceParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self._in_row = False
        self._row_text: list[str] = []
        self._row_links: list[str] = []
        self.releases: dict[Version, str] = {}
        self.lts_versions: list[Version] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        tag_l = tag.lower()
        if tag_l == "tr":
            self._in_row = True
            self._row_text = []
            self._row_links = []
        elif tag_l == "a" and self._in_row:
            href = dict(attrs).get("href") or ""
            if href:
                self._row_links.append(href)

    def handle_endtag(self, tag: str) -> None:
        if tag.lower() == "tr" and self._in_row:
            self._in_row = False
            row_text = " ".join(self._row_text)
            is_lts = "[lts]" in row_text.lower()
            for href in self._row_links:
                m = _OPENSSL_TAR_RE.search(href)
                if m:
                    ver = Version(m.group(1))
                    url = href
                    if url.startswith("/"):
                        url = f"https://openssl-library.org{url}"
                    self.releases[ver] = url
                    if is_lts and ver not in self.lts_versions:
                        self.lts_versions.append(ver)
                    break

    def handle_data(self, data: str) -> None:
        if self._in_row:
            self._row_text.append(data)


def parse_openssl_releases_html(html: str) -> OpenSSLVersionSheet:
    parser = _OpenSSLSourceParser()
    parser.feed(html)
    parser.close()
    if not parser.releases:
        raise ValueError("Failed to parse OpenSSL releases from upstream source page")
    return OpenSSLVersionSheet(parser.releases, parser.lts_versions)


class OpenSSLInstaller(BuiltinInstaller):
    enabled: bool = False
    version: Literal["lts", "latest"] | str = "lts"
    sha256: str | None = None

    @field_validator("sha256")
    @classmethod
    def validate_optional_sha256(cls, v: str | None) -> str | None:
        if v is None or v == "":
            return None
        return normalize_sha256(v)

    @staticmethod
    async def get_versions(
        client: httpx.AsyncClient | None = None,
    ) -> OpenSSLVersionSheet:
        owns_client = client is None
        if client is None:
            client = httpx.AsyncClient()
        try:
            r = await client.get(OPENSSL_SOURCE_PAGE, follow_redirects=True)
            r.raise_for_status()
            return parse_openssl_releases_html(r.text)
        finally:
            if owns_client:
                await client.aclose()

    async def resolve_release(
        self, ctx: Context
    ) -> tuple[str, str, str | None, str]:
        """Dynamically resolve OpenSSL (version, tarball_url, expected_sha256, sig_url)."""
        spec_str = self.version.strip()
        m_exact = _EXACT_VERSION_RE.match(spec_str)
        if m_exact:
            ver_str = m_exact.group(1)
            url = (
                "https://github.com/openssl/openssl/releases/download/"
                f"openssl-{ver_str}/openssl-{ver_str}.tar.gz"
            )
            return ver_str, url, self.sha256, f"{url}.asc"

        sheet = await self.get_versions(ctx.client)
        ver, url = sheet.get_matching_version(spec_str)
        return str(ver), url, self.sha256, f"{url}.asc"

    async def prepare(self, ctx: Context) -> None:
        logger = ctx.logger
        logger.debug("%s: Preparing OpenSSL (%s)", self, self.version)
        task = ctx.progress.add_task("Prepare OpenSSL", total=2)

        if ctx.dry_run:
            ctx.print(
                f"[dry-run] Would resolve OpenSSL version {self.version!r} from upstream "
                "and verify "
                + ("SHA-256 digest" if self.sha256 else "PGP signature against bundled OpenSSL keyring")
            )
            ctx.progress.update(task, advance=2)
            return

        ver_str, url, expected_sha256, sig_url = await self.resolve_release(ctx)
        logger.info("%s: Selected OpenSSL version %s (%s)", self, ver_str, url)

        fpath = ctx.deps_dir / f"openssl-{ver_str}.tar.gz"
        await ctx.download(
            url,
            fpath,
            title="Get OpenSSL source",
            expected_sha256=expected_sha256,
        )

        if expected_sha256 is None:
            sig_path = ctx.deps_dir / f"openssl-{ver_str}.tar.gz.asc"
            await ctx.download(sig_url, sig_path, title="Get OpenSSL signature")
            keyring = get_vendor_keyring_bytes("openssl")
            await asyncio.to_thread(verify_pgp_signature, fpath, sig_path, keyring)

        ctx.progress.update(task, advance=1)

        dpath = ctx.deps_dir / f"openssl-{ver_str}"
        if dpath.exists():
            shutil.rmtree(dpath)
        await ctx.extract_tar(fpath, ctx.deps_dir)
        if not dpath.is_dir():
            raise RuntimeError(f"{self}: Expected OpenSSL directory at {dpath}")

        ctx.core.configure_opts.append(
            f"--with-openssl={relpath(dpath, ctx.nginx_src_dir)}"
        )
        ctx.progress.update(task, advance=1)

    async def build(self, ctx: Context) -> None:
        return None

    async def install(self, ctx: Context) -> None:
        return None

    async def uninstall(self, ctx: Context) -> None:
        return None

    async def clean(self, ctx: Context) -> None:
        return None
