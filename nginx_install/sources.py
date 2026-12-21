from __future__ import annotations

from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from functools import lru_cache
import hashlib
import hmac
from importlib import resources
import os
from pathlib import Path
import re
import shutil
import struct
import subprocess
import tarfile
import tempfile
from typing import Literal
from urllib.parse import parse_qsl, quote, unquote, unquote_plus, urlencode, urlparse, urlunparse


_SHA256_RE = re.compile(r"^[0-9a-fA-F]{64}$")
_COMMIT_RE = re.compile(r"^[0-9a-fA-F]{40}$")
_RELEASE_TAG_RE = re.compile(r"^v?(\d+)(?:\.(\d+))?(?:\.(\d+))?(?:\.(\d+))?$")
_URL_IN_TEXT_RE = re.compile(r"(?:https?|ssh|git|ftp)://[^\s'\"<>()\[\]{}]+", re.IGNORECASE)
_SCP_CRED_URL_RE = re.compile(r"^([^/@:\s]+):([^/@\s]+)@([^:/\s]+):(.+)$")
_SENSITIVE_QUERY_KEYS = frozenset({
    "license_key",
    "licensekey",
    "key",
    "api_key",
    "apikey",
    "token",
    "access_token",
    "secret",
    "password",
    "passwd",
    "auth",
})


@dataclass(frozen=True)
class PinnedArchive:
    version: str
    url: str
    sha256: str
    filename: str


@dataclass(frozen=True)
class GitModuleSource:
    name: str
    url: str
    prefer_release_tag: bool = True
    submodules: bool = False


# NGINX, OpenResty, and OpenSSL follow future upstream releases dynamically and
# are verified via official detached PGP signatures (.tar.gz.asc) against the
# bundled vendor keyrings under nginx_install/keys/.
#
# Only MaxMind's libmaxminddb tarball and geoipupdate .deb packages lack
# upstream PGP release signatures and therefore keep pinned SHA-256 digests.
PINNED_LIBMAXMINDDB = PinnedArchive(
    version="1.14.1",
    url="https://github.com/maxmind/libmaxminddb/releases/download/1.14.1/libmaxminddb-1.14.1.tar.gz",
    sha256="ca5c87d41339f8bc4daabb53e8a9356b3c995f2d2419b85d7bff823b2ecc252d",
    filename="libmaxminddb-1.14.1.tar.gz",
)

PINNED_GEOIPUPDATE_DEBS: dict[str, PinnedArchive] = {
    "amd64": PinnedArchive(
        version="8.0.0",
        url="https://github.com/maxmind/geoipupdate/releases/download/v8.0.0/geoipupdate_8.0.0_linux_amd64.deb",
        sha256="6616449c83038b5a92908d0d6eee01595e594995248872ec5183c8488201f0fb",
        filename="geoipupdate_8.0.0_linux_amd64.deb",
    ),
    "arm64": PinnedArchive(
        version="8.0.0",
        url="https://github.com/maxmind/geoipupdate/releases/download/v8.0.0/geoipupdate_8.0.0_linux_arm64.deb",
        sha256="90fdf5848597a92bb55b84908ab9e60ee169b4ad3a6500edb9c4769d3a2a1fe6",
        filename="geoipupdate_8.0.0_linux_arm64.deb",
    ),
}

# Built-in Git modules dynamically resolve either their newest non-prerelease
# release tag (when actively tagged) or their remote default branch unless
# overridden by `url` / `ref` in config.yaml.
GIT_MODULES: dict[str, GitModuleSource] = {
    "headers_more": GitModuleSource(
        name="headers-more-nginx-module",
        url="https://github.com/openresty/headers-more-nginx-module.git",
        prefer_release_tag=True,
    ),
    "fancyindex": GitModuleSource(
        name="ngx-fancyindex",
        url="https://github.com/aperezdc/ngx-fancyindex.git",
        prefer_release_tag=True,
    ),
    "ndk": GitModuleSource(
        name="ngx-dev-kit",
        url="https://github.com/vision5/ngx_devel_kit.git",
        prefer_release_tag=True,
    ),
    "subfilter": GitModuleSource(
        name="substitution_filter",
        url="https://github.com/yaoweibin/ngx_http_substitutions_filter_module.git",
        prefer_release_tag=False,
    ),
    "brotli": GitModuleSource(
        name="ngx_brotli",
        url="https://github.com/google/ngx_brotli.git",
        prefer_release_tag=False,
        submodules=True,
    ),
    "geoip2": GitModuleSource(
        name="ngx_http_geoip2_module",
        url="https://github.com/leev/ngx_http_geoip2_module.git",
        prefer_release_tag=False,
    ),
    "zlib_cf": GitModuleSource(
        name="cloudflare-zlib",
        url="https://github.com/cloudflare/zlib.git",
        prefer_release_tag=False,
    ),
    "http_tls_dyn_size": GitModuleSource(
        name="ngx_http_tls_dyn_size",
        url="https://github.com/nginx-modules/ngx_http_tls_dyn_size.git",
        prefer_release_tag=False,
    ),
}


def normalize_sha256(digest: str) -> str:
    cleaned = digest.strip().lower()
    if not _SHA256_RE.match(cleaned):
        raise ValueError(f"Invalid SHA-256 digest: {digest!r}")
    return cleaned


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def verify_sha256(path: Path, expected_sha256: str) -> str:
    expected = normalize_sha256(expected_sha256)
    actual = sha256_file(path)
    if not hmac.compare_digest(actual, expected):
        raise ValueError(
            f"SHA-256 verification failed for {path.name}: "
            f"expected {expected}, got {actual}"
        )
    return actual


def is_git_commit_sha(ref: str) -> bool:
    return bool(_COMMIT_RE.match(ref.strip()))


def validate_git_ref(ref: str) -> str:
    cleaned = ref.strip()
    if not cleaned:
        raise ValueError("Git ref must not be empty")
    if cleaned.startswith("-"):
        raise ValueError(f"Git ref must not start with '-': {cleaned!r}")
    if any(ch in cleaned for ch in ("\n", "\r", "\x00", " ", "\t", "~", "^", ":", "\\")):
        raise ValueError(f"Git ref contains invalid characters: {cleaned!r}")
    if ".." in cleaned:
        raise ValueError(f"Git ref must not contain '..': {cleaned!r}")
    return cleaned


def select_latest_release_tag(ls_remote_tags_output: str) -> tuple[str, str] | None:
    """Select the highest non-prerelease version tag from `git ls-remote --tags` output.

    Returns `(tag_name, commit_sha)` preferring peeled annotated-tag (`^{}`) commits,
    or `None` when no matching release tag exists.
    """
    tag_commits: dict[str, str] = {}
    peeled: set[str] = set()
    for raw_line in ls_remote_tags_output.splitlines():
        line = raw_line.strip()
        if not line or "\t" not in line:
            continue
        sha, refname = line.split("\t", 1)
        if not _COMMIT_RE.match(sha) or not refname.startswith("refs/tags/"):
            continue
        is_peeled = refname.endswith("^{}")
        tag = refname.removeprefix("refs/tags/")
        if is_peeled:
            tag = tag[:-3]
            tag_commits[tag] = sha.lower()
            peeled.add(tag)
        elif tag not in peeled:
            tag_commits[tag] = sha.lower()

    best: tuple[tuple[int, int, int, int], str, str] | None = None
    for tag, sha in tag_commits.items():
        m = _RELEASE_TAG_RE.match(tag)
        if not m:
            continue
        key = (
            int(m.group(1)),
            int(m.group(2) or 0),
            int(m.group(3) or 0),
            int(m.group(4) or 0),
        )
        if best is None or key > best[0]:
            best = (key, tag, sha)

    if best is None:
        return None
    return best[1], best[2]


def validate_git_url(url: str) -> str:
    cleaned = url.strip()
    if not cleaned:
        raise ValueError("Git URL must not be empty")
    if any(ch in cleaned for ch in ("\n", "\r", "\x00")):
        raise ValueError("Git URL contains invalid control characters")
    if cleaned.startswith("-"):
        raise ValueError(f"Git URL must not start with '-': {redact_url(cleaned)!r}")
    if cleaned.lower().startswith("ext::"):
        raise ValueError(f"Unsupported Git transport: {redact_url(cleaned)!r}")
    parsed = urlparse(cleaned)
    if parsed.scheme:
        if parsed.scheme.lower() not in ("https", "http", "ssh", "git", "file"):
            raise ValueError(f"Unsupported Git URL scheme {parsed.scheme!r}")
    return cleaned


def normalize_git_url(url: str) -> str:
    cleaned = url.strip().rstrip("/")
    if cleaned.endswith(".git"):
        cleaned = cleaned[:-4]
    return cleaned


def extract_url_secrets(url: str) -> list[str]:
    """Extract credential substrings (userinfo, password, sensitive query params) from a URL."""
    secrets_found: set[str] = set()
    scp_match = _SCP_CRED_URL_RE.match(url.strip())
    if scp_match:
        user, passwd = scp_match.group(1), scp_match.group(2)
        if passwd:
            secrets_found.add(passwd)
            secrets_found.add(f"{user}:{passwd}")
        return sorted(secrets_found, key=len, reverse=True)

    try:
        parsed = urlparse(url)
    except ValueError:
        return []

    if parsed.netloc and "@" in parsed.netloc:
        userinfo, _ = parsed.netloc.rsplit("@", 1)
        if userinfo:
            secrets_found.update((userinfo, unquote(userinfo)))
            if ":" in userinfo:
                user, passwd = userinfo.split(":", 1)
                if passwd:
                    secrets_found.update((passwd, unquote(passwd)))
                if user and parsed.scheme.lower() in ("http", "https"):
                    secrets_found.update((user, unquote(user)))
            elif parsed.scheme.lower() in ("http", "https"):
                secrets_found.add(userinfo)
                unquoted_u = unquote(userinfo)
                if unquoted_u:
                    secrets_found.add(unquoted_u)

    if parsed.query:
        for value in _sensitive_query_values(parsed.query):
            secrets_found |= _query_value_forms(value)

    secrets_found.discard("")
    return sorted(secrets_found, key=len, reverse=True)


def redact_url(url: str) -> str:
    """Redact credentials in userinfo or sensitive query parameters from a URL."""
    scp_match = _SCP_CRED_URL_RE.match(url.strip())
    if scp_match:
        return f"***@{scp_match.group(3)}:{scp_match.group(4)}"

    try:
        parsed = urlparse(url)
    except ValueError:
        return "<invalid-url>"

    netloc = parsed.netloc
    if "@" in netloc:
        _, hostpart = netloc.rsplit("@", 1)
        netloc = f"***@{hostpart}"

    if parsed.query:
        pairs = parse_qsl(parsed.query, keep_blank_values=True)
        redacted_pairs = [
            (k, "***" if k.lower() in _SENSITIVE_QUERY_KEYS else v)
            for k, v in pairs
        ]
        query = urlencode(redacted_pairs)
    else:
        query = parsed.query

    return urlunparse((
        parsed.scheme,
        netloc,
        parsed.path,
        parsed.params,
        query,
        parsed.fragment,
    ))


def url_credential_spans(text: str) -> list[tuple[int, int]]:
    """Where the credentials are in each URL in text, as redact_text finds
    them, as (start, end) offsets: a URL's user part (all of its netloc before
    the last "@"), and each non-empty value of a sensitive query parameter
    (split, and its name decoded, as parse_qsl does). The text is not
    changed, so these can be put together with other spans found in it.
    """
    spans: list[tuple[int, int]] = []
    for match in _URL_IN_TEXT_RE.finditer(text):
        url, base = match.group(0), match.start()
        netloc = url.index("://") + 3
        # As urlsplit: the netloc ends at the first "/", "?" or "#", the
        # fragment starts at the first "#" after it, and a query at the first
        # "?" before that.
        netloc_end = min(
            (at for at in (url.find(c, netloc) for c in "/?#") if at != -1), default=len(url)
        )
        user_end = url.rfind("@", netloc, netloc_end)
        if user_end > netloc:
            spans.append((base + netloc, base + user_end))
        fragment = url.find("#", netloc_end)
        stop = len(url) if fragment == -1 else fragment
        query = url.find("?", netloc_end, stop)
        if query == -1:
            continue
        at = base + query + 1
        spans += [(at + start, at + end) for start, end in _sensitive_query_spans(url[query + 1 : stop])]
    return spans


def _sensitive_query_spans(query: str) -> list[tuple[int, int]]:
    """(start, end) of each non-empty value of a sensitive parameter in a
    query string, split as parse_qsl splits it (its name decoded likewise)."""
    spans: list[tuple[int, int]] = []
    pos, stop = 0, len(query)
    while pos < stop:
        end = query.find("&", pos)
        end = stop if end == -1 else end
        name, equals, value = query[pos:end].partition("=")
        if equals and value and unquote_plus(name).lower() in _SENSITIVE_QUERY_KEYS:
            spans.append((pos + len(name) + 1, end))
        pos = end + 1
    return spans


def _sensitive_query_values(query: str) -> list[str]:
    """Each non-empty value of a sensitive parameter, exactly as written."""
    return [query[start:end] for start, end in _sensitive_query_spans(query)]


def _query_value_forms(raw: str) -> set[str]:
    """A query value as written, percent-decoded (unquote), form-decoded
    (unquote_plus, as parse_qsl decodes it) and that re-encoded."""
    decoded = unquote_plus(raw)
    forms = {raw, unquote(raw), decoded, quote(decoded, safe="")}
    forms.discard("")
    return forms


def extract_url_refusal_secrets(url: str) -> list[str]:
    """The credentials in a URL that stand on their own: a password (as written
    and unquoted), the user:password pair, a user part with no password (a
    token, as in https://TOKEN@host; as written and unquoted), and sensitive
    query values.

    Unlike extract_url_secrets, never a user name that comes with a password:
    that is often an ordinary word, which a build may hold by chance.
    """
    found: set[str] = set()
    scp_match = _SCP_CRED_URL_RE.match(url.strip())
    if scp_match:
        user, passwd = scp_match.group(1), scp_match.group(2)
        if passwd:
            found.update((passwd, f"{user}:{passwd}"))
        return sorted(found, key=len, reverse=True)
    try:
        parsed = urlparse(url)
    except ValueError:
        return []
    if parsed.netloc and "@" in parsed.netloc:
        userinfo = parsed.netloc.rsplit("@", 1)[0]
        user, _, passwd = userinfo.partition(":")
        if passwd:
            found.update((userinfo, unquote(userinfo), passwd, unquote(passwd)))
        elif user:
            found.update((user, unquote(user)))
    if parsed.query:
        for value in _sensitive_query_values(parsed.query):
            found |= _query_value_forms(value)
    found.discard("")
    return sorted(found, key=len, reverse=True)


# --- redaction ---------------------------------------------------------------
#
# One implementation for every output path (Context's logs and command
# output, the CLI's messages, pack, and container builds): literal secrets,
# MaxMind account ids given as an account key's value, and credentials in
# URLs are all found in the original text, and the union of what they cover
# is replaced with *** in one pass, so that no kind can hide another.

# The keys an account id is given under (lower case); see AccountMatcher.
_ACCOUNT_KEY_RE = re.compile(rb"account_?id|maxmind_id", re.IGNORECASE)
_ACCOUNT_KEY_LONGEST = len(b"account_id")
# What may stand between a key and its value, besides one ":" or "=".
_ACCOUNT_GAP_RE = re.compile(rb"[ \t\r\n\f\v'\"]*")
_DIGITS_RE = re.compile(rb"[0-9]*")


def _run_end(buf: bytes, pos: int) -> int:
    """Where the run of digits at pos in buf ends."""
    digits = _DIGITS_RE.match(buf, pos)
    return digits.end() if digits else pos


class AccountMatcher:
    """Finds a MaxMind account id given as an account key's value, in a stream.

    A key (accountid, account_id or maxmind_id, in any case), then any run of
    whitespace and quotes, newlines included, with at most one ":" or "=",
    then digits that equal one of the ids and are followed by a non-digit or
    the end. A bare number never matches. State carries from one feed() to
    the next, so a match split between them is found; digits at the end of a
    feed are decided by the next byte, or by close(), unless there are
    already more of them than in the longest id: the rest of that run is
    skipped. Ids that are not all digits are ignored.
    """

    _IDLE, _GAP, _DIGITS, _SKIP = range(4)

    def __init__(self, account_ids: Iterable[str]) -> None:
        self._ids = frozenset(
            i.encode("ascii") for i in account_ids if i and i.isascii() and i.isdigit()
        )
        self._longest = max((len(i) for i in self._ids), default=0)
        self._offset = 0  # stream offset of the next byte fed
        self._state = self._IDLE
        self._tail = b""  # unconsumed end of the last feed, which may begin a key
        self._separator = False
        self._digits = b""
        self._digits_at = 0

    def __bool__(self) -> bool:
        return bool(self._ids)

    @property
    def pending(self) -> int | None:
        """The stream offset of digits that may yet prove to be an id, if any."""
        return self._digits_at if self._state == self._DIGITS else None

    def feed(self, data: bytes) -> list[tuple[int, int]]:
        """The (start, end) stream offsets of each id decided by data."""
        found: list[tuple[int, int]] = []
        if not self._ids:
            return found
        if self._state == self._IDLE:
            buf, base = self._tail + data, self._offset - len(self._tail)
        else:
            buf, base = data, self._offset
        self._offset += len(data)
        pos, end = 0, len(buf)
        while pos < end:
            if self._state == self._IDLE:
                key = _ACCOUNT_KEY_RE.search(buf, pos)
                if key is None:
                    break
                pos = key.end()
                self._state, self._separator = self._GAP, False
            elif self._state == self._GAP:
                gap = _ACCOUNT_GAP_RE.match(buf, pos)
                pos = gap.end() if gap else pos
                if pos == end:
                    break
                byte = buf[pos]
                if byte in b":=" and not self._separator:
                    self._separator = True
                    pos += 1
                elif 0x30 <= byte <= 0x39:
                    self._state, self._digits, self._digits_at = self._DIGITS, b"", base + pos
                else:
                    self._state = self._IDLE  # that byte may begin a key
            elif self._state == self._DIGITS:
                run_end = _run_end(buf, pos)
                if len(self._digits) + run_end - pos > self._longest:
                    # Too long for any id: no longer pending, whatever follows.
                    self._state, self._digits = self._SKIP, b""
                    continue
                self._digits += buf[pos:run_end]
                pos = run_end
                if pos == end:
                    break
                if self._digits in self._ids:
                    found.append((self._digits_at, self._digits_at + len(self._digits)))
                self._state = self._IDLE
            else:  # the rest of a run too long for any id
                pos = _run_end(buf, pos)
                if pos == end:
                    break
                self._state = self._IDLE
        if self._state == self._IDLE:
            self._tail = buf[max(pos, end - (_ACCOUNT_KEY_LONGEST - 1)) :]
        else:
            self._tail = b""
        return found

    def close(self) -> list[tuple[int, int]]:
        """End of the stream: digits waiting there count if they are an id."""
        found: list[tuple[int, int]] = []
        if self._state == self._DIGITS and self._digits in self._ids:
            found.append((self._digits_at, self._digits_at + len(self._digits)))
        self._state, self._tail = self._IDLE, b""
        return found


def account_ids_in(data: bytes, account_ids: Iterable[str]) -> list[tuple[int, int]]:
    """The offsets of each account id given as an account key's value in data."""
    matcher = AccountMatcher(account_ids)
    return matcher.feed(data) + matcher.close()


@lru_cache(maxsize=64)
def _compiled_pattern(needles: tuple[bytes, ...]) -> re.Pattern[bytes]:
    return re.compile(b"(?=(" + b"|".join(re.escape(needle) for needle in needles) + b"))")


def secret_pattern(values: Iterable[str]) -> re.Pattern[bytes] | None:
    """A pattern that matches, empty, at each offset where one of values (as
    UTF-8) starts, with the longest one there as group 1; so values that
    overlap one another are all found. None without any value."""
    needles = sorted(
        {value.encode("utf-8", "surrogateescape") for value in values if value},
        key=lambda needle: (-len(needle), needle),
    )
    if not needles:
        return None
    return _compiled_pattern(tuple(needles))


def merge_spans(spans: Iterable[tuple[int, int]]) -> list[tuple[int, int]]:
    """spans sorted, with each run of overlapping ones made one."""
    merged: list[list[int]] = []
    for start, end in sorted(spans):
        if merged and start < merged[-1][1]:
            merged[-1][1] = max(merged[-1][1], end)
        else:
            merged.append([start, end])
    return [(start, end) for start, end in merged]


def _byte_offsets(text: str, offsets: Iterable[int]) -> dict[int, int]:
    """Each of offsets into text, as an offset into its UTF-8 bytes."""
    found: dict[int, int] = {}
    char = byte = 0
    for offset in sorted(set(offsets)):
        byte += len(text[char:offset].encode("utf-8", "surrogateescape"))
        char = offset
        found[offset] = byte
    return found


def redact_with_pattern(
    text: str,
    pattern: re.Pattern[bytes] | None,
    account_ids: Iterable[str],
    extra_spans: Iterable[tuple[int, int]] = (),
) -> str:
    """text with *** over the union of what pattern matches (see
    secret_pattern), each account id given as an account key's value, and
    extra_spans (character offsets into text), all found in the original."""
    data = text.encode("utf-8", "surrogateescape")
    spans = account_ids_in(data, account_ids)
    if pattern is not None:
        spans += [match.span(1) for match in pattern.finditer(data)]
    extra = list(extra_spans)
    if extra:
        at = _byte_offsets(text, (offset for span in extra for offset in span))
        spans += [(at[start], at[end]) for start, end in extra]
    if not spans:
        return text
    parts, pos = [], 0
    for start, end in merge_spans(spans):
        parts += [data[pos:start], b"***"]
        pos = end
    parts.append(data[pos:])
    return b"".join(parts).decode("utf-8", "surrogateescape")


def redact_text(
    text: str, extra_secrets: Iterable[str] = (), account_ids: Iterable[str] = ()
) -> str:
    """text with *** over every credential in a URL (as url_credential_spans
    finds them), every occurrence of each of extra_secrets, and each of
    account_ids given as an account key's value (see AccountMatcher), all
    found in the original text and replaced in one pass."""
    if not text:
        return text
    return redact_with_pattern(
        text, secret_pattern(extra_secrets), account_ids, url_credential_spans(text)
    )


def redact_argv(
    argv: Sequence[str], extra_secrets: Iterable[str] = (), account_ids: Iterable[str] = ()
) -> list[str]:
    """Return a copy of argv with credentialed URLs and explicit secrets redacted."""
    secrets_pool: list[str] = list(extra_secrets)
    for arg in argv:
        arg_str = str(arg)
        if "://" in arg_str or "@" in arg_str:
            secrets_pool.extend(extract_url_secrets(arg_str))
    accounts = tuple(account_ids)
    out: list[str] = []
    for arg in argv:
        arg_str = str(arg)
        if _SCP_CRED_URL_RE.match(arg_str.strip()):
            arg_str = redact_url(arg_str)
        out.append(redact_text(arg_str, secrets_pool, accounts))
    return out


VendorKeyring = Literal["vanilla", "openresty", "openssl"]

_VENDOR_KEYRING_FILES: dict[VendorKeyring, str] = {
    "vanilla": "nginx.asc",
    "openresty": "openresty.asc",
    "openssl": "openssl.asc",
}


def get_vendor_keyring_bytes(vendor: VendorKeyring) -> bytes:
    filename = _VENDOR_KEYRING_FILES[vendor]
    key_resource = resources.files("nginx_install").joinpath("keys").joinpath(filename)
    return key_resource.read_bytes()


def verify_pgp_signature(
    archive_path: Path,
    signature_path: Path,
    keyring: bytes | Path,
) -> None:
    """Verify a detached PGP signature against an ASCII-armored or binary keyring."""
    gpg_bin = shutil.which("gpg")
    gpgv_bin = shutil.which("gpgv")
    if gpg_bin is None and gpgv_bin is None:
        raise RuntimeError(
            "GnuPG (gpg/gpgv) is required to verify upstream PGP release signatures"
        )

    tmp_base = "/tmp" if os.path.isdir("/tmp") and os.access("/tmp", os.W_OK) else None
    with tempfile.TemporaryDirectory(prefix="ngx-gpg-", dir=tmp_base) as td:
        td_path = Path(td)
        os.chmod(td_path, 0o700)

        if isinstance(keyring, Path):
            keyring_bytes = keyring.read_bytes()
        else:
            keyring_bytes = keyring

        keyring_gpg = td_path / "trusted.gpg"
        if b"BEGIN PGP PUBLIC KEY BLOCK" in keyring_bytes:
            if gpg_bin is None:
                raise RuntimeError("gpg is required to dearmor vendor PGP keyring")
            keyring_asc = td_path / "trusted.asc"
            keyring_asc.write_bytes(keyring_bytes)
            dearmor = subprocess.run(
                [
                    gpg_bin,
                    "--batch",
                    "--yes",
                    "--homedir",
                    str(td_path),
                    "--dearmor",
                    "-o",
                    str(keyring_gpg),
                    str(keyring_asc),
                ],
                capture_output=True,
                stdin=subprocess.DEVNULL,
                check=False,
            )
            if dearmor.returncode != 0:
                err_txt = dearmor.stderr.decode("utf-8", errors="replace").strip()
                raise RuntimeError(f"Failed to prepare PGP keyring: {err_txt}")
        else:
            keyring_gpg.write_bytes(keyring_bytes)

        if gpgv_bin is not None:
            cmd = [
                gpgv_bin,
                "--keyring",
                str(keyring_gpg),
                "--status-fd",
                "1",
                str(signature_path),
                str(archive_path),
            ]
        else:
            assert gpg_bin is not None
            cmd = [
                gpg_bin,
                "--batch",
                "--homedir",
                str(td_path),
                "--no-default-keyring",
                "--keyring",
                str(keyring_gpg),
                "--status-fd",
                "1",
                "--verify",
                str(signature_path),
                str(archive_path),
            ]

        proc = subprocess.run(
            cmd,
            capture_output=True,
            stdin=subprocess.DEVNULL,
            check=False,
        )
        if (
            proc.returncode != 0
            or b"[GNUPG:] VALIDSIG " not in proc.stdout
            or b"[GNUPG:] GOODSIG " not in proc.stdout
        ):
            diag = (
                proc.stderr.decode("utf-8", errors="replace").strip()
                or proc.stdout.decode("utf-8", errors="replace").strip()
            )
            raise ValueError(
                f"PGP signature verification failed for {archive_path.name}: {diag}"
            )


def safe_extract_tar(archive_path: Path, dest_dir: Path) -> Path:
    """Safely extract a tar archive into dest_dir, blocking path traversal and link escapes."""
    dest_root = dest_dir.resolve()
    dest_root.mkdir(parents=True, exist_ok=True)

    with tarfile.open(archive_path, "r:*") as tf:
        members = tf.getmembers()
        for member in members:
            name = member.name
            if not name or name.startswith("/") or name.startswith("\\"):
                raise ValueError(f"Unsafe absolute path in archive: {name!r}")
            parts = Path(name).parts
            if ".." in parts:
                raise ValueError(f"Unsafe path traversal in archive: {name!r}")
            target = (dest_root / name).resolve()
            if target != dest_root and not target.is_relative_to(dest_root):
                raise ValueError(f"Archive member escapes destination: {name!r}")

            if member.isdev() or member.isfifo():
                raise ValueError(f"Unsupported special file in archive: {name!r}")

            if member.issym():
                link_target = member.linkname
                if link_target.startswith("/") or link_target.startswith("\\"):
                    raise ValueError(
                        f"Unsafe absolute symlink in archive: {name!r} -> {link_target!r}"
                    )
                resolved_link = (target.parent / link_target).resolve()
                if resolved_link != dest_root and not resolved_link.is_relative_to(dest_root):
                    raise ValueError(
                        f"Symlink escapes destination in archive: {name!r} -> {link_target!r}"
                    )
            elif member.islnk():
                link_target = member.linkname
                if link_target.startswith("/") or link_target.startswith("\\"):
                    raise ValueError(
                        f"Unsafe absolute hardlink in archive: {name!r} -> {link_target!r}"
                    )
                resolved_link = (dest_root / link_target).resolve()
                if resolved_link != dest_root and not resolved_link.is_relative_to(dest_root):
                    raise ValueError(
                        f"Hardlink escapes destination in archive: {name!r} -> {link_target!r}"
                    )

        extract_kwargs: dict[str, object] = {}
        if hasattr(tarfile, "data_filter"):
            extract_kwargs["filter"] = "data"
        tf.extractall(path=dest_root, members=members, **extract_kwargs)  # type: ignore[arg-type]

    return dest_root


def _read_c_string(buf: bytes, offset: int) -> str:
    if offset < 0 or offset >= len(buf):
        return ""
    end = buf.find(b"\x00", offset)
    if end == -1:
        end = len(buf)
    return buf[offset:end].decode("utf-8", errors="replace")


def elf_machine(path: Path) -> int:
    """Return the ELF header's e_machine without executing the file.

    Raises ValueError if the file is not ELF.
    """
    with path.open("rb") as fh:
        head = fh.read(20)
    if (
        len(head) < 20
        or head[:4] != b"\x7fELF"
        or head[4] not in (1, 2)  # EI_CLASS
        or head[5] not in (1, 2)  # EI_DATA
    ):
        raise ValueError(f"{path} is not an ELF file")
    endian = "<" if head[5] == 1 else ">"
    machine: int = struct.unpack_from(f"{endian}H", head, 18)[0]
    return machine


def parse_elf_needed_libraries(source: bytes | Path) -> tuple[list[str], list[str]]:
    """Parse ELF DT_NEEDED shared libraries and DT_RPATH/DT_RUNPATH without executing the binary.

    Returns `(needed_sonames, rpath_dirs)`. Non-ELF inputs return `([], [])`.
    """
    if isinstance(source, Path):
        try:
            data = source.read_bytes()
        except OSError:
            return [], []
    else:
        data = source

    if len(data) < 52 or data[:4] != b"\x7fELF":
        return [], []

    ei_class = data[4]
    ei_data = data[5]
    if ei_class not in (1, 2) or ei_data not in (1, 2):
        return [], []

    endian = "<" if ei_data == 1 else ">"
    is_64 = ei_class == 2
    if is_64 and len(data) < 64:
        return [], []

    if is_64:
        e_phoff = struct.unpack_from(f"{endian}Q", data, 32)[0]
        e_shoff = struct.unpack_from(f"{endian}Q", data, 40)[0]
        e_phentsize, e_phnum, e_shentsize, e_shnum = struct.unpack_from(
            f"{endian}HHHH", data, 54
        )
    else:
        e_phoff = struct.unpack_from(f"{endian}I", data, 28)[0]
        e_shoff = struct.unpack_from(f"{endian}I", data, 32)[0]
        e_phentsize, e_phnum, e_shentsize, e_shnum = struct.unpack_from(
            f"{endian}HHHH", data, 42
        )

    dyn_entries: list[tuple[int, int]] = []
    strtab_bytes: bytes | None = None

    # Prefer section headers (SHT_DYNAMIC = 6 linked to SHT_STRTAB)
    min_shent = 64 if is_64 else 40
    if e_shoff and e_shnum and e_shentsize >= min_shent:
        sections: list[tuple[int, int, int, int]] = []
        for idx in range(e_shnum):
            off = e_shoff + idx * e_shentsize
            if off + min_shent > len(data):
                break
            if is_64:
                sh_type = struct.unpack_from(f"{endian}I", data, off + 4)[0]
                sh_offset, sh_size = struct.unpack_from(f"{endian}QQ", data, off + 24)
                sh_link = struct.unpack_from(f"{endian}I", data, off + 40)[0]
            else:
                sh_type = struct.unpack_from(f"{endian}I", data, off + 4)[0]
                sh_offset, sh_size, sh_link = struct.unpack_from(
                    f"{endian}III", data, off + 16
                )
            sections.append((sh_type, sh_offset, sh_size, sh_link))

        for sh_type, sh_offset, sh_size, sh_link in sections:
            if sh_type != 6:  # SHT_DYNAMIC
                continue
            if sh_link < len(sections):
                _, str_off, str_size, _ = sections[sh_link]
                if str_off + str_size <= len(data):
                    strtab_bytes = data[str_off : str_off + str_size]
            entry_size = 16 if is_64 else 8
            entry_fmt = f"{endian}qQ" if is_64 else f"{endian}iI"
            end = min(sh_offset + sh_size, len(data))
            pos = sh_offset
            while pos + entry_size <= end:
                d_tag, d_val = struct.unpack_from(entry_fmt, data, pos)
                pos += entry_size
                if d_tag == 0:  # DT_NULL
                    break
                dyn_entries.append((d_tag, d_val))
            break

    # Fallback to program headers (PT_DYNAMIC = 2 + PT_LOAD = 1) for section-stripped ELFs
    min_phent = 56 if is_64 else 32
    if not dyn_entries and e_phoff and e_phnum and e_phentsize >= min_phent:
        loads: list[tuple[int, int, int]] = []
        dyn_seg: tuple[int, int] | None = None
        for idx in range(e_phnum):
            off = e_phoff + idx * e_phentsize
            if off + min_phent > len(data):
                break
            if is_64:
                p_type = struct.unpack_from(f"{endian}I", data, off)[0]
                p_offset, p_vaddr = struct.unpack_from(f"{endian}QQ", data, off + 8)
                p_filesz = struct.unpack_from(f"{endian}Q", data, off + 32)[0]
            else:
                p_type, p_offset, p_vaddr = struct.unpack_from(f"{endian}III", data, off)
                p_filesz = struct.unpack_from(f"{endian}I", data, off + 16)[0]
            if p_type == 1:  # PT_LOAD
                loads.append((p_vaddr, p_offset, p_filesz))
            elif p_type == 2:  # PT_DYNAMIC
                dyn_seg = (p_offset, p_filesz)

        if dyn_seg is not None:
            d_off, d_size = dyn_seg
            entry_size = 16 if is_64 else 8
            entry_fmt = f"{endian}qQ" if is_64 else f"{endian}iI"
            end = min(d_off + d_size, len(data))
            pos = d_off
            dt_strtab_va: int | None = None
            dt_strsz: int | None = None
            while pos + entry_size <= end:
                d_tag, d_val = struct.unpack_from(entry_fmt, data, pos)
                pos += entry_size
                if d_tag == 0:
                    break
                if d_tag == 5:  # DT_STRTAB
                    dt_strtab_va = d_val
                elif d_tag == 10:  # DT_STRSZ
                    dt_strsz = d_val
                dyn_entries.append((d_tag, d_val))
            if dt_strtab_va is not None and dt_strsz is not None:
                for p_vaddr, p_offset, p_filesz in loads:
                    if p_vaddr <= dt_strtab_va < p_vaddr + p_filesz:
                        file_off = p_offset + (dt_strtab_va - p_vaddr)
                        if file_off + dt_strsz <= len(data):
                            strtab_bytes = data[file_off : file_off + dt_strsz]
                        break

    if not dyn_entries or strtab_bytes is None:
        return [], []

    needed: list[str] = []
    rpaths: list[str] = []
    for d_tag, d_val in dyn_entries:
        if d_tag == 1:  # DT_NEEDED
            name = _read_c_string(strtab_bytes, d_val)
            if name and name not in needed:
                needed.append(name)
        elif d_tag in (15, 29):  # DT_RPATH / DT_RUNPATH
            raw_rpath = _read_c_string(strtab_bytes, d_val)
            for part in raw_rpath.split(":"):
                cleaned = part.strip()
                if cleaned and cleaned not in rpaths:
                    rpaths.append(cleaned)

    return needed, rpaths


if __name__ == "__main__":
    import sys

    if len(sys.argv) == 4 and sys.argv[1] == "extract":
        safe_extract_tar(Path(sys.argv[2]), Path(sys.argv[3]))
    else:
        sys.stderr.write("Usage: sources.py extract <archive_path> <dest_dir>\n")
        raise SystemExit(2)
