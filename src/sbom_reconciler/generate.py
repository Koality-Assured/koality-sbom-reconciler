"""Deterministic CycloneDX 1.6 SBOM generators for lockfiles and Syft passthrough."""

from __future__ import annotations

import base64
import binascii
import hashlib
import os
import re
import shutil
import stat
import subprocess
import threading
import tomllib
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl, quote, urlencode, urlsplit, urlunsplit

from sbom_reconciler import ENGINE_NAME, __version__
from sbom_reconciler.cyclonedx import (
    BomValidationError,
    normalize_bom,
    validate_bom,
)
from sbom_reconciler.diff import DiffError, reject_symlink_or_junction
from sbom_reconciler.json_io import JsonParseError, canonical_json, strict_json_loads
from sbom_reconciler.purl import PurlError, canonicalize_purl, parse_purl

MAX_LOCKFILE_BYTES = 32 * 1024 * 1024  # 32 MiB hard cap
MAX_LOCKFILE_LINES = 500_000
MAX_TOML_DEPTH = 64
MAX_TOML_KEY_DEPTH = 64
MAX_SYFT_OUTPUT_BYTES = 64 * 1024 * 1024  # 64 MiB hard cap
MAX_SYFT_STDERR_BYTES = 64 * 1024  # 64 KiB hard cap
DEFAULT_SYFT_TIMEOUT_SECONDS = 300

SYFT_VERSION = "v1.57.0"
SYFT_IMAGE = f"anchore/syft:{SYFT_VERSION}"

SUPPORTED_FORMATS = ("npm", "uv", "poetry", "go")
_FILENAME_TO_FORMAT: dict[str, str] = {
    "package-lock.json": "npm",
    "uv.lock": "uv",
    "poetry.lock": "poetry",
    "go.sum": "go",
}

_O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_O_BINARY = getattr(os, "O_BINARY", 0)
_READ_CHUNK_SIZE = 64 * 1024

# Strict ASCII patterns using \A...\Z anchors and [0-9] digits.
_HEX_LOWER_RE = re.compile(r"\A[0-9a-f]+\Z")
_HEX_ANY_RE = re.compile(r"\A[0-9a-fA-F]+\Z")
_BASE64_STD_RE = re.compile(r"\A[A-Za-z0-9+/]+={0,2}\Z")
_GO_H1_RE = re.compile(r"\Ah1:([A-Za-z0-9+/]{43}=)\Z")
_GO_VERSION_RE = re.compile(
    r"\Av(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)"
    r"(?:-[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?"
    r"(?:\+incompatible)?\Z"
)
_GO_MOD_SEGMENT_RE = re.compile(r"\A[A-Za-z0-9._~-]+\Z")
_NPM_SCOPE_RE = re.compile(r"\A@[^/\s\\]+\Z")
_IMAGE_REF_RE = re.compile(r"\A[A-Za-z0-9][A-Za-z0-9._:/@+-]{0,511}\Z")
_SCP_GIT_URL_RE = re.compile(r"\A(?:[^@/\s:]+(?::[^@/\s]*)?@)([^:/\s]+):(.+)\Z")
_CONTROL_CHARS_NO_WS_RE = re.compile(
    r"[\x00-\x1f\x7f\u200b-\u200f\u202a-\u202e\u2066-\u2069]"
)
_CONTROL_CHARS_ALLOW_LINE_WS_RE = re.compile(
    r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f\u200b-\u200f\u202a-\u202e\u2066-\u2069]"
)
_DRIVE_PREFIX_RE = re.compile(r"\A[A-Za-z]:")
_SYFT_SOURCE_SCHEME_RE = re.compile(
    r"\A(?:dir|file|oci-dir|oci-archive|docker-archive|docker|registry|singularity|snap|tar|http|https|ssh|ftp):",
    re.IGNORECASE,
)
_VOLATILE_SYFT_PROPS = frozenset(
    {
        "syft:metadata:timestamp",
        "syft:cataloger:timestamp",
        "syft:image:created",
    }
)

_SRI_ALG_MAP: dict[str, tuple[str, int]] = {
    "sha1": ("SHA-1", 20),
    "sha256": ("SHA-256", 32),
    "sha384": ("SHA-384", 48),
    "sha512": ("SHA-512", 64),
}
_HEX_HASH_ALG_MAP: dict[str, tuple[str, int]] = {
    "md5": ("MD5", 32),
    "sha1": ("SHA-1", 40),
    "sha256": ("SHA-256", 64),
    "sha384": ("SHA-384", 96),
    "sha512": ("SHA-512", 128),
}
_SENSITIVE_QUERY_KEYS = frozenset(
    {
        "access_token",
        "api_key",
        "apikey",
        "auth",
        "auth_token",
        "authorization",
        "client_secret",
        "credential",
        "credentials",
        "id_token",
        "job_token",
        "key",
        "oauth_token",
        "passwd",
        "password",
        "private-token",
        "private_token",
        "refresh_token",
        "sas",
        "se",
        "secret",
        "sig",
        "signature",
        "token",
        "x-amz-credential",
        "x-amz-security-token",
        "x-amz-signature",
        "x-goog-credential",
        "x-goog-signature",
    }
)
_SENSITIVE_QUERY_SUBSTRINGS = (
    "token",
    "secret",
    "signature",
    "password",
    "passwd",
    "authorization",
    "credential",
    "apikey",
    "api_key",
    "api-key",
    "private_key",
    "private-key",
)


class GenerateError(ValueError):
    """Raised when SBOM generation fails safely (exit code 2)."""


@dataclass
class _ComponentDraft:
    """Mutable accumulator for merging duplicate lockfile component entries."""

    name: str
    group: str | None = None
    version: str | None = None
    purl: str | None = None
    description: str | None = None
    comp_type: str = "library"
    saw_required: bool = False
    saw_optional: bool = False
    saw_prod: bool = False
    saw_dev: bool = False
    hashes: set[tuple[str, str]] = field(default_factory=set)
    properties: set[tuple[str, str]] = field(default_factory=set)

    def to_cyclonedx(self) -> dict[str, Any]:
        comp: dict[str, Any] = {
            "type": self.comp_type,
            "name": self.name,
        }
        if self.group is not None:
            comp["group"] = self.group
        if self.version is not None:
            comp["version"] = self.version
        if self.purl is not None:
            comp["purl"] = self.purl
            comp["bom-ref"] = self.purl
        if self.description is not None:
            comp["description"] = self.description

        if self.saw_optional and not self.saw_required:
            comp["scope"] = "optional"
        elif self.saw_required:
            comp["scope"] = "required"

        if self.hashes:
            comp["hashes"] = [
                {"alg": alg, "content": content} for alg, content in sorted(self.hashes)
            ]

        props = set(self.properties)
        if self.saw_dev and not self.saw_prod:
            props.add(("cdx:development", "true"))
        if props:
            comp["properties"] = [{"name": k, "value": v} for k, v in sorted(props)]
        return comp


def _reject_control_chars(value: str, label: str) -> str:
    """Reject ASCII control characters (0x00-0x1F, 0x7F) before any strip()."""
    if _CONTROL_CHARS_NO_WS_RE.search(value):
        raise GenerateError(f"Control character not allowed in {label}")
    return value


def _reject_lockfile_control_chars(text: str, label: str) -> str:
    """Reject NUL and non-whitespace ASCII control chars in lockfile text."""
    if _CONTROL_CHARS_ALLOW_LINE_WS_RE.search(text):
        raise GenerateError(f"Control character not allowed in {label}")
    return text


def _encode_purl_seg(value: str) -> str:
    return quote(value, safe=":")


def _make_tool_metadata(
    root_component: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Build deterministic CycloneDX 1.6 metadata without wall-clock timestamps."""
    meta: dict[str, Any] = {
        "tools": {
            "components": [
                {
                    "type": "application",
                    "name": ENGINE_NAME,
                    "version": __version__,
                }
            ]
        }
    }
    if root_component is not None:
        meta["component"] = root_component
    return meta


def _build_bom(
    components: list[dict[str, Any]],
    root_component: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Assemble and normalize a canonical CycloneDX 1.6 BOM."""
    bom: dict[str, Any] = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "version": 1,
        "metadata": _make_tool_metadata(root_component),
        "components": components,
    }
    try:
        return normalize_bom(bom)
    except (BomValidationError, PurlError) as exc:
        raise GenerateError(f"Generated SBOM failed validation: {exc}") from exc


def _check_safe_path(path: Path | str, label: str) -> Path:
    raw = os.fspath(path)
    if os.name == "nt":
        drive, tail = os.path.splitdrive(raw)
        if drive and not tail.startswith(("\\", "/")):
            raise GenerateError(f"Drive-relative path not allowed for {label}: {raw!r}")
    file_path = Path(raw)
    try:
        reject_symlink_or_junction(file_path, label)
    except DiffError as exc:
        raise GenerateError(str(exc)) from exc
    return file_path


def _check_line_count(
    text: str, label: str, max_lines: int = MAX_LOCKFILE_LINES
) -> None:
    """Reject text containing more than ``max_lines`` logical lines."""
    normalized = text.replace("\r\n", "\n")
    line_count = normalized.count("\n")
    if normalized and not normalized.endswith("\n"):
        line_count += 1
    if line_count > max_lines:
        raise GenerateError(f"{label} exceeds maximum line count ({max_lines})")


def _normalize_safe_local_path(raw: str, label: str) -> str:
    """Validate and normalize a relative local source path (rejecting drive/UNC/traversal)."""
    _reject_control_chars(raw, label)
    stripped = raw.strip()
    if not stripped:
        raise GenerateError(f"Empty local source path in {label}")
    if _DRIVE_PREFIX_RE.match(stripped):
        raise GenerateError(f"Windows drive path not allowed in {label}")
    norm_local = stripped.replace("\\", "/")
    if norm_local.startswith("/"):
        raise GenerateError(f"Absolute or UNC local source path not allowed in {label}")
    if ".." in norm_local.split("/"):
        raise GenerateError(f"Parent traversal not allowed in {label}")
    return norm_local


def _is_sensitive_query_key(key: str) -> bool:
    lowered = key.lower()
    if lowered in _SENSITIVE_QUERY_KEYS:
        return True
    return any(tok in lowered for tok in _SENSITIVE_QUERY_SUBSTRINGS)


def read_lockfile_text(
    path: Path | str,
    label: str = "--lockfile",
    *,
    max_bytes: int = MAX_LOCKFILE_BYTES,
) -> str:
    """Safely read a UTF-8 lockfile with single-descriptor open, fstat, and size cap."""
    file_path = _check_safe_path(path, label)
    flags = os.O_RDONLY | _O_NOFOLLOW | _O_BINARY
    try:
        fd = os.open(file_path, flags)
    except OSError as exc:
        raise GenerateError(f"Failed to open {label} {file_path}: {exc}") from exc

    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise GenerateError(f"{label} is not a regular file: {file_path}")
        if st.st_size > max_bytes:
            raise GenerateError(
                f"{label} exceeds maximum size limit ({max_bytes} bytes): {file_path}"
            )
        chunks: list[bytes] = []
        total = 0
        with os.fdopen(fd, "rb") as fh:
            fd = -1
            while True:
                chunk = fh.read(_READ_CHUNK_SIZE)
                if not chunk:
                    break
                total += len(chunk)
                if total > max_bytes:
                    raise GenerateError(
                        f"{label} exceeds maximum size limit ({max_bytes} bytes): {file_path}"
                    )
                chunks.append(chunk)
        raw = b"".join(chunks)
    except GenerateError:
        raise
    except OSError as exc:
        raise GenerateError(f"Failed to read {label} {file_path}: {exc}") from exc
    finally:
        if fd >= 0:
            os.close(fd)

    try:
        text = raw.decode("utf-8", errors="strict")
    except UnicodeDecodeError as exc:
        raise GenerateError(f"Invalid UTF-8 in {label} {file_path}: {exc}") from exc

    _reject_lockfile_control_chars(text, label)
    _check_line_count(text, label)
    return text


def detect_lockfile_format(path: Path | str) -> str:
    """Detect lockfile format strictly by basename; reject unknown names."""
    name = Path(path).name.lower()
    fmt = _FILENAME_TO_FORMAT.get(name)
    if fmt is None:
        supported = ", ".join(sorted(_FILENAME_TO_FORMAT))
        raise GenerateError(
            f"Unsupported lockfile name {Path(path).name!r}; expected one of: {supported} "
            "(or pass --format explicitly)"
        )
    return fmt


def _sanitize_url(raw_url: str, label: str) -> str:
    """Strip userinfo, fragments, and sensitive query parameters from URLs.

    Never echoes embedded credentials in returned values or error messages.
    """
    _reject_control_chars(raw_url, label)
    url = raw_url.strip()
    if not url:
        raise GenerateError(f"Empty URL in {label}")

    # Normalize SCP-like git URLs (e.g. git@github.com:org/repo.git?token=...#ref)
    # and fall through to standard urlsplit sanitization so query/fragment are scrubbed.
    scp_match = _SCP_GIT_URL_RE.match(url)
    if scp_match and "://" not in url:
        host, path = scp_match.group(1), scp_match.group(2)
        if not path.startswith("/"):
            path = f"/{path}"
        url = f"ssh://{host}{path}"

    try:
        parts = urlsplit(url)
    except ValueError as exc:
        raise GenerateError(f"Malformed URL in {label}") from exc

    if not parts.scheme:
        raise GenerateError(f"URL missing scheme in {label}")

    scheme = parts.scheme.lower()
    if scheme == "file":
        # Never leak host filesystem paths, userinfo, query params, or fragments.
        return "file:<redacted>"

    # Strip any userinfo (user:pass@host) while preserving host and optional port.
    netloc = parts.netloc
    if "@" in netloc:
        netloc = netloc.rsplit("@", 1)[1]
    if not netloc:
        raise GenerateError(f"URL missing host in {label}")

    # Drop sensitive query keys; preserve non-sensitive query params sorted.
    safe_query = ""
    if parts.query:
        kept: list[tuple[str, str]] = []
        for key, value in parse_qsl(parts.query, keep_blank_values=True):
            if _is_sensitive_query_key(key):
                continue
            kept.append((key, value))
        if kept:
            kept.sort()
            safe_query = urlencode(kept)

    # Always strip fragments (can carry tokens or non-deterministic refs).
    return urlunsplit((scheme, netloc, parts.path, safe_query, ""))


def _parse_sri_hashes(integrity: str, label: str) -> set[tuple[str, str]]:
    """Parse npm SRI integrity string(s) into CycloneDX (alg, hex) pairs."""
    _reject_control_chars(integrity, label)
    stripped = integrity.strip()
    if not stripped:
        raise GenerateError(f"Empty integrity hash in {label}")

    result: dict[str, str] = {}
    for token in stripped.split():
        if "-" not in token:
            raise GenerateError(f"Malformed integrity hash in {label}: {token!r}")
        raw_alg, raw_b64 = token.split("-", 1)
        spec = _SRI_ALG_MAP.get(raw_alg.lower())
        if spec is None:
            raise GenerateError(
                f"Unsupported integrity hash algorithm {raw_alg!r} in {label}"
            )
        cdx_alg, expected_len = spec
        if not _BASE64_STD_RE.match(raw_b64):
            raise GenerateError(f"Malformed base64 integrity digest in {label}")
        try:
            digest = base64.b64decode(raw_b64.encode("ascii"), validate=True)
        except (binascii.Error, ValueError) as exc:
            raise GenerateError(f"Invalid base64 integrity digest in {label}") from exc
        if len(digest) != expected_len:
            raise GenerateError(
                f"Unexpected {cdx_alg} digest length ({len(digest)} bytes) in {label}"
            )
        if base64.b64encode(digest).decode("ascii") != raw_b64:
            raise GenerateError(f"Non-canonical base64 integrity digest in {label}")
        hex_digest = digest.hex()
        existing = result.get(cdx_alg)
        if existing is not None and existing != hex_digest:
            raise GenerateError(f"Conflicting {cdx_alg} integrity hashes in {label}")
        result[cdx_alg] = hex_digest
    return set(result.items())


def _parse_hex_hash(raw_hash: str, label: str) -> tuple[str, str]:
    """Parse a Python lockfile ``alg:hex`` hash string into (CycloneDX alg, lower hex)."""
    _reject_control_chars(raw_hash, label)
    stripped = raw_hash.strip()
    if ":" not in stripped:
        raise GenerateError(f"Malformed hash missing ':' in {label}: {stripped!r}")
    raw_alg, raw_hex = stripped.split(":", 1)
    spec = _HEX_HASH_ALG_MAP.get(raw_alg.lower())
    if spec is None:
        raise GenerateError(f"Unsupported hash algorithm {raw_alg!r} in {label}")
    cdx_alg, expected_len = spec
    if len(raw_hex) != expected_len or not _HEX_ANY_RE.match(raw_hex):
        raise GenerateError(f"Malformed {cdx_alg} hex digest in {label}")
    return (cdx_alg, raw_hex.lower())


def _reject_excessive_toml_depth(
    text: str,
    max_depth: int = MAX_TOML_DEPTH,
    max_key_depth: int = MAX_TOML_KEY_DEPTH,
) -> None:
    """Reject untrusted TOML with excessive inline/table/dotted-key nesting."""
    depth = 0
    key_dot_depth = 0
    in_key_context = True
    i = 0
    n = len(text)
    in_comment = False
    quote_char: str | None = None
    triple = False

    while i < n:
        ch = text[i]
        if in_comment:
            if ch == "\n":
                in_comment = False
                in_key_context = True
                key_dot_depth = 0
            i += 1
            continue

        if quote_char is not None:
            if quote_char == '"' and ch == "\\":
                i += 2
                continue
            if triple:
                if text[i : i + 3] == quote_char * 3:
                    # Per TOML 1.0, a closing delimiter may contain 3 to 5 quotes
                    # (1 or 2 trailing quotes are literal content); 6+ is invalid.
                    run_len = 3
                    while i + run_len < n and text[i + run_len] == quote_char:
                        run_len += 1
                    if run_len >= 6:
                        raise GenerateError(
                            "Invalid TOML lockfile: excessive consecutive quotes"
                        )
                    quote_char = None
                    triple = False
                    i += run_len
                    continue
            elif ch == quote_char:
                quote_char = None
            i += 1
            continue

        if ch == "#":
            in_comment = True
            i += 1
            continue
        if ch in ('"', "'"):
            if text[i : i + 3] == ch * 3:
                quote_char = ch
                triple = True
                i += 3
            else:
                quote_char = ch
                triple = False
                i += 1
            continue
        if ch in "{[":
            depth += 1
            if depth > max_depth:
                raise GenerateError(
                    f"Invalid TOML lockfile: nesting depth exceeds {max_depth}"
                )
            key_dot_depth = 0
            in_key_context = True
        elif ch in "}]":
            if depth > 0:
                depth -= 1
            key_dot_depth = 0
            in_key_context = False
        elif ch == "=":
            in_key_context = False
            key_dot_depth = 0
        elif ch in (",", "\n"):
            in_key_context = True
            key_dot_depth = 0
        elif ch == "." and in_key_context:
            key_dot_depth += 1
            if key_dot_depth >= max_key_depth:
                raise GenerateError(
                    f"Invalid TOML lockfile: key nesting depth exceeds {max_key_depth}"
                )
        i += 1


def _parse_toml_strict(text: str, label: str) -> dict[str, Any]:
    """Parse TOML text with depth and error guards."""
    _reject_lockfile_control_chars(text, label)
    _reject_excessive_toml_depth(text)
    try:
        parsed = tomllib.loads(text)
    except (tomllib.TOMLDecodeError, RecursionError, ValueError) as exc:
        raise GenerateError(f"Invalid TOML in {label}: {exc}") from exc
    if not isinstance(parsed, dict):
        raise GenerateError(f"Expected TOML table at root of {label}")
    return parsed


def _make_npm_purl(name: str, version: str | None) -> tuple[str | None, str, str]:
    """Validate an npm package name and return (group, bare_name, canonical_purl)."""
    _reject_control_chars(name, "npm package name")
    if name != name.strip() or not name:
        raise GenerateError(f"Invalid npm package name: {name!r}")
    if "\\" in name:
        raise GenerateError(f"Invalid npm package name: {name!r}")

    if name.startswith("@"):
        parts = name.split("/")
        if len(parts) != 2 or not _NPM_SCOPE_RE.match(parts[0]) or not parts[1]:
            raise GenerateError(f"Invalid scoped npm package name: {name!r}")
        group = parts[0].lower()
        pkg_name = parts[1].lower()
        raw_purl = f"pkg:npm/{_encode_purl_seg(group)}/{_encode_purl_seg(pkg_name)}"
    else:
        if "/" in name:
            raise GenerateError(f"Invalid unscoped npm package name: {name!r}")
        group = None
        pkg_name = name.lower()
        raw_purl = f"pkg:npm/{_encode_purl_seg(pkg_name)}"

    if version is not None:
        _reject_control_chars(version, f"npm version for {name!r}")
        if not version or version != version.strip():
            raise GenerateError(f"Invalid npm version for {name!r}: {version!r}")
        raw_purl = f"{raw_purl}@{_encode_purl_seg(version)}"

    try:
        canonical = parse_purl(raw_purl).to_string()
    except PurlError as exc:
        raise GenerateError(f"Invalid npm purl for {name!r}: {exc}") from exc
    return (group, pkg_name, canonical)


def _make_pypi_purl(name: str, version: str | None) -> tuple[str, str]:
    """Validate a PyPI package name and return (normalized_name, canonical_purl)."""
    _reject_control_chars(name, "PyPI package name")
    if not name or name != name.strip():
        raise GenerateError(f"Invalid PyPI package name: {name!r}")
    raw_purl = f"pkg:pypi/{_encode_purl_seg(name)}"
    if version is not None:
        _reject_control_chars(version, f"PyPI version for {name!r}")
        if not version or version != version.strip():
            raise GenerateError(f"Invalid PyPI version for {name!r}: {version!r}")
        raw_purl = f"{raw_purl}@{_encode_purl_seg(version)}"
    try:
        parsed = parse_purl(raw_purl)
    except PurlError as exc:
        raise GenerateError(
            f"Invalid PyPI package name/version for {name!r}: {exc}"
        ) from exc
    return (parsed.name, parsed.to_string())


def _unescape_go_module_path(raw: str) -> str:
    """Unescape Go module proxy case encoding (``!a`` -> ``A``) and validate path."""
    _reject_control_chars(raw, "Go module path")
    if not raw or raw != raw.strip():
        raise GenerateError(f"Invalid Go module path: {raw!r}")
    if "\\" in raw or raw.startswith("/") or raw.endswith("/"):
        raise GenerateError(f"Invalid Go module path: {raw!r}")

    out: list[str] = []
    i = 0
    n = len(raw)
    while i < n:
        ch = raw[i]
        if ch == "!":
            if i + 1 >= n:
                raise GenerateError(f"Trailing '!' escape in Go module path: {raw!r}")
            nxt = raw[i + 1]
            if not ("a" <= nxt <= "z"):
                raise GenerateError(
                    f"Invalid '!' escape sequence '!{nxt}' in Go module path: {raw!r}"
                )
            out.append(nxt.upper())
            i += 2
        elif "A" <= ch <= "Z":
            raise GenerateError(
                f"Unescaped uppercase character {ch!r} not allowed in Go module path: {raw!r}"
            )
        else:
            out.append(ch)
            i += 1

    unescaped = "".join(out)
    for seg in unescaped.split("/"):
        if not seg or seg in (".", ".."):
            raise GenerateError(f"Invalid segment in Go module path: {raw!r}")
        if not _GO_MOD_SEGMENT_RE.match(seg):
            raise GenerateError(
                f"Invalid character in Go module path segment {seg!r}: {raw!r}"
            )
    return unescaped


def _make_go_purl(module_path: str, version: str) -> str:
    """Build and validate a canonical Go purl preserving module path casing."""
    encoded_path = "/".join(_encode_purl_seg(seg) for seg in module_path.split("/"))
    raw_purl = f"pkg:golang/{encoded_path}@{_encode_purl_seg(version)}"
    try:
        return parse_purl(raw_purl).to_string()
    except PurlError as exc:
        raise GenerateError(f"Invalid Go purl for {module_path!r}: {exc}") from exc


def _extract_root_component(
    name: Any, version: Any, label: str
) -> dict[str, Any] | None:
    if not isinstance(name, str):
        return None
    _reject_control_chars(name, f"{label} root name")
    stripped_name = name.strip()
    if not stripped_name:
        return None
    comp: dict[str, Any] = {"type": "application", "name": stripped_name}
    if isinstance(version, str):
        _reject_control_chars(version, f"{label} root version")
        stripped_ver = version.strip()
        if stripped_ver:
            comp["version"] = stripped_ver
    return comp


def generate_npm_bom(text: str) -> dict[str, Any]:
    """Generate a canonical CycloneDX 1.6 BOM from npm ``package-lock.json`` (v2/v3)."""
    data = strict_json_loads(text)
    if not isinstance(data, dict):
        raise GenerateError("package-lock.json root must be a JSON object")

    lock_version = data.get("lockfileVersion")
    if type(lock_version) is not int or lock_version not in (2, 3):
        raise GenerateError(
            f"Unsupported package-lock.json lockfileVersion: {lock_version!r} (expected 2 or 3)"
        )

    packages = data.get("packages")
    if not isinstance(packages, dict):
        raise GenerateError("package-lock.json must contain a 'packages' object")

    if "" in packages and not isinstance(packages[""], dict):
        raise GenerateError("package-lock.json packages[''] must be an object")
    root_entry = packages.get("")
    root_comp: dict[str, Any] | None = None
    if isinstance(root_entry, dict):
        root_comp = _extract_root_component(
            root_entry.get("name", data.get("name")),
            root_entry.get("version", data.get("version")),
            "npm",
        )
    else:
        root_comp = _extract_root_component(
            data.get("name"), data.get("version"), "npm"
        )

    drafts: dict[str, _ComponentDraft] = {}
    for pkg_path, entry in packages.items():
        if pkg_path == "":
            # Root self-exclusion.
            continue
        _reject_control_chars(pkg_path, "npm package path")
        if "\\" in pkg_path:
            raise GenerateError(
                f"Backslash not allowed in npm package path: {pkg_path!r}"
            )
        segments = pkg_path.split("/")
        if any(seg in ("", ".", "..") for seg in segments):
            raise GenerateError(f"Invalid npm package path: {pkg_path!r}")

        if not isinstance(entry, dict):
            raise GenerateError(f"npm package entry for {pkg_path!r} must be an object")

        # Skip workspace symlinks (link: true) and non-node_modules workspace entries.
        if entry.get("link") is True:
            continue
        if "node_modules" not in segments:
            continue

        last_nm_idx = max(i for i, seg in enumerate(segments) if seg == "node_modules")
        path_name_parts = segments[last_nm_idx + 1 :]
        if not path_name_parts:
            raise GenerateError(f"Missing package name in npm path: {pkg_path!r}")
        derived_name = "/".join(path_name_parts)

        raw_name = entry.get("name")
        if raw_name is not None:
            if not isinstance(raw_name, str):
                raise GenerateError(f"npm 'name' for {pkg_path!r} must be a string")
            pkg_name_raw = raw_name
        else:
            pkg_name_raw = derived_name

        raw_version = entry.get("version")
        if raw_version is not None:
            if not isinstance(raw_version, str):
                raise GenerateError(f"npm 'version' for {pkg_path!r} must be a string")
            version: str | None = raw_version
        else:
            version = None

        group, bare_name, purl = _make_npm_purl(pkg_name_raw, version)

        draft = drafts.get(purl)
        if draft is None:
            draft = _ComponentDraft(
                name=bare_name,
                group=group,
                version=version,
                purl=purl,
            )
            drafts[purl] = draft

        is_optional = entry.get("optional") is True
        is_dev = entry.get("dev") is True
        is_dev_optional = entry.get("devOptional") is True
        if is_optional or is_dev_optional:
            draft.saw_optional = True
        else:
            draft.saw_required = True
        if is_dev or is_dev_optional:
            draft.saw_dev = True
        else:
            draft.saw_prod = True

        integrity = entry.get("integrity")
        if integrity is not None:
            if not isinstance(integrity, str):
                raise GenerateError(
                    f"npm 'integrity' for {pkg_path!r} must be a string"
                )
            parsed_hashes = _parse_sri_hashes(
                integrity, f"npm integrity for {pkg_path!r}"
            )
            existing_by_alg = dict(draft.hashes)
            for alg, hex_digest in parsed_hashes:
                prev = existing_by_alg.get(alg)
                if prev is not None and prev != hex_digest:
                    raise GenerateError(
                        f"Conflicting {alg} integrity hashes for merged npm package {purl}"
                    )
            draft.hashes.update(parsed_hashes)

        resolved = entry.get("resolved")
        if resolved is not None:
            if not isinstance(resolved, str):
                raise GenerateError(f"npm 'resolved' for {pkg_path!r} must be a string")
            _reject_control_chars(resolved, f"npm resolved URL for {pkg_path!r}")
            if resolved.strip():
                safe_url = _sanitize_url(resolved, f"npm resolved URL for {pkg_path!r}")
                draft.properties.add(("sbvr:source:url", safe_url))

    components = [draft.to_cyclonedx() for draft in drafts.values()]
    return _build_bom(components, root_component=root_comp)


def _extract_uv_source_info(
    source: Any, label: str
) -> tuple[str | None, str | None, str | None]:
    """Return (source_type, source_value_sanitized, raw_kind) from a uv source table."""
    if source is None:
        return (None, None, None)
    if not isinstance(source, dict):
        raise GenerateError(f"uv 'source' must be a table in {label}")
    for key in ("virtual", "editable"):
        if key in source:
            val = source[key]
            if not isinstance(val, str):
                raise GenerateError(f"uv source.{key} must be a string in {label}")
            _reject_control_chars(val, f"{label} source.{key}")
            return (key, val.strip(), key)
    for key in ("directory", "path"):
        if key in source:
            val = source[key]
            if not isinstance(val, str):
                raise GenerateError(f"uv source.{key} must be a string in {label}")
            _reject_control_chars(val, f"{label} source.{key}")
            return (key, val.strip(), "local")
    for key in ("git", "url", "registry"):
        if key in source:
            val = source[key]
            if not isinstance(val, str):
                raise GenerateError(f"uv source.{key} must be a string in {label}")
            safe_url = _sanitize_url(val, f"{label} source.{key}")
            return (key, safe_url, "url")
    return (None, None, None)


def _collect_uv_dep_names(dep_section: Any, label: str) -> set[str]:
    names: set[str] = set()
    if dep_section is None:
        return names
    if isinstance(dep_section, list):
        for item in dep_section:
            if isinstance(item, dict) and isinstance(item.get("name"), str):
                norm_name, _ = _make_pypi_purl(item["name"], None)
                names.add(norm_name)
    elif isinstance(dep_section, dict):
        for group_name, entries in dep_section.items():
            if not isinstance(group_name, str):
                raise GenerateError(
                    f"uv dependency group name must be string in {label}"
                )
            _reject_control_chars(group_name, f"{label} group")
            names.update(_collect_uv_dep_names(entries, f"{label}.{group_name}"))
    return names


def generate_uv_bom(text: str) -> dict[str, Any]:
    """Generate a canonical CycloneDX 1.6 BOM from Python ``uv.lock``."""
    data = _parse_toml_strict(text, "uv.lock")
    lock_version = data.get("version")
    if type(lock_version) is not int or lock_version != 1:
        raise GenerateError(
            f"Unsupported uv.lock version: {lock_version!r} (expected integer 1)"
        )

    packages = data.get("package", [])
    if not isinstance(packages, list):
        raise GenerateError("uv.lock 'package' must be an array of tables")

    root_comp: dict[str, Any] | None = None
    prod_dep_names: set[str] = set()
    opt_dep_names: set[str] = set()
    dev_dep_names: set[str] = set()
    root_indices: set[int] = set()

    for idx, pkg in enumerate(packages):
        if not isinstance(pkg, dict):
            raise GenerateError(f"uv.lock package[{idx}] must be a table")
        source_type, source_val, source_kind = _extract_uv_source_info(
            pkg.get("source"), f"uv.lock package[{idx}]"
        )
        if source_kind in ("virtual", "editable") and source_val == ".":
            root_indices.add(idx)
            if root_comp is None:
                root_comp = _extract_root_component(
                    pkg.get("name"), pkg.get("version"), "uv"
                )
            prod_dep_names.update(
                _collect_uv_dep_names(
                    pkg.get("dependencies"), f"uv.lock package[{idx}].dependencies"
                )
            )
            opt_dep_names.update(
                _collect_uv_dep_names(
                    pkg.get("optional-dependencies"),
                    f"uv.lock package[{idx}].optional-dependencies",
                )
            )
            dev_dep_names.update(
                _collect_uv_dep_names(
                    pkg.get("dev-dependencies"),
                    f"uv.lock package[{idx}].dev-dependencies",
                )
            )

    drafts: dict[str, _ComponentDraft] = {}
    for idx, pkg in enumerate(packages):
        if idx in root_indices:
            continue
        raw_name = pkg.get("name")
        if not isinstance(raw_name, str):
            raise GenerateError(f"uv.lock package[{idx}] missing string 'name'")
        raw_version = pkg.get("version")
        if raw_version is not None and not isinstance(raw_version, str):
            raise GenerateError(f"uv.lock package[{idx}] 'version' must be a string")

        source_type, source_val, source_kind = _extract_uv_source_info(
            pkg.get("source"), f"uv.lock package[{idx}]"
        )
        # Skip non-root virtual workspaces (no distributed artifact).
        if source_kind == "virtual":
            continue

        norm_name, purl = _make_pypi_purl(raw_name, raw_version)
        draft = drafts.get(purl)
        if draft is None:
            draft = _ComponentDraft(
                name=norm_name,
                version=raw_version,
                purl=purl,
            )
            drafts[purl] = draft

        if norm_name in prod_dep_names:
            draft.saw_required = True
            draft.saw_prod = True
        elif norm_name in opt_dep_names:
            draft.saw_optional = True
            draft.saw_prod = True
        elif norm_name in dev_dep_names:
            draft.saw_optional = True
            draft.saw_dev = True

        if source_type is not None:
            draft.properties.add(("sbvr:source:type", source_type))
        if source_val is not None and source_kind == "url":
            draft.properties.add(("sbvr:source:url", source_val))
        elif source_val is not None and source_kind == "local":
            norm_local = _normalize_safe_local_path(
                source_val, f"uv.lock package[{idx}]"
            )
            draft.properties.add(("sbvr:source:path", norm_local))

        marker = pkg.get("marker")
        if marker is not None:
            if not isinstance(marker, str):
                raise GenerateError(f"uv.lock package[{idx}] 'marker' must be a string")
            _reject_control_chars(marker, f"uv.lock package[{idx}] marker")
            if marker.strip():
                draft.properties.add(("uv:marker", marker.strip()))

        sdist = pkg.get("sdist")
        if sdist is not None:
            if not isinstance(sdist, dict):
                raise GenerateError(f"uv.lock package[{idx}] 'sdist' must be a table")
            sdist_hash = sdist.get("hash")
            if sdist_hash is not None:
                if not isinstance(sdist_hash, str):
                    raise GenerateError(
                        f"uv.lock package[{idx}] sdist.hash must be a string"
                    )
                draft.hashes.add(
                    _parse_hex_hash(sdist_hash, f"uv.lock package[{idx}] sdist.hash")
                )
            sdist_url = sdist.get("url")
            if sdist_url is not None:
                if not isinstance(sdist_url, str):
                    raise GenerateError(
                        f"uv.lock package[{idx}] sdist.url must be a string"
                    )
                _sanitize_url(sdist_url, f"uv.lock package[{idx}] sdist.url")

        wheels = pkg.get("wheels")
        if wheels is not None:
            if not isinstance(wheels, list):
                raise GenerateError(f"uv.lock package[{idx}] 'wheels' must be a list")
            for w_idx, wheel in enumerate(wheels):
                if not isinstance(wheel, dict):
                    raise GenerateError(
                        f"uv.lock package[{idx}].wheels[{w_idx}] must be a table"
                    )
                w_hash = wheel.get("hash")
                if w_hash is not None:
                    if not isinstance(w_hash, str):
                        raise GenerateError(
                            f"uv.lock package[{idx}].wheels[{w_idx}].hash must be a string"
                        )
                    draft.hashes.add(
                        _parse_hex_hash(
                            w_hash, f"uv.lock package[{idx}].wheels[{w_idx}].hash"
                        )
                    )
                w_url = wheel.get("url")
                if w_url is not None:
                    if not isinstance(w_url, str):
                        raise GenerateError(
                            f"uv.lock package[{idx}].wheels[{w_idx}].url must be a string"
                        )
                    _sanitize_url(w_url, f"uv.lock package[{idx}].wheels[{w_idx}].url")

    components = [draft.to_cyclonedx() for draft in drafts.values()]
    return _build_bom(components, root_component=root_comp)


def generate_poetry_bom(text: str) -> dict[str, Any]:
    """Generate a canonical CycloneDX 1.6 BOM from Python ``poetry.lock``."""
    data = _parse_toml_strict(text, "poetry.lock")

    metadata = data.get("metadata")
    meta_files: dict[str, list[dict[str, Any]]] = {}
    if metadata is not None:
        if not isinstance(metadata, dict):
            raise GenerateError("poetry.lock 'metadata' must be a table")
        lock_ver = metadata.get("lock-version")
        if lock_ver is not None and not isinstance(lock_ver, str):
            raise GenerateError("poetry.lock metadata.lock-version must be a string")
        raw_meta_files = metadata.get("files")
        if raw_meta_files is not None:
            if not isinstance(raw_meta_files, dict):
                raise GenerateError("poetry.lock metadata.files must be a table")
            for k, v in raw_meta_files.items():
                if not isinstance(v, list):
                    raise GenerateError(
                        f"poetry.lock metadata.files[{k!r}] must be a list"
                    )
                meta_norm_name, _ = _make_pypi_purl(k, None)
                if meta_norm_name in meta_files:
                    raise GenerateError(
                        f"Duplicate PEP 503 key {meta_norm_name!r} in poetry.lock metadata.files"
                    )
                meta_files[meta_norm_name] = v

    packages = data.get("package", [])
    if not isinstance(packages, list):
        raise GenerateError("poetry.lock 'package' must be an array of tables")

    drafts: dict[str, _ComponentDraft] = {}
    for idx, pkg in enumerate(packages):
        if not isinstance(pkg, dict):
            raise GenerateError(f"poetry.lock package[{idx}] must be a table")
        raw_name = pkg.get("name")
        raw_version = pkg.get("version")
        if not isinstance(raw_name, str):
            raise GenerateError(f"poetry.lock package[{idx}] missing string 'name'")
        if not isinstance(raw_version, str):
            raise GenerateError(f"poetry.lock package[{idx}] missing string 'version'")

        norm_name, purl = _make_pypi_purl(raw_name, raw_version)
        draft = drafts.get(purl)
        if draft is None:
            draft = _ComponentDraft(
                name=norm_name,
                version=raw_version,
                purl=purl,
            )
            drafts[purl] = draft

        description = pkg.get("description")
        if description is not None:
            if not isinstance(description, str):
                raise GenerateError(
                    f"poetry.lock package[{idx}] 'description' must be a string"
                )
            _reject_control_chars(
                description, f"poetry.lock package[{idx}] description"
            )
            if draft.description is None and description.strip():
                draft.description = description.strip()

        is_optional = pkg.get("optional") is True
        groups_raw = pkg.get("groups")
        groups: list[str] = []
        if groups_raw is not None:
            if not isinstance(groups_raw, list):
                raise GenerateError(
                    f"poetry.lock package[{idx}] 'groups' must be a list"
                )
            for g in groups_raw:
                if not isinstance(g, str):
                    raise GenerateError(
                        f"poetry.lock package[{idx}] group entry must be a string"
                    )
                _reject_control_chars(g, f"poetry.lock package[{idx}] group")
                g_clean = g.strip()
                if g_clean:
                    groups.append(g_clean)
                    draft.properties.add(("poetry:group", g_clean))

        if is_optional or (groups and "main" not in groups):
            draft.saw_optional = True
        else:
            draft.saw_required = True

        if groups and "main" not in groups and "dev" in groups:
            draft.saw_dev = True
        else:
            draft.saw_prod = True

        markers = pkg.get("markers")
        if markers is not None:
            if not isinstance(markers, str):
                raise GenerateError(
                    f"poetry.lock package[{idx}] 'markers' must be a string"
                )
            _reject_control_chars(markers, f"poetry.lock package[{idx}] markers")
            if markers.strip():
                draft.properties.add(("poetry:marker", markers.strip()))

        source = pkg.get("source")
        if source is not None:
            if not isinstance(source, dict):
                raise GenerateError(
                    f"poetry.lock package[{idx}] 'source' must be a table"
                )
            src_type_raw = source.get("type")
            src_type: str | None = None
            if src_type_raw is not None:
                if not isinstance(src_type_raw, str):
                    raise GenerateError(
                        f"poetry.lock package[{idx}] source.type must be a string"
                    )
                _reject_control_chars(
                    src_type_raw, f"poetry.lock package[{idx}] source.type"
                )
                if src_type_raw.strip():
                    src_type = src_type_raw.strip().lower()
                    draft.properties.add(("sbvr:source:type", src_type))
            src_url = source.get("url")
            if src_url is not None:
                if not isinstance(src_url, str):
                    raise GenerateError(
                        f"poetry.lock package[{idx}] source.url must be a string"
                    )
                _reject_control_chars(src_url, f"poetry.lock package[{idx}] source.url")
                if src_url.strip():
                    if src_type in ("directory", "file"):
                        norm_local = _normalize_safe_local_path(
                            src_url, f"poetry.lock package[{idx}] source.url"
                        )
                        draft.properties.add(("sbvr:source:path", norm_local))
                    else:
                        safe_url = _sanitize_url(
                            src_url, f"poetry.lock package[{idx}] source.url"
                        )
                        draft.properties.add(("sbvr:source:url", safe_url))
            src_resolved_ref = source.get("resolved_reference")
            src_plain_ref = source.get("reference")
            if src_resolved_ref is not None and not isinstance(src_resolved_ref, str):
                raise GenerateError(
                    f"poetry.lock package[{idx}] source.resolved_reference must be a string"
                )
            if src_plain_ref is not None and not isinstance(src_plain_ref, str):
                raise GenerateError(
                    f"poetry.lock package[{idx}] source.reference must be a string"
                )
            src_ref = src_resolved_ref or src_plain_ref
            if src_ref is not None:
                _reject_control_chars(
                    src_ref, f"poetry.lock package[{idx}] source.reference"
                )
                if src_ref.strip():
                    draft.properties.add(("poetry:source:reference", src_ref.strip()))

        # Hashes from package.files (Poetry 1.5+/2.x) or metadata.files (Poetry 1.x).
        pkg_files = pkg.get("files")
        file_entries: list[Any] = []
        if pkg_files is not None:
            if not isinstance(pkg_files, list):
                raise GenerateError(
                    f"poetry.lock package[{idx}] 'files' must be a list"
                )
            file_entries.extend(pkg_files)
        elif norm_name in meta_files:
            file_entries.extend(meta_files[norm_name])

        for f_idx, fentry in enumerate(file_entries):
            if not isinstance(fentry, dict):
                raise GenerateError(
                    f"poetry.lock package[{idx}].files[{f_idx}] must be a table"
                )
            f_hash = fentry.get("hash")
            if f_hash is not None:
                if not isinstance(f_hash, str):
                    raise GenerateError(
                        f"poetry.lock package[{idx}].files[{f_idx}].hash must be a string"
                    )
                draft.hashes.add(
                    _parse_hex_hash(
                        f_hash, f"poetry.lock package[{idx}].files[{f_idx}].hash"
                    )
                )

    components = [draft.to_cyclonedx() for draft in drafts.values()]
    return _build_bom(components)


def _validate_go_h1_hash(raw_hash: str, line_no: int) -> str:
    """Validate strict Go ``h1:<43 b64 chars>=`` SHA-256 dirhash format."""
    match = _GO_H1_RE.match(raw_hash)
    if match is None:
        raise GenerateError(f"Malformed go.sum hash on line {line_no}: {raw_hash!r}")
    payload = match.group(1)
    try:
        decoded = base64.b64decode(payload.encode("ascii"), validate=True)
    except (binascii.Error, ValueError) as exc:
        raise GenerateError(f"Invalid base64 go.sum hash on line {line_no}") from exc
    if len(decoded) != 32 or base64.b64encode(decoded).decode("ascii") != payload:
        raise GenerateError(f"Non-canonical go.sum h1 hash on line {line_no}")
    return raw_hash


def generate_go_bom(text: str) -> dict[str, Any]:
    """Generate a canonical CycloneDX 1.6 BOM from Go ``go.sum``."""
    _reject_lockfile_control_chars(text, "go.sum")
    normalized_text = text.replace("\r\n", "\n")
    if "\r" in normalized_text:
        raise GenerateError("Bare CR line ending not allowed in go.sum")
    if any(ch in normalized_text for ch in ("\x85", "\u2028", "\u2029")):
        raise GenerateError("Non-ASCII line separator not allowed in go.sum")
    _check_line_count(normalized_text, "go.sum")
    lines = normalized_text.split("\n")
    if lines and lines[-1] == "":
        lines.pop()

    # Map (unescaped_module_path, base_version) -> {"zip": h1, "gomod": h1}
    modules: dict[tuple[str, str], dict[str, str]] = {}

    for line_no, line in enumerate(lines, start=1):
        if line == "":
            continue
        if line != line.strip():
            raise GenerateError(
                f"Leading or trailing whitespace not allowed in go.sum line {line_no}"
            )
        if "\t" in line:
            raise GenerateError(f"Tab character not allowed in go.sum line {line_no}")

        parts = line.split(" ")
        if len(parts) != 3:
            raise GenerateError(
                f"Malformed go.sum line {line_no}: expected exactly 3 space-separated fields"
            )
        raw_mod, raw_ver, raw_hash = parts
        mod_path = _unescape_go_module_path(raw_mod)

        is_gomod = False
        if raw_ver.endswith("/go.mod"):
            is_gomod = True
            base_ver = raw_ver[: -len("/go.mod")]
        else:
            base_ver = raw_ver

        if not _GO_VERSION_RE.match(base_ver):
            raise GenerateError(
                f"Malformed go.sum version on line {line_no}: {raw_ver!r}"
            )

        validated_hash = _validate_go_h1_hash(raw_hash, line_no)

        key = (mod_path, base_ver)
        kind = "gomod" if is_gomod else "zip"
        entry = modules.setdefault(key, {})
        existing = entry.get(kind)
        if existing is not None and existing != validated_hash:
            raise GenerateError(
                f"Conflicting go.sum {kind} hash for {mod_path}@{base_ver} on line {line_no}"
            )
        entry[kind] = validated_hash

    components: list[dict[str, Any]] = []
    for (mod_path, base_ver), hashes in sorted(modules.items()):
        purl = _make_go_purl(mod_path, base_ver)
        props: list[dict[str, str]] = []
        if "zip" in hashes:
            props.append({"name": "go:sum:h1", "value": hashes["zip"]})
        if "gomod" in hashes:
            props.append({"name": "go:sum:go-mod-h1", "value": hashes["gomod"]})
        comp: dict[str, Any] = {
            "type": "library",
            "name": mod_path,
            "version": base_ver,
            "purl": purl,
            "bom-ref": purl,
            "properties": props,
        }
        components.append(comp)

    return _build_bom(components)


def generate_bom_from_text(text: str, fmt: str) -> dict[str, Any]:
    """Dispatch lockfile text to the corresponding CycloneDX 1.6 generator."""
    if fmt == "npm":
        return generate_npm_bom(text)
    if fmt == "uv":
        return generate_uv_bom(text)
    if fmt == "poetry":
        return generate_poetry_bom(text)
    if fmt == "go":
        return generate_go_bom(text)
    raise GenerateError(
        f"Unsupported lockfile format {fmt!r}; expected one of: {', '.join(SUPPORTED_FORMATS)}"
    )


def generate_bom_from_lockfile(
    lockfile_path: Path | str,
    fmt: str = "auto",
    *,
    max_bytes: int = MAX_LOCKFILE_BYTES,
) -> dict[str, Any]:
    """Safely read a lockfile and generate a canonical CycloneDX 1.6 BOM."""
    resolved_fmt = detect_lockfile_format(lockfile_path) if fmt == "auto" else fmt
    if resolved_fmt not in SUPPORTED_FORMATS:
        raise GenerateError(
            f"Unsupported lockfile format {resolved_fmt!r}; expected one of: auto, {', '.join(SUPPORTED_FORMATS)}"
        )
    text = read_lockfile_text(lockfile_path, "--lockfile", max_bytes=max_bytes)
    try:
        return generate_bom_from_text(text, resolved_fmt)
    except (JsonParseError, BomValidationError, PurlError) as exc:
        raise GenerateError(
            f"Failed to generate SBOM from {lockfile_path}: {exc}"
        ) from exc


def validate_image_ref(image_ref: str) -> str:
    """Strictly validate a container image reference to prevent option/shell injection."""
    if not isinstance(image_ref, str):
        raise GenerateError("Image reference must be a string")
    _reject_control_chars(image_ref, "--image")
    if image_ref != image_ref.strip() or not image_ref:
        raise GenerateError(f"Invalid container image reference: {image_ref!r}")
    if image_ref.startswith("-"):
        raise GenerateError(
            f"Container image reference must not start with '-': {image_ref!r}"
        )
    if _SYFT_SOURCE_SCHEME_RE.match(image_ref):
        raise GenerateError(
            f"Source scheme prefix not allowed in --image reference: {image_ref!r}"
        )
    if not _IMAGE_REF_RE.match(image_ref):
        raise GenerateError(f"Invalid container image reference: {image_ref!r}")
    ref_path = image_ref.split("@", 1)[0]
    if ".." in ref_path.split("/"):
        raise GenerateError(
            f"Path traversal '..' not allowed in --image reference: {image_ref!r}"
        )
    return image_ref


def _strip_volatile_syft_properties(obj: dict[str, Any]) -> None:
    """Remove known volatile Syft timestamp properties from a CycloneDX object."""
    props = obj.get("properties")
    if isinstance(props, list):
        filtered = [
            p
            for p in props
            if isinstance(p, dict) and p.get("name") not in _VOLATILE_SYFT_PROPS
        ]
        if filtered:
            obj["properties"] = filtered
        else:
            obj.pop("properties", None)


def _syft_canonical_payload_key(comp: dict[str, Any]) -> str:
    """Build a canonical JSON string of a component excluding volatile bom-ref/timestamps."""
    snapshot: dict[str, Any] = {}
    for key, val in comp.items():
        if key == "bom-ref":
            continue
        if key == "properties" and isinstance(val, list):
            filtered = sorted(
                (
                    p
                    for p in val
                    if isinstance(p, dict) and p.get("name") not in _VOLATILE_SYFT_PROPS
                ),
                key=lambda p: (p.get("name", ""), p.get("value", "")),
            )
            if filtered:
                snapshot[key] = filtered
        elif key == "hashes" and isinstance(val, list):
            snapshot[key] = sorted(
                val, key=lambda h: (h.get("alg", ""), h.get("content", ""))
            )
        elif key == "tags" and isinstance(val, list):
            snapshot[key] = sorted(val)
        elif key == "components" and isinstance(val, list):
            snapshot[key] = sorted(
                (_syft_canonical_payload_key(c) for c in val if isinstance(c, dict))
            )
        else:
            snapshot[key] = val
    return canonical_json(snapshot)


def _syft_component_sort_key(comp: dict[str, Any]) -> tuple[str, ...]:
    """Total deterministic sort key including canonical payload tie-breaker."""
    return (
        comp.get("purl") or "",
        comp.get("group") or "",
        comp.get("name") or "",
        comp.get("version") or "",
        comp.get("type") or "",
        _syft_canonical_payload_key(comp),
    )


def _deterministic_bom_ref(component: dict[str, Any], index: int) -> str:
    """Compute a stable, content-derived CycloneDX bom-ref."""
    basis = {
        "group": component.get("group") or "",
        "name": component.get("name") or "",
        "payload": _syft_canonical_payload_key(component),
        "purl": component.get("purl") or "",
        "type": component.get("type") or "",
        "version": component.get("version") or "",
        "index": index,
    }
    digest = hashlib.sha256(canonical_json(basis).encode("utf-8")).hexdigest()[:16]
    return f"ref-{digest}"


def _canonicalize_syft_purls_and_strip(comp: dict[str, Any]) -> None:
    """Recursively canonicalize purls and strip volatile Syft properties."""
    if isinstance(comp.get("purl"), str):
        try:
            comp["purl"] = canonicalize_purl(comp["purl"])
        except PurlError as exc:
            raise GenerateError(
                f"Invalid purl in Syft CycloneDX output: {exc}"
            ) from exc
    _strip_volatile_syft_properties(comp)
    nested = comp.get("components")
    if isinstance(nested, list):
        for child in nested:
            if isinstance(child, dict):
                _canonicalize_syft_purls_and_strip(child)


def _rewrite_syft_component_refs(bom: dict[str, Any]) -> None:
    """Replace volatile Syft bom-refs deterministically and update dependencies."""
    ref_map: dict[str, str] = {}
    seen_old_refs: set[str] = set()
    counter_by_key: dict[str, int] = {}

    def _visit(comp: dict[str, Any]) -> None:
        key_basis = canonical_json(
            {
                "group": comp.get("group") or "",
                "name": comp.get("name") or "",
                "purl": comp.get("purl") or "",
                "type": comp.get("type") or "",
                "version": comp.get("version") or "",
            }
        )
        idx = counter_by_key.get(key_basis, 0)
        counter_by_key[key_basis] = idx + 1
        old_ref = comp.get("bom-ref")
        if isinstance(old_ref, str) and old_ref:
            if old_ref in seen_old_refs:
                raise GenerateError(
                    f"Duplicate bom-ref {old_ref!r} in Syft CycloneDX output"
                )
            seen_old_refs.add(old_ref)
        new_ref = _deterministic_bom_ref(comp, idx)
        if isinstance(old_ref, str) and old_ref:
            ref_map[old_ref] = new_ref
        comp["bom-ref"] = new_ref

        nested = comp.get("components")
        if isinstance(nested, list):
            nested.sort(key=_syft_component_sort_key)
            for child in nested:
                if isinstance(child, dict):
                    _visit(child)

    _strip_volatile_syft_properties(bom)

    meta = bom.get("metadata")
    if isinstance(meta, dict):
        meta.pop("timestamp", None)
        _strip_volatile_syft_properties(meta)
        if isinstance(meta.get("component"), dict):
            _canonicalize_syft_purls_and_strip(meta["component"])
            _visit(meta["component"])
        if not meta:
            bom.pop("metadata", None)

    comps = bom.get("components")
    if isinstance(comps, list):
        for comp in comps:
            if isinstance(comp, dict):
                _canonicalize_syft_purls_and_strip(comp)
        comps.sort(key=_syft_component_sort_key)
        for comp in comps:
            if isinstance(comp, dict):
                _visit(comp)

    deps = bom.get("dependencies")
    if isinstance(deps, list):
        rewritten: list[dict[str, Any]] = []
        for dep in deps:
            if not isinstance(dep, dict):
                continue
            ref = dep.get("ref")
            if isinstance(ref, str):
                new_dep: dict[str, Any] = {"ref": ref_map.get(ref, ref)}
                depends_on = dep.get("dependsOn")
                if isinstance(depends_on, list):
                    new_dep["dependsOn"] = sorted(
                        {ref_map.get(d, d) for d in depends_on if isinstance(d, str)}
                    )
                provides = dep.get("provides")
                if isinstance(provides, list):
                    new_dep["provides"] = sorted(
                        {ref_map.get(p, p) for p in provides if isinstance(p, str)}
                    )
                rewritten.append(new_dep)
        bom["dependencies"] = rewritten


def normalize_syft_cyclonedx_json(raw_text: str) -> dict[str, Any]:
    """Normalize Syft CycloneDX 1.6 JSON output by stripping volatile fields.

    Validates structure against CycloneDX 1.6 before rewriting, strips
    wall-clock ``metadata.timestamp``, volatile Syft timestamp properties across
    root/metadata/components, and random/package-id ``bom-ref`` values (with
    deterministic payload tie-breaking and dependency graph rewrite), then
    computes a deterministic UUIDv5 ``serialNumber``.
    """
    _reject_lockfile_control_chars(raw_text, "Syft output")
    try:
        parsed = strict_json_loads(raw_text)
    except JsonParseError as exc:
        raise GenerateError(f"Invalid JSON from Syft: {exc}") from exc

    if not isinstance(parsed, dict):
        raise GenerateError("Syft CycloneDX output must be a JSON object")
    if parsed.get("bomFormat") != "CycloneDX" or parsed.get("specVersion") != "1.6":
        raise GenerateError(
            "Expected CycloneDX 1.6 JSON from Syft "
            f"(got bomFormat={parsed.get('bomFormat')!r}, specVersion={parsed.get('specVersion')!r})"
        )

    pre_errors = validate_bom(parsed)
    if pre_errors:
        raise GenerateError(
            "Invalid Syft CycloneDX 1.6 input:\n" + "\n".join(pre_errors)
        )

    parsed.pop("serialNumber", None)
    _rewrite_syft_component_refs(parsed)

    try:
        return normalize_bom(parsed)
    except (BomValidationError, PurlError) as exc:
        raise GenerateError(f"Normalized Syft SBOM failed validation: {exc}") from exc


def _run_bounded_subprocess(
    cmd: list[str],
    *,
    timeout: int,
    max_stdout_bytes: int,
    max_stderr_bytes: int,
) -> tuple[int, bytes, bytes]:
    """Execute ``cmd`` without a shell while bounding stdout and stderr memory."""
    proc = subprocess.Popen(
        cmd,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        shell=False,
    )
    stdout_chunks: list[bytes] = []
    stderr_chunks: list[bytes] = []
    stdout_overflow = threading.Event()
    stderr_truncated = threading.Event()

    def _read_stdout() -> None:
        assert proc.stdout is not None
        total = 0
        while True:
            chunk = proc.stdout.read(_READ_CHUNK_SIZE)
            if not chunk:
                break
            total += len(chunk)
            if total > max_stdout_bytes:
                stdout_overflow.set()
                try:
                    proc.kill()
                except OSError:
                    pass
                return
            stdout_chunks.append(chunk)

    def _read_stderr() -> None:
        assert proc.stderr is not None
        total = 0
        while True:
            chunk = proc.stderr.read(_READ_CHUNK_SIZE)
            if not chunk:
                break
            if total < max_stderr_bytes:
                keep = max_stderr_bytes - total
                stderr_chunks.append(chunk[:keep])
                total += min(len(chunk), keep)
            if len(chunk) > 0 and total >= max_stderr_bytes:
                stderr_truncated.set()

    t_out = threading.Thread(target=_read_stdout, daemon=True)
    t_err = threading.Thread(target=_read_stderr, daemon=True)
    t_out.start()
    t_err.start()

    try:
        returncode = proc.wait(timeout=timeout)
    except subprocess.TimeoutExpired as exc:
        try:
            proc.kill()
        except OSError:
            pass
        proc.wait(timeout=5)
        raise GenerateError(f"Syft {SYFT_VERSION} timed out after {timeout}s") from exc
    finally:
        t_out.join(timeout=5)
        t_err.join(timeout=5)
        if proc.stdout is not None:
            proc.stdout.close()
        if proc.stderr is not None:
            proc.stderr.close()

    if stdout_overflow.is_set():
        raise GenerateError(
            f"Syft output exceeds maximum size limit ({max_stdout_bytes} bytes)"
        )
    return (returncode, b"".join(stdout_chunks), b"".join(stderr_chunks))


def generate_bom_from_image(
    image_ref: str,
    *,
    docker_path: str | None = None,
    runner: Callable[..., subprocess.CompletedProcess[bytes]] | None = None,
    timeout: int = DEFAULT_SYFT_TIMEOUT_SECONDS,
) -> dict[str, Any]:
    """Generate a normalized CycloneDX 1.6 BOM from a container image via pinned Syft.

    Requires Docker and executes ``anchore/syft:v1.57.0`` without a shell with
    bounded incremental stdout/stderr capture. Fails closed (``GenerateError``,
    exit code 2) when Docker is unavailable.
    """
    validated_ref = validate_image_ref(image_ref)
    resolved_docker = docker_path if docker_path is not None else shutil.which("docker")
    if not resolved_docker:
        raise GenerateError(
            f"Docker is not available for Syft {SYFT_VERSION} passthrough ({SYFT_IMAGE}). "
            "Install Docker or generate from a lockfile using --lockfile <path>."
        )

    cmd = [
        resolved_docker,
        "run",
        "--rm",
        SYFT_IMAGE,
        "scan",
        "-o",
        "cyclonedx-json@1.6",
        "--",
        validated_ref,
    ]
    if runner is not None:
        try:
            proc = runner(
                cmd,
                capture_output=True,
                check=False,
                shell=False,
                timeout=timeout,
            )
        except (OSError, subprocess.SubprocessError) as exc:
            raise GenerateError(f"Failed to execute Syft via Docker: {exc}") from exc
        returncode = proc.returncode
        stdout_bytes = proc.stdout
        stderr_bytes = proc.stderr[:MAX_SYFT_STDERR_BYTES]
    else:
        try:
            returncode, stdout_bytes, stderr_bytes = _run_bounded_subprocess(
                cmd,
                timeout=timeout,
                max_stdout_bytes=MAX_SYFT_OUTPUT_BYTES,
                max_stderr_bytes=MAX_SYFT_STDERR_BYTES,
            )
        except GenerateError:
            raise
        except (OSError, subprocess.SubprocessError) as exc:
            raise GenerateError(f"Failed to execute Syft via Docker: {exc}") from exc

    if returncode != 0:
        stderr_text = stderr_bytes.decode("utf-8", errors="replace").strip()
        if len(stderr_text) > 512:
            stderr_text = stderr_text[:512] + "..."
        raise GenerateError(
            f"Syft {SYFT_VERSION} exited with status {returncode}: {stderr_text}"
        )

    if len(stdout_bytes) > MAX_SYFT_OUTPUT_BYTES:
        raise GenerateError(
            f"Syft output exceeds maximum size limit ({MAX_SYFT_OUTPUT_BYTES} bytes)"
        )
    try:
        raw_text = stdout_bytes.decode("utf-8", errors="strict")
    except UnicodeDecodeError as exc:
        raise GenerateError(f"Invalid UTF-8 output from Syft: {exc}") from exc

    return normalize_syft_cyclonedx_json(raw_text)
