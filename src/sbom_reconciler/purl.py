"""Package-URL (purl) parser and canonicalizer per purl-spec v1.1.1 (ECMA-427)."""

from __future__ import annotations

import re
from dataclasses import dataclass
from urllib.parse import quote, unquote

_TYPE_RE = re.compile(r"^[a-z][a-z0-9.+-]*$")
_QUALIFIER_KEY_RE = re.compile(r"^[a-z_][a-z0-9._-]*$")
_PYPI_NAME_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?$")
_PEP503_SEP_RE = re.compile(r"[-_.]+")
_HEX_CHARS = frozenset("0123456789abcdefABCDEF")


class PurlError(ValueError):
    """Raised when a Package-URL string violates purl-spec v1.1.1."""


def _has_control_chars(text: str) -> bool:
    """Return True if text contains ASCII control characters (0x00-0x1F or 0x7F)."""
    return any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in text)


def _strict_unquote(value: str, field_name: str) -> str:
    """Percent-decode a purl component strictly as UTF-8, rejecting bad escapes/controls."""
    if _has_control_chars(value):
        raise PurlError(f"Control character not allowed in purl {field_name}")

    idx = 0
    length = len(value)
    while idx < length:
        if value[idx] == "%":
            if (
                idx + 2 >= length
                or value[idx + 1] not in _HEX_CHARS
                or value[idx + 2] not in _HEX_CHARS
            ):
                raise PurlError(
                    f"Invalid percent-encoding in purl {field_name}: {value!r}"
                )
            idx += 3
        else:
            idx += 1

    try:
        decoded = unquote(value, encoding="utf-8", errors="strict")
    except UnicodeDecodeError as exc:
        raise PurlError(f"Invalid UTF-8 sequence in purl {field_name}: {exc}") from exc

    if _has_control_chars(decoded):
        raise PurlError(
            f"Control character after percent-decoding not allowed in purl {field_name}"
        )
    return decoded


def _encode_component(value: str) -> str:
    """Percent-encode a purl component per purl-spec v1.1.1.

    RFC 3986 unreserved characters (A-Z, a-z, 0-9, '-', '.', '_', '~') and ':'
    are left unencoded; reserved delimiters (including '@', '/', '?', '#', '=',
    '&', '%', '+') are encoded with uppercase hex digits.
    """
    return quote(value, safe=":")


@dataclass(frozen=True)
class PackageURL:
    """Immutable canonical representation of a Package-URL (ECMA-427)."""

    type: str
    name: str
    namespace: str | None = None
    version: str | None = None
    qualifiers: tuple[tuple[str, str], ...] = ()
    subpath: str | None = None

    def qualifiers_dict(self) -> dict[str, str]:
        """Return qualifiers as an ordered dictionary."""
        return dict(self.qualifiers)

    def to_string(self) -> str:
        """Render this PackageURL in canonical purl-spec v1.1.1 form."""
        parts = [f"pkg:{self.type}/"]
        if self.namespace:
            encoded_ns = "/".join(
                _encode_component(seg) for seg in self.namespace.split("/")
            )
            parts.append(f"{encoded_ns}/")
        parts.append(_encode_component(self.name))
        if self.version is not None:
            parts.append(f"@{_encode_component(self.version)}")
        if self.qualifiers:
            encoded_pairs = "&".join(
                f"{key}={_encode_component(val)}" for key, val in self.qualifiers
            )
            parts.append(f"?{encoded_pairs}")
        if self.subpath is not None:
            encoded_sp = "/".join(
                _encode_component(seg) for seg in self.subpath.split("/")
            )
            parts.append(f"#{encoded_sp}")
        return "".join(parts)

    def __str__(self) -> str:
        return self.to_string()


def _normalize_subpath(raw_subpath: str) -> str:
    """Validate and normalize a purl subpath, rejecting '..' and empty segments."""
    if raw_subpath == "":
        raise PurlError("Empty subpath after '#' is not allowed")

    stripped = raw_subpath.strip("/")
    if stripped == "":
        raise PurlError("Empty subpath after normalization is not allowed")

    normalized_segments: list[str] = []
    for raw_seg in stripped.split("/"):
        if raw_seg == "":
            raise PurlError(f"Empty segment in purl subpath: {raw_subpath!r}")
        decoded = _strict_unquote(raw_seg, "subpath")
        if "/" in decoded or "\\" in decoded:
            raise PurlError(
                f"Path separator not allowed inside subpath segment: {decoded!r}"
            )
        if decoded == "..":
            raise PurlError(
                f"Parent traversal '..' not allowed in purl subpath: {raw_subpath!r}"
            )
        if decoded == ".":
            continue
        if decoded == "":
            raise PurlError(f"Empty segment in purl subpath: {raw_subpath!r}")
        normalized_segments.append(decoded)

    if not normalized_segments:
        raise PurlError(f"Subpath resolves to empty path: {raw_subpath!r}")

    return "/".join(normalized_segments)


def _normalize_qualifiers(raw_qualifiers: str) -> tuple[tuple[str, str], ...]:
    """Parse, validate, drop empty values, and sort purl qualifiers."""
    if raw_qualifiers == "":
        return ()

    seen_keys: set[str] = set()
    items: list[tuple[str, str]] = []
    for pair in raw_qualifiers.split("&"):
        if pair == "":
            continue
        if "=" not in pair:
            raise PurlError(f"Malformed qualifier missing '=': {pair!r}")
        raw_key, raw_value = pair.split("=", 1)
        key = raw_key.lower()
        if not _QUALIFIER_KEY_RE.fullmatch(key):
            raise PurlError(f"Invalid qualifier key: {raw_key!r}")
        if key in seen_keys:
            raise PurlError(f"Duplicate qualifier key: {key!r}")
        seen_keys.add(key)
        value = _strict_unquote(raw_value, f"qualifier '{key}'")
        if value == "":
            continue
        items.append((key, value))

    items.sort(key=lambda kv: kv[0])
    return tuple(items)


def _normalize_ecosystem_name(
    pkg_type: str,
    namespace_segments: list[str],
    name: str,
) -> tuple[str | None, str]:
    """Apply ecosystem-specific case, namespace, and separator normalization rules.

    Note: for ``npm``, an unencoded leading ``@scope`` with an explicit ``@version``
    (e.g. ``pkg:npm/@Scope/Pkg@1.0.0``) is normalized to canonical ``%40scope`` form;
    bare ``@``/``%40`` scopes and multi-segment npm namespaces are rejected.
    """
    if pkg_type == "npm":
        if len(namespace_segments) > 1:
            raise PurlError("npm purls allow at most one scope namespace segment")
        norm_ns: list[str] = []
        if namespace_segments:
            scope = namespace_segments[0].lower()
            if not scope.startswith("@") or len(scope) < 2:
                raise PurlError(
                    f"Invalid npm scope namespace {namespace_segments[0]!r}; expected '@<scope>'"
                )
            norm_ns = [scope]
        norm_name = name.lower()
    elif pkg_type == "pypi":
        if namespace_segments:
            raise PurlError("PyPI purls must not specify a namespace")
        if not _PYPI_NAME_RE.fullmatch(name):
            raise PurlError(f"Invalid PyPI package name per PEP 503: {name!r}")
        norm_ns = []
        norm_name = _PEP503_SEP_RE.sub("-", name).lower()
    elif pkg_type == "maven":
        if not namespace_segments:
            raise PurlError("Maven purls require a groupId namespace")
        # Maven groupId/artifactId preserve casing.
        norm_ns = namespace_segments
        norm_name = name
    elif pkg_type == "golang":
        # Go module paths preserve casing (see purl-spec#308).
        norm_ns = namespace_segments
        norm_name = name
    else:
        norm_ns = namespace_segments
        norm_name = name

    namespace = "/".join(norm_ns) if norm_ns else None
    return namespace, norm_name


def parse_purl(raw: str) -> PackageURL:
    """Parse and canonicalize a Package-URL string per purl-spec v1.1.1 (ECMA-427)."""
    if not isinstance(raw, str):
        raise PurlError("purl must be a string")
    if not raw:
        raise PurlError("purl must not be empty")
    if raw != raw.strip():
        raise PurlError(f"Leading or trailing whitespace not allowed in purl: {raw!r}")
    if _has_control_chars(raw):
        raise PurlError("Control character not allowed in purl")

    remainder = raw

    # Step 1: Subpath (split once from right on '#')
    subpath: str | None = None
    if "#" in remainder:
        remainder, raw_subpath = remainder.rsplit("#", 1)
        subpath = _normalize_subpath(raw_subpath)

    # Step 2: Qualifiers (split once from right on '?')
    qualifiers: tuple[tuple[str, str], ...] = ()
    if "?" in remainder:
        remainder, raw_qualifiers = remainder.rsplit("?", 1)
        qualifiers = _normalize_qualifiers(raw_qualifiers)

    # Step 3: Scheme (split once from left on ':')
    if ":" not in remainder:
        raise PurlError(f"Missing scheme separator ':' in purl: {raw!r}")
    scheme, remainder = remainder.split(":", 1)
    if scheme.lower() != "pkg":
        raise PurlError(f"Unsupported purl scheme {scheme!r}; expected 'pkg'")

    # Step 4: Strip leading '/' after scheme
    remainder = remainder.lstrip("/")

    # Step 5: Type (split once from left on '/')
    if "/" not in remainder:
        raise PurlError(f"Missing type/name separator '/' in purl: {raw!r}")
    raw_type, remainder = remainder.split("/", 1)
    pkg_type = raw_type.lower()
    if not _TYPE_RE.fullmatch(pkg_type):
        raise PurlError(f"Invalid purl type: {raw_type!r}")

    # Step 6: Version (split once from right on '@')
    version: str | None = None
    if "@" in remainder:
        name_part, raw_version = remainder.rsplit("@", 1)
        if "/" in raw_version:
            raise PurlError(
                f"Unencoded '/' not allowed in purl version (encode scoped '@' as '%40'): {raw!r}"
            )
        version = _strict_unquote(raw_version, "version")
        if version == "":
            raise PurlError(f"Empty version after '@' in purl: {raw!r}")
    else:
        name_part = remainder

    # Step 7: Namespace and Name
    name_part = name_part.strip("/")
    if not name_part:
        raise PurlError(f"Missing package name in purl: {raw!r}")

    raw_segments = name_part.split("/")
    decoded_segments: list[str] = []
    for seg in raw_segments:
        if seg == "":
            raise PurlError(f"Empty segment in purl namespace/name: {raw!r}")
        decoded = _strict_unquote(seg, "namespace/name")
        if decoded == "":
            raise PurlError(f"Empty segment in purl namespace/name: {raw!r}")
        if "/" in decoded or "\\" in decoded:
            raise PurlError(
                f"Path separator not allowed inside namespace/name segment: {decoded!r}"
            )
        decoded_segments.append(decoded)

    ns_segments = decoded_segments[:-1]
    name = decoded_segments[-1]

    # Step 8: Ecosystem-specific normalization
    namespace, norm_name = _normalize_ecosystem_name(pkg_type, ns_segments, name)

    return PackageURL(
        type=pkg_type,
        namespace=namespace,
        name=norm_name,
        version=version,
        qualifiers=qualifiers,
        subpath=subpath,
    )


def canonicalize_purl(raw: str) -> str:
    """Parse a Package-URL string and return its canonical v1.1.1 string form."""
    return parse_purl(raw).to_string()
