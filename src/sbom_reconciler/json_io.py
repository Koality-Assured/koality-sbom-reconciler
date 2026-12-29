"""Strict RFC 8259 JSON parsing and deterministic serialization helpers."""

from __future__ import annotations

import json
import math
from typing import Any


class JsonParseError(ValueError):
    """Raised when input JSON violates strict RFC 8259 parsing rules."""


MAX_JSON_DEPTH = 128


def _has_lone_surrogate(text: str) -> bool:
    """Return True if ``text`` contains any UTF-16 lone surrogate code point."""
    return any(0xD800 <= ord(ch) <= 0xDFFF for ch in text)


def _reject_lone_surrogates(value: Any) -> None:
    """Iteratively reject lone UTF-16 surrogates in parsed JSON keys and strings."""
    stack = [value]
    while stack:
        current = stack.pop()
        if isinstance(current, str):
            if _has_lone_surrogate(current):
                raise JsonParseError(
                    "Invalid JSON input: lone UTF-16 surrogate not allowed"
                )
        elif isinstance(current, dict):
            for key, item in current.items():
                stack.append(key)
                stack.append(item)
        elif isinstance(current, list):
            stack.extend(current)


def _parse_finite_float(raw: str) -> float:
    """Parse a JSON float while rejecting numeric overflow to +/-Infinity."""
    value = float(raw)
    if not math.isfinite(value):
        raise JsonParseError(f"Non-finite JSON number not allowed: {raw!r}")
    return value


def _reject_excessive_depth(text: str, max_depth: int = MAX_JSON_DEPTH) -> None:
    """Reject JSON with structural nesting deeper than ``max_depth``.

    Python 3.12+ raises the effective C recursion limit in ``_json``, so relying
    solely on ``RecursionError`` yields inconsistent behavior across Python versions.
    """
    depth = 0
    in_string = False
    escaped = False
    for ch in text:
        if in_string:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_string = False
        else:
            if ch == '"':
                in_string = True
            elif ch in "{[":
                depth += 1
                if depth > max_depth:
                    raise JsonParseError(
                        f"Invalid JSON input: nesting depth exceeds {max_depth}"
                    )
            elif ch in "}]":
                if depth > 0:
                    depth -= 1


def _reject_json_constant(token: str) -> Any:
    """Reject non-RFC-8259 JSON constants (NaN, Infinity, -Infinity)."""
    raise JsonParseError(f"Non-standard JSON constant not allowed: {token!r}")


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    """Build a dict while rejecting duplicate object keys."""
    obj: dict[str, Any] = {}
    for key, value in pairs:
        if key in obj:
            raise JsonParseError(f"Duplicate JSON object key not allowed: {key!r}")
        obj[key] = value
    return obj


def strict_json_loads(text: str, *, max_depth: int = MAX_JSON_DEPTH) -> Any:
    """Parse JSON strictly per RFC 8259.

    Rejects NaN/Infinity/-Infinity, duplicate object keys, and excessive nesting
    deterministically across Python versions (also catches ``RecursionError``).
    """
    if not isinstance(text, str):
        raise JsonParseError("Invalid JSON input: expected string")
    if _has_lone_surrogate(text):
        raise JsonParseError("Invalid JSON input: lone UTF-16 surrogate not allowed")
    _reject_excessive_depth(text, max_depth=max_depth)
    try:
        parsed = json.loads(
            text,
            parse_constant=_reject_json_constant,
            parse_float=_parse_finite_float,
            object_pairs_hook=_reject_duplicate_keys,
        )
    except JsonParseError:
        raise
    except (json.JSONDecodeError, RecursionError, TypeError, ValueError) as exc:
        raise JsonParseError(f"Invalid JSON input: {exc}") from exc
    _reject_lone_surrogates(parsed)
    return parsed


def canonical_json(obj: Any) -> str:
    """Serialize an object to compact canonical RFC 8259 JSON for hashing."""
    return json.dumps(
        obj,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    )


def serialize_json(obj: Any) -> str:
    """Serialize JSON deterministically: sorted keys, 2-space indent, LF, trailing newline."""
    return (
        json.dumps(
            obj,
            sort_keys=True,
            indent=2,
            ensure_ascii=False,
            allow_nan=False,
        )
        + "\n"
    ).replace("\r\n", "\n")
