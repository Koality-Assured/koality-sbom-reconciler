"""Strict RFC 8259 JSON parsing and deterministic serialization helpers."""

from __future__ import annotations

import json
from typing import Any


class JsonParseError(ValueError):
    """Raised when input JSON violates strict RFC 8259 parsing rules."""


MAX_JSON_DEPTH = 128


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
    _reject_excessive_depth(text, max_depth=max_depth)
    try:
        return json.loads(
            text,
            parse_constant=_reject_json_constant,
            object_pairs_hook=_reject_duplicate_keys,
        )
    except JsonParseError:
        raise
    except (json.JSONDecodeError, RecursionError, TypeError) as exc:
        raise JsonParseError(f"Invalid JSON input: {exc}") from exc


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
