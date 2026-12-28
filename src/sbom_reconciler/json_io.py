"""Strict RFC 8259 JSON parsing and deterministic serialization helpers."""

from __future__ import annotations

import json
from typing import Any


class JsonParseError(ValueError):
    """Raised when input JSON violates strict RFC 8259 parsing rules."""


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


def strict_json_loads(text: str) -> Any:
    """Parse JSON strictly per RFC 8259.

    Rejects NaN/Infinity/-Infinity, duplicate object keys, and catches
    excessive nesting (RecursionError) as JsonParseError.
    """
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
