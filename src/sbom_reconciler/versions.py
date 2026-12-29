"""Ecosystem-aware version parsing, comparison, and OSV range evaluation."""

from __future__ import annotations

import functools
import re
from dataclasses import dataclass
from typing import Any

from packaging.version import InvalidVersion, Version

_SEMVER_RE = re.compile(
    r"^[vV]?(?P<major>0|[1-9][0-9]*)\.(?P<minor>0|[1-9][0-9]*)\.(?P<patch>0|[1-9][0-9]*)"
    r"(?:-(?P<prerelease>[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?"
    r"(?:\+(?P<build>[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?$"
)
_NUMERIC_ID_RE = re.compile(r"^[0-9]+$")

VALID_PRERELEASE_POLICIES = frozenset(
    {"osv_spec", "exclude_prereleases", "include_all"}
)

# Ordering for events that land on the exact same version boundary:
# - fixed closes an open interval *before* the version (exclusive upper bound)
# - introduced opens an interval *at* the version (inclusive lower bound)
# - last_affected closes an interval *after* the version (inclusive upper bound)
_EVENT_KIND_ORDER: dict[str, int] = {
    "fixed": 0,
    "limit": 0,
    "introduced": 1,
    "last_affected": 2,
}


class VersionParseError(ValueError):
    """Raised when a version string cannot be parsed for the given ecosystem scheme."""


@functools.total_ordering
@dataclass(frozen=True)
class SemVer:
    """Strict SemVer 2.0.0 version supporting optional leading 'v'/'V' prefix."""

    major: int
    minor: int
    patch: int
    prerelease: tuple[int | str, ...] = ()
    raw: str = ""

    @property
    def is_prerelease(self) -> bool:
        """Return True when this SemVer carries prerelease identifiers."""
        return bool(self.prerelease)

    @classmethod
    def parse(cls, value: str) -> SemVer:
        """Parse a SemVer 2.0.0 version string (stripping an optional leading 'v')."""
        if not isinstance(value, str):
            raise VersionParseError(
                f"SemVer must be a string, got {type(value).__name__}"
            )
        stripped = value.strip()
        if not stripped:
            raise VersionParseError("SemVer string must not be empty")
        match = _SEMVER_RE.fullmatch(stripped)
        if match is None:
            raise VersionParseError(f"Invalid SemVer version: {value!r}")

        pre_raw = match.group("prerelease")
        pre_parts: list[int | str] = []
        if pre_raw is not None:
            for ident in pre_raw.split("."):
                if _NUMERIC_ID_RE.fullmatch(ident):
                    if len(ident) > 1 and ident.startswith("0"):
                        raise VersionParseError(
                            f"Leading zero not allowed in numeric SemVer prerelease identifier: {value!r}"
                        )
                    pre_parts.append(int(ident))
                else:
                    pre_parts.append(ident)

        return cls(
            major=int(match.group("major")),
            minor=int(match.group("minor")),
            patch=int(match.group("patch")),
            prerelease=tuple(pre_parts),
            raw=stripped,
        )

    def _compare_prerelease(self, other: SemVer) -> int:
        if not self.prerelease and not other.prerelease:
            return 0
        if not self.prerelease:
            return 1
        if not other.prerelease:
            return -1

        for left, right in zip(self.prerelease, other.prerelease):
            if left == right:
                continue
            left_is_int = isinstance(left, int)
            right_is_int = isinstance(right, int)
            if left_is_int and right_is_int:
                return -1 if left < right else 1
            if left_is_int:
                return -1
            if right_is_int:
                return 1
            return -1 if str(left) < str(right) else 1

        if len(self.prerelease) == len(other.prerelease):
            return 0
        return -1 if len(self.prerelease) < len(other.prerelease) else 1

    def _compare(self, other: SemVer) -> int:
        left_core = (self.major, self.minor, self.patch)
        right_core = (other.major, other.minor, other.patch)
        if left_core != right_core:
            return -1 if left_core < right_core else 1
        return self._compare_prerelease(other)

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, SemVer):
            return NotImplemented
        return self._compare(other) == 0

    def __lt__(self, other: object) -> bool:
        if not isinstance(other, SemVer):
            return NotImplemented
        return self._compare(other) < 0


@dataclass(frozen=True)
class ParsedVersion:
    """Scheme-tagged parsed package version for deterministic comparison."""

    scheme: str
    value: SemVer | Version
    raw: str

    @property
    def is_prerelease(self) -> bool:
        """Return True if the version represents a prerelease/dev release."""
        if isinstance(self.value, SemVer):
            return self.value.is_prerelease
        return self.value.is_prerelease or self.value.is_devrelease


def parse_version(raw: str, scheme: str) -> ParsedVersion:
    """Parse ``raw`` using the named version scheme (``semver`` or ``pep440``)."""
    if not isinstance(raw, str):
        raise VersionParseError(f"Version must be a string, got {type(raw).__name__}")
    text = raw.strip()
    if not text:
        raise VersionParseError("Version string must not be empty")

    if scheme == "semver":
        return ParsedVersion(scheme=scheme, value=SemVer.parse(text), raw=text)
    if scheme == "pep440":
        try:
            parsed = Version(text)
        except InvalidVersion as exc:
            raise VersionParseError(f"Invalid PEP 440 version {raw!r}: {exc}") from exc
        return ParsedVersion(scheme=scheme, value=parsed, raw=text)
    raise VersionParseError(f"Unsupported version scheme: {scheme!r}")


def compare_versions(left: ParsedVersion, right: ParsedVersion) -> int:
    """Compare two ParsedVersion instances from the same scheme (-1, 0, +1)."""
    if left.scheme != right.scheme:
        raise VersionParseError(
            f"Cannot compare versions from different schemes: {left.scheme!r} vs {right.scheme!r}"
        )
    if left.value < right.value:
        return -1
    if left.value > right.value:
        return 1
    return 0


@functools.total_ordering
class _Sentinel:
    """Ordered -infinity / +infinity sentinel for OSV range bounds."""

    def __init__(self, rank: int, label: str) -> None:
        self._rank = rank
        self._label = label

    def __eq__(self, other: object) -> bool:
        if isinstance(other, _Sentinel):
            return self._rank == other._rank
        return False

    def __lt__(self, other: object) -> bool:
        if isinstance(other, _Sentinel):
            return self._rank < other._rank
        return self._rank < 0

    def __repr__(self) -> str:
        return self._label


_NEG_INF = _Sentinel(-1, "-inf")
_POS_INF = _Sentinel(1, "+inf")


@functools.total_ordering
class _BoundKey:
    """Sortable wrapper around either a sentinel or a ParsedVersion."""

    def __init__(self, value: _Sentinel | ParsedVersion) -> None:
        self.value = value

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, _BoundKey):
            return NotImplemented
        if isinstance(self.value, _Sentinel) or isinstance(other.value, _Sentinel):
            return self.value == other.value
        return compare_versions(self.value, other.value) == 0

    def __lt__(self, other: object) -> bool:
        if not isinstance(other, _BoundKey):
            return NotImplemented
        if isinstance(self.value, _Sentinel):
            return self.value < other.value
        if isinstance(other.value, _Sentinel):
            return not (other.value < self.value) and self.value != other.value
        return compare_versions(self.value, other.value) < 0


def _parse_event_bound(raw: str, kind: str, scheme: str) -> _BoundKey:
    """Parse an OSV range event bound string, honoring '0' and '*' sentinels."""
    text = raw.strip()
    if kind == "introduced" and text in ("0", "*"):
        return _BoundKey(_NEG_INF)
    if kind == "last_affected" and text == "*":
        return _BoundKey(_POS_INF)
    if kind == "limit" and text == "*":
        return _BoundKey(_POS_INF)
    return _BoundKey(parse_version(text, scheme))


def _evaluate_range_events(
    candidate: ParsedVersion,
    events: list[dict[str, Any]],
    scheme: str,
) -> tuple[bool, str | None]:
    """Evaluate a single OSV ``ranges[].events`` array against ``candidate``.

    Fails closed (returns ``(False, None)``) if any event bound cannot be parsed
    for ``scheme`` so an unparseable ``fixed``/``limit`` endpoint never leaves a
    range open-ended. Also discards zero-width/inverted degenerate
    ``(introduced, fixed/limit)`` pairs where ``fixed <= introduced``.
    """
    raw_parsed: list[tuple[_BoundKey, int, str, str]] = []
    for event in events:
        if not isinstance(event, dict):
            continue
        for kind in ("introduced", "fixed", "last_affected", "limit"):
            raw_val = event.get(kind)
            if not isinstance(raw_val, str) or not raw_val.strip():
                continue
            try:
                bound = _parse_event_bound(raw_val, kind, scheme)
            except VersionParseError:
                return False, None
            raw_parsed.append((bound, _EVENT_KIND_ORDER[kind], kind, raw_val.strip()))

    if not raw_parsed:
        return False, None

    # Sort events first so unsorted multi-interval OSV ranges stay intact.
    raw_parsed.sort(key=lambda item: (item[0], item[1]))

    # Cancel standalone zero-width [b, b) pairs without dropping endpoints that
    # close an earlier open interval (e.g. [0, 1.0.0) followed by [1.0.0, 2.0.0)).
    parsed_events: list[tuple[_BoundKey, int, str, str]] = []
    open_range = False
    idx = 0
    while idx < len(raw_parsed):
        curr = raw_parsed[idx]
        bound, _order, kind, _raw = curr
        if kind == "introduced":
            open_range = True
            parsed_events.append(curr)
        elif kind in ("fixed", "limit"):
            if open_range:
                open_range = False
                parsed_events.append(curr)
            elif (
                idx + 1 < len(raw_parsed)
                and raw_parsed[idx + 1][2] == "introduced"
                and raw_parsed[idx + 1][0] == bound
            ):
                idx += 2
                continue
            else:
                parsed_events.append(curr)
        elif kind == "last_affected":
            if open_range:
                open_range = False
            parsed_events.append(curr)
        idx += 1

    if not parsed_events:
        return False, None
    candidate_key = _BoundKey(candidate)

    in_range = False
    fixed_candidates: list[tuple[ParsedVersion, str]] = []

    for bound, _order, kind, raw_val in parsed_events:
        if kind == "introduced":
            if bound <= candidate_key:
                in_range = True
        elif kind == "fixed":
            if bound <= candidate_key:
                in_range = False
            else:
                if in_range and isinstance(bound.value, ParsedVersion):
                    fixed_candidates.append((bound.value, raw_val))
                    break
        elif kind == "last_affected":
            if bound < candidate_key:
                in_range = False
            elif in_range:
                break
        elif kind == "limit":
            if bound <= candidate_key:
                in_range = False
            elif in_range:
                break

    if not in_range:
        return False, None

    if fixed_candidates:
        fixed_candidates.sort(key=lambda item: _BoundKey(item[0]))
        return True, fixed_candidates[0][1]
    return True, None


def _is_range_applicable(range_type: str, scheme: str) -> bool:
    """Return True when an OSV range type applies to the ecosystem version scheme."""
    if scheme == "semver":
        return range_type in ("SEMVER", "ECOSYSTEM")
    if scheme == "pep440":
        return range_type == "ECOSYSTEM"
    return False


def match_affected_entry(
    candidate: ParsedVersion,
    affected: dict[str, Any],
    *,
    prerelease_policy: str = "osv_spec",
) -> tuple[bool, str | None]:
    """Evaluate whether ``candidate`` matches an OSV ``affected[]`` entry.

    Checks both explicit ``affected[].versions[]`` and ``affected[].ranges[]``.
    Returns ``(matched, fixed_version_or_none)``.
    """
    if prerelease_policy not in VALID_PRERELEASE_POLICIES:
        raise ValueError(f"Unsupported prerelease_policy: {prerelease_policy!r}")

    scheme = candidate.scheme
    exact_matched = False
    raw_versions = affected.get("versions")
    if isinstance(raw_versions, list):
        for ver_str in raw_versions:
            if not isinstance(ver_str, str) or not ver_str.strip():
                continue
            stripped = ver_str.strip()
            if stripped == candidate.raw:
                exact_matched = True
                break
            try:
                parsed_ver = parse_version(stripped, scheme)
            except VersionParseError:
                continue
            if compare_versions(candidate, parsed_ver) == 0:
                exact_matched = True
                break

    skip_ranges = prerelease_policy == "exclude_prereleases" and candidate.is_prerelease
    range_matched = False
    fixed_versions: list[tuple[ParsedVersion, str]] = []
    lowest_later_fixed: list[tuple[ParsedVersion, str]] = []

    raw_ranges = affected.get("ranges")
    if isinstance(raw_ranges, list):
        for rng in raw_ranges:
            if not isinstance(rng, dict):
                continue
            range_type = rng.get("type")
            events = rng.get("events")
            if not isinstance(range_type, str) or not isinstance(events, list):
                continue
            if not _is_range_applicable(range_type, scheme):
                continue

            if not skip_ranges:
                is_hit, fixed_ver = _evaluate_range_events(candidate, events, scheme)
                if is_hit:
                    range_matched = True
                    if fixed_ver is not None:
                        try:
                            fixed_versions.append(
                                (parse_version(fixed_ver, scheme), fixed_ver)
                            )
                        except VersionParseError:
                            pass

            if exact_matched:
                candidate_key = _BoundKey(candidate)
                for ev in events:
                    if isinstance(ev, dict) and isinstance(ev.get("fixed"), str):
                        fv_str = ev["fixed"].strip()
                        try:
                            fv_parsed = parse_version(fv_str, scheme)
                        except VersionParseError:
                            continue
                        if _BoundKey(fv_parsed) > candidate_key:
                            lowest_later_fixed.append((fv_parsed, fv_str))

    if not exact_matched and not range_matched:
        return False, None

    if fixed_versions:
        fixed_versions.sort(key=lambda item: _BoundKey(item[0]))
        return True, fixed_versions[0][1]
    if exact_matched and lowest_later_fixed:
        lowest_later_fixed.sort(key=lambda item: _BoundKey(item[0]))
        return True, lowest_later_fixed[0][1]
    return True, None


def pick_lowest_fixed_version(candidates: list[str], scheme: str) -> str | None:
    """Choose the lowest version string among ``candidates`` using ``scheme``."""
    unique = sorted(set(v for v in candidates if v))
    if not unique:
        return None
    if len(unique) == 1:
        return unique[0]

    parsed: list[tuple[ParsedVersion, str]] = []
    for raw in unique:
        try:
            parsed.append((parse_version(raw, scheme), raw))
        except VersionParseError:
            continue
    if parsed:
        parsed.sort(key=lambda item: _BoundKey(item[0]))
        return parsed[0][1]
    return unique[0]
