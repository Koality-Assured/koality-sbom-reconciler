"""Deterministic CycloneDX 1.6 vs pinned OSV snapshot reconciliation engine."""

from __future__ import annotations

import hashlib
import importlib.resources
import math
import posixpath
import re
import zipfile
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from jsonschema import Draft202012Validator, FormatChecker

from sbom_reconciler import ENGINE_NAME, __version__
from sbom_reconciler.cyclonedx import (
    BomValidationError,
    load_envelope_v0_schema,
    parse_bom_text,
)
from sbom_reconciler.json_io import JsonParseError, canonical_json, strict_json_loads
from sbom_reconciler.purl import PackageURL, PurlError, parse_purl
from sbom_reconciler.snapshot import (
    MANIFEST_FILENAME,
    SnapshotError,
    SnapshotIntegrityError,
    verify_snapshot,
)
from sbom_reconciler.versions import (
    VALID_PRERELEASE_POLICIES,
    VersionParseError,
    match_affected_entry,
    parse_version,
    pick_lowest_fixed_version,
)

ENVELOPE_VERSION = "0"
EPOCH_SENTINEL = "1970-01-01T00:00:00Z"
MATCHER_CONFIG_FILENAME = "matcher-config.json"
MATCHER_PACK_NAME = "matcher-config"

VALID_SEVERITIES = ("critical", "high", "medium", "low", "info")
_SEVERITY_RANK = {sev: idx for idx, sev in enumerate(VALID_SEVERITIES)}
_SUPPORTED_SCHEMES = frozenset({"semver", "pep440"})

_PURL_TYPE_TO_SLUG: dict[str, str] = {
    "npm": "npm",
    "pypi": "pypi",
    "golang": "go",
    "maven": "maven",
}
_SLUG_TO_PURL_TYPE: dict[str, str] = {v: k for k, v in _PURL_TYPE_TO_SLUG.items()}
_PEP503_SEP_RE = re.compile(r"[-_.]+")
_ECOSYSTEM_PROP_NAMES = frozenset({"ecosystem", "cdx:ecosystem", "purl:type"})

_CONFIG_REQUIRED_KEYS = frozenset(
    {
        "alias_deduplication",
        "cvss_v3_thresholds",
        "default_severity",
        "ecosystems",
        "matcher_config_version",
        "prerelease_policy",
        "severity_mapping",
    }
)
_ECOSYSTEM_CFG_KEYS = frozenset({"enabled", "osv_name", "version_scheme"})
_THRESHOLD_KEYS = frozenset({"critical", "high", "medium", "low"})

_LOCATION_HASH_FIELDS = (
    "path",
    "start_line",
    "start_column",
    "end_line",
    "purl",
    "method",
    "endpoint",
)
_HEX64_LOOSE_RE = re.compile(r"^[0-9a-f]{64}$")
_HEX64_STRICT_RE = re.compile(r"\A[0-9a-f]{64}\Z")
_RFC3339_UTC_LOOSE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z$")
_RFC3339_UTC_STRICT_RE = re.compile(
    r"\A\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z\Z"
)
_EXT_KEY_LOOSE_RE = re.compile(r"^ext_[a-z0-9]+_[a-z0-9_]+$")
_EXT_KEY_STRICT_RE = re.compile(r"\Aext_[a-z0-9]+_[a-z0-9_]+\Z")
_TOP_LEVEL_KNOWN_KEYS = frozenset({"envelope_version", "engine", "pack", "findings"})
_FINDING_KNOWN_KEYS = frozenset(
    {
        "envelope_version",
        "finding_id",
        "rule_id",
        "rule_version",
        "severity",
        "location",
        "evidence_hash",
        "confidence",
        "scanner",
        "timestamps",
        "message",
        "severity_raw",
        "fingerprint",
    }
)

# CVSS v3.0 / v3.1 base metric weights (FIRST specification).
_CVSS_REQUIRED_KEYS = frozenset({"AV", "AC", "PR", "UI", "S", "C", "I", "A"})
_CVSS_AV = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.20}
_CVSS_AC = {"L": 0.77, "H": 0.44}
_CVSS_PR_UNCHANGED = {"N": 0.85, "L": 0.62, "H": 0.27}
_CVSS_PR_CHANGED = {"N": 0.85, "L": 0.68, "H": 0.50}
_CVSS_UI = {"N": 0.85, "R": 0.62}
_CVSS_CIA = {"H": 0.56, "L": 0.22, "N": 0.0}


class ReconcileError(ValueError):
    """Raised when reconciliation cannot proceed safely (exit code 2)."""


@dataclass(frozen=True)
class EcosystemConfig:
    """Validated per-ecosystem matching configuration."""

    slug: str
    osv_name: str
    enabled: bool
    version_scheme: str


@dataclass(frozen=True)
class MatcherConfig:
    """Validated versioned matcher configuration (separate from engine version)."""

    matcher_config_version: str
    ecosystems: dict[str, EcosystemConfig]
    default_severity: str
    severity_mapping: dict[str, str]
    cvss_v3_thresholds: dict[str, float]
    prerelease_policy: str
    alias_deduplication: bool


@dataclass(frozen=True)
class _ResolvedComponent:
    """A CycloneDX component resolved to a canonical ecosystem, name, and version."""

    ecosystem_slug: str
    normalized_name: str
    version_raw: str
    display_name: str
    canonical_purl: str | None
    base_purl: str | None
    confidence: str


@dataclass(frozen=True)
class _RawMatch:
    """An individual OSV record match for a resolved component prior to deduplication."""

    record: dict[str, Any]
    fixed_version: str | None


def locate_default_matcher_config() -> Path:
    """Locate the bundled ``matcher-config.json`` in wheel or source checkout."""
    try:
        pkg_cfg = (
            importlib.resources.files("sbom_reconciler")
            / "configs"
            / MATCHER_CONFIG_FILENAME
        )
        if pkg_cfg.is_file():
            return Path(str(pkg_cfg))
    except (ModuleNotFoundError, FileNotFoundError, TypeError):
        pass

    repo_cfg = Path(__file__).resolve().parents[2] / "configs" / MATCHER_CONFIG_FILENAME
    if repo_cfg.is_file():
        return repo_cfg

    raise ReconcileError(
        f"Could not locate bundled matcher config {MATCHER_CONFIG_FILENAME}"
    )


def load_matcher_config_text(raw_text: str, source: str = "<config>") -> MatcherConfig:
    """Parse and strictly validate a versioned matcher configuration JSON string."""
    try:
        data = strict_json_loads(raw_text)
    except JsonParseError as exc:
        raise ReconcileError(f"Failed to load matcher config {source}: {exc}") from exc

    return _validate_matcher_config_data(data)


def load_matcher_config(path: Path | str | None = None) -> MatcherConfig:
    """Load and strictly validate a versioned matcher configuration JSON file."""
    cfg_path = locate_default_matcher_config() if path is None else Path(path)
    try:
        raw_text = cfg_path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise ReconcileError(
            f"Failed to load matcher config {cfg_path}: {exc}"
        ) from exc

    return load_matcher_config_text(raw_text, source=str(cfg_path))


def _validate_matcher_config_data(data: Any) -> MatcherConfig:
    """Validate parsed matcher config JSON data."""

    if not isinstance(data, dict):
        raise ReconcileError("Matcher config root must be a JSON object")

    keys = set(data.keys())
    if keys != _CONFIG_REQUIRED_KEYS:
        missing = sorted(_CONFIG_REQUIRED_KEYS - keys)
        extra = sorted(keys - _CONFIG_REQUIRED_KEYS)
        parts: list[str] = []
        if missing:
            parts.append(f"missing keys: {missing}")
        if extra:
            parts.append(f"unexpected keys: {extra}")
        raise ReconcileError(f"Invalid matcher config schema ({'; '.join(parts)})")

    cfg_version = data["matcher_config_version"]
    if (
        not isinstance(cfg_version, str)
        or not cfg_version
        or cfg_version != cfg_version.strip()
        or "\n" in cfg_version
        or "\r" in cfg_version
    ):
        raise ReconcileError(
            "matcher_config_version must be a non-empty string without surrounding whitespace or newlines"
        )

    alias_dedupe = data["alias_deduplication"]
    if type(alias_dedupe) is not bool:
        raise ReconcileError("alias_deduplication must be a boolean")

    prerelease_policy = data["prerelease_policy"]
    if (
        not isinstance(prerelease_policy, str)
        or prerelease_policy not in VALID_PRERELEASE_POLICIES
    ):
        allowed = ", ".join(sorted(VALID_PRERELEASE_POLICIES))
        raise ReconcileError(
            f"Invalid prerelease_policy {prerelease_policy!r}; expected one of: {allowed}"
        )

    default_severity = data["default_severity"]
    if (
        not isinstance(default_severity, str)
        or default_severity not in VALID_SEVERITIES
    ):
        raise ReconcileError(
            f"Invalid default_severity {default_severity!r}; expected one of {VALID_SEVERITIES}"
        )

    raw_mapping = data["severity_mapping"]
    if not isinstance(raw_mapping, dict):
        raise ReconcileError("severity_mapping must be a JSON object")
    severity_mapping: dict[str, str] = {}
    for raw_k, raw_v in raw_mapping.items():
        if not isinstance(raw_k, str) or not raw_k.strip():
            raise ReconcileError(f"Invalid severity_mapping key: {raw_k!r}")
        if not isinstance(raw_v, str) or raw_v not in VALID_SEVERITIES:
            raise ReconcileError(
                f"Invalid severity_mapping value for {raw_k!r}: {raw_v!r}"
            )
        norm_sev_key = raw_k.strip().lower()
        if norm_sev_key in severity_mapping:
            raise ReconcileError(
                f"Duplicate normalized severity_mapping key: {raw_k!r} (normalizes to {norm_sev_key!r})"
            )
        severity_mapping[norm_sev_key] = raw_v

    raw_thresholds = data["cvss_v3_thresholds"]
    if (
        not isinstance(raw_thresholds, dict)
        or set(raw_thresholds.keys()) != _THRESHOLD_KEYS
    ):
        raise ReconcileError(
            f"cvss_v3_thresholds must define exactly keys: {sorted(_THRESHOLD_KEYS)}"
        )
    thresholds: dict[str, float] = {}
    for level in ("critical", "high", "medium", "low"):
        val = raw_thresholds[level]
        if isinstance(val, bool) or not isinstance(val, (int, float)):
            raise ReconcileError(f"cvss_v3_thresholds.{level} must be a finite number")
        fval = float(val)
        if not math.isfinite(fval) or not (0.0 < fval <= 10.0):
            raise ReconcileError(
                f"cvss_v3_thresholds.{level} must be in (0.0, 10.0], got {val!r}"
            )
        thresholds[level] = fval
    if not (
        thresholds["critical"]
        > thresholds["high"]
        > thresholds["medium"]
        > thresholds["low"]
    ):
        raise ReconcileError(
            "cvss_v3_thresholds must satisfy critical > high > medium > low"
        )

    raw_ecos = data["ecosystems"]
    if not isinstance(raw_ecos, dict) or not raw_ecos:
        raise ReconcileError("ecosystems must be a non-empty JSON object")
    ecosystems: dict[str, EcosystemConfig] = {}
    for slug, entry in raw_ecos.items():
        if not isinstance(slug, str) or not slug.strip():
            raise ReconcileError(f"Invalid ecosystem key: {slug!r}")
        if not isinstance(entry, dict) or set(entry.keys()) != _ECOSYSTEM_CFG_KEYS:
            raise ReconcileError(
                f"ecosystems.{slug} must define exactly keys: {sorted(_ECOSYSTEM_CFG_KEYS)}"
            )
        enabled = entry["enabled"]
        if type(enabled) is not bool:
            raise ReconcileError(f"ecosystems.{slug}.enabled must be a boolean")
        osv_name = entry["osv_name"]
        if not isinstance(osv_name, str) or not osv_name.strip():
            raise ReconcileError(
                f"ecosystems.{slug}.osv_name must be a non-empty string"
            )
        scheme = entry["version_scheme"]
        if not isinstance(scheme, str) or not scheme.strip():
            raise ReconcileError(
                f"ecosystems.{slug}.version_scheme must be a non-empty string"
            )
        if enabled and scheme not in _SUPPORTED_SCHEMES:
            raise ReconcileError(
                f"ecosystems.{slug} is enabled with unsupported version_scheme {scheme!r}; "
                f"supported schemes: {sorted(_SUPPORTED_SCHEMES)}"
            )
        norm_slug = slug.strip().lower()
        if norm_slug in ecosystems:
            raise ReconcileError(
                f"Duplicate normalized ecosystem key: {slug!r} (normalizes to {norm_slug!r})"
            )
        ecosystems[norm_slug] = EcosystemConfig(
            slug=norm_slug,
            osv_name=osv_name.strip(),
            enabled=enabled,
            version_scheme=scheme.strip().lower(),
        )

    return MatcherConfig(
        matcher_config_version=cfg_version,
        ecosystems=ecosystems,
        default_severity=default_severity,
        severity_mapping=severity_mapping,
        cvss_v3_thresholds=thresholds,
        prerelease_policy=prerelease_policy,
        alias_deduplication=alias_dedupe,
    )


def _sha256_hex(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _normalize_sbom_path(sbom_path: Path | str) -> str:
    """Normalize SBOM path to clean forward-slash POSIX notation without '..' loss."""
    raw = str(sbom_path).replace("\\", "/")
    normalized = posixpath.normpath(raw)
    if not normalized:
        return "sbom.cdx.json"
    return normalized


def normalize_rfc3339_utc(value: str) -> str:
    """Parse an RFC 3339 timestamp with timezone and return canonical UTC ending in 'Z'."""
    if not isinstance(value, str):
        raise ReconcileError("Timestamp must be a string")
    if "\n" in value or "\r" in value:
        raise ReconcileError(f"Invalid RFC 3339 timestamp: {value!r}")
    raw = value.strip()
    if not raw or ("T" not in raw and "t" not in raw):
        raise ReconcileError(f"Invalid RFC 3339 timestamp: {value!r}")

    iso_candidate = raw[:-1] + "+00:00" if raw.endswith(("Z", "z")) else raw
    try:
        parsed = datetime.fromisoformat(iso_candidate)
    except ValueError as exc:
        raise ReconcileError(f"Invalid RFC 3339 timestamp {value!r}: {exc}") from exc
    if parsed.tzinfo is None:
        raise ReconcileError(f"Timestamp must include a timezone designator: {value!r}")

    utc_dt = parsed.astimezone(timezone.utc)
    if utc_dt.microsecond:
        frac = f"{utc_dt.microsecond:06d}".rstrip("0")
        return utc_dt.strftime("%Y-%m-%dT%H:%M:%S") + f".{frac}Z"
    return utc_dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def _cvss_v3_roundup(value: float) -> float:
    """FIRST CVSS v3.1 Roundup function (integer-scaled to avoid float drift)."""
    int_input = round(value * 100_000)
    if int_input % 10_000 == 0:
        return int_input / 100_000.0
    return (math.floor(int_input / 10_000) + 1) / 10.0


def compute_cvss_v3_base_score(vector: str) -> float | None:
    """Compute the FIRST CVSS v3.0/v3.1 base score for a vector string, or None.

    Requires exactly the 8 base metric keys with no duplicate or unknown metrics.
    """
    if not isinstance(vector, str):
        return None
    parts = vector.strip().split("/")
    if len(parts) != 9 or parts[0] not in ("CVSS:3.0", "CVSS:3.1"):
        return None
    metrics: dict[str, str] = {}
    for part in parts[1:]:
        if ":" not in part:
            return None
        key, val = part.split(":", 1)
        if key not in _CVSS_REQUIRED_KEYS or key in metrics:
            return None
        metrics[key] = val

    if set(metrics.keys()) != _CVSS_REQUIRED_KEYS:
        return None

    try:
        scope = metrics["S"]
        if scope not in ("U", "C"):
            return None
        av = _CVSS_AV[metrics["AV"]]
        ac = _CVSS_AC[metrics["AC"]]
        pr = (
            _CVSS_PR_UNCHANGED[metrics["PR"]]
            if scope == "U"
            else _CVSS_PR_CHANGED[metrics["PR"]]
        )
        ui = _CVSS_UI[metrics["UI"]]
        conf = _CVSS_CIA[metrics["C"]]
        integ = _CVSS_CIA[metrics["I"]]
        avail = _CVSS_CIA[metrics["A"]]
    except KeyError:
        return None

    iss = 1.0 - ((1.0 - conf) * (1.0 - integ) * (1.0 - avail))
    if scope == "U":
        impact = 6.42 * iss
    else:
        impact = 7.52 * (iss - 0.029) - 3.25 * ((iss - 0.02) ** 15)

    if impact <= 0.0:
        return 0.0

    exploitability = 8.22 * av * ac * pr * ui
    if scope == "U":
        return _cvss_v3_roundup(min(impact + exploitability, 10.0))
    return _cvss_v3_roundup(min(1.08 * (impact + exploitability), 10.0))


def _map_record_severity(
    record: dict[str, Any],
    config: MatcherConfig,
) -> tuple[str, str | None]:
    """Map an OSV record's severity to canonical envelope severity + optional raw string.

    When no CVSS_V3 score or mapped ``database_specific.severity`` label applies,
    falls back to ``config.default_severity`` while still preserving any unmapped
    ``database_specific.severity`` label or ``CVSS_V4`` vector string as ``severity_raw``.
    """
    best_sev: str | None = None
    best_raw: str | None = None
    fallback_raw: str | None = None

    raw_severities = record.get("severity")
    if isinstance(raw_severities, list):
        for item in raw_severities:
            if not isinstance(item, dict):
                continue
            sev_type = item.get("type")
            score_str = item.get("score")
            if sev_type == "CVSS_V3" and isinstance(score_str, str):
                score = compute_cvss_v3_base_score(score_str)
                if score is not None:
                    mapped = config.default_severity
                    if score >= config.cvss_v3_thresholds["critical"]:
                        mapped = "critical"
                    elif score >= config.cvss_v3_thresholds["high"]:
                        mapped = "high"
                    elif score >= config.cvss_v3_thresholds["medium"]:
                        mapped = "medium"
                    elif score >= config.cvss_v3_thresholds["low"]:
                        mapped = "low"
                    else:
                        mapped = "info"
                    if (
                        best_sev is None
                        or _SEVERITY_RANK[mapped] < _SEVERITY_RANK[best_sev]
                    ):
                        best_sev = mapped
                        best_raw = score_str.strip()
            elif (
                sev_type == "CVSS_V4"
                and isinstance(score_str, str)
                and score_str.strip()
                and fallback_raw is None
            ):
                fallback_raw = score_str.strip()

    db_specific = record.get("database_specific")
    if isinstance(db_specific, dict):
        raw_label = db_specific.get("severity")
        if isinstance(raw_label, str) and raw_label.strip():
            cleaned_label = raw_label.strip()
            mapped = config.severity_mapping.get(cleaned_label.lower())
            if mapped is not None:
                if (
                    best_sev is None
                    or _SEVERITY_RANK[mapped] < _SEVERITY_RANK[best_sev]
                ):
                    best_sev = mapped
                    best_raw = cleaned_label
            elif fallback_raw is None:
                fallback_raw = cleaned_label

    if best_sev is not None:
        return best_sev, best_raw
    return config.default_severity, fallback_raw


def _normalize_package_name(ecosystem_slug: str, raw_name: str) -> str:
    """Normalize a package name for deterministic fallback matching."""
    stripped = raw_name.strip()
    if ecosystem_slug == "npm":
        return stripped.lower()
    if ecosystem_slug == "pypi":
        return _PEP503_SEP_RE.sub("-", stripped).lower()
    return stripped


def _base_purl(purl: PackageURL) -> str:
    """Return canonical purl stripped of version, qualifiers, and subpath."""
    return PackageURL(
        type=purl.type,
        namespace=purl.namespace,
        name=purl.name,
    ).to_string()


def _format_component_display(
    group: str | None,
    name: str,
    version: str | None,
) -> str:
    base = f"{group}/{name}" if group else name
    return f"{base}@{version}" if version else base


def _flatten_components(bom: dict[str, Any]) -> list[dict[str, Any]]:
    """Flatten CycloneDX ``components[]`` recursively in deterministic order."""
    result: list[dict[str, Any]] = []
    stack = list(reversed(bom.get("components") or []))
    while stack:
        comp = stack.pop()
        if not isinstance(comp, dict):
            continue
        result.append(comp)
        nested = comp.get("components")
        if isinstance(nested, list):
            for child in reversed(nested):
                if isinstance(child, dict):
                    stack.append(child)
    return result


def _extract_ecosystem_property(component: dict[str, Any]) -> str | None:
    """Extract an explicit ecosystem hint from CycloneDX component ``properties``."""
    props = component.get("properties")
    if not isinstance(props, list):
        return None
    for prop in props:
        if not isinstance(prop, dict):
            continue
        name = prop.get("name")
        value = prop.get("value")
        if (
            isinstance(name, str)
            and name.strip().lower() in _ECOSYSTEM_PROP_NAMES
            and isinstance(value, str)
            and value.strip()
        ):
            hint = value.strip().lower()
            if hint in _PURL_TYPE_TO_SLUG:
                return _PURL_TYPE_TO_SLUG[hint]
            if hint in _SLUG_TO_PURL_TYPE:
                return hint
    return None


def _resolve_component(
    component: dict[str, Any],
    config: MatcherConfig,
) -> _ResolvedComponent | None:
    """Resolve a CycloneDX component to a matchable package key, or None if unmatched."""
    raw_name = component.get("name")
    comp_name = (
        raw_name.strip() if isinstance(raw_name, str) and raw_name.strip() else None
    )
    raw_group = component.get("group")
    comp_group = (
        raw_group.strip() if isinstance(raw_group, str) and raw_group.strip() else None
    )
    raw_comp_ver = component.get("version")
    comp_ver = (
        raw_comp_ver.strip()
        if isinstance(raw_comp_ver, str) and raw_comp_ver.strip()
        else None
    )

    purl_str = component.get("purl")
    if isinstance(purl_str, str) and purl_str.strip():
        try:
            parsed = parse_purl(purl_str)
        except PurlError:
            return None
        eco_slug = _PURL_TYPE_TO_SLUG.get(parsed.type)
        if eco_slug is None:
            return None
        eco_cfg = config.ecosystems.get(eco_slug)
        if eco_cfg is None or not eco_cfg.enabled:
            return None

        resolved_ver = parsed.version if parsed.version is not None else comp_ver
        if not resolved_ver:
            return None
        try:
            parse_version(resolved_ver, eco_cfg.version_scheme)
        except VersionParseError:
            return None

        canonical_full = PackageURL(
            type=parsed.type,
            namespace=parsed.namespace,
            name=parsed.name,
            version=resolved_ver,
            qualifiers=parsed.qualifiers,
            subpath=parsed.subpath,
        ).to_string()
        pkg_name = (
            f"{parsed.namespace}/{parsed.name}" if parsed.namespace else parsed.name
        )
        return _ResolvedComponent(
            ecosystem_slug=eco_slug,
            normalized_name=_normalize_package_name(eco_slug, pkg_name),
            version_raw=resolved_ver,
            display_name=_format_component_display(
                parsed.namespace, parsed.name, resolved_ver
            ),
            canonical_purl=canonical_full,
            base_purl=_base_purl(parsed),
            confidence="high",
        )

    # Fallback: explicit ecosystem property + name + version (never guess ecosystem).
    eco_slug = _extract_ecosystem_property(component)
    if eco_slug is None or comp_name is None or comp_ver is None:
        return None
    eco_cfg = config.ecosystems.get(eco_slug)
    if eco_cfg is None or not eco_cfg.enabled:
        return None
    try:
        parse_version(comp_ver, eco_cfg.version_scheme)
    except VersionParseError:
        return None

    full_name = f"{comp_group}/{comp_name}" if comp_group else comp_name
    return _ResolvedComponent(
        ecosystem_slug=eco_slug,
        normalized_name=_normalize_package_name(eco_slug, full_name),
        version_raw=comp_ver,
        display_name=_format_component_display(comp_group, comp_name, comp_ver),
        canonical_purl=None,
        base_purl=None,
        confidence="medium",
    )


def _load_osv_index(
    snapshot_root: Path,
    manifest: dict[str, Any],
    config: MatcherConfig,
) -> tuple[
    dict[str, list[tuple[dict[str, Any], dict[str, Any]]]],
    dict[tuple[str, str], list[tuple[dict[str, Any], dict[str, Any]]]],
]:
    """Load verified OSV records indexed by base purl and ``(ecosystem, normalized_name)``."""
    by_purl: dict[str, list[tuple[dict[str, Any], dict[str, Any]]]] = {}
    by_name: dict[tuple[str, str], list[tuple[dict[str, Any], dict[str, Any]]]] = {}

    osv_to_slug = {cfg.osv_name: slug for slug, cfg in config.ecosystems.items()}

    for entry in manifest["ecosystems"]:
        eco_name = entry["ecosystem"]
        slug = osv_to_slug.get(eco_name)
        if slug is None:
            continue
        eco_cfg = config.ecosystems[slug]
        if not eco_cfg.enabled:
            continue

        zip_path = snapshot_root / entry["file"]
        with zipfile.ZipFile(zip_path, "r") as zf:
            for member_name in sorted(zf.namelist()):
                if member_name.endswith("/") or not member_name.lower().endswith(
                    ".json"
                ):
                    continue
                raw = zf.read(member_name).decode("utf-8")
                record = strict_json_loads(raw)
                if not isinstance(record, dict):
                    continue
                # Skip withdrawn advisories.
                withdrawn = record.get("withdrawn")
                if isinstance(withdrawn, str) and withdrawn.strip():
                    continue
                affected_list = record.get("affected")
                if not isinstance(affected_list, list):
                    continue
                for affected in affected_list:
                    if not isinstance(affected, dict):
                        continue
                    pkg = affected.get("package")
                    if not isinstance(pkg, dict):
                        continue
                    pkg_eco = pkg.get("ecosystem")
                    if pkg_eco != eco_name:
                        continue
                    indexed_any = False
                    pkg_purl_raw = pkg.get("purl")
                    if isinstance(pkg_purl_raw, str) and pkg_purl_raw.strip():
                        try:
                            b_purl = _base_purl(parse_purl(pkg_purl_raw))
                            by_purl.setdefault(b_purl, []).append((record, affected))
                            indexed_any = True
                        except PurlError:
                            pass
                    pkg_name = pkg.get("name")
                    if isinstance(pkg_name, str) and pkg_name.strip():
                        norm_key = (slug, _normalize_package_name(slug, pkg_name))
                        by_name.setdefault(norm_key, []).append((record, affected))
                        indexed_any = True
                    if not indexed_any:
                        continue

    return by_purl, by_name


def _canonical_id_sort_key(vuln_id: str) -> tuple[int, str]:
    """Deterministic canonical primary vulnerability ID preference: CVE > GHSA > other."""
    upper = vuln_id.upper()
    if upper.startswith("CVE-"):
        return (0, vuln_id)
    if upper.startswith("GHSA-"):
        return (1, vuln_id)
    return (2, vuln_id)


def _record_all_ids(record: dict[str, Any]) -> set[str]:
    """Collect a record's primary ID and all non-empty string aliases."""
    ids: set[str] = set()
    rec_id = record.get("id")
    if isinstance(rec_id, str) and rec_id.strip():
        ids.add(rec_id.strip())
    aliases = record.get("aliases")
    if isinstance(aliases, list):
        for alias in aliases:
            if isinstance(alias, str) and alias.strip():
                ids.add(alias.strip())
    return ids


def _cluster_matches(
    matches: list[_RawMatch],
    *,
    deduplicate: bool,
) -> list[list[_RawMatch]]:
    """Group matched OSV records transitively by shared IDs/aliases when enabled."""
    if not matches:
        return []
    if not deduplicate:
        # Still collapse identical record IDs from multiple affected[] entries.
        grouped: dict[str, list[_RawMatch]] = {}
        for item in matches:
            rid = str(item.record["id"]).strip()
            grouped.setdefault(rid, []).append(item)
        return [grouped[k] for k in sorted(grouped)]

    parent = list(range(len(matches)))

    def find(idx: int) -> int:
        while parent[idx] != idx:
            parent[idx] = parent[parent[idx]]
            idx = parent[idx]
        return idx

    def union(a: int, b: int) -> None:
        ra, rb = find(a), find(b)
        if ra != rb:
            if ra < rb:
                parent[rb] = ra
            else:
                parent[ra] = rb

    seen_id_owner: dict[str, int] = {}
    for idx, item in enumerate(matches):
        for vuln_id in sorted(_record_all_ids(item.record)):
            owner = seen_id_owner.get(vuln_id)
            if owner is None:
                seen_id_owner[vuln_id] = idx
            else:
                union(owner, idx)

    clusters: dict[int, list[_RawMatch]] = {}
    for idx, item in enumerate(matches):
        clusters.setdefault(find(idx), []).append(item)
    return list(clusters.values())


def _compute_evidence_hash(
    *,
    rule_id: str,
    location: dict[str, Any],
    snippet: str | None = None,
) -> str:
    """Compute SHA-256 hex evidence hash matching koality-findings-normalizer v0 rules."""
    if snippet is not None and snippet != "":
        return _sha256_hex(snippet)
    payload = {
        "location": {
            key: location[key]
            for key in _LOCATION_HASH_FIELDS
            if key in location and location[key] is not None
        },
        "rule_id": rule_id,
    }
    return _sha256_hex(canonical_json(payload))


def _compute_finding_id(
    *,
    scanner_name: str,
    rule_id: str,
    rule_version: str | None,
    location: dict[str, Any],
    evidence_hash: str,
) -> str:
    """Compute deterministic finding_id matching koality-findings-normalizer v0 rules."""
    normalized_location = {
        key: location[key]
        for key in _LOCATION_HASH_FIELDS
        if key in location and location[key] is not None
    }
    payload = {
        "evidence_hash": evidence_hash,
        "location": normalized_location,
        "rule_id": rule_id,
        "rule_version": rule_version,
        "scanner_name": scanner_name,
    }
    return _sha256_hex(canonical_json(payload))


def _build_format_checker() -> FormatChecker:
    """Build a Draft 2020-12 format checker validating RFC 3339 date-time."""
    checker = FormatChecker()

    @checker.checks("date-time", ValueError)
    def _check_datetime(value: object) -> bool:
        if not isinstance(value, str):
            return True
        try:
            normalize_rfc3339_utc(value)
        except ReconcileError as exc:
            raise ValueError(str(exc)) from exc
        return True

    return checker


def validate_envelope_v0(
    data: Any,
    schema: dict[str, Any] | None = None,
) -> list[str]:
    """Validate an envelope dict against vendored v0 schema with strict ``\\A...\\Z`` checks."""
    resolved_schema = schema if schema is not None else load_envelope_v0_schema()
    validator = Draft202012Validator(
        resolved_schema, format_checker=_build_format_checker()
    )
    errors: list[str] = []
    for err in validator.iter_errors(data):
        json_path = ".".join(str(part) for part in err.absolute_path) or "$"
        errors.append(f"{json_path}: {err.message}")

    if isinstance(data, dict):
        for key in data:
            if (
                isinstance(key, str)
                and key not in _TOP_LEVEL_KNOWN_KEYS
                and _EXT_KEY_LOOSE_RE.match(key)
                and not _EXT_KEY_STRICT_RE.match(key)
            ):
                errors.append(
                    f"{key!r}: extension key must not contain a trailing newline"
                )
        findings = data.get("findings")
        if isinstance(findings, list):
            for idx, finding in enumerate(findings):
                if not isinstance(finding, dict):
                    continue
                for key in finding:
                    if (
                        isinstance(key, str)
                        and key not in _FINDING_KNOWN_KEYS
                        and _EXT_KEY_LOOSE_RE.match(key)
                        and not _EXT_KEY_STRICT_RE.match(key)
                    ):
                        errors.append(
                            f"findings.{idx}.{key!r}: "
                            "extension key must not contain a trailing newline"
                        )
                for hex_field in ("finding_id", "evidence_hash"):
                    hex_val = finding.get(hex_field)
                    if (
                        isinstance(hex_val, str)
                        and _HEX64_LOOSE_RE.match(hex_val)
                        and not _HEX64_STRICT_RE.match(hex_val)
                    ):
                        errors.append(
                            f"findings.{idx}.{hex_field}: "
                            "must be exactly 64 lowercase hex characters with no trailing newline"
                        )
                timestamps = finding.get("timestamps")
                if isinstance(timestamps, dict):
                    for ts_field in ("scan_time", "ingested_at"):
                        ts_val = timestamps.get(ts_field)
                        if (
                            isinstance(ts_val, str)
                            and _RFC3339_UTC_LOOSE_RE.match(ts_val)
                            and not _RFC3339_UTC_STRICT_RE.match(ts_val)
                        ):
                            errors.append(
                                f"findings.{idx}.timestamps.{ts_field}: "
                                "must be RFC 3339 UTC with no trailing newline"
                            )
    return sorted(errors)


def _reconcile_parsed_bom(
    bom: dict[str, Any],
    *,
    norm_sbom_path: str,
    manifest: dict[str, Any],
    by_purl: dict[str, list[tuple[dict[str, Any], dict[str, Any]]]],
    by_name: dict[tuple[str, str], list[tuple[dict[str, Any], dict[str, Any]]]],
    config: MatcherConfig,
    normalized_ingested_at: str,
    out_finding_meta: dict[str, tuple[str, str, str]] | None = None,
) -> dict[str, Any]:
    """Reconcile an already-parsed BOM against an already-loaded verified OSV index.

    When ``out_finding_meta`` is supplied, records
    ``finding_id -> (rule_id, base_package_key, version_raw)`` for downstream
    diff correlation without altering the emitted Envelope v0 schema.
    """
    components = _flatten_components(bom)
    unmatched_count = 0
    findings: list[dict[str, Any]] = []
    seen_finding_keys: set[str] = set()

    for comp in components:
        resolved = _resolve_component(comp, config)
        if resolved is None:
            unmatched_count += 1
            continue

        eco_cfg = config.ecosystems[resolved.ecosystem_slug]
        parsed_ver = parse_version(resolved.version_raw, eco_cfg.version_scheme)

        candidates: list[tuple[dict[str, Any], dict[str, Any]]] = []
        if resolved.base_purl is not None and resolved.base_purl in by_purl:
            candidates.extend(by_purl[resolved.base_purl])
        name_key = (resolved.ecosystem_slug, resolved.normalized_name)
        if name_key in by_name:
            candidates.extend(by_name[name_key])

        # Deduplicate identical (record_id, affected_canonical) pairs from dual indexing.
        deduped_candidates: dict[
            tuple[str, str], tuple[dict[str, Any], dict[str, Any]]
        ] = {}
        for rec, aff in candidates:
            rec_id = str(rec.get("id", "")).strip()
            if not rec_id:
                continue
            dedup_key = (rec_id, canonical_json(aff))
            deduped_candidates[dedup_key] = (rec, aff)

        raw_matches: list[_RawMatch] = []
        for _key, (rec, aff) in sorted(deduped_candidates.items()):
            matched, fixed_ver = match_affected_entry(
                parsed_ver,
                aff,
                prerelease_policy=config.prerelease_policy,
            )
            if matched:
                raw_matches.append(_RawMatch(record=rec, fixed_version=fixed_ver))

        for cluster in _cluster_matches(
            raw_matches, deduplicate=config.alias_deduplication
        ):
            all_ids: set[str] = set()
            fixed_candidates: list[str] = []
            modified_values: list[str] = []
            summaries: list[str] = []
            best_sev: str | None = None
            best_raw_sev: str | None = None

            for item in cluster:
                all_ids.update(_record_all_ids(item.record))
                if item.fixed_version:
                    fixed_candidates.append(item.fixed_version)
                mod = item.record.get("modified")
                if isinstance(mod, str) and mod.strip():
                    mod_raw = mod.strip()
                    try:
                        modified_values.append(normalize_rfc3339_utc(mod_raw))
                    except ReconcileError:
                        modified_values.append(mod_raw)
                summary = item.record.get("summary")
                if isinstance(summary, str) and summary.strip():
                    summaries.append(summary.strip())
                sev, raw_sev = _map_record_severity(item.record, config)
                if best_sev is None or _SEVERITY_RANK[sev] < _SEVERITY_RANK[best_sev]:
                    best_sev = sev
                    best_raw_sev = raw_sev
                elif (
                    best_raw_sev is None
                    and raw_sev is not None
                    and _SEVERITY_RANK[sev] == _SEVERITY_RANK[best_sev]
                ):
                    best_raw_sev = raw_sev

            if config.alias_deduplication:
                ordered_ids = sorted(all_ids, key=_canonical_id_sort_key)
                primary_id = ordered_ids[0]
            else:
                primary_id = str(cluster[0].record["id"]).strip()
            aliases = sorted(vid for vid in all_ids if vid != primary_id)
            fixed_version = pick_lowest_fixed_version(
                fixed_candidates, eco_cfg.version_scheme
            )
            if modified_values:
                parsed_mods: list[tuple[datetime, str]] = []
                for mod_val in modified_values:
                    try:
                        dt = datetime.fromisoformat(mod_val[:-1] + "+00:00")
                        parsed_mods.append((dt, mod_val))
                    except ValueError:
                        continue
                rule_version = (
                    max(parsed_mods, key=lambda pair: (pair[0], pair[1]))[1]
                    if parsed_mods
                    else max(modified_values)
                )
            else:
                rule_version = None
            severity = best_sev if best_sev is not None else config.default_severity
            summary_text = (
                sorted(set(summaries))[0]
                if summaries
                else f"{primary_id} affects {resolved.display_name}"
            )

            location: dict[str, Any] = {"path": norm_sbom_path}
            if resolved.canonical_purl is not None:
                location["purl"] = resolved.canonical_purl

            evidence_snippet = (
                None
                if resolved.canonical_purl is not None
                else canonical_json(
                    {
                        "component": resolved.display_name,
                        "ecosystem": resolved.ecosystem_slug,
                        "name": resolved.normalized_name,
                        "rule_id": primary_id,
                        "version": resolved.version_raw,
                    }
                )
            )
            evidence_hash = _compute_evidence_hash(
                rule_id=primary_id,
                location=location,
                snippet=evidence_snippet,
            )
            finding_id = _compute_finding_id(
                scanner_name=ENGINE_NAME,
                rule_id=primary_id,
                rule_version=rule_version,
                location=location,
                evidence_hash=evidence_hash,
            )
            if finding_id in seen_finding_keys:
                continue
            seen_finding_keys.add(finding_id)
            if out_finding_meta is not None:
                pkg_key = (
                    resolved.base_purl
                    if resolved.base_purl is not None
                    else f"eco:{resolved.ecosystem_slug}/{resolved.normalized_name}"
                )
                out_finding_meta[finding_id] = (
                    primary_id,
                    pkg_key,
                    resolved.version_raw,
                )

            finding: dict[str, Any] = {
                "confidence": resolved.confidence,
                "envelope_version": ENVELOPE_VERSION,
                "evidence_hash": evidence_hash,
                "ext_sbom_aliases": aliases,
                "ext_sbom_component": resolved.display_name,
                "ext_sbom_fixed_version": fixed_version,
                "ext_sbom_purl": resolved.canonical_purl,
                "finding_id": finding_id,
                "location": location,
                "message": summary_text,
                "rule_id": primary_id,
                "rule_version": rule_version,
                "scanner": {
                    "dialect_version": str(manifest["manifest_version"]),
                    "name": ENGINE_NAME,
                    "output_dialect": "osv-snapshot",
                    "version": __version__,
                },
                "severity": severity,
                "timestamps": {
                    "ingested_at": normalized_ingested_at,
                },
            }
            if best_raw_sev is not None:
                finding["severity_raw"] = best_raw_sev
            findings.append(finding)

    sorted_findings = sorted(
        findings,
        key=lambda f: (
            f["finding_id"],
            f["rule_id"],
            f["location"]["path"],
            f["location"].get("purl") or "",
            f["ext_sbom_component"],
            canonical_json(f),
        ),
    )

    envelope: dict[str, Any] = {
        "engine": {
            "name": ENGINE_NAME,
            "version": __version__,
        },
        "envelope_version": ENVELOPE_VERSION,
        "ext_sbom_matcher_config_version": config.matcher_config_version,
        "ext_sbom_snapshot_date": manifest["snapshot_date"],
        "ext_sbom_snapshot_id": manifest["snapshot_id"],
        "ext_sbom_unmatched_count": unmatched_count,
        "findings": sorted_findings,
        "pack": {
            "name": MATCHER_PACK_NAME,
            "version": config.matcher_config_version,
        },
    }

    errors = validate_envelope_v0(envelope)
    if errors:
        raise ReconcileError(
            "Generated findings envelope failed v0 schema validation:\n"
            + "\n".join(errors)
        )

    return envelope


def reconcile_sbom(
    sbom_path: Path | str,
    snapshot_dir: Path | str,
    *,
    config_path: Path | str | None = None,
    ingested_at: str = EPOCH_SENTINEL,
) -> dict[str, Any]:
    """Reconcile a CycloneDX 1.6 SBOM against a verified pinned OSV snapshot.

    Always verifies the pinned snapshot offline first and fails closed with
    ``ReconcileError`` on invalid config, invalid SBOM, or tampered snapshot.
    """
    config = load_matcher_config(config_path)
    normalized_ingested_at = normalize_rfc3339_utc(ingested_at)

    # Always verify the pinned snapshot offline first (fail closed).
    snapshot_path = Path(snapshot_dir)
    try:
        verify_snapshot(snapshot_path)
    except (SnapshotIntegrityError, SnapshotError, OSError) as exc:
        raise ReconcileError(f"Snapshot verification failed: {exc}") from exc

    snapshot_root = snapshot_path.resolve()
    try:
        manifest = strict_json_loads(
            (snapshot_root / MANIFEST_FILENAME).read_text(encoding="utf-8")
        )
    except (OSError, UnicodeDecodeError, JsonParseError) as exc:
        raise ReconcileError(
            f"Failed to read verified snapshot manifest: {exc}"
        ) from exc

    sbom_file = Path(sbom_path)
    try:
        bom_text = sbom_file.read_text(encoding="utf-8")
        bom = parse_bom_text(bom_text)
    except (OSError, UnicodeDecodeError, JsonParseError, BomValidationError) as exc:
        raise ReconcileError(f"Invalid SBOM {sbom_file}: {exc}") from exc

    norm_sbom_path = _normalize_sbom_path(sbom_path)
    by_purl, by_name = _load_osv_index(snapshot_root, manifest, config)
    return _reconcile_parsed_bom(
        bom,
        norm_sbom_path=norm_sbom_path,
        manifest=manifest,
        by_purl=by_purl,
        by_name=by_name,
        config=config,
        normalized_ingested_at=normalized_ingested_at,
    )
