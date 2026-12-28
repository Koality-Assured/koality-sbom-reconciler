"""CycloneDX 1.6 JSON reader, validator, canonicalizer, and deterministic writer."""

from __future__ import annotations

import copy
import importlib.resources
import uuid
from pathlib import Path
from typing import Any

from jsonschema import Draft202012Validator

from sbom_reconciler.json_io import (
    canonical_json,
    serialize_json,
    strict_json_loads,
)
from sbom_reconciler.purl import PurlError, canonicalize_purl

CYCLONEDX_SCHEMA_FILENAME = "cyclonedx-1.6-subset.schema.json"
ENVELOPE_SCHEMA_FILENAME = "findings-envelope-v0.schema.json"

# Fixed namespace UUID for deterministic content-derived CycloneDX serialNumber.
SBOM_SERIAL_NAMESPACE = uuid.UUID("7f3f9a1c-4d2e-5b8a-9c6f-1e2d3c4b5a69")


class BomValidationError(ValueError):
    """Raised when a CycloneDX 1.6 BOM fails schema or purl validation."""


def _locate_schema(filename: str) -> Path:
    """Locate a bundled schema JSON file in wheel or source checkout."""
    try:
        pkg_schema = importlib.resources.files("sbom_reconciler") / "schemas" / filename
        if pkg_schema.is_file():
            return Path(str(pkg_schema))
    except (ModuleNotFoundError, FileNotFoundError, TypeError):
        pass

    repo_schema = Path(__file__).resolve().parents[2] / "schemas" / filename
    if repo_schema.is_file():
        return repo_schema

    raise FileNotFoundError(f"Could not locate bundled schema {filename}")


def load_cyclonedx_schema() -> dict[str, Any]:
    """Load the strict CycloneDX 1.6 subset JSON schema."""
    return strict_json_loads(
        _locate_schema(CYCLONEDX_SCHEMA_FILENAME).read_text(encoding="utf-8")
    )


def load_envelope_v0_schema() -> dict[str, Any]:
    """Load the vendored frozen findings envelope v0 schema."""
    return strict_json_loads(
        _locate_schema(ENVELOPE_SCHEMA_FILENAME).read_text(encoding="utf-8")
    )


def _validate_component_purls(
    component: dict[str, Any],
    path_prefix: str,
    errors: list[str],
) -> None:
    """Recursively validate purl strings on a component and its nested components."""
    purl_value = component.get("purl")
    if isinstance(purl_value, str):
        try:
            canonicalize_purl(purl_value)
        except PurlError as exc:
            errors.append(f"{path_prefix}.purl: {exc}")

    nested = component.get("components")
    if isinstance(nested, list):
        for idx, child in enumerate(nested):
            if isinstance(child, dict):
                _validate_component_purls(
                    child, f"{path_prefix}.components.{idx}", errors
                )


def validate_bom(
    data: Any,
    schema: dict[str, Any] | None = None,
) -> list[str]:
    """Validate a parsed object as a CycloneDX 1.6 BOM.

    Returns a sorted list of human-readable error strings (empty if valid).
    """
    resolved_schema = schema if schema is not None else load_cyclonedx_schema()
    validator = Draft202012Validator(resolved_schema)
    errors: list[str] = []
    for err in validator.iter_errors(data):
        json_path = ".".join(str(part) for part in err.absolute_path) or "$"
        errors.append(f"{json_path}: {err.message}")

    if isinstance(data, dict):
        metadata = data.get("metadata")
        if isinstance(metadata, dict) and isinstance(metadata.get("component"), dict):
            _validate_component_purls(
                metadata["component"], "metadata.component", errors
            )
        components = data.get("components")
        if isinstance(components, list):
            for idx, comp in enumerate(components):
                if isinstance(comp, dict):
                    _validate_component_purls(comp, f"components.{idx}", errors)

    return sorted(errors)


def _sort_properties(items: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Sort CycloneDX name/value property arrays deterministically."""
    return sorted(items, key=lambda prop: (prop.get("name", ""), prop.get("value", "")))


def _sort_hashes(items: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Sort CycloneDX hash arrays deterministically."""
    return sorted(items, key=lambda h: (h.get("alg", ""), h.get("content", "")))


def _component_sort_key(comp: dict[str, Any]) -> tuple[str, ...]:
    """Build a total deterministic sort key for CycloneDX components."""
    return (
        comp.get("purl") or "",
        comp.get("group") or "",
        comp.get("name") or "",
        comp.get("version") or "",
        comp.get("type") or "",
        comp.get("bom-ref") or "",
        canonical_json(comp),
    )


def _normalize_component(component: dict[str, Any]) -> dict[str, Any]:
    """Return a normalized copy of a component dictionary."""
    norm = copy.deepcopy(component)
    if "purl" in norm and isinstance(norm["purl"], str):
        norm["purl"] = canonicalize_purl(norm["purl"])
    if "hashes" in norm and isinstance(norm["hashes"], list):
        norm["hashes"] = _sort_hashes(norm["hashes"])
    if "properties" in norm and isinstance(norm["properties"], list):
        norm["properties"] = _sort_properties(norm["properties"])
    if "tags" in norm and isinstance(norm["tags"], list):
        norm["tags"] = sorted(norm["tags"])
    if "components" in norm and isinstance(norm["components"], list):
        norm["components"] = sorted(
            (_normalize_component(child) for child in norm["components"]),
            key=_component_sort_key,
        )
    return norm


def _normalize_dependencies(deps: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Return a canonically sorted copy of CycloneDX dependency entries."""
    normalized: list[dict[str, Any]] = []
    for dep in deps:
        entry = copy.deepcopy(dep)
        if "dependsOn" in entry and isinstance(entry["dependsOn"], list):
            entry["dependsOn"] = sorted(set(entry["dependsOn"]))
        if "provides" in entry and isinstance(entry["provides"], list):
            entry["provides"] = sorted(set(entry["provides"]))
        normalized.append(entry)
    return sorted(normalized, key=lambda d: (d.get("ref", ""), canonical_json(d)))


def compute_serial_number(bom: dict[str, Any]) -> str:
    """Derive a deterministic urn:uuid serialNumber (UUIDv5) from BOM content.

    Excludes any existing ``serialNumber`` field so recomputation is idempotent
    and never depends on wall-clock timestamps or random UUID generators.
    """
    payload = {key: value for key, value in bom.items() if key != "serialNumber"}
    digest_uuid = uuid.uuid5(SBOM_SERIAL_NAMESPACE, canonical_json(payload))
    return f"urn:uuid:{digest_uuid}"


def normalize_bom(bom: dict[str, Any]) -> dict[str, Any]:
    """Validate and canonicalize a CycloneDX 1.6 BOM without wall-clock fields."""
    errors = validate_bom(bom)
    if errors:
        raise BomValidationError("Invalid CycloneDX 1.6 BOM:\n" + "\n".join(errors))

    normalized = copy.deepcopy(bom)
    normalized["bomFormat"] = "CycloneDX"
    normalized["specVersion"] = "1.6"
    normalized["version"] = int(normalized["version"])

    if "metadata" in normalized and isinstance(normalized["metadata"], dict):
        meta = normalized["metadata"]
        if "component" in meta and isinstance(meta["component"], dict):
            meta["component"] = _normalize_component(meta["component"])
        if "properties" in meta and isinstance(meta["properties"], list):
            meta["properties"] = _sort_properties(meta["properties"])

    if "properties" in normalized and isinstance(normalized["properties"], list):
        normalized["properties"] = _sort_properties(normalized["properties"])

    if "components" in normalized and isinstance(normalized["components"], list):
        normalized["components"] = sorted(
            (_normalize_component(comp) for comp in normalized["components"]),
            key=_component_sort_key,
        )

    if "dependencies" in normalized and isinstance(normalized["dependencies"], list):
        normalized["dependencies"] = _normalize_dependencies(normalized["dependencies"])

    normalized["serialNumber"] = compute_serial_number(normalized)
    return normalized


def parse_bom_text(text: str) -> dict[str, Any]:
    """Strictly parse JSON text and validate it as a CycloneDX 1.6 BOM."""
    data = strict_json_loads(text)
    errors = validate_bom(data)
    if errors:
        raise BomValidationError("Invalid CycloneDX 1.6 BOM:\n" + "\n".join(errors))
    return data


def read_bom_file(path: Path | str) -> dict[str, Any]:
    """Read, strictly parse, and validate a CycloneDX 1.6 JSON BOM file."""
    content = Path(path).read_text(encoding="utf-8")
    return parse_bom_text(content)


def serialize_bom(bom: dict[str, Any]) -> str:
    """Normalize and serialize a CycloneDX 1.6 BOM to deterministic LF JSON."""
    return serialize_json(normalize_bom(bom))


def write_bom_file(bom: dict[str, Any], path: Path | str) -> None:
    """Normalize and write a CycloneDX 1.6 BOM deterministically with LF line endings."""
    text = serialize_bom(bom)
    Path(path).write_text(text, encoding="utf-8", newline="\n")
