"""Deterministic CycloneDX 1.6 SBOM diff and offline findings delta engine."""

from __future__ import annotations

import os
import stat
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from sbom_reconciler import ENGINE_NAME, __version__
from sbom_reconciler.cyclonedx import BomValidationError, parse_bom_text
from sbom_reconciler.json_io import JsonParseError, canonical_json, strict_json_loads
from sbom_reconciler.purl import PackageURL, PurlError, parse_purl
from sbom_reconciler.reconcile import (
    _PURL_TYPE_TO_SLUG,
    _SLUG_TO_PURL_TYPE,
    EPOCH_SENTINEL,
    ReconcileError,
    _base_purl,
    _extract_ecosystem_property,
    _flatten_components,
    _load_osv_index,
    _normalize_package_name,
    _reconcile_parsed_bom,
    load_matcher_config,
)
from sbom_reconciler.snapshot import (
    MANIFEST_FILENAME,
    SnapshotError,
    SnapshotIntegrityError,
    verify_snapshot,
)

DIFF_VERSION = "1"
DIFF_LOGICAL_PATH = "sbom.cdx.json"
_FILE_ATTRIBUTE_REPARSE_POINT = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x0400)


class DiffError(ValueError):
    """Raised when SBOM diffing cannot proceed safely (exit code 2)."""


@dataclass(frozen=True)
class _DiffComponent:
    """Canonicalized component identity and version extracted from a CycloneDX BOM."""

    identity: str
    ecosystem: str
    name: str
    version: str
    canonical_purl: str | None
    match_source: str


def is_reparse_point_or_symlink(path: Path) -> bool:
    """Return True if ``path`` is a symlink, NTFS junction, or other reparse point."""
    try:
        if path.is_symlink():
            return True
        is_junction = getattr(os.path, "isjunction", None)
        if callable(is_junction) and is_junction(path):
            return True
        st = os.lstat(path)
    except OSError:
        return False
    attrs = getattr(st, "st_file_attributes", 0)
    return bool(attrs & _FILE_ATTRIBUTE_REPARSE_POINT)


def reject_symlink_or_junction(path: Path, label: str) -> None:
    """Raise ``DiffError`` if ``path`` is a symlink, NTFS junction, or reparse point."""
    if is_reparse_point_or_symlink(path):
        raise DiffError(f"Refusing symlink or junction path for {label}: {path}")


def _fallback_component_identity(
    eco_slug: str,
    comp_group: str | None,
    comp_name: str,
) -> tuple[str, str] | None:
    """Build ``(canonical_id, display_name)`` for an ecosystem/name fallback component.

    Preserves Go module path and Maven group/artifact casing while normalizing npm
    and PyPI (PEP 503) names so fallback entries match their purl counterparts.
    """
    full_name = f"{comp_group}/{comp_name}" if comp_group else comp_name
    norm_name = _normalize_package_name(eco_slug, full_name)
    purl_type = _SLUG_TO_PURL_TYPE[eco_slug]

    if eco_slug == "maven":
        if comp_group is None:
            return None
        try:
            canon = PackageURL(
                type=purl_type,
                namespace=comp_group,
                name=comp_name,
            ).to_string()
            return canon, f"{comp_group}/{comp_name}"
        except PurlError:
            return f"eco:{eco_slug}/{norm_name}", f"{comp_group}/{comp_name}"

    if eco_slug == "npm":
        if comp_group is not None:
            if not comp_group.startswith("@") or len(comp_group) < 2:
                return None
            norm_ns = comp_group.lower()
            norm_pkg = comp_name.lower()
            canon = PackageURL(
                type=purl_type,
                namespace=norm_ns,
                name=norm_pkg,
            ).to_string()
            return canon, f"{norm_ns}/{norm_pkg}"
        norm_pkg = comp_name.lower()
        canon = PackageURL(type=purl_type, name=norm_pkg).to_string()
        return canon, norm_pkg

    if eco_slug == "go":
        if "/" in full_name:
            namespace, name_leaf = full_name.rsplit("/", 1)
            if not namespace or not name_leaf:
                return None
            canon = PackageURL(
                type=purl_type,
                namespace=namespace,
                name=name_leaf,
            ).to_string()
            return canon, full_name
        canon = PackageURL(type=purl_type, name=full_name).to_string()
        return canon, full_name

    if eco_slug == "pypi":
        if comp_group is not None:
            return None
        try:
            canon = parse_purl(f"pkg:pypi/{comp_name}").to_string()
            return canon, norm_name
        except PurlError:
            return f"eco:{eco_slug}/{norm_name}", norm_name

    return f"eco:{eco_slug}/{norm_name}", norm_name


def _resolve_diff_component(component: dict[str, Any]) -> _DiffComponent | None:
    """Resolve a CycloneDX component to a diffable identity, or None if unmatched."""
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

        resolved_ver = parsed.version if parsed.version is not None else comp_ver
        if not resolved_ver:
            return None

        canonical_full = PackageURL(
            type=parsed.type,
            namespace=parsed.namespace,
            name=parsed.name,
            version=resolved_ver,
            qualifiers=parsed.qualifiers,
            subpath=parsed.subpath,
        ).to_string()
        base_id = _base_purl(parsed)
        eco_slug = _PURL_TYPE_TO_SLUG.get(parsed.type, parsed.type)
        pkg_name = (
            f"{parsed.namespace}/{parsed.name}" if parsed.namespace else parsed.name
        )
        return _DiffComponent(
            identity=base_id,
            ecosystem=eco_slug,
            name=pkg_name,
            version=resolved_ver,
            canonical_purl=canonical_full,
            match_source="purl",
        )

    eco_slug = _extract_ecosystem_property(component)
    if eco_slug is None or comp_name is None or comp_ver is None:
        return None

    fallback = _fallback_component_identity(eco_slug, comp_group, comp_name)
    if fallback is None:
        return None
    identity, display_name = fallback
    return _DiffComponent(
        identity=identity,
        ecosystem=eco_slug,
        name=display_name,
        version=comp_ver,
        canonical_purl=None,
        match_source="ecosystem_name",
    )


def _prefer_entry(current: _DiffComponent, candidate: _DiffComponent) -> _DiffComponent:
    """Deterministically choose between duplicate ``(identity, version)`` entries."""
    # Prefer purl-backed entries over fallback entries, then lexicographic purl order.
    curr_key = (
        0 if current.canonical_purl is not None else 1,
        current.canonical_purl or "",
        current.name,
    )
    cand_key = (
        0 if candidate.canonical_purl is not None else 1,
        candidate.canonical_purl or "",
        candidate.name,
    )
    return candidate if cand_key < curr_key else current


def _index_bom_components(
    bom: dict[str, Any],
) -> tuple[dict[str, dict[str, _DiffComponent]], int, int]:
    """Index flattened BOM components by ``identity -> version -> _DiffComponent``.

    Returns ``(index, total_component_count, unmatched_count)``.
    """
    raw_components = _flatten_components(bom)
    index: dict[str, dict[str, _DiffComponent]] = {}
    unmatched = 0

    for comp in raw_components:
        resolved = _resolve_diff_component(comp)
        if resolved is None:
            unmatched += 1
            continue
        versions = index.setdefault(resolved.identity, {})
        existing = versions.get(resolved.version)
        if existing is None:
            versions[resolved.version] = resolved
        else:
            versions[resolved.version] = _prefer_entry(existing, resolved)

    return index, len(raw_components), unmatched


def _format_component_change(entry: _DiffComponent) -> dict[str, Any]:
    return {
        "ecosystem": entry.ecosystem,
        "id": entry.identity,
        "match_source": entry.match_source,
        "name": entry.name,
        "purl": entry.canonical_purl,
        "version": entry.version,
    }


def _component_change_sort_key(item: dict[str, Any]) -> tuple[str, str, str, str]:
    return (
        item["id"],
        item["version"],
        item["purl"] or "",
        item["match_source"],
    )


def _symmetric_match_source(left: str, right: str) -> str:
    if left == right:
        return left
    return "mixed"


def diff_boms(base_bom: dict[str, Any], target_bom: dict[str, Any]) -> dict[str, Any]:
    """Compute the deterministic component diff between two validated CycloneDX 1.6 BOMs.

    Swapping ``base_bom`` and ``target_bom`` strictly inverts ``added`` <-> ``removed``,
    ``from_*`` <-> ``to_*`` inside ``version_bumped``, ``base_*`` <-> ``target_*``,
    and ``unmatched_base_count`` <-> ``unmatched_target_count`` without reordering
    keys or arrays.
    """
    base_idx, base_total, base_unmatched = _index_bom_components(base_bom)
    target_idx, target_total, target_unmatched = _index_bom_components(target_bom)

    added: list[dict[str, Any]] = []
    removed: list[dict[str, Any]] = []
    version_bumped: list[dict[str, Any]] = []
    unchanged_count = 0

    for identity in sorted(set(base_idx) | set(target_idx)):
        base_versions = base_idx.get(identity, {})
        target_versions = target_idx.get(identity, {})

        common = set(base_versions) & set(target_versions)
        unchanged_count += len(common)

        only_base = sorted(set(base_versions) - common)
        only_target = sorted(set(target_versions) - common)

        if len(only_base) == 1 and len(only_target) == 1:
            from_entry = base_versions[only_base[0]]
            to_entry = target_versions[only_target[0]]
            version_bumped.append(
                {
                    "ecosystem": from_entry.ecosystem,
                    "from_purl": from_entry.canonical_purl,
                    "from_version": from_entry.version,
                    "id": identity,
                    "match_source": _symmetric_match_source(
                        from_entry.match_source, to_entry.match_source
                    ),
                    "name": min(from_entry.name, to_entry.name),
                    "to_purl": to_entry.canonical_purl,
                    "to_version": to_entry.version,
                }
            )
        else:
            for ver in only_base:
                removed.append(_format_component_change(base_versions[ver]))
            for ver in only_target:
                added.append(_format_component_change(target_versions[ver]))

    added.sort(key=_component_change_sort_key)
    removed.sort(key=_component_change_sort_key)
    version_bumped.sort(key=lambda item: item["id"])

    return {
        "added": added,
        "removed": removed,
        "summary": {
            "added_count": len(added),
            "base_component_count": base_total,
            "removed_count": len(removed),
            "target_component_count": target_total,
            "unchanged_count": unchanged_count,
            "unmatched_base_count": base_unmatched,
            "unmatched_target_count": target_unmatched,
            "version_bumped_count": len(version_bumped),
        },
        "version_bumped": version_bumped,
    }


def _finding_sort_key(finding: dict[str, Any]) -> tuple[str, str, str, str, str, str]:
    return (
        finding["finding_id"],
        finding["rule_id"],
        finding["location"]["path"],
        finding["location"].get("purl") or "",
        finding["ext_sbom_component"],
        canonical_json(finding),
    )


def _compute_findings_delta(
    base_bom: dict[str, Any],
    target_bom: dict[str, Any],
    snapshot_dir: Path | str,
    *,
    config_path: Path | str | None = None,
) -> dict[str, Any]:
    """Reconcile both BOMs offline against a verified snapshot and compute findings delta."""
    snapshot_path = Path(snapshot_dir)
    reject_symlink_or_junction(snapshot_path, "--snapshot")
    if config_path is not None:
        reject_symlink_or_junction(Path(config_path), "--config")

    try:
        config = load_matcher_config(config_path)
    except ReconcileError as exc:
        raise DiffError(str(exc)) from exc

    try:
        verify_snapshot(snapshot_path)
    except (SnapshotIntegrityError, SnapshotError, OSError) as exc:
        raise DiffError(f"Snapshot verification failed: {exc}") from exc

    snapshot_root = snapshot_path.resolve()
    manifest_path = snapshot_root / MANIFEST_FILENAME
    reject_symlink_or_junction(manifest_path, "snapshot manifest")

    try:
        manifest = strict_json_loads(manifest_path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, JsonParseError) as exc:
        raise DiffError(f"Failed to read verified snapshot manifest: {exc}") from exc

    for entry in manifest["ecosystems"]:
        reject_symlink_or_junction(
            snapshot_root / entry["file"],
            f"snapshot archive {entry['file']}",
        )

    by_purl, by_name = _load_osv_index(snapshot_root, manifest, config)

    try:
        base_env = _reconcile_parsed_bom(
            base_bom,
            norm_sbom_path=DIFF_LOGICAL_PATH,
            manifest=manifest,
            by_purl=by_purl,
            by_name=by_name,
            config=config,
            normalized_ingested_at=EPOCH_SENTINEL,
        )
        target_env = _reconcile_parsed_bom(
            target_bom,
            norm_sbom_path=DIFF_LOGICAL_PATH,
            manifest=manifest,
            by_purl=by_purl,
            by_name=by_name,
            config=config,
            normalized_ingested_at=EPOCH_SENTINEL,
        )
    except ReconcileError as exc:
        raise DiffError(str(exc)) from exc

    base_map = {f["finding_id"]: f for f in base_env["findings"]}
    target_map = {f["finding_id"]: f for f in target_env["findings"]}

    introduced = sorted(
        (target_map[fid] for fid in set(target_map) - set(base_map)),
        key=_finding_sort_key,
    )
    resolved = sorted(
        (base_map[fid] for fid in set(base_map) - set(target_map)),
        key=_finding_sort_key,
    )
    unchanged = sorted(
        (target_map[fid] for fid in set(base_map) & set(target_map)),
        key=_finding_sort_key,
    )

    return {
        "introduced": introduced,
        "matcher_config_version": config.matcher_config_version,
        "resolved": resolved,
        "snapshot_date": manifest["snapshot_date"],
        "snapshot_id": manifest["snapshot_id"],
        "summary": {
            "introduced_count": len(introduced),
            "resolved_count": len(resolved),
            "unchanged_count": len(unchanged),
            "unmatched_base_count": base_env["ext_sbom_unmatched_count"],
            "unmatched_target_count": target_env["ext_sbom_unmatched_count"],
        },
        "unchanged": unchanged,
    }


def _parse_bom_strict(text: str, label: str) -> dict[str, Any]:
    try:
        return parse_bom_text(text)
    except (JsonParseError, BomValidationError) as exc:
        raise DiffError(f"Invalid {label} SBOM: {exc}") from exc


def diff_sbom_texts(
    base_text: str,
    target_text: str,
    *,
    snapshot_dir: Path | str | None = None,
    config_path: Path | str | None = None,
) -> dict[str, Any]:
    """Diff two CycloneDX 1.6 SBOM JSON texts with optional offline findings delta."""
    if config_path is not None and snapshot_dir is None:
        raise DiffError("--config requires --snapshot")

    base_bom = _parse_bom_strict(base_text, "base")
    target_bom = _parse_bom_strict(target_text, "target")

    components_diff = diff_boms(base_bom, target_bom)
    findings_delta: dict[str, Any] | None = None
    if snapshot_dir is not None:
        findings_delta = _compute_findings_delta(
            base_bom,
            target_bom,
            snapshot_dir,
            config_path=config_path,
        )

    return {
        "components": components_diff,
        "diff_version": DIFF_VERSION,
        "engine": {
            "name": ENGINE_NAME,
            "version": __version__,
        },
        "findings_delta": findings_delta,
    }


def diff_sboms(
    base_path: Path | str,
    target_path: Path | str,
    *,
    snapshot_dir: Path | str | None = None,
    config_path: Path | str | None = None,
) -> dict[str, Any]:
    """Diff two CycloneDX 1.6 SBOM files with optional offline findings delta."""
    if config_path is not None and snapshot_dir is None:
        raise DiffError("--config requires --snapshot")

    base_file = Path(base_path)
    target_file = Path(target_path)
    reject_symlink_or_junction(base_file, "--base")
    reject_symlink_or_junction(target_file, "--target")

    try:
        base_text = base_file.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise DiffError(f"Failed to read base SBOM {base_file}: {exc}") from exc

    try:
        target_text = target_file.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise DiffError(f"Failed to read target SBOM {target_file}: {exc}") from exc

    return diff_sbom_texts(
        base_text,
        target_text,
        snapshot_dir=snapshot_dir,
        config_path=config_path,
    )
