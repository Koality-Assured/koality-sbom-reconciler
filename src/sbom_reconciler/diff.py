"""Deterministic CycloneDX 1.6 SBOM diff and offline findings delta engine."""

from __future__ import annotations

import os
import stat
import tempfile
from collections import defaultdict
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import quote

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
    _reconcile_parsed_bom,
    load_matcher_config_text,
    locate_default_matcher_config,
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
_O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_O_BINARY = getattr(os, "O_BINARY", 0)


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


def _has_control_chars(text: str) -> bool:
    return any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in text)


def is_reparse_point_or_symlink(path: Path) -> bool:
    """Return True if ``path`` is a symlink, NTFS junction, or other reparse point."""
    try:
        st = os.lstat(path)
    except OSError:
        return False
    if stat.S_ISLNK(st.st_mode):
        return True
    is_junction = getattr(os.path, "isjunction", None)
    if callable(is_junction):
        try:
            if is_junction(path):
                return True
        except OSError:
            return False
    attrs = getattr(st, "st_file_attributes", 0)
    return bool(attrs & _FILE_ATTRIBUTE_REPARSE_POINT)


def _iter_lexical_prefixes(path: Path | str) -> list[Path]:
    """Yield every lexical ancestor and leaf prefix without dereferencing symlinks/junctions.

    Walks raw segments before resolving ``..`` so paths like ``junction/../file``
    still inspect ``junction`` itself.
    """
    raw = os.fspath(path)
    if not raw:
        return []

    drive, tail = os.path.splitdrive(raw)
    if drive:
        sep = "\\" if "\\" in raw or os.name == "nt" else "/"
        if tail.startswith(("\\", "/")):
            base = drive + sep
            rest = tail.lstrip("\\/")
        else:
            # Drive-relative path; join with cwd if on the same drive.
            cwd_drive, cwd_tail = os.path.splitdrive(os.getcwd())
            if cwd_drive.casefold() == drive.casefold():
                base = cwd_drive + sep
                rest = (
                    cwd_tail.lstrip("\\/") + sep + tail
                    if cwd_tail.lstrip("\\/")
                    else tail
                )
            else:
                base = drive + sep
                rest = tail
    elif raw.startswith(("/", "\\")):
        sep = "\\" if os.name == "nt" and raw.startswith("\\") else "/"
        base = sep
        rest = raw.lstrip("/\\")
    else:
        cwd = os.getcwd()
        cwd_drive, cwd_tail = os.path.splitdrive(cwd)
        sep = "\\" if os.name == "nt" else "/"
        if cwd_drive:
            base = cwd_drive + sep
            rest = cwd_tail.lstrip("\\/") + sep + raw if cwd_tail.lstrip("\\/") else raw
        else:
            base = "/"
            rest = cwd.lstrip("/") + "/" + raw if cwd.lstrip("/") else raw

    segments = [seg for seg in rest.replace("\\", "/").split("/") if seg and seg != "."]
    prefixes: list[Path] = []
    stack: list[str] = []
    for seg in segments:
        if seg == "..":
            if stack:
                stack.pop()
            continue
        stack.append(seg)
        prefixes.append(Path(base + sep.join(stack)))
    return prefixes


def reject_symlink_or_junction(path: Path | str, label: str) -> None:
    """Reject symlinks, NTFS junctions, and reparse points across ALL ancestors and leaf."""
    for prefix in _iter_lexical_prefixes(path):
        if is_reparse_point_or_symlink(prefix):
            raise DiffError(
                f"Refusing symlink or junction path for {label}: {prefix} (via {path})"
            )


def read_regular_text_nofollow(path: Path | str, label: str) -> str:
    """Read a UTF-8 regular file safely, rejecting ancestor/leaf junctions and symlinks."""
    file_path = Path(path)
    reject_symlink_or_junction(file_path, label)
    flags = os.O_RDONLY | _O_NOFOLLOW | _O_BINARY
    try:
        fd = os.open(file_path, flags)
    except OSError as exc:
        raise DiffError(f"Failed to open {label} {file_path}: {exc}") from exc

    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise DiffError(f"{label} is not a regular file: {file_path}")
        with os.fdopen(fd, "rb") as fh:
            fd = -1
            raw = fh.read()
    except DiffError:
        raise
    except OSError as exc:
        raise DiffError(f"Failed to read {label} {file_path}: {exc}") from exc
    finally:
        if fd >= 0:
            os.close(fd)

    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise DiffError(f"Invalid UTF-8 in {label} {file_path}: {exc}") from exc


def write_atomic_text_nofollow(dest_path: Path | str, text: str, label: str) -> None:
    """Atomically write UTF-8 LF text to ``dest_path`` after ancestor/leaf safety checks."""
    dest = Path(dest_path)
    reject_symlink_or_junction(dest, label)
    if dest.exists() and dest.is_dir():
        raise DiffError(f"{label} path is a directory: {dest}")

    parent = dest.parent
    reject_symlink_or_junction(parent, f"{label} parent directory")
    if not parent.exists() or not parent.is_dir():
        raise DiffError(f"{label} parent directory does not exist: {parent}")

    fd, tmp_name = tempfile.mkstemp(
        prefix=f".{dest.name}.",
        suffix=".tmp",
        dir=parent,
    )
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "wb") as fh:
            fd = -1
            fh.write(text.encode("utf-8"))
        reject_symlink_or_junction(dest, label)
        if dest.exists() and dest.is_dir():
            raise DiffError(f"{label} path is a directory: {dest}")
        os.replace(tmp_path, dest)
    except DiffError:
        tmp_path.unlink(missing_ok=True)
        raise
    except OSError as exc:
        tmp_path.unlink(missing_ok=True)
        raise DiffError(f"Failed to write {label} {dest}: {exc}") from exc
    finally:
        if fd >= 0:
            os.close(fd)


def _encode_seg(value: str) -> str:
    return quote(value, safe=":")


def _fallback_component_identity(
    eco_slug: str,
    comp_group: str | None,
    comp_name: str,
) -> tuple[str, str] | None:
    """Build and strictly validate ``(canonical_id, display_name)`` via ``parse_purl()``.

    Returns ``None`` (counted as unmatched) on any invalid segment, control char,
    disallowed namespace, or ``PurlError`` — never fabricates unvalidated IDs.
    """
    if eco_slug not in _SLUG_TO_PURL_TYPE:
        return None
    if _has_control_chars(comp_name):
        return None
    if comp_group is not None and _has_control_chars(comp_group):
        return None

    purl_type = _SLUG_TO_PURL_TYPE[eco_slug]

    try:
        if eco_slug == "maven":
            if comp_group is None:
                return None
            if (
                "/" in comp_group
                or "\\" in comp_group
                or "/" in comp_name
                or "\\" in comp_name
            ):
                return None
            candidate = (
                f"pkg:{purl_type}/{_encode_seg(comp_group)}/{_encode_seg(comp_name)}"
            )
            parsed = parse_purl(candidate)
            return parsed.to_string(), f"{parsed.namespace}/{parsed.name}"

        if eco_slug == "npm":
            if comp_group is not None:
                if (
                    "/" in comp_group
                    or "\\" in comp_group
                    or "/" in comp_name
                    or "\\" in comp_name
                ):
                    return None
                candidate = f"pkg:{purl_type}/{_encode_seg(comp_group)}/{_encode_seg(comp_name)}"
            elif comp_name.startswith("@") and "/" in comp_name:
                scope, pkg = comp_name.split("/", 1)
                if "/" in pkg or "\\" in scope or "\\" in pkg or not pkg:
                    return None
                candidate = f"pkg:{purl_type}/{_encode_seg(scope)}/{_encode_seg(pkg)}"
            else:
                if "/" in comp_name or "\\" in comp_name or comp_name.startswith("@"):
                    return None
                candidate = f"pkg:{purl_type}/{_encode_seg(comp_name)}"
            parsed = parse_purl(candidate)
            display = (
                f"{parsed.namespace}/{parsed.name}" if parsed.namespace else parsed.name
            )
            return parsed.to_string(), display

        if eco_slug == "go":
            if "\\" in comp_name or (comp_group is not None and "\\" in comp_group):
                return None
            full_name = f"{comp_group}/{comp_name}" if comp_group else comp_name
            segments = full_name.split("/")
            if any(seg == "" for seg in segments):
                return None
            encoded = "/".join(_encode_seg(seg) for seg in segments)
            parsed = parse_purl(f"pkg:{purl_type}/{encoded}")
            display = (
                f"{parsed.namespace}/{parsed.name}" if parsed.namespace else parsed.name
            )
            return parsed.to_string(), display

        if eco_slug == "pypi":
            if comp_group is not None or "/" in comp_name or "\\" in comp_name:
                return None
            parsed = parse_purl(f"pkg:{purl_type}/{_encode_seg(comp_name)}")
            return parsed.to_string(), parsed.name
    except PurlError:
        return None

    return None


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
) -> tuple[dict[str, dict[str, _DiffComponent]], int, int, int]:
    """Index flattened BOM components by ``identity -> version -> _DiffComponent``.

    Entries sharing ``(base_purl, version)`` (including differing qualifiers or
    subpaths) are deterministically collapsed and counted in ``duplicate_count``
    to stay aligned with ``findings_delta``.

    Returns ``(index, total_component_count, unmatched_count, duplicate_count)``.
    """
    raw_components = _flatten_components(bom)
    index: dict[str, dict[str, _DiffComponent]] = {}
    unmatched = 0
    duplicates = 0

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
            duplicates += 1
            versions[resolved.version] = _prefer_entry(existing, resolved)

    return index, len(raw_components), unmatched, duplicates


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
    ``unmatched_base_count`` <-> ``unmatched_target_count``, and
    ``duplicate_base_count`` <-> ``duplicate_target_count`` without reordering
    keys or arrays.
    """
    base_idx, base_total, base_unmatched, base_dups = _index_bom_components(base_bom)
    target_idx, target_total, target_unmatched, target_dups = _index_bom_components(
        target_bom
    )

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
            "duplicate_base_count": base_dups,
            "duplicate_target_count": target_dups,
            "removed_count": len(removed),
            "target_component_count": target_total,
            "unchanged_count": unchanged_count,
            "unmatched_base_count": base_unmatched,
            "unmatched_target_count": target_unmatched,
            "version_bumped_count": len(version_bumped),
        },
        "version_bumped": version_bumped,
    }


def _normalize_correlation_pkg_key(raw_pkg_key: str) -> str:
    """Map a reconcile ``pkg_key`` (``base_purl`` or ``eco:...``) to canonical ``base_purl``."""
    if raw_pkg_key.startswith("eco:"):
        rest = raw_pkg_key[4:]
        if "/" in rest:
            eco_slug, pkg_name = rest.split("/", 1)
            fallback = _fallback_component_identity(eco_slug, None, pkg_name)
            if fallback is not None:
                return fallback[0]
    return raw_pkg_key


def _finding_tiebreak_key(finding: dict[str, Any]) -> tuple[str, str, str, str, str]:
    return (
        finding["location"].get("purl") or "",
        finding["finding_id"],
        finding["location"]["path"],
        finding["ext_sbom_component"],
        canonical_json(finding),
    )


def _collapse_qualifier_duplicates(
    findings: list[dict[str, Any]],
    meta: dict[str, tuple[str, str, str]],
) -> list[tuple[tuple[str, str], str, dict[str, Any]]]:
    """Collapse findings sharing ``(rule_id, base_pkg_key, version)`` within one SBOM.

    Ensures qualifier/subpath variants that collapse in ``components`` also
    collapse deterministically in ``findings_delta``. Prefer purl-backed entries,
    then lexicographically smallest canonical purl / finding payload.
    """
    chosen: dict[tuple[str, str, str], dict[str, Any]] = {}
    for finding in findings:
        fid = finding["finding_id"]
        rule_id, raw_pkg_key, version_raw = meta[fid]
        pkg_key = _normalize_correlation_pkg_key(raw_pkg_key)
        dedup_key = (rule_id, pkg_key, version_raw)
        existing = chosen.get(dedup_key)
        if existing is None:
            chosen[dedup_key] = finding
            continue
        curr_pref = (
            0 if existing.get("ext_sbom_purl") is not None else 1,
            _finding_tiebreak_key(existing),
        )
        cand_pref = (
            0 if finding.get("ext_sbom_purl") is not None else 1,
            _finding_tiebreak_key(finding),
        )
        if cand_pref < curr_pref:
            chosen[dedup_key] = finding

    result: list[tuple[tuple[str, str], str, dict[str, Any]]] = []
    for (rule_id, pkg_key, version_raw), finding in chosen.items():
        result.append(((rule_id, pkg_key), version_raw, finding))
    return result


def _correlate_findings_delta(
    base_findings: list[dict[str, Any]],
    base_meta: dict[str, tuple[str, str, str]],
    target_findings: list[dict[str, Any]],
    target_meta: dict[str, tuple[str, str, str]],
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], list[dict[str, Any]]]:
    """Correlate findings across SBOMs on ``(rule_id, base_package_key)``.

    Version-independent correlation prevents false ``resolved`` + ``introduced``
    churn when a package bumps from one still-vulnerable version to another
    (e.g. ``lodash-synth@4.17.19 -> 4.17.20``). When a persistent finding changes
    version, the ``target``-side Envelope v0 finding is emitted in ``unchanged``.
    Under ``--base`` <-> ``--target`` swap:
      - ``introduced`` and ``resolved`` swap strictly (byte-identical)
      - ``unchanged`` retains identical count, ``(rule_id, base_package_key)``
        multiset, and array ordering.
    """
    base_by_corr: dict[tuple[str, str], list[tuple[str, dict[str, Any]]]] = defaultdict(
        list
    )
    target_by_corr: dict[tuple[str, str], list[tuple[str, dict[str, Any]]]] = (
        defaultdict(list)
    )

    for corr_key, ver, finding in _collapse_qualifier_duplicates(
        base_findings, base_meta
    ):
        base_by_corr[corr_key].append((ver, finding))
    for corr_key, ver, finding in _collapse_qualifier_duplicates(
        target_findings, target_meta
    ):
        target_by_corr[corr_key].append((ver, finding))

    introduced_items: list[tuple[tuple[Any, ...], dict[str, Any]]] = []
    resolved_items: list[tuple[tuple[Any, ...], dict[str, Any]]] = []
    unchanged_items: list[tuple[tuple[Any, ...], dict[str, Any]]] = []

    for corr_key in sorted(set(base_by_corr) | set(target_by_corr)):
        b_list = base_by_corr.get(corr_key, [])
        t_list = target_by_corr.get(corr_key, [])

        b_by_fid: dict[str, list[dict[str, Any]]] = defaultdict(list)
        t_by_fid: dict[str, list[dict[str, Any]]] = defaultdict(list)
        for _ver, finding in b_list:
            b_by_fid[finding["finding_id"]].append(finding)
        for _ver, finding in t_list:
            t_by_fid[finding["finding_id"]].append(finding)

        # Pair exact finding_id matches first (byte-identical on both sides).
        rem_base: list[dict[str, Any]] = []
        rem_target: list[dict[str, Any]] = []
        for fid in sorted(set(b_by_fid) | set(t_by_fid)):
            bf = sorted(b_by_fid.get(fid, []), key=_finding_tiebreak_key)
            tf = sorted(t_by_fid.get(fid, []), key=_finding_tiebreak_key)
            exact_pairs = min(len(bf), len(tf))
            for idx in range(exact_pairs):
                finding = tf[idx]
                unchanged_items.append(
                    ((corr_key, _finding_tiebreak_key(finding)), finding)
                )
            rem_base.extend(bf[exact_pairs:])
            rem_target.extend(tf[exact_pairs:])

        # Pair remaining findings sharing (rule_id, base_package_key) across versions.
        rem_base.sort(key=_finding_tiebreak_key)
        rem_target.sort(key=_finding_tiebreak_key)
        cross_pairs = min(len(rem_base), len(rem_target))
        for idx in range(cross_pairs):
            finding = rem_target[idx]
            unchanged_items.append(((corr_key, (idx,)), finding))

        for finding in rem_base[cross_pairs:]:
            resolved_items.append(((corr_key, _finding_tiebreak_key(finding)), finding))
        for finding in rem_target[cross_pairs:]:
            introduced_items.append(
                ((corr_key, _finding_tiebreak_key(finding)), finding)
            )

    introduced_items.sort(key=lambda pair: pair[0])
    resolved_items.sort(key=lambda pair: pair[0])
    unchanged_items.sort(key=lambda pair: (pair[0][0], str(pair[0][1])))

    return (
        [f for _k, f in introduced_items],
        [f for _k, f in resolved_items],
        [f for _k, f in unchanged_items],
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
    # Guard full ancestor + leaf chain BEFORE verify_snapshot() or .resolve().
    reject_symlink_or_junction(snapshot_path, "--snapshot")

    if config_path is not None:
        cfg_text = read_regular_text_nofollow(Path(config_path), "--config")
        cfg_source = str(config_path)
    else:
        try:
            default_cfg_path = locate_default_matcher_config()
            cfg_text = default_cfg_path.read_text(encoding="utf-8")
            cfg_source = str(default_cfg_path)
        except (ReconcileError, OSError, UnicodeDecodeError) as exc:
            raise DiffError(f"Failed to load matcher config: {exc}") from exc

    try:
        config = load_matcher_config_text(cfg_text, source=cfg_source)
    except ReconcileError as exc:
        raise DiffError(str(exc)) from exc

    try:
        verify_snapshot(snapshot_path)
    except (SnapshotIntegrityError, SnapshotError, OSError) as exc:
        raise DiffError(f"Snapshot verification failed: {exc}") from exc

    # Re-verify snapshot path has no reparse point before accessing manifest/archives.
    reject_symlink_or_junction(snapshot_path, "--snapshot")
    manifest_text = read_regular_text_nofollow(
        snapshot_path / MANIFEST_FILENAME,
        "snapshot manifest",
    )
    try:
        manifest = strict_json_loads(manifest_text)
    except JsonParseError as exc:
        raise DiffError(f"Failed to read verified snapshot manifest: {exc}") from exc

    for entry in manifest["ecosystems"]:
        reject_symlink_or_junction(
            snapshot_path / entry["file"],
            f"snapshot archive {entry['file']}",
        )

    snapshot_root = snapshot_path.resolve()
    by_purl, by_name = _load_osv_index(snapshot_root, manifest, config)

    base_meta: dict[str, tuple[str, str, str]] = {}
    target_meta: dict[str, tuple[str, str, str]] = {}
    try:
        base_env = _reconcile_parsed_bom(
            base_bom,
            norm_sbom_path=DIFF_LOGICAL_PATH,
            manifest=manifest,
            by_purl=by_purl,
            by_name=by_name,
            config=config,
            normalized_ingested_at=EPOCH_SENTINEL,
            out_finding_meta=base_meta,
        )
        target_env = _reconcile_parsed_bom(
            target_bom,
            norm_sbom_path=DIFF_LOGICAL_PATH,
            manifest=manifest,
            by_purl=by_purl,
            by_name=by_name,
            config=config,
            normalized_ingested_at=EPOCH_SENTINEL,
            out_finding_meta=target_meta,
        )
    except ReconcileError as exc:
        raise DiffError(str(exc)) from exc

    introduced, resolved, unchanged = _correlate_findings_delta(
        base_env["findings"],
        base_meta,
        target_env["findings"],
        target_meta,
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

    base_text = read_regular_text_nofollow(base_path, "--base")
    target_text = read_regular_text_nofollow(target_path, "--target")

    return diff_sbom_texts(
        base_text,
        target_text,
        snapshot_dir=snapshot_dir,
        config_path=config_path,
    )
