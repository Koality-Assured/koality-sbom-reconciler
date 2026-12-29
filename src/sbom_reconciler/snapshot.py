"""Offline-first OSV snapshot fetch, pin, and verify tooling (manifest format v1)."""

from __future__ import annotations

import datetime
import hashlib
import http.client
import os
import re
import stat
import tempfile
import urllib.error
import urllib.parse
import urllib.request
import zipfile
import zlib
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from sbom_reconciler.json_io import (
    JsonParseError,
    canonical_json,
    serialize_json,
    strict_json_loads,
)

MANIFEST_VERSION = 1
MANIFEST_FILENAME = "manifest.json"
ALLOWED_OSV_HOST = "osv-vulnerabilities.storage.googleapis.com"
ALLOWED_OSV_SCHEME = "https"

# Strict allowlist mapping normalized CLI ecosystem slug -> official OSV GCS name.
ECOSYSTEM_MAP: dict[str, str] = {
    "go": "Go",
    "maven": "Maven",
    "npm": "npm",
    "pypi": "PyPI",
}
OSV_TO_SLUG: dict[str, str] = {v: k for k, v in ECOSYSTEM_MAP.items()}

# Defensive limits against zip bombs, path traversal, and oversized downloads.
MAX_ZIP_MEMBERS = 500_000
MAX_ZIP_MEMBER_BYTES = 50 * 1024 * 1024  # 50 MiB per JSON record
MAX_ZIP_UNCOMPRESSED_BYTES = 2 * 1024 * 1024 * 1024  # 2 GiB per archive
MAX_ZIP_COMPRESSION_RATIO = 200
MAX_ZIP_RATIO_CHECK_THRESHOLD = 1024 * 1024  # Enforce ratio limit above 1 MiB
MAX_DOWNLOAD_BYTES = 512 * 1024 * 1024  # 512 MiB per archive
DEFAULT_NETWORK_TIMEOUT_SECONDS = 60

_DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
_SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")
_DRIVE_LETTER_RE = re.compile(r"^[A-Za-z]:")
_READ_CHUNK_SIZE = 64 * 1024

_MANIFEST_KEYS = frozenset(
    {"ecosystems", "manifest_version", "snapshot_date", "snapshot_id"}
)
_ENTRY_KEYS = frozenset({"ecosystem", "file", "record_count", "sha256", "size"})


class SnapshotError(ValueError):
    """Raised on usage errors, malformed manifests, or disallowed network access."""


class SnapshotIntegrityError(ValueError):
    """Raised when snapshot integrity verification fails."""


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Refuse all HTTP redirects during live OSV snapshot downloads."""

    def redirect_request(  # type: ignore[override]
        self,
        req: urllib.request.Request,
        fp: Any,
        code: int,
        msg: str,
        headers: Any,
        newurl: str,
    ) -> urllib.request.Request | None:
        raise SnapshotError(f"Refusing HTTP redirect ({code}) to {newurl!r}")


def normalize_ecosystems(raw: str | Sequence[str]) -> list[str]:
    """Parse and validate a comma-separated ecosystem list into sorted canonical slugs."""
    if isinstance(raw, str):
        if not raw.strip():
            raise SnapshotError("Ecosystem list must not be empty")
        tokens = [part.strip() for part in raw.split(",")]
    else:
        tokens = [str(part).strip() for part in raw]
        if not tokens:
            raise SnapshotError("Ecosystem list must not be empty")

    slugs: set[str] = set()
    for token in tokens:
        if not token:
            raise SnapshotError(f"Empty ecosystem entry in {raw!r}")
        slug = token.lower()
        if slug not in ECOSYSTEM_MAP:
            allowed = ", ".join(sorted(ECOSYSTEM_MAP))
            raise SnapshotError(
                f"Unsupported ecosystem {token!r}; expected one of: {allowed}"
            )
        slugs.add(slug)

    return sorted(slugs)


def validate_snapshot_date(value: str) -> str:
    """Validate a strict ISO-8601 calendar date string (``YYYY-MM-DD``)."""
    if not isinstance(value, str) or not _DATE_RE.fullmatch(value):
        raise SnapshotError(
            f"Invalid snapshot_date {value!r}; expected YYYY-MM-DD format"
        )
    try:
        datetime.date.fromisoformat(value)
    except ValueError as exc:
        raise SnapshotError(
            f"Invalid calendar date for snapshot_date {value!r}: {exc}"
        ) from exc
    return value


def default_snapshot_date() -> str:
    """Return today's UTC date formatted as ``YYYY-MM-DD``."""
    return datetime.datetime.now(datetime.timezone.utc).date().isoformat()


def compute_file_sha256(path: Path) -> tuple[str, int]:
    """Return ``(sha256_hex, size_bytes)`` for ``path`` using bounded streaming reads."""
    digest = hashlib.sha256()
    total_size = 0
    with path.open("rb") as fh:
        while True:
            chunk = fh.read(_READ_CHUNK_SIZE)
            if not chunk:
                break
            digest.update(chunk)
            total_size += len(chunk)
    return digest.hexdigest(), total_size


def compute_snapshot_id(entries: Sequence[dict[str, Any]]) -> str:
    """Compute deterministic SHA-256 over sorted ``(ecosystem, sha256, record_count)``."""
    ordered = sorted(
        (
            str(entry["ecosystem"]),
            str(entry["sha256"]),
            int(entry["record_count"]),
        )
        for entry in entries
    )
    return hashlib.sha256(canonical_json(ordered).encode("utf-8")).hexdigest()


def _validate_zip_member_name(name: str) -> bool:
    """Validate a zip member path and return True if it represents a directory entry."""
    if not name or "\x00" in name:
        raise SnapshotIntegrityError(f"Invalid zip member name: {name!r}")
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in name):
        raise SnapshotIntegrityError(f"Control character in zip member name: {name!r}")
    if "\\" in name:
        raise SnapshotIntegrityError(f"Backslash in zip member path: {name!r}")
    if name.startswith("/") or _DRIVE_LETTER_RE.match(name):
        raise SnapshotIntegrityError(f"Absolute path in zip member: {name!r}")

    is_dir = name.endswith("/")
    trimmed = name[:-1] if is_dir else name
    if not trimmed:
        raise SnapshotIntegrityError(f"Invalid empty zip member path: {name!r}")

    parts = trimmed.split("/")
    for part in parts:
        if part in ("", ".", ".."):
            raise SnapshotIntegrityError(f"Path traversal in zip member: {name!r}")

    return is_dir


def _check_compression_ratio(
    name: str,
    uncompressed_size: int,
    compressed_size: int,
    max_compression_ratio: int,
    ratio_check_threshold: int,
) -> None:
    """Reject zip entries whose expansion ratio exceeds ``max_compression_ratio``."""
    if uncompressed_size <= ratio_check_threshold:
        return
    effective_compressed = max(compressed_size, 1)
    if uncompressed_size > effective_compressed * max_compression_ratio:
        raise SnapshotIntegrityError(
            f"Zip bomb detected in member {name!r}: "
            f"uncompressed={uncompressed_size}, compressed={compressed_size}"
        )


def inspect_osv_zip(
    zip_path: Path,
    *,
    max_members: int = MAX_ZIP_MEMBERS,
    max_member_bytes: int = MAX_ZIP_MEMBER_BYTES,
    max_uncompressed_bytes: int = MAX_ZIP_UNCOMPRESSED_BYTES,
    max_compression_ratio: int = MAX_ZIP_COMPRESSION_RATIO,
    ratio_check_threshold: int = MAX_ZIP_RATIO_CHECK_THRESHOLD,
) -> int:
    """Validate OSV zip safety and record integrity, returning total JSON record count."""
    try:
        zf = zipfile.ZipFile(zip_path, "r")
    except (zipfile.BadZipFile, OSError, ValueError) as exc:
        raise SnapshotIntegrityError(
            f"Invalid zip archive {zip_path.name}: {exc}"
        ) from exc

    record_count = 0
    total_uncompressed = 0
    seen_members: set[str] = set()

    with zf:
        infos = zf.infolist()
        if len(infos) > max_members:
            raise SnapshotIntegrityError(
                f"Zip member count ({len(infos)}) exceeds limit ({max_members})"
            )

        for info in infos:
            is_dir = _validate_zip_member_name(info.orig_filename)
            is_dir_norm = _validate_zip_member_name(info.filename)
            if is_dir != is_dir_norm:
                raise SnapshotIntegrityError(
                    f"Ambiguous zip member name: {info.orig_filename!r}"
                )

            if info.flag_bits & 0x1:
                raise SnapshotIntegrityError(
                    f"Encrypted zip member not allowed: {info.filename!r}"
                )

            unix_mode = info.external_attr >> 16
            file_type = stat.S_IFMT(unix_mode)
            if file_type == stat.S_IFLNK:
                raise SnapshotIntegrityError(
                    f"Symlink zip member not allowed: {info.filename!r}"
                )
            if file_type not in (0, stat.S_IFREG, stat.S_IFDIR):
                raise SnapshotIntegrityError(
                    f"Special file zip member not allowed: {info.filename!r}"
                )
            if file_type != 0 and is_dir != (file_type == stat.S_IFDIR):
                raise SnapshotIntegrityError(
                    f"Inconsistent directory mode for zip member: {info.filename!r}"
                )

            if is_dir:
                if info.file_size != 0:
                    raise SnapshotIntegrityError(
                        f"Non-empty directory zip member not allowed: {info.filename!r}"
                    )
                continue

            if not info.filename.lower().endswith(".json"):
                raise SnapshotIntegrityError(
                    f"Unexpected non-JSON zip member: {info.filename!r}"
                )

            folded = info.filename.casefold()
            if folded in seen_members:
                raise SnapshotIntegrityError(
                    f"Duplicate zip member detected: {info.filename!r}"
                )
            seen_members.add(folded)

            if info.file_size < 0 or info.file_size > max_member_bytes:
                raise SnapshotIntegrityError(
                    f"Zip member {info.filename!r} declared size exceeds limit ({max_member_bytes})"
                )
            if total_uncompressed + info.file_size > max_uncompressed_bytes:
                raise SnapshotIntegrityError(
                    f"Zip uncompressed size exceeds limit ({max_uncompressed_bytes})"
                )
            _check_compression_ratio(
                info.filename,
                info.file_size,
                info.compress_size,
                max_compression_ratio,
                ratio_check_threshold,
            )

            try:
                with zf.open(info, "r") as member_fh:
                    chunks: list[bytes] = []
                    actual_member_size = 0
                    while True:
                        chunk = member_fh.read(_READ_CHUNK_SIZE)
                        if not chunk:
                            break
                        actual_member_size += len(chunk)
                        total_uncompressed += len(chunk)
                        if actual_member_size > max_member_bytes:
                            raise SnapshotIntegrityError(
                                f"Zip member {info.filename!r} actual size exceeds limit ({max_member_bytes})"
                            )
                        if total_uncompressed > max_uncompressed_bytes:
                            raise SnapshotIntegrityError(
                                f"Zip uncompressed size exceeds limit ({max_uncompressed_bytes})"
                            )
                        _check_compression_ratio(
                            info.filename,
                            actual_member_size,
                            info.compress_size,
                            max_compression_ratio,
                            ratio_check_threshold,
                        )
                        chunks.append(chunk)
            except SnapshotIntegrityError:
                raise
            except (zipfile.BadZipFile, RuntimeError, zlib.error, OSError) as exc:
                raise SnapshotIntegrityError(
                    f"Failed to read zip member {info.filename!r}: {exc}"
                ) from exc

            raw_bytes = b"".join(chunks)
            try:
                text = raw_bytes.decode("utf-8")
                record = strict_json_loads(text)
            except (UnicodeDecodeError, JsonParseError) as exc:
                raise SnapshotIntegrityError(
                    f"Invalid OSV JSON record in {info.filename!r}: {exc}"
                ) from exc

            if (
                not isinstance(record, dict)
                or not isinstance(record.get("id"), str)
                or not record["id"].strip()
            ):
                raise SnapshotIntegrityError(
                    f"OSV record in {info.filename!r} must be a JSON object with non-empty string 'id'"
                )

            record_count += 1

    return record_count


def _build_osv_download_url(slug: str) -> str:
    """Build and strictly validate the allowlisted HTTPS URL for an OSV export zip."""
    osv_name = ECOSYSTEM_MAP.get(slug)
    if osv_name is None:
        raise SnapshotError(f"Unsupported ecosystem slug: {slug!r}")
    url = f"{ALLOWED_OSV_SCHEME}://{ALLOWED_OSV_HOST}/{osv_name}/all.zip"
    parsed = urllib.parse.urlparse(url)
    if (
        parsed.scheme != ALLOWED_OSV_SCHEME
        or parsed.hostname != ALLOWED_OSV_HOST
        or parsed.port is not None
        or parsed.username is not None
        or parsed.password is not None
        or parsed.query
        or parsed.fragment
    ):
        raise SnapshotError(f"Disallowed OSV download URL: {url!r}")
    return url


def _write_atomic_bytes(dest_path: Path, data: bytes) -> None:
    """Write ``data`` atomically to ``dest_path`` in the same directory."""
    fd, tmp_name = tempfile.mkstemp(
        prefix=f".{dest_path.name}.", suffix=".tmp", dir=dest_path.parent
    )
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
        tmp_path.replace(dest_path)
    except Exception:
        tmp_path.unlink(missing_ok=True)
        raise


def _download_ecosystem_zip(
    slug: str,
    dest_path: Path,
    *,
    max_bytes: int = MAX_DOWNLOAD_BYTES,
    timeout: int = DEFAULT_NETWORK_TIMEOUT_SECONDS,
) -> int:
    """Fetch a single ecosystem OSV zip over allowlisted HTTPS, validate it, and return record count."""
    url = _build_osv_download_url(slug)
    opener = urllib.request.build_opener(_NoRedirectHandler())
    request = urllib.request.Request(
        url,
        headers={"User-Agent": "koality-sbom-reconciler/0.1"},
        method="GET",
    )

    fd, tmp_name = tempfile.mkstemp(
        prefix=f".{dest_path.name}.", suffix=".tmp", dir=dest_path.parent
    )
    tmp_path = Path(tmp_name)
    moved = False
    try:
        try:
            with opener.open(request, timeout=timeout) as resp:
                final_parsed = urllib.parse.urlparse(resp.geturl())
                if (
                    final_parsed.scheme != ALLOWED_OSV_SCHEME
                    or final_parsed.hostname != ALLOWED_OSV_HOST
                ):
                    raise SnapshotError(
                        f"Unexpected response URL host: {resp.geturl()!r}"
                    )
                total = 0
                with os.fdopen(fd, "wb") as fh:
                    fd = -1
                    while True:
                        chunk = resp.read(_READ_CHUNK_SIZE)
                        if not chunk:
                            break
                        total += len(chunk)
                        if total > max_bytes:
                            raise SnapshotError(
                                f"Downloaded archive for {slug!r} exceeds {max_bytes} bytes"
                            )
                        fh.write(chunk)
        except (
            urllib.error.URLError,
            http.client.HTTPException,
            TimeoutError,
            OSError,
        ) as exc:
            raise SnapshotError(
                f"Failed to download OSV snapshot for {slug!r}: {exc}"
            ) from exc

        record_count = inspect_osv_zip(tmp_path)
        tmp_path.replace(dest_path)
        moved = True
        return record_count
    finally:
        if fd >= 0:
            os.close(fd)
        if not moved:
            tmp_path.unlink(missing_ok=True)


def _find_exact_child(parent: Path, expected_name: str) -> Path | None:
    """Return child matching ``expected_name`` with exact case even on case-insensitive FS."""
    if not parent.is_dir():
        return None
    for entry in parent.iterdir():
        if entry.name == expected_name:
            return entry
    return None


def _resolve_local_source_zip(slug: str, source_root: Path) -> Path:
    """Locate an ecosystem zip inside ``source_root`` with strict case and boundary checks."""
    osv_name = ECOSYSTEM_MAP[slug]
    flat_name = f"{slug}.zip"

    candidates: list[Path] = []
    flat = _find_exact_child(source_root, flat_name)
    if flat is not None:
        candidates.append(flat)

    eco_dir = _find_exact_child(source_root, osv_name)
    if eco_dir is not None and not eco_dir.is_symlink():
        nested = _find_exact_child(eco_dir, "all.zip")
        if nested is not None:
            candidates.append(nested)

    if not candidates:
        raise SnapshotError(
            f"Missing local OSV zip for ecosystem {osv_name!r} in {source_root} "
            f"(expected {flat_name!r} or {osv_name + '/all.zip'!r})"
        )

    candidate = candidates[0]
    if candidate.is_symlink():
        raise SnapshotError(f"Symlink source zip not allowed: {candidate}")
    if not candidate.is_file():
        raise SnapshotError(f"Source zip is not a regular file: {candidate}")

    resolved = candidate.resolve()
    if not resolved.is_relative_to(source_root):
        raise SnapshotError(f"Source zip escapes source directory: {candidate}")
    return resolved


def _copy_local_ecosystem_zip(slug: str, source_dir: Path, dest_path: Path) -> int:
    """Copy a validated local ecosystem zip into ``dest_path`` atomically and return record count."""
    if not source_dir.exists() or not source_dir.is_dir() or source_dir.is_symlink():
        raise SnapshotError(f"Invalid --source-dir directory: {source_dir}")
    source_root = source_dir.resolve()
    src_path = _resolve_local_source_zip(slug, source_root)

    if src_path.resolve() == dest_path.resolve():
        return inspect_osv_zip(dest_path)

    fd, tmp_name = tempfile.mkstemp(
        prefix=f".{dest_path.name}.", suffix=".tmp", dir=dest_path.parent
    )
    tmp_path = Path(tmp_name)
    moved = False
    try:
        with src_path.open("rb") as src_fh, os.fdopen(fd, "wb") as dst_fh:
            fd = -1
            while True:
                chunk = src_fh.read(_READ_CHUNK_SIZE)
                if not chunk:
                    break
                dst_fh.write(chunk)
        record_count = inspect_osv_zip(tmp_path)
        tmp_path.replace(dest_path)
        moved = True
        return record_count
    finally:
        if fd >= 0:
            os.close(fd)
        if not moved:
            tmp_path.unlink(missing_ok=True)


def _ensure_snapshot_dir(snapshot_dir: Path) -> Path:
    """Verify ``snapshot_dir`` is an existing non-symlink directory and return its resolved path."""
    if not snapshot_dir.exists():
        raise SnapshotError(f"Snapshot directory does not exist: {snapshot_dir}")
    if snapshot_dir.is_symlink() or not snapshot_dir.is_dir():
        raise SnapshotError(f"Snapshot path is not a directory: {snapshot_dir}")
    return snapshot_dir.resolve()


def _find_nested_zips(snapshot_root: Path) -> list[Path]:
    """Return any ``*.zip`` files located below the root level of ``snapshot_root``."""
    nested: list[Path] = []
    for path in sorted(snapshot_root.rglob("*"), key=lambda p: p.as_posix()):
        if path.parent == snapshot_root:
            continue
        if path.suffix.lower() == ".zip" and (path.is_file() or path.is_symlink()):
            nested.append(path)
    return nested


def _is_non_negative_int(value: Any) -> bool:
    """Return True only for exact non-negative integers (excluding booleans)."""
    return type(value) is int and value >= 0


def validate_manifest(data: Any) -> dict[str, Any]:
    """Strictly validate parsed manifest format v1 data."""
    if not isinstance(data, dict):
        raise SnapshotError("Manifest root must be a JSON object")

    keys = set(data.keys())
    if keys != _MANIFEST_KEYS:
        missing = sorted(_MANIFEST_KEYS - keys)
        extra = sorted(keys - _MANIFEST_KEYS)
        parts: list[str] = []
        if missing:
            parts.append(f"missing keys: {missing}")
        if extra:
            parts.append(f"unexpected keys: {extra}")
        raise SnapshotError(f"Invalid manifest schema ({'; '.join(parts)})")

    version = data["manifest_version"]
    if type(version) is not int or version != MANIFEST_VERSION:
        raise SnapshotError(
            f"Unsupported manifest_version {version!r}; expected {MANIFEST_VERSION}"
        )

    validate_snapshot_date(data["snapshot_date"])

    snapshot_id = data["snapshot_id"]
    if not isinstance(snapshot_id, str) or not _SHA256_HEX_RE.fullmatch(snapshot_id):
        raise SnapshotError(
            f"Invalid snapshot_id {snapshot_id!r}; expected 64-character lowercase hex SHA-256"
        )

    raw_ecosystems = data["ecosystems"]
    if not isinstance(raw_ecosystems, list) or not raw_ecosystems:
        raise SnapshotError("Manifest 'ecosystems' must be a non-empty list")

    seen_ecosystems: set[str] = set()
    seen_files: set[str] = set()
    ecosystem_names: list[str] = []

    for idx, entry in enumerate(raw_ecosystems):
        if not isinstance(entry, dict):
            raise SnapshotError(f"Manifest ecosystems[{idx}] must be a JSON object")
        entry_keys = set(entry.keys())
        if entry_keys != _ENTRY_KEYS:
            missing = sorted(_ENTRY_KEYS - entry_keys)
            extra = sorted(entry_keys - _ENTRY_KEYS)
            parts = []
            if missing:
                parts.append(f"missing keys: {missing}")
            if extra:
                parts.append(f"unexpected keys: {extra}")
            raise SnapshotError(
                f"Invalid manifest ecosystems[{idx}] ({'; '.join(parts)})"
            )

        ecosystem = entry["ecosystem"]
        if not isinstance(ecosystem, str) or ecosystem not in OSV_TO_SLUG:
            raise SnapshotError(
                f"Invalid ecosystem name in ecosystems[{idx}]: {ecosystem!r}"
            )
        if ecosystem in seen_ecosystems:
            raise SnapshotError(f"Duplicate ecosystem entry in manifest: {ecosystem!r}")
        seen_ecosystems.add(ecosystem)
        ecosystem_names.append(ecosystem)

        slug = OSV_TO_SLUG[ecosystem]
        expected_file = f"{slug}.zip"
        filename = entry["file"]
        if not isinstance(filename, str):
            raise SnapshotError(
                f"Invalid file field in ecosystems[{idx}]: {filename!r}"
            )
        if (
            "\x00" in filename
            or "/" in filename
            or "\\" in filename
            or ".." in filename
        ):
            raise SnapshotError(
                f"Path traversal or separator not allowed in manifest file field: {filename!r}"
            )
        if filename != expected_file:
            raise SnapshotError(
                f"Non-canonical file name for ecosystem {ecosystem!r}: "
                f"got {filename!r}, expected {expected_file!r}"
            )
        if filename in seen_files:
            raise SnapshotError(f"Duplicate file entry in manifest: {filename!r}")
        seen_files.add(filename)

        sha256_val = entry["sha256"]
        if not isinstance(sha256_val, str) or not _SHA256_HEX_RE.fullmatch(sha256_val):
            raise SnapshotError(f"Invalid sha256 in ecosystems[{idx}]: {sha256_val!r}")
        if not _is_non_negative_int(entry["size"]):
            raise SnapshotError(f"Invalid size in ecosystems[{idx}]: {entry['size']!r}")
        if not _is_non_negative_int(entry["record_count"]):
            raise SnapshotError(
                f"Invalid record_count in ecosystems[{idx}]: {entry['record_count']!r}"
            )

    if ecosystem_names != sorted(ecosystem_names):
        raise SnapshotError(
            "Manifest 'ecosystems' entries must be sorted by ecosystem name"
        )

    return data


def _build_and_write_manifest(
    snapshot_root: Path,
    manifest_entries: list[dict[str, Any]],
    resolved_date: str,
) -> dict[str, Any]:
    """Sort entries, compute deterministic ``snapshot_id``, and write ``manifest.json`` atomically."""
    sorted_entries = sorted(manifest_entries, key=lambda item: item["ecosystem"])
    manifest: dict[str, Any] = {
        "ecosystems": sorted_entries,
        "manifest_version": MANIFEST_VERSION,
        "snapshot_date": resolved_date,
        "snapshot_id": compute_snapshot_id(sorted_entries),
    }

    manifest_path = snapshot_root / MANIFEST_FILENAME
    if manifest_path.is_symlink():
        raise SnapshotError(f"Refusing to overwrite symlink manifest: {manifest_path}")
    _write_atomic_bytes(manifest_path, serialize_json(manifest).encode("utf-8"))
    return manifest


def pin_snapshot(
    snapshot_dir: Path,
    *,
    snapshot_date: str | None = None,
) -> dict[str, Any]:
    """Inspect ecosystem zips in ``snapshot_dir`` and write deterministic ``manifest.json``."""
    snapshot_root = _ensure_snapshot_dir(snapshot_dir)
    resolved_date = (
        validate_snapshot_date(snapshot_date)
        if snapshot_date is not None
        else default_snapshot_date()
    )

    nested_zips = _find_nested_zips(snapshot_root)
    if nested_zips:
        rel = [p.relative_to(snapshot_root).as_posix() for p in nested_zips]
        raise SnapshotError(f"Unexpected nested zip file(s) in snapshot dir: {rel}")

    zip_entries: list[tuple[str, Path]] = []
    for child in sorted(snapshot_root.iterdir(), key=lambda p: p.name):
        if child.suffix.lower() != ".zip":
            continue
        if child.is_symlink() or not child.is_file():
            raise SnapshotError(
                f"Invalid zip entry (symlink or non-file): {child.name}"
            )
        if not child.name.endswith(".zip"):
            raise SnapshotError(f"Non-canonical zip filename casing: {child.name!r}")
        slug = child.name[:-4]
        if slug not in ECOSYSTEM_MAP:
            raise SnapshotError(
                f"Unsupported ecosystem zip file in snapshot dir: {child.name!r}"
            )
        zip_entries.append((slug, child))

    if not zip_entries:
        raise SnapshotError(f"No ecosystem zip files found in {snapshot_root}")

    manifest_entries: list[dict[str, Any]] = []
    for slug, zip_path in zip_entries:
        osv_name = ECOSYSTEM_MAP[slug]
        record_count = inspect_osv_zip(zip_path)
        sha256_hex, size_bytes = compute_file_sha256(zip_path)
        manifest_entries.append(
            {
                "ecosystem": osv_name,
                "file": f"{slug}.zip",
                "record_count": record_count,
                "sha256": sha256_hex,
                "size": size_bytes,
            }
        )

    return _build_and_write_manifest(snapshot_root, manifest_entries, resolved_date)


def fetch_snapshot(
    ecosystems: str | Sequence[str],
    out_dir: Path,
    *,
    source_dir: Path | None = None,
    allow_network: bool = False,
    snapshot_date: str | None = None,
) -> dict[str, Any]:
    """Fetch ecosystem OSV zips (offline ``source_dir`` or gated HTTPS) and pin manifest.

    All requested ecosystems are staged and validated in a temporary directory first;
    archives and ``manifest.json`` are only moved into ``out_dir`` after every ecosystem
    succeeds so failures leave no partial snapshot artifacts behind.
    """
    slugs = normalize_ecosystems(ecosystems)
    resolved_date = (
        validate_snapshot_date(snapshot_date)
        if snapshot_date is not None
        else default_snapshot_date()
    )

    if source_dir is not None and allow_network:
        raise SnapshotError("Cannot combine --source-dir with --allow-network")
    if source_dir is None and not allow_network:
        raise SnapshotError(
            "Network access is disabled by default; pass --source-dir for offline "
            "mode or --allow-network to fetch from "
            f"{ALLOWED_OSV_HOST}"
        )

    if out_dir.is_symlink():
        raise SnapshotError(f"Refusing to use symlink output directory: {out_dir}")
    out_dir.mkdir(parents=True, exist_ok=True)
    out_root = out_dir.resolve()

    expected_files = {f"{slug}.zip" for slug in slugs}
    for child in sorted(out_root.iterdir(), key=lambda p: p.name):
        if child.suffix.lower() == ".zip" and child.name not in expected_files:
            raise SnapshotError(
                f"Output directory contains unexpected zip file {child.name!r}; "
                "use a clean directory or include all ecosystems"
            )
    nested_zips = _find_nested_zips(out_root)
    if nested_zips:
        rel = [p.relative_to(out_root).as_posix() for p in nested_zips]
        raise SnapshotError(f"Output directory contains nested zip file(s): {rel}")

    for slug in slugs:
        dest_path = out_root / f"{slug}.zip"
        if dest_path.is_symlink():
            raise SnapshotError(f"Refusing to overwrite symlink: {dest_path}")

    with tempfile.TemporaryDirectory(prefix=".sbvr-stage-", dir=out_root) as stage_str:
        stage_dir = Path(stage_str)
        staged: list[tuple[str, Path, dict[str, Any]]] = []
        for slug in slugs:
            staged_path = stage_dir / f"{slug}.zip"
            if source_dir is not None:
                record_count = _copy_local_ecosystem_zip(slug, source_dir, staged_path)
            else:
                record_count = _download_ecosystem_zip(slug, staged_path)
            sha256_hex, size_bytes = compute_file_sha256(staged_path)
            staged.append(
                (
                    slug,
                    staged_path,
                    {
                        "ecosystem": ECOSYSTEM_MAP[slug],
                        "file": f"{slug}.zip",
                        "record_count": record_count,
                        "sha256": sha256_hex,
                        "size": size_bytes,
                    },
                )
            )

        manifest_entries: list[dict[str, Any]] = []
        for slug, staged_path, entry in staged:
            dest_path = out_root / f"{slug}.zip"
            if dest_path.is_symlink():
                raise SnapshotError(f"Refusing to overwrite symlink: {dest_path}")
            staged_path.replace(dest_path)
            manifest_entries.append(entry)

    return _build_and_write_manifest(out_root, manifest_entries, resolved_date)


def verify_snapshot(snapshot_dir: Path) -> dict[str, Any]:
    """Verify a pinned OSV snapshot directory strictly offline against ``manifest.json``."""
    snapshot_root = _ensure_snapshot_dir(snapshot_dir)

    manifest_entry = _find_exact_child(snapshot_root, MANIFEST_FILENAME)
    if manifest_entry is None:
        raise SnapshotError(f"Missing {MANIFEST_FILENAME} in {snapshot_root}")
    if manifest_entry.is_symlink() or not manifest_entry.is_file():
        raise SnapshotError(f"{MANIFEST_FILENAME} must be a regular file")

    try:
        raw_text = manifest_entry.read_text(encoding="utf-8")
        parsed = strict_json_loads(raw_text)
    except (OSError, UnicodeDecodeError, JsonParseError) as exc:
        raise SnapshotError(f"Malformed {MANIFEST_FILENAME}: {exc}") from exc

    manifest = validate_manifest(parsed)
    errors: list[str] = []

    expected_snapshot_id = compute_snapshot_id(manifest["ecosystems"])
    if manifest["snapshot_id"] != expected_snapshot_id:
        errors.append(
            f"snapshot_id mismatch: manifest has {manifest['snapshot_id']}, "
            f"computed {expected_snapshot_id}"
        )

    actual_root_entries = {p.name: p for p in snapshot_root.iterdir()}
    expected_files = {entry["file"] for entry in manifest["ecosystems"]}

    for name in sorted(actual_root_entries):
        path = actual_root_entries[name]
        if path.suffix.lower() == ".zip" and name not in expected_files:
            errors.append(f"unverified extra zip file in snapshot directory: {name}")

    for nested_zip in _find_nested_zips(snapshot_root):
        rel = nested_zip.relative_to(snapshot_root).as_posix()
        errors.append(f"unverified nested zip file in snapshot directory: {rel}")

    total_records = 0
    for entry in manifest["ecosystems"]:
        filename = entry["file"]
        ecosystem = entry["ecosystem"]
        zip_path = actual_root_entries.get(filename)
        if zip_path is None:
            errors.append(f"missing ecosystem zip for {ecosystem}: {filename}")
            continue
        if zip_path.is_symlink() or not zip_path.is_file():
            errors.append(f"ecosystem zip must be a regular file: {filename}")
            continue
        if not zip_path.resolve().is_relative_to(snapshot_root):
            errors.append(f"ecosystem zip escapes snapshot directory: {filename}")
            continue

        actual_sha256, actual_size = compute_file_sha256(zip_path)
        if actual_size != entry["size"]:
            errors.append(
                f"{ecosystem} ({filename}) size mismatch: "
                f"expected {entry['size']}, got {actual_size}"
            )
        if actual_sha256 != entry["sha256"]:
            errors.append(
                f"{ecosystem} ({filename}) sha256 mismatch: "
                f"expected {entry['sha256']}, got {actual_sha256}"
            )

        try:
            actual_records = inspect_osv_zip(zip_path)
        except SnapshotIntegrityError as exc:
            errors.append(f"{ecosystem} ({filename}) zip verification failed: {exc}")
            continue

        if actual_records != entry["record_count"]:
            errors.append(
                f"{ecosystem} ({filename}) record_count mismatch: "
                f"expected {entry['record_count']}, got {actual_records}"
            )
        total_records += actual_records

    if errors:
        raise SnapshotIntegrityError("; ".join(errors))

    return {
        "ecosystems": [entry["ecosystem"] for entry in manifest["ecosystems"]],
        "manifest_version": manifest["manifest_version"],
        "snapshot_date": manifest["snapshot_date"],
        "snapshot_id": manifest["snapshot_id"],
        "status": "ok",
        "total_records": total_records,
    }
