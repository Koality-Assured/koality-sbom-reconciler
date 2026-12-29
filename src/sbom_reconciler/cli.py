"""Command-line interface for koality-sbom-reconciler (``sbvr``)."""

from __future__ import annotations

import argparse
import sys
from collections.abc import Sequence
from pathlib import Path

from sbom_reconciler import __version__
from sbom_reconciler.cyclonedx import (
    BomValidationError,
    normalize_bom,
    parse_bom_text,
)
from sbom_reconciler.diff import (
    DiffError,
    diff_sbom_texts,
    read_regular_text_nofollow,
    reject_symlink_or_junction,
    write_atomic_text_nofollow,
)
from sbom_reconciler.generate import (
    SUPPORTED_FORMATS,
    GenerateError,
    generate_bom_from_image,
    generate_bom_from_lockfile,
)
from sbom_reconciler.json_io import JsonParseError, serialize_json
from sbom_reconciler.purl import PurlError
from sbom_reconciler.reconcile import EPOCH_SENTINEL, ReconcileError, reconcile_sbom
from sbom_reconciler.snapshot import (
    SnapshotError,
    SnapshotIntegrityError,
    fetch_snapshot,
    pin_snapshot,
    verify_snapshot,
)

EXIT_OK = 0
EXIT_INTEGRITY_ERROR = 1
EXIT_ERROR = 2


def _read_input_text(path_arg: str) -> str:
    """Read UTF-8 text from a file path or stdin when path_arg is '-'."""
    if path_arg == "-":
        if hasattr(sys.stdin, "buffer"):
            return sys.stdin.buffer.read().decode("utf-8")
        return sys.stdin.read()
    return Path(path_arg).read_text(encoding="utf-8")


def _write_output_text(text: str, out_arg: str | None) -> None:
    """Write UTF-8 LF text to a file path or stdout."""
    if out_arg is None or out_arg == "-":
        sys.stdout.buffer.write(text.encode("utf-8"))
        sys.stdout.buffer.flush()
    else:
        Path(out_arg).write_text(text, encoding="utf-8", newline="\n")


def _handle_sbom_read(args: argparse.Namespace) -> int:
    """Read, strictly parse, validate, and emit a CycloneDX 1.6 BOM."""
    raw = _read_input_text(args.path)
    bom = parse_bom_text(raw)
    _write_output_text(serialize_json(bom), args.out)
    return EXIT_OK


def _handle_sbom_write(args: argparse.Namespace) -> int:
    """Read, validate, canonicalize, and emit a deterministic CycloneDX 1.6 BOM."""
    raw = _read_input_text(args.path)
    bom = parse_bom_text(raw)
    canonical = normalize_bom(bom)
    _write_output_text(serialize_json(canonical), args.out)
    return EXIT_OK


def _handle_sbom_generate(args: argparse.Namespace) -> int:
    """Generate a canonical CycloneDX 1.6 BOM from a lockfile or container image."""
    if args.out is not None and args.out != "-":
        out_path = Path(args.out)
        reject_symlink_or_junction(out_path, "--out")
        if out_path.exists() and out_path.is_dir():
            raise GenerateError(f"--out path is a directory: {out_path}")

    if args.lockfile is not None:
        bom = generate_bom_from_lockfile(args.lockfile, fmt=args.format)
    else:
        if args.format != "auto":
            raise GenerateError("--format cannot be used with --image")
        bom = generate_bom_from_image(args.image)

    rendered = serialize_json(bom)
    if args.out is None or args.out == "-":
        _write_output_text(rendered, None)
    else:
        write_atomic_text_nofollow(args.out, rendered, "--out")
    return EXIT_OK


def _handle_snapshot_fetch(args: argparse.Namespace) -> int:
    """Fetch ecosystem OSV zips (offline source-dir or gated HTTPS) and pin manifest."""
    source_dir = Path(args.source_dir) if args.source_dir is not None else None
    manifest = fetch_snapshot(
        args.ecosystems,
        Path(args.out),
        source_dir=source_dir,
        allow_network=args.allow_network,
        snapshot_date=args.snapshot_date,
    )
    _write_output_text(serialize_json(manifest), None)
    return EXIT_OK


def _handle_snapshot_pin(args: argparse.Namespace) -> int:
    """Pin all ecosystem OSV zips in a directory into manifest format v1."""
    manifest = pin_snapshot(
        Path(args.dir),
        snapshot_date=args.snapshot_date,
    )
    _write_output_text(serialize_json(manifest), None)
    return EXIT_OK


def _handle_snapshot_verify(args: argparse.Namespace) -> int:
    """Verify a pinned OSV snapshot directory strictly offline."""
    summary = verify_snapshot(Path(args.dir))
    _write_output_text(serialize_json(summary), None)
    return EXIT_OK


def _handle_reconcile(args: argparse.Namespace) -> int:
    """Reconcile a CycloneDX 1.6 SBOM against a verified pinned OSV snapshot."""
    try:
        envelope = reconcile_sbom(
            args.sbom,
            args.snapshot,
            config_path=args.config,
            ingested_at=args.ingested_at,
        )
    except SnapshotIntegrityError as exc:
        raise ReconcileError(f"Snapshot verification failed: {exc}") from exc
    _write_output_text(serialize_json(envelope), args.out)
    return 1 if envelope["findings"] else EXIT_OK


def _handle_diff(args: argparse.Namespace) -> int:
    """Diff two CycloneDX 1.6 SBOMs with optional offline findings delta."""
    if args.base == "-" and args.target == "-":
        raise DiffError("Cannot read both --base and --target from stdin ('-')")
    if args.config is not None and args.snapshot is None:
        raise DiffError("--config requires --snapshot")

    if args.out is not None and args.out != "-":
        out_path = Path(args.out)
        reject_symlink_or_junction(out_path, "--out")
        if out_path.exists() and out_path.is_dir():
            raise DiffError(f"--out path is a directory: {out_path}")

    if args.base == "-":
        base_text = _read_input_text("-")
    else:
        base_text = read_regular_text_nofollow(args.base, "--base")

    if args.target == "-":
        target_text = _read_input_text("-")
    else:
        target_text = read_regular_text_nofollow(args.target, "--target")

    result = diff_sbom_texts(
        base_text,
        target_text,
        snapshot_dir=args.snapshot,
        config_path=args.config,
    )
    rendered = serialize_json(result)
    if args.out is None or args.out == "-":
        _write_output_text(rendered, None)
    else:
        write_atomic_text_nofollow(args.out, rendered, "--out")
    return EXIT_OK


def build_parser() -> argparse.ArgumentParser:
    """Construct the ``sbvr`` argument parser."""
    parser = argparse.ArgumentParser(
        prog="sbvr",
        description="Deterministic CycloneDX 1.6 SBOM and pinned OSV vulnerability reconciliation CLI.",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"sbvr {__version__}",
    )

    subparsers = parser.add_subparsers(dest="command")
    sbom_parser = subparsers.add_parser(
        "sbom",
        help="Read, validate, and canonicalize CycloneDX 1.6 SBOMs.",
    )
    sbom_subparsers = sbom_parser.add_subparsers(dest="sbom_command")

    read_parser = sbom_subparsers.add_parser(
        "read",
        help="Strictly parse and validate a CycloneDX 1.6 JSON SBOM.",
    )
    read_parser.add_argument(
        "path",
        help="Input CycloneDX 1.6 JSON file path, or '-' for stdin.",
    )
    read_parser.add_argument(
        "--out",
        default=None,
        help="Optional output file path, or '-' for stdout.",
    )
    read_parser.set_defaults(handler=_handle_sbom_read)

    write_parser = sbom_subparsers.add_parser(
        "write",
        help="Validate and emit a canonical, deterministic CycloneDX 1.6 JSON SBOM.",
    )
    write_parser.add_argument(
        "path",
        help="Input CycloneDX 1.6 JSON file path, or '-' for stdin.",
    )
    write_parser.add_argument(
        "--out",
        default=None,
        help="Optional output file path, or '-' for stdout.",
    )
    write_parser.set_defaults(handler=_handle_sbom_write)

    generate_parser = sbom_subparsers.add_parser(
        "generate",
        help="Generate a deterministic CycloneDX 1.6 JSON SBOM from a lockfile or image.",
    )
    gen_source = generate_parser.add_mutually_exclusive_group(required=True)
    gen_source.add_argument(
        "--lockfile",
        default=None,
        help="Path to lockfile (package-lock.json, uv.lock, poetry.lock, go.sum).",
    )
    gen_source.add_argument(
        "--image",
        default=None,
        help="Container image reference for pinned Syft v1.57.0 passthrough (requires Docker).",
    )
    generate_parser.add_argument(
        "--format",
        choices=("auto", *SUPPORTED_FORMATS),
        default="auto",
        help="Lockfile format (default: auto-detect from basename).",
    )
    generate_parser.add_argument(
        "--out",
        default=None,
        help="Optional output file path, or '-' for stdout.",
    )
    generate_parser.set_defaults(handler=_handle_sbom_generate)

    snapshot_parser = subparsers.add_parser(
        "snapshot",
        help="Fetch, pin, and verify offline OSV vulnerability snapshots.",
    )
    snapshot_subparsers = snapshot_parser.add_subparsers(dest="snapshot_command")

    fetch_parser = snapshot_subparsers.add_parser(
        "fetch",
        help="Fetch per-ecosystem OSV zips (offline --source-dir or gated HTTPS) and pin manifest.json.",
    )
    fetch_parser.add_argument(
        "--ecosystems",
        required=True,
        help="Comma-separated list of ecosystems (go, maven, npm, pypi).",
    )
    fetch_parser.add_argument(
        "--out",
        required=True,
        help="Output snapshot directory.",
    )
    fetch_parser.add_argument(
        "--source-dir",
        default=None,
        help="Offline local source directory containing <ecosystem>.zip or <OSV_NAME>/all.zip.",
    )
    fetch_parser.add_argument(
        "--snapshot-date",
        default=None,
        help="Explicit UTC snapshot date (YYYY-MM-DD); defaults to current UTC date.",
    )
    fetch_parser.add_argument(
        "--allow-network",
        action="store_true",
        default=False,
        help="Explicitly allow HTTPS fetch from osv-vulnerabilities.storage.googleapis.com.",
    )
    fetch_parser.set_defaults(handler=_handle_snapshot_fetch)

    pin_parser = snapshot_subparsers.add_parser(
        "pin",
        help="Write manifest format v1 (manifest.json) for ecosystem zips in a directory.",
    )
    pin_parser.add_argument(
        "--dir",
        required=True,
        help="Snapshot directory containing ecosystem OSV zip archives.",
    )
    pin_parser.add_argument(
        "--snapshot-date",
        default=None,
        help="Explicit UTC snapshot date (YYYY-MM-DD); defaults to current UTC date.",
    )
    pin_parser.set_defaults(handler=_handle_snapshot_pin)

    verify_parser = snapshot_subparsers.add_parser(
        "verify",
        help="Verify SHA-256 hashes, record counts, and zip safety strictly offline.",
    )
    verify_parser.add_argument(
        "--dir",
        required=True,
        help="Pinned snapshot directory containing manifest.json and ecosystem zips.",
    )
    verify_parser.set_defaults(handler=_handle_snapshot_verify)

    reconcile_parser = subparsers.add_parser(
        "reconcile",
        help="Match a CycloneDX 1.6 SBOM against a verified pinned OSV snapshot.",
    )
    reconcile_parser.add_argument(
        "--sbom",
        required=True,
        help="Path to CycloneDX 1.6 JSON SBOM file.",
    )
    reconcile_parser.add_argument(
        "--snapshot",
        required=True,
        help="Path to pinned OSV snapshot directory containing manifest.json.",
    )
    reconcile_parser.add_argument(
        "--config",
        default=None,
        help="Optional path to versioned matcher config JSON (defaults to bundled matcher-config.json).",
    )
    reconcile_parser.add_argument(
        "--out",
        default=None,
        help="Optional output file path, or '-' for stdout.",
    )
    reconcile_parser.add_argument(
        "--ingested-at",
        default=EPOCH_SENTINEL,
        help=f"RFC 3339 UTC timestamp for findings.timestamps.ingested_at (default: {EPOCH_SENTINEL}).",
    )
    reconcile_parser.set_defaults(handler=_handle_reconcile)

    diff_parser = subparsers.add_parser(
        "diff",
        help="Diff two CycloneDX 1.6 SBOMs and optionally emit an offline findings delta.",
    )
    diff_parser.add_argument(
        "--base",
        required=True,
        help="Path to base CycloneDX 1.6 JSON SBOM file, or '-' for stdin.",
    )
    diff_parser.add_argument(
        "--target",
        required=True,
        help="Path to target CycloneDX 1.6 JSON SBOM file, or '-' for stdin.",
    )
    diff_parser.add_argument(
        "--snapshot",
        default=None,
        help="Optional path to pinned OSV snapshot directory for offline findings delta.",
    )
    diff_parser.add_argument(
        "--config",
        default=None,
        help="Optional path to versioned matcher config JSON (requires --snapshot).",
    )
    diff_parser.add_argument(
        "--out",
        default=None,
        help="Optional output file path, or '-' for stdout.",
    )
    diff_parser.set_defaults(handler=_handle_diff)

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entry point returning stable exit codes."""
    parser = build_parser()
    args = parser.parse_args(argv)
    handler = getattr(args, "handler", None)
    if handler is None:
        parser.print_help(sys.stderr)
        return EXIT_ERROR

    try:
        return handler(args)
    except SnapshotIntegrityError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_INTEGRITY_ERROR
    except (
        OSError,
        UnicodeDecodeError,
        JsonParseError,
        BomValidationError,
        DiffError,
        GenerateError,
        PurlError,
        ReconcileError,
        SnapshotError,
        RecursionError,
        ValueError,
    ) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_ERROR


if __name__ == "__main__":
    raise SystemExit(main())
