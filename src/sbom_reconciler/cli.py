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
from sbom_reconciler.json_io import JsonParseError, serialize_json
from sbom_reconciler.purl import PurlError

EXIT_OK = 0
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

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entry point returning stable exit codes (0 ok, 2 error)."""
    parser = build_parser()
    args = parser.parse_args(argv)
    handler = getattr(args, "handler", None)
    if handler is None:
        parser.print_help(sys.stderr)
        return EXIT_ERROR

    try:
        return handler(args)
    except (
        OSError,
        UnicodeDecodeError,
        JsonParseError,
        BomValidationError,
        PurlError,
        RecursionError,
        ValueError,
    ) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_ERROR


if __name__ == "__main__":
    raise SystemExit(main())
