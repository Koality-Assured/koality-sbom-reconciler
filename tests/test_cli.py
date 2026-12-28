"""CLI tests for ``sbvr`` exit codes, stdout/file I/O, and error handling."""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

from sbom_reconciler import __version__
from sbom_reconciler.cli import main

FIXTURES = Path(__file__).parent / "fixtures"
GOLDEN = Path(__file__).parent / "golden"


def test_version_flag(capsys) -> None:
    try:
        main(["--version"])
    except SystemExit as exc:
        assert exc.code == 0
    captured = capsys.readouterr()
    assert f"sbvr {__version__}" in captured.out


def test_no_args_returns_exit_2() -> None:
    assert main([]) == 2


def test_sbom_write_matches_golden_file(tmp_path: Path) -> None:
    out_file = tmp_path / "canonical.cdx.json"
    code = main(
        [
            "sbom",
            "write",
            str(FIXTURES / "cyclonedx_unsorted.cdx.json"),
            "--out",
            str(out_file),
        ]
    )
    assert code == 0
    assert out_file.read_bytes() == (GOLDEN / "cyclonedx_basic.cdx.json").read_bytes()


def test_sbom_read_roundtrip_stdout() -> None:
    golden_bytes = (GOLDEN / "cyclonedx_basic.cdx.json").read_bytes()
    proc = subprocess.run(
        [
            sys.executable,
            "-m",
            "sbom_reconciler.cli",
            "sbom",
            "read",
            str(GOLDEN / "cyclonedx_basic.cdx.json"),
        ],
        capture_output=True,
        check=False,
    )
    assert proc.returncode == 0
    assert proc.stdout == golden_bytes


def test_sbom_write_stdin_to_stdout() -> None:
    input_bytes = (FIXTURES / "cyclonedx_unsorted.cdx.json").read_bytes()
    golden_bytes = (GOLDEN / "cyclonedx_basic.cdx.json").read_bytes()
    proc = subprocess.run(
        [
            sys.executable,
            "-m",
            "sbom_reconciler.cli",
            "sbom",
            "write",
            "-",
            "--out",
            "-",
        ],
        input=input_bytes,
        capture_output=True,
        check=False,
    )
    assert proc.returncode == 0
    assert proc.stdout == golden_bytes


def test_malformed_nan_returns_exit_2(capsys) -> None:
    code = main(["sbom", "read", str(FIXTURES / "cyclonedx_malformed_nan.cdx.json")])
    assert code == 2
    assert "Non-standard JSON constant" in capsys.readouterr().err


def test_deep_json_returns_exit_2(tmp_path: Path, capsys) -> None:
    deep_file = tmp_path / "deep.json"
    depth = 1500
    deep_file.write_text(("[" * depth) + "0" + ("]" * depth), encoding="utf-8")
    code = main(["sbom", "read", str(deep_file)])
    assert code == 2
    assert "Invalid JSON" in capsys.readouterr().err


def test_missing_file_returns_exit_2(tmp_path: Path, capsys) -> None:
    code = main(["sbom", "read", str(tmp_path / "missing.cdx.json")])
    assert code == 2
    assert capsys.readouterr().err


def test_sbom_write_stdin_utf8_under_pythonutf8_zero(tmp_path: Path) -> None:
    utf8_bom = (
        '{"bomFormat":"CycloneDX","specVersion":"1.6","version":1,'
        '"components":[{"type":"library","name":"café-日本語","version":"1.0.0"}]}\n'
    ).encode("utf-8")
    bom_file = tmp_path / "utf8.cdx.json"
    bom_file.write_bytes(utf8_bom)

    env = dict(os.environ)
    env["PYTHONUTF8"] = "0"
    env.pop("PYTHONIOENCODING", None)

    proc_file = subprocess.run(
        [sys.executable, "-m", "sbom_reconciler.cli", "sbom", "write", str(bom_file)],
        capture_output=True,
        env=env,
        check=False,
    )
    proc_stdin = subprocess.run(
        [
            sys.executable,
            "-m",
            "sbom_reconciler.cli",
            "sbom",
            "write",
            "-",
            "--out",
            "-",
        ],
        input=utf8_bom,
        capture_output=True,
        env=env,
        check=False,
    )
    assert proc_file.returncode == 0
    assert proc_stdin.returncode == 0
    assert proc_stdin.stdout == proc_file.stdout
    assert "café-日本語".encode("utf-8") in proc_stdin.stdout
