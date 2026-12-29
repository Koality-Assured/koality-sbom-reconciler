"""Tests for offline-first OSV snapshot fetch, pin, and verify tooling."""

from __future__ import annotations

import hashlib
import http.client
import io
import json
import os
import shutil
import subprocess
import sys
import urllib.request
import zipfile
from pathlib import Path
from typing import Any

import pytest

from sbom_reconciler import snapshot as snapshot_mod
from sbom_reconciler.cli import main
from sbom_reconciler.json_io import serialize_json
from sbom_reconciler.snapshot import (
    ALLOWED_OSV_HOST,
    MANIFEST_FILENAME,
    SnapshotError,
    SnapshotIntegrityError,
    _build_osv_download_url,
    _NoRedirectHandler,
    compute_snapshot_id,
    inspect_osv_zip,
)

FIXTURE_SNAPSHOT = Path(__file__).parent / "fixtures" / "osv_snapshot"
FIXED_DT = (2026, 1, 1, 0, 0, 0)


def _write_zip(path: Path, members: list[tuple[str, bytes, int]]) -> None:
    """Create a zip file with explicit raw member names, content bytes, and Unix external_attr."""
    with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for name, data, ext_attr in members:
            info = zipfile.ZipInfo(filename="placeholder.json", date_time=FIXED_DT)
            # Bypass ZipInfo.__init__ os.sep normalization so raw traversal names are written verbatim.
            info.filename = name
            info.orig_filename = name
            info.compress_type = zipfile.ZIP_DEFLATED
            info.external_attr = ext_attr
            zf.writestr(info, data)


def _copy_fixture(dst: Path) -> Path:
    shutil.copytree(FIXTURE_SNAPSHOT, dst)
    return dst


def _sample_osv_record(
    vuln_id: str, ecosystem: str = "npm", pkg: str = "demo"
) -> bytes:
    return serialize_json(
        {
            "schema_version": "1.6.0",
            "id": vuln_id,
            "affected": [{"package": {"ecosystem": ecosystem, "name": pkg}}],
        }
    ).encode("utf-8")


@pytest.fixture(autouse=True)
def _block_network(monkeypatch: pytest.MonkeyPatch) -> None:
    """Ensure zero real network access occurs in default tests."""

    def _forbid_opener(*args: Any, **kwargs: Any) -> Any:
        raise AssertionError("Unexpected network call attempted during offline test")

    monkeypatch.setattr(urllib.request, "build_opener", _forbid_opener)


def test_verify_committed_synthetic_fixture(capsys: pytest.CaptureFixture[str]) -> None:
    code = main(["snapshot", "verify", "--dir", str(FIXTURE_SNAPSHOT)])
    assert code == 0
    captured = capsys.readouterr()
    assert "\r" not in captured.out
    summary = json.loads(captured.out)
    assert summary["status"] == "ok"
    assert summary["manifest_version"] == 1
    assert summary["ecosystems"] == ["Go", "PyPI", "npm"]
    assert summary["total_records"] == 7
    assert summary["snapshot_date"] == "2026-12-28"


def test_verify_cli_raw_utf8_lf_stdout() -> None:
    proc = subprocess.run(
        [
            sys.executable,
            "-m",
            "sbom_reconciler.cli",
            "snapshot",
            "verify",
            "--dir",
            str(FIXTURE_SNAPSHOT),
        ],
        capture_output=True,
        check=False,
    )
    assert proc.returncode == 0
    assert b"\r\n" not in proc.stdout
    assert proc.stdout.endswith(b"\n")
    summary = json.loads(proc.stdout.decode("utf-8"))
    assert summary["status"] == "ok"


def test_fetch_source_dir_twice_identical_manifest(tmp_path: Path) -> None:
    out1 = tmp_path / "run1"
    out2 = tmp_path / "run2"

    code1 = main(
        [
            "snapshot",
            "fetch",
            "--ecosystems",
            "PYPI,go,npm",
            "--source-dir",
            str(FIXTURE_SNAPSHOT),
            "--out",
            str(out1),
            "--snapshot-date",
            "2026-12-28",
        ]
    )
    code2 = main(
        [
            "snapshot",
            "fetch",
            "--ecosystems",
            "npm,pypi,go",
            "--source-dir",
            str(FIXTURE_SNAPSHOT),
            "--out",
            str(out2),
            "--snapshot-date",
            "2026-12-28",
        ]
    )

    assert code1 == 0
    assert code2 == 0

    m1 = (out1 / MANIFEST_FILENAME).read_bytes()
    m2 = (out2 / MANIFEST_FILENAME).read_bytes()
    assert m1 == m2
    assert hashlib.sha256(m1).hexdigest() == hashlib.sha256(m2).hexdigest()
    assert m1 == (FIXTURE_SNAPSHOT / MANIFEST_FILENAME).read_bytes()
    assert main(["snapshot", "verify", "--dir", str(out1)]) == 0


def test_fetch_source_dir_gcs_mirror_layout(tmp_path: Path) -> None:
    mirror = tmp_path / "mirror"
    (mirror / "npm").mkdir(parents=True)
    (mirror / "PyPI").mkdir(parents=True)
    (mirror / "Go").mkdir(parents=True)
    shutil.copy2(FIXTURE_SNAPSHOT / "npm.zip", mirror / "npm" / "all.zip")
    shutil.copy2(FIXTURE_SNAPSHOT / "pypi.zip", mirror / "PyPI" / "all.zip")
    shutil.copy2(FIXTURE_SNAPSHOT / "go.zip", mirror / "Go" / "all.zip")

    out = tmp_path / "pinned"
    code = main(
        [
            "snapshot",
            "fetch",
            "--ecosystems",
            "npm,pypi,go",
            "--source-dir",
            str(mirror),
            "--out",
            str(out),
            "--snapshot-date",
            "2026-12-28",
        ]
    )
    assert code == 0
    assert (out / MANIFEST_FILENAME).read_bytes() == (
        FIXTURE_SNAPSHOT / MANIFEST_FILENAME
    ).read_bytes()
    assert main(["snapshot", "verify", "--dir", str(out)]) == 0


def test_live_fetch_refuses_without_allow_network(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    code = main(
        [
            "snapshot",
            "fetch",
            "--ecosystems",
            "npm",
            "--out",
            str(tmp_path / "snap"),
        ]
    )
    assert code == 2
    assert "--allow-network" in capsys.readouterr().err


def test_fetch_rejects_invalid_args(tmp_path: Path) -> None:
    # Unknown ecosystem
    assert (
        main(
            [
                "snapshot",
                "fetch",
                "--ecosystems",
                "npm,cargo",
                "--source-dir",
                str(FIXTURE_SNAPSHOT),
                "--out",
                str(tmp_path / "a"),
            ]
        )
        == 2
    )
    # Empty token in comma list
    assert (
        main(
            [
                "snapshot",
                "fetch",
                "--ecosystems",
                "npm,,go",
                "--source-dir",
                str(FIXTURE_SNAPSHOT),
                "--out",
                str(tmp_path / "b"),
            ]
        )
        == 2
    )
    # Combining --source-dir and --allow-network
    assert (
        main(
            [
                "snapshot",
                "fetch",
                "--ecosystems",
                "npm",
                "--source-dir",
                str(FIXTURE_SNAPSHOT),
                "--allow-network",
                "--out",
                str(tmp_path / "c"),
            ]
        )
        == 2
    )
    # Invalid calendar date
    assert (
        main(
            [
                "snapshot",
                "fetch",
                "--ecosystems",
                "npm",
                "--source-dir",
                str(FIXTURE_SNAPSHOT),
                "--snapshot-date",
                "2026-02-30",
                "--out",
                str(tmp_path / "d"),
            ]
        )
        == 2
    )


def test_live_fetch_mocked_https_allowlist(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    assert _build_osv_download_url("pypi") == f"https://{ALLOWED_OSV_HOST}/PyPI/all.zip"
    assert _build_osv_download_url("go") == f"https://{ALLOWED_OSV_HOST}/Go/all.zip"
    assert (
        _build_osv_download_url("maven") == f"https://{ALLOWED_OSV_HOST}/Maven/all.zip"
    )
    assert _build_osv_download_url("npm") == f"https://{ALLOWED_OSV_HOST}/npm/all.zip"

    with pytest.raises(SnapshotError, match="Refusing HTTP redirect"):
        _NoRedirectHandler().redirect_request(
            urllib.request.Request(f"https://{ALLOWED_OSV_HOST}/npm/all.zip"),
            None,
            302,
            "Found",
            {},
            "https://evil.example/payload.zip",
        )

    npm_bytes = (FIXTURE_SNAPSHOT / "npm.zip").read_bytes()
    seen_urls: list[str] = []

    class _FakeResp(io.BytesIO):
        def __init__(self, payload: bytes, url: str) -> None:
            super().__init__(payload)
            self._url = url

        def geturl(self) -> str:
            return self._url

        def __enter__(self) -> _FakeResp:
            return self

        def __exit__(self, *args: Any) -> None:
            self.close()

    class _FakeOpener:
        def open(self, req: urllib.request.Request, timeout: int = 60) -> _FakeResp:
            seen_urls.append(req.full_url)
            return _FakeResp(npm_bytes, req.full_url)

    monkeypatch.setattr(
        urllib.request, "build_opener", lambda *args, **kwargs: _FakeOpener()
    )

    out = tmp_path / "net_snap"
    code = main(
        [
            "snapshot",
            "fetch",
            "--ecosystems",
            "npm",
            "--allow-network",
            "--out",
            str(out),
            "--snapshot-date",
            "2026-12-28",
        ]
    )
    assert code == 0
    assert seen_urls == [f"https://{ALLOWED_OSV_HOST}/npm/all.zip"]
    assert main(["snapshot", "verify", "--dir", str(out)]) == 0


def test_pin_command(tmp_path: Path) -> None:
    snap = tmp_path / "snap"
    snap.mkdir()
    shutil.copy2(FIXTURE_SNAPSHOT / "npm.zip", snap / "npm.zip")
    code = main(
        ["snapshot", "pin", "--dir", str(snap), "--snapshot-date", "2026-12-28"]
    )
    assert code == 0
    assert (snap / MANIFEST_FILENAME).is_file()
    assert main(["snapshot", "verify", "--dir", str(snap)]) == 0


def test_verify_catches_mutated_byte_inside_zip(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    snap = _copy_fixture(tmp_path / "snap")
    npm_zip = snap / "npm.zip"
    raw = bytearray(npm_zip.read_bytes())
    raw[-5] ^= 0x01
    npm_zip.write_bytes(bytes(raw))

    code = main(["snapshot", "verify", "--dir", str(snap)])
    assert code == 1
    assert "sha256 mismatch" in capsys.readouterr().err


def test_verify_catches_deleted_file(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    snap = _copy_fixture(tmp_path / "snap")
    (snap / "go.zip").unlink()

    code = main(["snapshot", "verify", "--dir", str(snap)])
    assert code == 1
    assert "missing ecosystem zip" in capsys.readouterr().err


def test_verify_catches_altered_record_count(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    snap = _copy_fixture(tmp_path / "snap")
    manifest_path = snap / MANIFEST_FILENAME
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    manifest["ecosystems"][0]["record_count"] = 999
    manifest["snapshot_id"] = compute_snapshot_id(manifest["ecosystems"])
    manifest_path.write_text(serialize_json(manifest), encoding="utf-8", newline="\n")

    code = main(["snapshot", "verify", "--dir", str(snap)])
    assert code == 1
    assert "record_count mismatch" in capsys.readouterr().err


def test_verify_catches_extra_unverified_zip(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    snap = _copy_fixture(tmp_path / "snap")
    shutil.copy2(FIXTURE_SNAPSHOT / "npm.zip", snap / "maven.zip")

    code = main(["snapshot", "verify", "--dir", str(snap)])
    assert code == 1
    assert "unverified extra zip" in capsys.readouterr().err

    (snap / "maven.zip").unlink()
    nested = snap / "sub"
    nested.mkdir()
    shutil.copy2(FIXTURE_SNAPSHOT / "npm.zip", nested / "sneaky.zip")
    code_nested = main(["snapshot", "verify", "--dir", str(snap)])
    assert code_nested == 1
    assert "unverified nested zip" in capsys.readouterr().err


def test_verify_catches_disk_case_mismatch(tmp_path: Path) -> None:
    snap = _copy_fixture(tmp_path / "snap")
    tmp_rename = snap / "npm_temp.zip"
    (snap / "npm.zip").rename(tmp_rename)
    tmp_rename.rename(snap / "NPM.zip")

    code = main(["snapshot", "verify", "--dir", str(snap)])
    assert code == 1


def test_verify_catches_path_escape_zip_member(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    for bad_name in ("../evil.json", "/etc/passwd.json", "sub\\evil.json"):
        snap = tmp_path / f"bad_{abs(hash(bad_name))}"
        snap.mkdir()
        zip_path = snap / "npm.zip"
        _write_zip(
            zip_path,
            [(bad_name, _sample_osv_record("OSV-SYNTH-BAD-1"), 0o100644 << 16)],
        )
        raw_bytes = zip_path.read_bytes()
        entry = {
            "ecosystem": "npm",
            "file": "npm.zip",
            "record_count": 1,
            "sha256": hashlib.sha256(raw_bytes).hexdigest(),
            "size": len(raw_bytes),
        }
        manifest = {
            "ecosystems": [entry],
            "manifest_version": 1,
            "snapshot_date": "2026-12-28",
            "snapshot_id": compute_snapshot_id([entry]),
        }
        (snap / MANIFEST_FILENAME).write_text(
            serialize_json(manifest), encoding="utf-8", newline="\n"
        )

        code = main(["snapshot", "verify", "--dir", str(snap)])
        assert code == 1
        err = capsys.readouterr().err
        assert "zip verification failed" in err


def test_inspect_zip_rejects_symlink_duplicate_non_json_and_bomb(
    tmp_path: Path,
) -> None:
    # Symlink member
    sym_zip = tmp_path / "symlink.zip"
    _write_zip(
        sym_zip,
        [("OSV-1.json", b"target", 0o120777 << 16)],
    )
    with pytest.raises(SnapshotIntegrityError, match="Symlink"):
        inspect_osv_zip(sym_zip)

    # Duplicate case-collision member
    dup_zip = tmp_path / "dup.zip"
    _write_zip(
        dup_zip,
        [
            ("OSV-1.json", _sample_osv_record("OSV-1"), 0o100644 << 16),
            ("osv-1.json", _sample_osv_record("OSV-1"), 0o100644 << 16),
        ],
    )
    with pytest.raises(SnapshotIntegrityError, match="Duplicate"):
        inspect_osv_zip(dup_zip)

    # Non-JSON file member
    nonjson_zip = tmp_path / "nonjson.zip"
    _write_zip(
        nonjson_zip,
        [("README.txt", b"hello", 0o100644 << 16)],
    )
    with pytest.raises(SnapshotIntegrityError, match="non-JSON"):
        inspect_osv_zip(nonjson_zip)

    # Member count limit
    many_zip = tmp_path / "many.zip"
    _write_zip(
        many_zip,
        [
            (f"OSV-{i}.json", _sample_osv_record(f"OSV-{i}"), 0o100644 << 16)
            for i in range(5)
        ],
    )
    with pytest.raises(SnapshotIntegrityError, match="member count"):
        inspect_osv_zip(many_zip, max_members=3)

    # Uncompressed size / ratio bomb
    bomb_zip = tmp_path / "bomb.zip"
    big_payload = b'{"id":"OSV-BOMB","details":"' + (b"A" * 2_000_000) + b'"}'
    _write_zip(
        bomb_zip,
        [("OSV-BOMB.json", big_payload, 0o100644 << 16)],
    )
    with pytest.raises(SnapshotIntegrityError, match="Zip bomb"):
        inspect_osv_zip(bomb_zip, max_compression_ratio=50)
    with pytest.raises(SnapshotIntegrityError, match="exceeds limit"):
        inspect_osv_zip(bomb_zip, max_member_bytes=1024)


@pytest.mark.parametrize(
    "bad_manifest_text",
    [
        # NaN constant
        '{"ecosystems":[],"manifest_version":NaN,"snapshot_date":"2026-12-28","snapshot_id":"'
        + "a" * 64
        + '"}',
        # Numeric overflow (1e999 -> Infinity)
        '{"ecosystems":[],"manifest_version":1e999,"snapshot_date":"2026-12-28","snapshot_id":"'
        + "a" * 64
        + '"}',
        # Duplicate keys
        '{"manifest_version":1,"manifest_version":1,"ecosystems":[],"snapshot_date":"2026-12-28","snapshot_id":"'
        + "a" * 64
        + '"}',
        # Lone UTF-16 surrogate
        '{"ecosystems":[],"manifest_version":1,"snapshot_date":"\\ud800","snapshot_id":"'
        + "a" * 64
        + '"}',
        # Deep nesting
        ("[" * 200) + "0" + ("]" * 200),
    ],
)
def test_verify_rejects_malformed_manifest_json(
    tmp_path: Path, bad_manifest_text: str
) -> None:
    snap = _copy_fixture(tmp_path / "snap")
    (snap / MANIFEST_FILENAME).write_text(bad_manifest_text, encoding="utf-8")
    assert main(["snapshot", "verify", "--dir", str(snap)]) == 2


def test_verify_rejects_invalid_manifest_schema_and_path_escape(
    tmp_path: Path,
) -> None:
    snap = _copy_fixture(tmp_path / "snap")
    manifest_path = snap / MANIFEST_FILENAME
    base = json.loads(manifest_path.read_text(encoding="utf-8"))

    # Path escape in file field
    bad_path = json.loads(json.dumps(base))
    bad_path["ecosystems"][2]["file"] = "../npm.zip"
    manifest_path.write_text(serialize_json(bad_path), encoding="utf-8")
    assert main(["snapshot", "verify", "--dir", str(snap)]) == 2

    # Non-canonical file case in manifest
    bad_case = json.loads(json.dumps(base))
    bad_case["ecosystems"][2]["file"] = "NPM.zip"
    manifest_path.write_text(serialize_json(bad_case), encoding="utf-8")
    assert main(["snapshot", "verify", "--dir", str(snap)]) == 2

    # Boolean manifest_version (True == 1 trap)
    bad_ver = json.loads(json.dumps(base))
    bad_ver["manifest_version"] = True
    manifest_path.write_text(serialize_json(bad_ver), encoding="utf-8")
    assert main(["snapshot", "verify", "--dir", str(snap)]) == 2

    # Missing manifest.json
    manifest_path.unlink()
    assert main(["snapshot", "verify", "--dir", str(snap)]) == 2


@pytest.mark.parametrize(
    "exc_factory",
    [
        lambda: http.client.BadStatusLine("CORRUPT"),
        lambda: http.client.IncompleteRead(b"partial", 1024),
    ],
    ids=["bad-status-line", "incomplete-read"],
)
def test_live_fetch_handles_http_exceptions_cleanly(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    exc_factory: Any,
) -> None:
    """MAJOR-1: BadStatusLine and IncompleteRead return exit 2 with no leaked fds or tmp files."""
    opened_fds: list[int] = []
    closed_fds: list[int] = []
    real_mkstemp = snapshot_mod.tempfile.mkstemp
    real_fdopen = os.fdopen
    real_close = os.close

    def _track_mkstemp(*args: Any, **kwargs: Any) -> tuple[int, str]:
        fd, name = real_mkstemp(*args, **kwargs)
        opened_fds.append(fd)
        return fd, name

    def _track_fdopen(fd: int, *args: Any, **kwargs: Any) -> Any:
        closed_fds.append(fd)
        return real_fdopen(fd, *args, **kwargs)

    def _track_close(fd: int) -> None:
        closed_fds.append(fd)
        real_close(fd)

    class _FailingOpener:
        def open(self, req: urllib.request.Request, timeout: int = 60) -> Any:
            raise exc_factory()

    monkeypatch.setattr(snapshot_mod.tempfile, "mkstemp", _track_mkstemp)
    monkeypatch.setattr(snapshot_mod.os, "fdopen", _track_fdopen)
    monkeypatch.setattr(snapshot_mod.os, "close", _track_close)
    monkeypatch.setattr(
        urllib.request, "build_opener", lambda *args, **kwargs: _FailingOpener()
    )

    out = tmp_path / "http_fail"
    code = main(
        [
            "snapshot",
            "fetch",
            "--ecosystems",
            "npm",
            "--allow-network",
            "--out",
            str(out),
        ]
    )
    assert code == 2
    assert "Failed to download OSV snapshot" in capsys.readouterr().err
    assert list(out.iterdir()) == []
    assert set(opened_fds).issubset(set(closed_fds))


def test_live_fetch_incomplete_read_during_stream_leaves_no_partial_files(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """MAJOR-1 + MINOR-2: IncompleteRead mid-stream on 2nd ecosystem leaves out_dir empty."""
    go_bytes = (FIXTURE_SNAPSHOT / "go.zip").read_bytes()

    class _OkResp(io.BytesIO):
        def __init__(self, payload: bytes, url: str) -> None:
            super().__init__(payload)
            self._url = url

        def geturl(self) -> str:
            return self._url

        def __enter__(self) -> _OkResp:
            return self

        def __exit__(self, *args: Any) -> None:
            self.close()

    class _TruncatedResp:
        def __init__(self, url: str) -> None:
            self._url = url
            self._sent = False

        def geturl(self) -> str:
            return self._url

        def read(self, size: int = -1) -> bytes:
            if not self._sent:
                self._sent = True
                return b"PK\x03\x04partial"
            raise http.client.IncompleteRead(b"partial", 500)

        def __enter__(self) -> _TruncatedResp:
            return self

        def __exit__(self, *args: Any) -> None:
            pass

    class _MixedOpener:
        def open(self, req: urllib.request.Request, timeout: int = 60) -> Any:
            if "/Go/" in req.full_url:
                return _OkResp(go_bytes, req.full_url)
            return _TruncatedResp(req.full_url)

    monkeypatch.setattr(
        urllib.request, "build_opener", lambda *args, **kwargs: _MixedOpener()
    )

    out = tmp_path / "staged_fail"
    code = main(
        [
            "snapshot",
            "fetch",
            "--ecosystems",
            "go,npm",
            "--allow-network",
            "--out",
            str(out),
        ]
    )
    assert code == 2
    assert "Failed to download OSV snapshot" in capsys.readouterr().err
    assert list(out.iterdir()) == []


def test_offline_fetch_failure_leaves_no_partial_zips(tmp_path: Path) -> None:
    """MINOR-2: Missing 2nd ecosystem in --source-dir leaves out_dir completely clean."""
    partial_src = tmp_path / "partial_src"
    partial_src.mkdir()
    shutil.copy2(FIXTURE_SNAPSHOT / "go.zip", partial_src / "go.zip")

    out = tmp_path / "out"
    code = main(
        [
            "snapshot",
            "fetch",
            "--ecosystems",
            "go,npm",
            "--source-dir",
            str(partial_src),
            "--out",
            str(out),
        ]
    )
    assert code == 2
    assert list(out.iterdir()) == []


def test_fetch_inspects_each_archive_once(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """MINOR-3: fetch_snapshot reuses record_count instead of double-inspecting zips."""
    real_inspect = snapshot_mod.inspect_osv_zip
    call_count = 0

    def _counting_inspect(*args: Any, **kwargs: Any) -> int:
        nonlocal call_count
        call_count += 1
        return real_inspect(*args, **kwargs)

    monkeypatch.setattr(snapshot_mod, "inspect_osv_zip", _counting_inspect)

    out = tmp_path / "single_pass"
    code = main(
        [
            "snapshot",
            "fetch",
            "--ecosystems",
            "go,npm,pypi",
            "--source-dir",
            str(FIXTURE_SNAPSHOT),
            "--out",
            str(out),
            "--snapshot-date",
            "2026-12-28",
        ]
    )
    assert code == 0
    assert call_count == 3
    assert (out / MANIFEST_FILENAME).read_bytes() == (
        FIXTURE_SNAPSHOT / MANIFEST_FILENAME
    ).read_bytes()


def test_inspect_zip_dir_mode_consistency_and_unicode_casefold(tmp_path: Path) -> None:
    """Quick minor: enforce S_IFDIR consistency and casefold duplicate detection."""
    # File member stamped with S_IFDIR mode
    bad_file_mode = tmp_path / "file_as_dir.zip"
    _write_zip(
        bad_file_mode,
        [("OSV-1.json", _sample_osv_record("OSV-1"), 0o040755 << 16)],
    )
    with pytest.raises(SnapshotIntegrityError, match="Inconsistent directory mode"):
        inspect_osv_zip(bad_file_mode)

    # Directory member stamped with S_IFREG mode
    bad_dir_mode = tmp_path / "dir_as_file.zip"
    _write_zip(
        bad_dir_mode,
        [("sub/", b"", 0o100644 << 16)],
    )
    with pytest.raises(SnapshotIntegrityError, match="Inconsistent directory mode"):
        inspect_osv_zip(bad_dir_mode)

    # Unicode casefold collision (ß <-> SS)
    casefold_dup = tmp_path / "casefold_dup.zip"
    _write_zip(
        casefold_dup,
        [
            ("straße.json", _sample_osv_record("OSV-1"), 0o100644 << 16),
            ("STRASSE.json", _sample_osv_record("OSV-2"), 0o100644 << 16),
        ],
    )
    with pytest.raises(SnapshotIntegrityError, match="Duplicate"):
        inspect_osv_zip(casefold_dup)
