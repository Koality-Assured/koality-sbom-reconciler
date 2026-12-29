"""Tests for Slice 3 deterministic matching engine (``reconcile.py`` & ``versions.py``)."""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import socket
import subprocess
import sys
import urllib.request
import zipfile
from pathlib import Path
from typing import Any

import pytest

from sbom_reconciler import ENGINE_NAME, __version__
from sbom_reconciler.cli import main
from sbom_reconciler.json_io import serialize_json
from sbom_reconciler.reconcile import (
    EPOCH_SENTINEL,
    ReconcileError,
    compute_cvss_v3_base_score,
    load_matcher_config,
    reconcile_sbom,
    validate_envelope_v0,
)
from sbom_reconciler.snapshot import pin_snapshot
from sbom_reconciler.versions import match_affected_entry, parse_version

FIXTURES = Path(__file__).parent / "fixtures"
OSV_SNAPSHOT = FIXTURES / "osv_snapshot"
DEMO_SBOM = FIXTURES / "demo_sbom.cdx.json"
REPO_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_CONFIG = REPO_ROOT / "configs" / "matcher-config.json"


def _write_osv_zip(zip_path: Path, records: list[dict[str, Any]]) -> None:
    with zipfile.ZipFile(zip_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for rec in sorted(records, key=lambda r: r["id"]):
            zf.writestr(f"{rec['id']}.json", serialize_json(rec))


def _make_snapshot(tmp_path: Path, by_slug: dict[str, list[dict[str, Any]]]) -> Path:
    snap = tmp_path / "snapshot"
    snap.mkdir(parents=True, exist_ok=True)
    for slug, records in by_slug.items():
        _write_osv_zip(snap / f"{slug}.zip", records)
    pin_snapshot(snap, snapshot_date="2026-12-28")
    return snap


def _write_bom(path: Path, components: list[dict[str, Any]]) -> Path:
    bom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "version": 1,
        "components": components,
    }
    path.write_text(serialize_json(bom), encoding="utf-8", newline="\n")
    return path


def _load_default_config_dict() -> dict[str, Any]:
    return json.loads(DEFAULT_CONFIG.read_text(encoding="utf-8"))


def test_demo_reconcile_expected_findings_and_envelope_schema(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def _no_network(*args: Any, **kwargs: Any) -> Any:
        raise AssertionError("Network access attempted during offline reconcile")

    monkeypatch.setattr(socket, "create_connection", _no_network)
    monkeypatch.setattr(urllib.request, "urlopen", _no_network)

    envelope = (
        reconcile_sbom(
            "tests/fixtures/demo_sbom.cdx.json",
            OSV_SNAPSHOT,
        )
        if (Path.cwd() / "tests/fixtures/demo_sbom.cdx.json").exists()
        else reconcile_sbom(
            DEMO_SBOM,
            OSV_SNAPSHOT,
        )
    )

    assert validate_envelope_v0(envelope) == []
    assert envelope["envelope_version"] == "0"
    assert envelope["engine"] == {"name": ENGINE_NAME, "version": __version__}
    assert envelope["pack"] == {"name": "matcher-config", "version": "1.0.0"}
    assert envelope["ext_sbom_matcher_config_version"] == "1.0.0"
    assert envelope["ext_sbom_snapshot_date"] == "2026-12-28"
    assert envelope["ext_sbom_snapshot_id"] == (
        "af004248a12ab26047d5b66041b878ab165b8d90cc1729fab59b97c3e65569b6"
    )
    assert envelope["ext_sbom_unmatched_count"] == 1

    findings = envelope["findings"]
    assert len(findings) == 4

    by_purl = {f["ext_sbom_purl"]: f for f in findings}
    assert set(by_purl) == {
        "pkg:npm/lodash-synth@4.17.20",
        "pkg:npm/%40scope/example-lib@1.2.3",
        "pkg:pypi/demo-pkg@1.4.0",
        "pkg:golang/github.com/example/synthmod@v1.4.1",
    }

    lodash = by_purl["pkg:npm/lodash-synth@4.17.20"]
    assert lodash["severity"] == "critical"
    assert lodash["severity_raw"] == "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
    assert lodash["rule_id"] == "GHSA-synth-npm1-0001"
    assert lodash["ext_sbom_aliases"] == ["OSV-SYNTH-NPM-0001"]
    assert lodash["ext_sbom_fixed_version"] == "4.17.21"
    assert lodash["confidence"] == "high"
    assert lodash["timestamps"] == {"ingested_at": EPOCH_SENTINEL}

    # No fake start_line on any finding location.
    for finding in findings:
        assert "start_line" not in finding["location"]
        assert finding["location"]["purl"] == finding["ext_sbom_purl"]
        assert finding["timestamps"]["ingested_at"] == EPOCH_SENTINEL
        assert len(finding["finding_id"]) == 64
        assert len(finding["evidence_hash"]) == 64


def test_five_consecutive_runs_byte_identical(tmp_path: Path) -> None:
    digests: list[str] = []
    outputs: list[bytes] = []
    for _ in range(5):
        proc = subprocess.run(
            [
                sys.executable,
                "-m",
                "sbom_reconciler.cli",
                "reconcile",
                "--sbom",
                str(DEMO_SBOM),
                "--snapshot",
                str(OSV_SNAPSHOT),
            ],
            capture_output=True,
            check=False,
        )
        assert proc.returncode == 1, proc.stderr.decode("utf-8", errors="replace")
        assert b"\r\n" not in proc.stdout
        assert proc.stdout.endswith(b"\n")
        outputs.append(proc.stdout)
        digests.append(hashlib.sha256(proc.stdout).hexdigest())

    assert len(set(digests)) == 1
    assert all(out == outputs[0] for out in outputs)

    out_file = tmp_path / "envelope.json"
    code = main(
        [
            "reconcile",
            "--sbom",
            str(DEMO_SBOM),
            "--snapshot",
            str(OSV_SNAPSHOT),
            "--out",
            str(out_file),
        ]
    )
    assert code == 1
    assert out_file.read_bytes() == outputs[0]


def test_exit_codes_clean_findings_and_errors(tmp_path: Path) -> None:
    clean_bom = _write_bom(
        tmp_path / "clean.cdx.json",
        [
            {
                "type": "library",
                "name": "requests-synth",
                "version": "2.32.0",
                "purl": "pkg:pypi/requests-synth@2.32.0",
            },
            {
                "type": "library",
                "name": "clean-synth",
                "version": "1.0.0",
                "purl": "pkg:npm/clean-synth@1.0.0",
            },
        ],
    )
    out_clean = tmp_path / "clean_out.json"
    assert (
        main(
            [
                "reconcile",
                "--sbom",
                str(clean_bom),
                "--snapshot",
                str(OSV_SNAPSHOT),
                "--out",
                str(out_clean),
            ]
        )
        == 0
    )
    env_clean = json.loads(out_clean.read_text(encoding="utf-8"))
    assert env_clean["findings"] == []
    assert env_clean["ext_sbom_unmatched_count"] == 0
    assert validate_envelope_v0(env_clean) == []

    # Findings present -> exit 1
    assert (
        main(
            [
                "reconcile",
                "--sbom",
                str(DEMO_SBOM),
                "--snapshot",
                str(OSV_SNAPSHOT),
                "--out",
                str(tmp_path / "findings_out.json"),
            ]
        )
        == 1
    )

    # Missing SBOM -> exit 2
    assert (
        main(
            [
                "reconcile",
                "--sbom",
                str(tmp_path / "does-not-exist.cdx.json"),
                "--snapshot",
                str(OSV_SNAPSHOT),
            ]
        )
        == 2
    )

    # Invalid SBOM JSON -> exit 2
    bad_bom = tmp_path / "bad.cdx.json"
    bad_bom.write_text('{"bomFormat":"CycloneDX","bad":NaN}', encoding="utf-8")
    assert (
        main(
            [
                "reconcile",
                "--sbom",
                str(bad_bom),
                "--snapshot",
                str(OSV_SNAPSHOT),
            ]
        )
        == 2
    )


def test_tampered_and_missing_snapshot_refused_exit_2(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    snap_copy = tmp_path / "tampered_snapshot"
    shutil.copytree(OSV_SNAPSHOT, snap_copy)
    npm_zip = snap_copy / "npm.zip"
    data = bytearray(npm_zip.read_bytes())
    data[-1] ^= 0xFF
    npm_zip.write_bytes(bytes(data))

    code = main(
        [
            "reconcile",
            "--sbom",
            str(DEMO_SBOM),
            "--snapshot",
            str(snap_copy),
        ]
    )
    assert code == 2
    assert "Snapshot verification failed" in capsys.readouterr().err

    # Missing snapshot directory -> exit 2
    code_missing = main(
        [
            "reconcile",
            "--sbom",
            str(DEMO_SBOM),
            "--snapshot",
            str(tmp_path / "missing_snapshot"),
        ]
    )
    assert code_missing == 2


def test_invalid_matcher_config_refused_exit_2(tmp_path: Path) -> None:
    base = _load_default_config_dict()

    # Missing key
    missing_key = dict(base)
    del missing_key["alias_deduplication"]
    p1 = tmp_path / "missing.json"
    p1.write_text(json.dumps(missing_key), encoding="utf-8")
    assert (
        main(
            [
                "reconcile",
                "--sbom",
                str(DEMO_SBOM),
                "--snapshot",
                str(OSV_SNAPSHOT),
                "--config",
                str(p1),
            ]
        )
        == 2
    )

    # Unsupported prerelease_policy
    bad_pre = _load_default_config_dict()
    bad_pre["prerelease_policy"] = "yolo"
    p2 = tmp_path / "bad_pre.json"
    p2.write_text(json.dumps(bad_pre), encoding="utf-8")
    with pytest.raises(ReconcileError, match="prerelease_policy"):
        load_matcher_config(p2)

    # Enabling unsupported version_scheme (maven)
    bad_maven = _load_default_config_dict()
    bad_maven["ecosystems"]["maven"]["enabled"] = True
    p3 = tmp_path / "bad_maven.json"
    p3.write_text(json.dumps(bad_maven), encoding="utf-8")
    with pytest.raises(ReconcileError, match="unsupported version_scheme"):
        load_matcher_config(p3)

    # Non-monotonic CVSS thresholds
    bad_cvss = _load_default_config_dict()
    bad_cvss["cvss_v3_thresholds"] = {
        "critical": 7.0,
        "high": 8.0,
        "medium": 4.0,
        "low": 0.1,
    }
    p4 = tmp_path / "bad_cvss.json"
    p4.write_text(json.dumps(bad_cvss), encoding="utf-8")
    with pytest.raises(ReconcileError, match="critical > high > medium > low"):
        load_matcher_config(p4)

    # Invalid severity in mapping
    bad_sev = _load_default_config_dict()
    bad_sev["default_severity"] = "blocker"
    p5 = tmp_path / "bad_sev.json"
    p5.write_text(json.dumps(bad_sev), encoding="utf-8")
    with pytest.raises(ReconcileError, match="default_severity"):
        load_matcher_config(p5)


@pytest.mark.parametrize(
    ("scheme", "candidate", "affected", "policy", "expected_hit", "expected_fixed"),
    [
        # < (fixed exclusive upper bound) with introduced: "0"
        (
            "semver",
            "1.2.3",
            {
                "ranges": [
                    {
                        "type": "SEMVER",
                        "events": [{"introduced": "0"}, {"fixed": "1.2.4"}],
                    }
                ]
            },
            "osv_spec",
            True,
            "1.2.4",
        ),
        (
            "semver",
            "1.2.4",
            {
                "ranges": [
                    {
                        "type": "SEMVER",
                        "events": [{"introduced": "0"}, {"fixed": "1.2.4"}],
                    }
                ]
            },
            "osv_spec",
            False,
            None,
        ),
        # introduced: "*"
        (
            "semver",
            "0.0.1",
            {
                "ranges": [
                    {
                        "type": "SEMVER",
                        "events": [{"introduced": "*"}, {"fixed": "1.0.0"}],
                    }
                ]
            },
            "osv_spec",
            True,
            "1.0.0",
        ),
        # <= (last_affected inclusive upper bound)
        (
            "semver",
            "2.0.0",
            {
                "ranges": [
                    {
                        "type": "SEMVER",
                        "events": [{"introduced": "1.5.0"}, {"last_affected": "2.0.0"}],
                    }
                ]
            },
            "osv_spec",
            True,
            None,
        ),
        (
            "semver",
            "2.0.1",
            {
                "ranges": [
                    {
                        "type": "SEMVER",
                        "events": [{"introduced": "1.5.0"}, {"last_affected": "2.0.0"}],
                    }
                ]
            },
            "osv_spec",
            False,
            None,
        ),
        # Go v-prefix stripping
        (
            "semver",
            "v1.4.1",
            {
                "ranges": [
                    {
                        "type": "SEMVER",
                        "events": [{"introduced": "0"}, {"fixed": "1.4.2"}],
                    }
                ]
            },
            "osv_spec",
            True,
            "1.4.2",
        ),
        # SemVer prerelease boundaries
        (
            "semver",
            "2.0.0-alpha.1",
            {
                "ranges": [
                    {
                        "type": "SEMVER",
                        "events": [{"introduced": "0"}, {"fixed": "2.0.0-alpha.2"}],
                    }
                ]
            },
            "osv_spec",
            True,
            "2.0.0-alpha.2",
        ),
        (
            "semver",
            "2.0.0-alpha.2",
            {
                "ranges": [
                    {
                        "type": "SEMVER",
                        "events": [{"introduced": "0"}, {"fixed": "2.0.0-alpha.2"}],
                    }
                ]
            },
            "osv_spec",
            False,
            None,
        ),
        (
            "semver",
            "2.0.0-alpha.1",
            {
                "ranges": [
                    {
                        "type": "SEMVER",
                        "events": [{"introduced": "0"}, {"fixed": "2.0.0-alpha.2"}],
                    }
                ]
            },
            "exclude_prereleases",
            False,
            None,
        ),
        # PEP 440 PyPI epochs, prereleases, post-releases, implicit zero padding
        (
            "pep440",
            "1.0rc1",
            {
                "ranges": [
                    {
                        "type": "ECOSYSTEM",
                        "events": [{"introduced": "0"}, {"fixed": "1.0.0"}],
                    }
                ]
            },
            "osv_spec",
            True,
            "1.0.0",
        ),
        (
            "pep440",
            "1.0.post1",
            {
                "ranges": [
                    {
                        "type": "ECOSYSTEM",
                        "events": [{"introduced": "0"}, {"fixed": "1.0.1"}],
                    }
                ]
            },
            "osv_spec",
            True,
            "1.0.1",
        ),
        (
            "pep440",
            "1!0.1.0",
            {
                "ranges": [
                    {
                        "type": "ECOSYSTEM",
                        "events": [{"introduced": "0"}, {"fixed": "2.0.0"}],
                    }
                ]
            },
            "osv_spec",
            False,
            None,
        ),
        # Exact affected[].versions[] matching
        (
            "pep440",
            "1.0",
            {"versions": ["1.0.0", "1.1.0"]},
            "osv_spec",
            True,
            None,
        ),
        # Multiple disjoint intervals (gap in middle)
        (
            "semver",
            "1.5.0",
            {
                "ranges": [
                    {
                        "type": "SEMVER",
                        "events": [
                            {"introduced": "1.0.0"},
                            {"fixed": "1.2.0"},
                            {"introduced": "2.0.0"},
                            {"fixed": "2.1.0"},
                        ],
                    }
                ]
            },
            "osv_spec",
            False,
            None,
        ),
        (
            "semver",
            "2.0.5",
            {
                "ranges": [
                    {
                        "type": "SEMVER",
                        "events": [
                            {"introduced": "1.0.0"},
                            {"fixed": "1.2.0"},
                            {"introduced": "2.0.0"},
                            {"fixed": "2.1.0"},
                        ],
                    }
                ]
            },
            "osv_spec",
            True,
            "2.1.0",
        ),
    ],
)
def test_version_range_boundaries(
    scheme: str,
    candidate: str,
    affected: dict[str, Any],
    policy: str,
    expected_hit: bool,
    expected_fixed: str | None,
) -> None:
    parsed = parse_version(candidate, scheme)
    hit, fixed = match_affected_entry(parsed, affected, prerelease_policy=policy)
    assert hit is expected_hit
    assert fixed == expected_fixed


def test_alias_dedupe_cve_ghsa_and_toggle(tmp_path: Path) -> None:
    snap = _make_snapshot(
        tmp_path,
        {
            "npm": [
                {
                    "id": "GHSA-synth-dupe-0001",
                    "aliases": ["CVE-2026-00001"],
                    "modified": "2026-12-28T00:00:00Z",
                    "summary": "Synthetic GHSA advisory",
                    "database_specific": {"severity": "HIGH"},
                    "affected": [
                        {
                            "package": {
                                "ecosystem": "npm",
                                "name": "dupe-pkg",
                                "purl": "pkg:npm/dupe-pkg",
                            },
                            "ranges": [
                                {
                                    "type": "SEMVER",
                                    "events": [{"introduced": "0"}, {"fixed": "2.0.0"}],
                                }
                            ],
                        }
                    ],
                },
                {
                    "id": "CVE-2026-00001",
                    "aliases": ["GHSA-synth-dupe-0001", "OSV-SYNTH-DUPE-0001"],
                    "modified": "2026-12-28T01:00:00Z",
                    "summary": "Synthetic CVE advisory",
                    "database_specific": {"severity": "CRITICAL"},
                    "affected": [
                        {
                            "package": {
                                "ecosystem": "npm",
                                "name": "dupe-pkg",
                                "purl": "pkg:npm/dupe-pkg",
                            },
                            "ranges": [
                                {
                                    "type": "SEMVER",
                                    "events": [{"introduced": "0"}, {"fixed": "1.9.0"}],
                                }
                            ],
                        }
                    ],
                },
                {
                    "id": "OSV-SYNTH-WITHDRAWN-0001",
                    "withdrawn": "2026-12-01T00:00:00Z",
                    "modified": "2026-12-28T00:00:00Z",
                    "summary": "Withdrawn advisory should be ignored",
                    "affected": [
                        {
                            "package": {
                                "ecosystem": "npm",
                                "name": "dupe-pkg",
                                "purl": "pkg:npm/dupe-pkg",
                            },
                            "ranges": [
                                {
                                    "type": "SEMVER",
                                    "events": [{"introduced": "0"}, {"fixed": "9.9.9"}],
                                }
                            ],
                        }
                    ],
                },
            ]
        },
    )
    bom = _write_bom(
        tmp_path / "dupe.cdx.json",
        [
            {
                "type": "library",
                "name": "dupe-pkg",
                "version": "1.0.0",
                "purl": "pkg:npm/dupe-pkg@1.0.0",
            }
        ],
    )

    # Default config: alias_deduplication=true
    env_deduped = reconcile_sbom(bom, snap)
    assert len(env_deduped["findings"]) == 1
    f = env_deduped["findings"][0]
    assert f["rule_id"] == "CVE-2026-00001"
    assert f["ext_sbom_aliases"] == ["GHSA-synth-dupe-0001", "OSV-SYNTH-DUPE-0001"]
    assert f["severity"] == "critical"
    assert f["ext_sbom_fixed_version"] == "1.9.0"

    # Toggle off: alias_deduplication=false
    cfg_no_dedupe = _load_default_config_dict()
    cfg_no_dedupe["alias_deduplication"] = False
    cfg_path = tmp_path / "no_dedupe.json"
    cfg_path.write_text(json.dumps(cfg_no_dedupe), encoding="utf-8")

    env_raw = reconcile_sbom(bom, snap, config_path=cfg_path)
    assert {item["rule_id"] for item in env_raw["findings"]} == {
        "CVE-2026-00001",
        "GHSA-synth-dupe-0001",
    }


def test_fallback_ecosystem_property_and_unmatched_count(tmp_path: Path) -> None:
    bom = _write_bom(
        tmp_path / "fallback.cdx.json",
        [
            {
                "type": "library",
                "name": "Demo_Pkg",
                "version": "1.4.0",
                "properties": [{"name": "ecosystem", "value": "PyPI"}],
            },
            {
                "type": "library",
                "name": "no-purl-no-eco",
                "version": "1.0.0",
            },
            {
                "type": "library",
                "name": "missing-version",
                "purl": "pkg:npm/lodash-synth",
            },
        ],
    )
    envelope = reconcile_sbom(bom, OSV_SNAPSHOT)
    assert validate_envelope_v0(envelope) == []
    assert envelope["ext_sbom_unmatched_count"] == 2
    assert len(envelope["findings"]) == 1
    finding = envelope["findings"][0]
    assert finding["confidence"] == "medium"
    assert "purl" not in finding["location"]
    assert finding["ext_sbom_purl"] is None
    assert finding["rule_id"] == "GHSA-synth-pypi-0002"


def test_ingested_at_override_and_strict_regex_checks(tmp_path: Path) -> None:
    envelope = reconcile_sbom(
        DEMO_SBOM,
        OSV_SNAPSHOT,
        ingested_at="2026-12-28T10:00:00-05:00",
    )
    assert all(
        f["timestamps"]["ingested_at"] == "2026-12-28T15:00:00Z"
        for f in envelope["findings"]
    )

    # Trailing newline trap caught by strict \A...\Z checks
    bad_env = json.loads(json.dumps(envelope))
    bad_env["findings"][0]["finding_id"] = bad_env["findings"][0]["finding_id"] + "\n"
    errors = validate_envelope_v0(bad_env)
    assert any("no trailing newline" in e for e in errors)

    bad_ext = json.loads(json.dumps(envelope))
    bad_ext["ext_sbom_extra\n"] = "x"
    errors_ext = validate_envelope_v0(bad_ext)
    assert any("trailing newline" in e for e in errors_ext)

    # Invalid ingested-at timestamp refused with exit 2
    assert (
        main(
            [
                "reconcile",
                "--sbom",
                str(DEMO_SBOM),
                "--snapshot",
                str(OSV_SNAPSHOT),
                "--ingested-at",
                "not-a-timestamp",
            ]
        )
        == 2
    )


def test_cvss_v3_base_score_calculation() -> None:
    assert (
        compute_cvss_v3_base_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")
        == 9.8
    )
    assert (
        compute_cvss_v3_base_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H")
        == 10.0
    )
    assert (
        compute_cvss_v3_base_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N")
        == 0.0
    )
    assert compute_cvss_v3_base_score("CVSS:2.0/AV:N/AC:L/Au:N/C:P/I:P/A:P") is None
    # Unknown extra metric rejected
    assert (
        compute_cvss_v3_base_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/X:Y")
        is None
    )
    # Duplicate metric key rejected
    assert (
        compute_cvss_v3_base_score("CVSS:3.1/AV:N/AV:L/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")
        is None
    )
    assert (
        compute_cvss_v3_base_score("CVSS:3.1/AV:N/AV:L/PR:N/UI:N/S:U/C:H/I:H/A:H")
        is None
    )


def test_unparseable_and_degenerate_ranges_fail_closed() -> None:
    cand = parse_version("1.5.0", "semver")

    # Unparseable fixed bound must fail closed (never leave [1.0.0, +inf) open).
    hit, fixed = match_affected_entry(
        cand,
        {
            "ranges": [
                {
                    "type": "SEMVER",
                    "events": [{"introduced": "1.0.0"}, {"fixed": "NOT_A_VER"}],
                }
            ]
        },
    )
    assert (hit, fixed) == (False, None)

    # Unparseable introduced bound must also fail closed.
    hit, fixed = match_affected_entry(
        cand,
        {
            "ranges": [
                {
                    "type": "SEMVER",
                    "events": [{"introduced": "BAD_INTRO"}, {"fixed": "2.0.0"}],
                }
            ]
        },
    )
    assert (hit, fixed) == (False, None)

    # Zero-width degenerate [1.0.0, 1.0.0) must not match 1.0.0.
    v1 = parse_version("1.0.0", "semver")
    assert match_affected_entry(
        v1,
        {
            "ranges": [
                {
                    "type": "SEMVER",
                    "events": [{"introduced": "1.0.0"}, {"fixed": "1.0.0"}],
                }
            ]
        },
    ) == (False, None)

    # Inverted [2.0.0, 1.0.0) must not match.
    assert match_affected_entry(
        v1,
        {
            "ranges": [
                {
                    "type": "SEMVER",
                    "events": [{"introduced": "2.0.0"}, {"fixed": "1.0.0"}],
                }
            ]
        },
    ) == (False, None)

    # Adjacent non-degenerate intervals [0, 1.0.0) and [1.0.0, 2.0.0) still match 1.0.0.
    assert match_affected_entry(
        v1,
        {
            "ranges": [
                {
                    "type": "SEMVER",
                    "events": [
                        {"introduced": "0"},
                        {"fixed": "1.0.0"},
                        {"introduced": "1.0.0"},
                        {"fixed": "2.0.0"},
                    ],
                }
            ]
        },
    ) == (True, "2.0.0")

    # Unsorted multi-interval range must sort before zero-width cancellation:
    # [0, 1.0.0) U [2.0.0, 2.5.0)
    unsorted_multi = {
        "ranges": [
            {
                "type": "SEMVER",
                "events": [
                    {"introduced": "2.0.0"},
                    {"fixed": "1.0.0"},
                    {"introduced": "0"},
                    {"fixed": "2.5.0"},
                ],
            }
        ]
    }
    assert match_affected_entry(parse_version("0.5.0", "semver"), unsorted_multi) == (
        True,
        "1.0.0",
    )
    assert match_affected_entry(parse_version("1.5.0", "semver"), unsorted_multi) == (
        False,
        None,
    )
    assert match_affected_entry(parse_version("2.1.0", "semver"), unsorted_multi) == (
        True,
        "2.5.0",
    )


def test_unmapped_severity_raw_and_cvss_v4_preserved(tmp_path: Path) -> None:
    cvss4 = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"
    snap = _make_snapshot(
        tmp_path,
        {
            "npm": [
                {
                    "id": "OSV-SYNTH-UNMAP-0001",
                    "modified": "2026-12-28T00:00:00Z",
                    "database_specific": {"severity": "SEVERE_CUSTOM"},
                    "affected": [
                        {
                            "package": {
                                "ecosystem": "npm",
                                "name": "unmap-pkg",
                                "purl": "pkg:npm/unmap-pkg",
                            },
                            "ranges": [
                                {
                                    "type": "SEMVER",
                                    "events": [{"introduced": "0"}, {"fixed": "2.0.0"}],
                                }
                            ],
                        }
                    ],
                },
                {
                    "id": "OSV-SYNTH-CVSS4-0001",
                    "modified": "2026-12-28T00:00:00Z",
                    "severity": [{"type": "CVSS_V4", "score": cvss4}],
                    "affected": [
                        {
                            "package": {
                                "ecosystem": "npm",
                                "name": "cvss4-pkg",
                                "purl": "pkg:npm/cvss4-pkg",
                            },
                            "ranges": [
                                {
                                    "type": "SEMVER",
                                    "events": [{"introduced": "0"}, {"fixed": "2.0.0"}],
                                }
                            ],
                        }
                    ],
                },
            ]
        },
    )
    bom = _write_bom(
        tmp_path / "sev.cdx.json",
        [
            {
                "type": "library",
                "name": "unmap-pkg",
                "version": "1.0.0",
                "purl": "pkg:npm/unmap-pkg@1.0.0",
            },
            {
                "type": "library",
                "name": "cvss4-pkg",
                "version": "1.0.0",
                "purl": "pkg:npm/cvss4-pkg@1.0.0",
            },
        ],
    )
    envelope = reconcile_sbom(bom, snap)
    assert validate_envelope_v0(envelope) == []
    by_rule = {f["rule_id"]: f for f in envelope["findings"]}
    assert by_rule["OSV-SYNTH-UNMAP-0001"]["severity"] == "medium"
    assert by_rule["OSV-SYNTH-UNMAP-0001"]["severity_raw"] == "SEVERE_CUSTOM"
    assert by_rule["OSV-SYNTH-CVSS4-0001"]["severity"] == "medium"
    assert by_rule["OSV-SYNTH-CVSS4-0001"]["severity_raw"] == cvss4


def test_rule_version_utc_normalized_and_fractional_ordering(tmp_path: Path) -> None:
    snap = _make_snapshot(
        tmp_path,
        {
            "npm": [
                {
                    "id": "CVE-2026-90001",
                    "aliases": ["GHSA-synth-tz01-0001"],
                    "modified": "2026-12-28T01:00:00+02:00",  # 2026-12-27T23:00:00Z (older)
                    "affected": [
                        {
                            "package": {
                                "ecosystem": "npm",
                                "name": "tz-pkg",
                                "purl": "pkg:npm/tz-pkg",
                            },
                            "ranges": [
                                {
                                    "type": "SEMVER",
                                    "events": [{"introduced": "0"}, {"fixed": "2.0.0"}],
                                }
                            ],
                        }
                    ],
                },
                {
                    "id": "GHSA-synth-tz01-0001",
                    "aliases": ["CVE-2026-90001"],
                    "modified": "2026-12-28T00:00:00.5Z",  # newer than 00:00:00Z and +02:00
                    "affected": [
                        {
                            "package": {
                                "ecosystem": "npm",
                                "name": "tz-pkg",
                                "purl": "pkg:npm/tz-pkg",
                            },
                            "ranges": [
                                {
                                    "type": "SEMVER",
                                    "events": [{"introduced": "0"}, {"fixed": "2.0.0"}],
                                }
                            ],
                        }
                    ],
                },
                {
                    "id": "OSV-SYNTH-TZ-0002",
                    "aliases": ["CVE-2026-90001"],
                    "modified": "2026-12-28T00:00:00Z",
                    "affected": [
                        {
                            "package": {
                                "ecosystem": "npm",
                                "name": "tz-pkg",
                                "purl": "pkg:npm/tz-pkg",
                            },
                            "ranges": [
                                {
                                    "type": "SEMVER",
                                    "events": [{"introduced": "0"}, {"fixed": "2.0.0"}],
                                }
                            ],
                        }
                    ],
                },
            ]
        },
    )
    bom = _write_bom(
        tmp_path / "tz.cdx.json",
        [
            {
                "type": "library",
                "name": "tz-pkg",
                "version": "1.0.0",
                "purl": "pkg:npm/tz-pkg@1.0.0",
            }
        ],
    )
    envelope = reconcile_sbom(bom, snap)
    assert len(envelope["findings"]) == 1
    assert envelope["findings"][0]["rule_version"] == "2026-12-28T00:00:00.5Z"


def test_matcher_config_rejects_dup_normalized_keys_and_bad_version(
    tmp_path: Path,
) -> None:
    # Duplicate normalized key in severity_mapping
    cfg_dup_sev = _load_default_config_dict()
    cfg_dup_sev["severity_mapping"]["High"] = "high"
    p_dup_sev = tmp_path / "dup_sev.json"
    p_dup_sev.write_text(json.dumps(cfg_dup_sev), encoding="utf-8")
    with pytest.raises(ReconcileError, match="Duplicate normalized severity_mapping"):
        load_matcher_config(p_dup_sev)

    # Duplicate normalized key in ecosystems
    cfg_dup_eco = _load_default_config_dict()
    cfg_dup_eco["ecosystems"]["NPM"] = dict(cfg_dup_eco["ecosystems"]["npm"])
    p_dup_eco = tmp_path / "dup_eco.json"
    p_dup_eco.write_text(json.dumps(cfg_dup_eco), encoding="utf-8")
    with pytest.raises(ReconcileError, match="Duplicate normalized ecosystem"):
        load_matcher_config(p_dup_eco)

    # matcher_config_version with trailing newline or surrounding whitespace
    for bad_ver in ("1.0.0\n", "1.0.0\r", " 1.0.0", "1.0.0 "):
        cfg_bad_ver = _load_default_config_dict()
        cfg_bad_ver["matcher_config_version"] = bad_ver
        p_bad_ver = tmp_path / "bad_ver.json"
        p_bad_ver.write_text(json.dumps(cfg_bad_ver), encoding="utf-8")
        with pytest.raises(ReconcileError, match="matcher_config_version"):
            load_matcher_config(p_bad_ver)


def test_raw_utf8_lf_stdout_under_cp1252(tmp_path: Path) -> None:
    utf8_bom = _write_bom(
        tmp_path / "café-日本語.cdx.json",
        [
            {
                "type": "library",
                "name": "lodash-synth",
                "version": "4.17.20",
                "purl": "pkg:npm/lodash-synth@4.17.20",
            }
        ],
    )
    env = dict(os.environ)
    env["PYTHONUTF8"] = "0"
    env.pop("PYTHONIOENCODING", None)

    proc = subprocess.run(
        [
            sys.executable,
            "-m",
            "sbom_reconciler.cli",
            "reconcile",
            "--sbom",
            str(utf8_bom),
            "--snapshot",
            str(OSV_SNAPSHOT),
        ],
        capture_output=True,
        env=env,
        check=False,
    )
    assert proc.returncode == 1
    assert b"\r\n" not in proc.stdout
    assert "café-日本語".encode("utf-8") in proc.stdout
    parsed = json.loads(proc.stdout.decode("utf-8"))
    assert validate_envelope_v0(parsed) == []
