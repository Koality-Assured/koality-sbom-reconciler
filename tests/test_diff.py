"""Tests for Slice 4 deterministic SBOM diff and offline findings delta."""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import socket
import subprocess
import sys
import urllib.request
from pathlib import Path
from typing import Any

import pytest

from sbom_reconciler import ENGINE_NAME, __version__
from sbom_reconciler.cli import main
from sbom_reconciler.diff import (
    DIFF_LOGICAL_PATH,
    DIFF_VERSION,
    DiffError,
    _fallback_component_identity,
    diff_boms,
    diff_sbom_texts,
    diff_sboms,
    is_reparse_point_or_symlink,
    reject_symlink_or_junction,
)
from sbom_reconciler.json_io import JsonParseError, serialize_json, strict_json_loads
from sbom_reconciler.reconcile import EPOCH_SENTINEL, validate_envelope_v0

FIXTURES = Path(__file__).parent / "fixtures"
GOLDEN = Path(__file__).parent / "golden"
OSV_SNAPSHOT = FIXTURES / "osv_snapshot"
DIFF_BASE = FIXTURES / "diff_base.cdx.json"
DIFF_TARGET = FIXTURES / "diff_target.cdx.json"
REPO_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_CONFIG = REPO_ROOT / "configs" / "matcher-config.json"


def _write_bom(path: Path, components: list[dict[str, Any]]) -> Path:
    bom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "version": 1,
        "components": components,
    }
    path.write_text(serialize_json(bom), encoding="utf-8", newline="\n")
    return path


def _invert_expected_diff(forward: dict[str, Any]) -> dict[str, Any]:
    """Compute the exact mathematical inverse expected when swapping base and target."""
    fwd_comp = forward["components"]
    fwd_sum = fwd_comp["summary"]
    inverted_bumped = [
        {
            "ecosystem": item["ecosystem"],
            "from_purl": item["to_purl"],
            "from_version": item["to_version"],
            "id": item["id"],
            "match_source": item["match_source"],
            "name": item["name"],
            "to_purl": item["from_purl"],
            "to_version": item["from_version"],
        }
        for item in fwd_comp["version_bumped"]
    ]

    fwd_delta = forward["findings_delta"]
    inv_delta: dict[str, Any] | None = None
    if fwd_delta is not None:
        ds = fwd_delta["summary"]
        inv_delta = {
            "introduced": fwd_delta["resolved"],
            "matcher_config_version": fwd_delta["matcher_config_version"],
            "resolved": fwd_delta["introduced"],
            "snapshot_date": fwd_delta["snapshot_date"],
            "snapshot_id": fwd_delta["snapshot_id"],
            "summary": {
                "introduced_count": ds["resolved_count"],
                "resolved_count": ds["introduced_count"],
                "unchanged_count": ds["unchanged_count"],
                "unmatched_base_count": ds["unmatched_target_count"],
                "unmatched_target_count": ds["unmatched_base_count"],
            },
            "unchanged": fwd_delta["unchanged"],
        }

    return {
        "components": {
            "added": fwd_comp["removed"],
            "removed": fwd_comp["added"],
            "summary": {
                "added_count": fwd_sum["removed_count"],
                "base_component_count": fwd_sum["target_component_count"],
                "duplicate_base_count": fwd_sum["duplicate_target_count"],
                "duplicate_target_count": fwd_sum["duplicate_base_count"],
                "removed_count": fwd_sum["added_count"],
                "target_component_count": fwd_sum["base_component_count"],
                "unchanged_count": fwd_sum["unchanged_count"],
                "unmatched_base_count": fwd_sum["unmatched_target_count"],
                "unmatched_target_count": fwd_sum["unmatched_base_count"],
                "version_bumped_count": fwd_sum["version_bumped_count"],
            },
            "version_bumped": inverted_bumped,
        },
        "diff_version": forward["diff_version"],
        "engine": forward["engine"],
        "findings_delta": inv_delta,
    }


def test_golden_diff_components_only(tmp_path: Path) -> None:
    out_file = tmp_path / "diff_components.json"
    code = main(
        [
            "diff",
            "--base",
            str(DIFF_BASE),
            "--target",
            str(DIFF_TARGET),
            "--out",
            str(out_file),
        ]
    )
    assert code == 0
    assert out_file.read_bytes() == (GOLDEN / "diff_components.json").read_bytes()


def test_golden_diff_with_findings_offline(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def _no_network(*args: Any, **kwargs: Any) -> Any:
        raise AssertionError("Network access attempted during offline diff")

    monkeypatch.setattr(socket, "create_connection", _no_network)
    monkeypatch.setattr(urllib.request, "urlopen", _no_network)

    out_file = tmp_path / "diff_with_findings.json"
    code = main(
        [
            "diff",
            "--base",
            str(DIFF_BASE),
            "--target",
            str(DIFF_TARGET),
            "--snapshot",
            str(OSV_SNAPSHOT),
            "--config",
            str(DEFAULT_CONFIG),
            "--out",
            str(out_file),
        ]
    )
    assert code == 0
    actual_bytes = out_file.read_bytes()
    assert b"\r\n" not in actual_bytes
    assert actual_bytes == (GOLDEN / "diff_with_findings.json").read_bytes()

    parsed = json.loads(actual_bytes.decode("utf-8"))
    assert parsed["diff_version"] == DIFF_VERSION
    assert parsed["engine"] == {"name": ENGINE_NAME, "version": __version__}

    # Every finding in introduced/resolved/unchanged validates under envelope v0.
    delta = parsed["findings_delta"]
    for bucket in ("introduced", "resolved", "unchanged"):
        envelope = {
            "envelope_version": "0",
            "engine": parsed["engine"],
            "pack": {
                "name": "matcher-config",
                "version": delta["matcher_config_version"],
            },
            "findings": delta[bucket],
        }
        assert validate_envelope_v0(envelope) == []
        for finding in delta[bucket]:
            assert finding["location"]["path"] == DIFF_LOGICAL_PATH
            assert finding["timestamps"] == {"ingested_at": EPOCH_SENTINEL}


def test_order_independence_swap_inverts_without_reordering() -> None:
    forward = diff_sboms(DIFF_BASE, DIFF_TARGET)
    reverse = diff_sboms(DIFF_TARGET, DIFF_BASE)
    assert serialize_json(reverse) == serialize_json(_invert_expected_diff(forward))

    forward_with_snap = diff_sboms(DIFF_BASE, DIFF_TARGET, snapshot_dir=OSV_SNAPSHOT)
    reverse_with_snap = diff_sboms(DIFF_TARGET, DIFF_BASE, snapshot_dir=OSV_SNAPSHOT)
    assert serialize_json(reverse_with_snap) == serialize_json(
        _invert_expected_diff(forward_with_snap)
    )

    # Top-level and nested key order stays strictly identical.
    assert list(forward_with_snap.keys()) == list(reverse_with_snap.keys())
    assert list(forward_with_snap["components"].keys()) == list(
        reverse_with_snap["components"].keys()
    )
    assert list(forward_with_snap["findings_delta"].keys()) == list(
        reverse_with_snap["findings_delta"].keys()
    )


def test_component_array_shuffle_byte_identical(tmp_path: Path) -> None:
    base_data = json.loads(DIFF_BASE.read_text(encoding="utf-8"))
    target_data = json.loads(DIFF_TARGET.read_text(encoding="utf-8"))

    base_rev = dict(base_data, components=list(reversed(base_data["components"])))
    target_rev = dict(target_data, components=list(reversed(target_data["components"])))

    base_rev_path = tmp_path / "base_rev.cdx.json"
    target_rev_path = tmp_path / "target_rev.cdx.json"
    base_rev_path.write_text(serialize_json(base_rev), encoding="utf-8", newline="\n")
    target_rev_path.write_text(
        serialize_json(target_rev), encoding="utf-8", newline="\n"
    )

    expected = (GOLDEN / "diff_with_findings.json").read_text(encoding="utf-8")
    actual = serialize_json(
        diff_sboms(base_rev_path, target_rev_path, snapshot_dir=OSV_SNAPSHOT)
    )
    assert actual == expected


def test_path_independence_for_identical_sboms(tmp_path: Path) -> None:
    dir_a = tmp_path / "build-a"
    dir_b = tmp_path / "build-b"
    dir_a.mkdir()
    dir_b.mkdir()
    copy_a = dir_a / "service-alpha.cdx.json"
    copy_b = dir_b / "service-beta.cdx.json"
    shutil.copy2(DIFF_BASE, copy_a)
    shutil.copy2(DIFF_BASE, copy_b)

    result = diff_sboms(copy_a, copy_b, snapshot_dir=OSV_SNAPSHOT)
    assert result["components"]["added"] == []
    assert result["components"]["removed"] == []
    assert result["components"]["version_bumped"] == []
    assert result["components"]["summary"]["unchanged_count"] == 6
    assert result["components"]["summary"]["unmatched_base_count"] == 1
    assert result["components"]["summary"]["unmatched_target_count"] == 1

    delta = result["findings_delta"]
    assert delta["introduced"] == []
    assert delta["resolved"] == []
    assert delta["summary"]["unchanged_count"] == 4


def test_purl_normalization_go_casing_and_fallback_matching() -> None:
    base_bom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "version": 1,
        "components": [
            {
                "type": "library",
                "name": "Example_Lib",
                "purl": "pkg:pypi/Example_Lib@1.0.0",
                "version": "1.0.0",
            },
            {
                "type": "library",
                "name": "github.com/Example/Mod",
                "purl": "pkg:golang/github.com/Example/Mod@v1.0.0",
                "version": "v1.0.0",
            },
            {
                "type": "library",
                "group": "org.apache.XMLGraphics",
                "name": "Batik-Anim",
                "purl": "pkg:maven/org.apache.XMLGraphics/Batik-Anim@1.9.0",
                "version": "1.9.0",
            },
            {
                "type": "library",
                "name": "serde",
                "purl": "pkg:cargo/serde@1.0.0",
                "version": "1.0.0",
            },
            {
                "type": "library",
                "name": "no-purl-lib",
                "version": "1.0.0",
                "properties": [{"name": "ecosystem", "value": "npm"}],
            },
            {
                "type": "library",
                "name": "missing-version",
                "purl": "pkg:npm/missing-version",
            },
            {
                "type": "library",
                "name": "unknown-no-eco",
                "version": "0.5.0",
            },
        ],
    }
    target_bom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "version": 1,
        "components": [
            # PEP 503 matches Example_Lib -> version bump
            {
                "type": "library",
                "name": "example.lib",
                "purl": "pkg:pypi/example.lib@1.2.0",
                "version": "1.2.0",
            },
            # Different Go casing -> removed Example/Mod, added example/mod
            {
                "type": "library",
                "name": "github.com/example/mod",
                "purl": "pkg:golang/github.com/example/mod@v1.0.0",
                "version": "v1.0.0",
            },
            # Different Maven casing -> removed XMLGraphics/Batik-Anim, added xmlgraphics/batik-anim
            {
                "type": "library",
                "group": "org.apache.xmlgraphics",
                "name": "batik-anim",
                "purl": "pkg:maven/org.apache.xmlgraphics/batik-anim@1.9.0",
                "version": "1.9.0",
            },
            # Non-OSV purl type bumped cleanly
            {
                "type": "library",
                "name": "serde",
                "purl": "pkg:cargo/serde@1.0.1",
                "version": "1.0.1",
            },
            # Purl counterpart matches ecosystem_name fallback cleanly
            {
                "type": "library",
                "name": "no-purl-lib",
                "purl": "pkg:npm/no-purl-lib@2.0.0",
                "version": "2.0.0",
            },
        ],
    }

    res = diff_boms(base_bom, target_bom)
    assert res["summary"]["unmatched_base_count"] == 2
    assert res["summary"]["unmatched_target_count"] == 0

    added_ids = [item["id"] for item in res["added"]]
    removed_ids = [item["id"] for item in res["removed"]]
    assert added_ids == [
        "pkg:golang/github.com/example/mod",
        "pkg:maven/org.apache.xmlgraphics/batik-anim",
    ]
    assert removed_ids == [
        "pkg:golang/github.com/Example/Mod",
        "pkg:maven/org.apache.XMLGraphics/Batik-Anim",
    ]

    bumped_by_id = {item["id"]: item for item in res["version_bumped"]}
    assert set(bumped_by_id) == {
        "pkg:cargo/serde",
        "pkg:npm/no-purl-lib",
        "pkg:pypi/example-lib",
    }
    assert bumped_by_id["pkg:pypi/example-lib"]["from_version"] == "1.0.0"
    assert bumped_by_id["pkg:pypi/example-lib"]["to_version"] == "1.2.0"
    assert bumped_by_id["pkg:npm/no-purl-lib"]["match_source"] == "mixed"
    assert bumped_by_id["pkg:npm/no-purl-lib"]["from_purl"] is None
    assert bumped_by_id["pkg:npm/no-purl-lib"]["to_purl"] == "pkg:npm/no-purl-lib@2.0.0"

    # Swap stays strictly symmetric even with mixed match_source.
    rev = diff_boms(target_bom, base_bom)
    rev_bumped = {item["id"]: item for item in rev["version_bumped"]}
    assert rev_bumped["pkg:npm/no-purl-lib"]["match_source"] == "mixed"
    assert rev_bumped["pkg:npm/no-purl-lib"]["from_purl"] == "pkg:npm/no-purl-lib@2.0.0"
    assert rev_bumped["pkg:npm/no-purl-lib"]["to_purl"] is None


def test_multiversion_and_nested_components_and_dedup() -> None:
    base_bom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "version": 1,
        "components": [
            {
                "type": "library",
                "name": "parent",
                "purl": "pkg:npm/parent@1.0.0",
                "version": "1.0.0",
                "components": [
                    {
                        "type": "library",
                        "name": "dup-lib",
                        "purl": "pkg:npm/dup-lib@1.0.0",
                        "version": "1.0.0",
                    },
                    {
                        "type": "library",
                        "name": "dup-lib",
                        "purl": "pkg:npm/dup-lib@1.0.0",
                        "version": "1.0.0",
                    },
                    {
                        "type": "library",
                        "name": "multi",
                        "purl": "pkg:npm/multi@1.0.0",
                        "version": "1.0.0",
                    },
                    {
                        "type": "library",
                        "name": "multi",
                        "purl": "pkg:npm/multi@1.1.0",
                        "version": "1.1.0",
                    },
                ],
            }
        ],
    }
    target_bom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "version": 1,
        "components": [
            {
                "type": "library",
                "name": "parent",
                "purl": "pkg:npm/parent@1.0.0",
                "version": "1.0.0",
                "components": [
                    {
                        "type": "library",
                        "name": "dup-lib",
                        "purl": "pkg:npm/dup-lib@1.0.0",
                        "version": "1.0.0",
                    },
                    {
                        "type": "library",
                        "name": "multi",
                        "purl": "pkg:npm/multi@2.0.0",
                        "version": "2.0.0",
                    },
                ],
            }
        ],
    }

    res = diff_boms(base_bom, target_bom)
    # 2 -> 1 version change is reported honestly as removed + added, never guessed.
    assert res["version_bumped"] == []
    assert [i["version"] for i in res["removed"]] == ["1.0.0", "1.1.0"]
    assert [i["version"] for i in res["added"]] == ["2.0.0"]
    assert res["summary"]["unchanged_count"] == 2  # parent + deduped dup-lib
    assert res["summary"]["duplicate_base_count"] == 1
    assert res["summary"]["duplicate_target_count"] == 0


def test_still_vulnerable_version_bump_stays_unchanged(tmp_path: Path) -> None:
    base_path = _write_bom(
        tmp_path / "base_41719.cdx.json",
        [
            {
                "type": "library",
                "name": "lodash-synth",
                "purl": "pkg:npm/lodash-synth@4.17.19",
                "version": "4.17.19",
            }
        ],
    )
    target_path = _write_bom(
        tmp_path / "target_41720.cdx.json",
        [
            {
                "type": "library",
                "name": "lodash-synth",
                "purl": "pkg:npm/lodash-synth@4.17.20",
                "version": "4.17.20",
            }
        ],
    )

    fwd = diff_sboms(base_path, target_path, snapshot_dir=OSV_SNAPSHOT)
    assert fwd["components"]["summary"]["version_bumped_count"] == 1
    delta = fwd["findings_delta"]
    assert delta["summary"]["introduced_count"] == 0
    assert delta["summary"]["resolved_count"] == 0
    assert delta["summary"]["unchanged_count"] == 1
    assert delta["unchanged"][0]["rule_id"] == "GHSA-synth-npm1-0001"
    assert delta["unchanged"][0]["ext_sbom_purl"] == "pkg:npm/lodash-synth@4.17.20"

    rev = diff_sboms(target_path, base_path, snapshot_dir=OSV_SNAPSHOT)
    rev_delta = rev["findings_delta"]
    assert rev_delta["summary"]["introduced_count"] == 0
    assert rev_delta["summary"]["resolved_count"] == 0
    assert rev_delta["summary"]["unchanged_count"] == 1
    assert rev_delta["unchanged"][0]["rule_id"] == "GHSA-synth-npm1-0001"
    assert rev_delta["unchanged"][0]["ext_sbom_purl"] == "pkg:npm/lodash-synth@4.17.19"


def test_qualifier_and_subpath_alignment(tmp_path: Path) -> None:
    base_path = _write_bom(
        tmp_path / "qual_base.cdx.json",
        [
            {
                "type": "library",
                "name": "lodash-synth",
                "purl": "pkg:npm/lodash-synth@4.17.20?arch=amd64",
                "version": "4.17.20",
            },
            {
                "type": "library",
                "name": "lodash-synth",
                "purl": "pkg:npm/lodash-synth@4.17.20?arch=arm64",
                "version": "4.17.20",
            },
            {
                "type": "library",
                "name": "github.com/example/synthmod",
                "purl": "pkg:golang/github.com/example/synthmod@v1.4.1#sub/a",
                "version": "v1.4.1",
            },
        ],
    )
    target_path = _write_bom(
        tmp_path / "qual_target.cdx.json",
        [
            {
                "type": "library",
                "name": "lodash-synth",
                "purl": "pkg:npm/lodash-synth@4.17.20?arch=amd64",
                "version": "4.17.20",
            },
            {
                "type": "library",
                "name": "github.com/example/synthmod",
                "purl": "pkg:golang/github.com/example/synthmod@v1.4.1#sub/b",
                "version": "v1.4.1",
            },
        ],
    )

    res = diff_sboms(base_path, target_path, snapshot_dir=OSV_SNAPSHOT)
    assert res["components"]["added"] == []
    assert res["components"]["removed"] == []
    assert res["components"]["summary"]["unchanged_count"] == 2
    assert res["components"]["summary"]["duplicate_base_count"] == 1
    assert res["components"]["summary"]["duplicate_target_count"] == 0

    delta = res["findings_delta"]
    assert delta["summary"]["introduced_count"] == 0
    assert delta["summary"]["resolved_count"] == 0
    assert delta["summary"]["unchanged_count"] == 2


def test_fallback_component_identity_strict_purl_validation() -> None:
    # Valid npm @scope/name split when group is absent
    assert _fallback_component_identity("npm", None, "@Scope/Example-Lib") == (
        "pkg:npm/%40scope/example-lib",
        "@scope/example-lib",
    )
    # Valid Go preserves casing
    assert _fallback_component_identity("go", "github.com/Example", "Mod") == (
        "pkg:golang/github.com/Example/Mod",
        "github.com/Example/Mod",
    )
    # Valid PyPI PEP 503
    assert _fallback_component_identity("pypi", None, "Demo_Pkg") == (
        "pkg:pypi/demo-pkg",
        "demo-pkg",
    )

    # Rejected invalid fallback cases (all return None -> counted as unmatched)
    invalid_cases = [
        ("npm", "@a/b", "pkg"),  # multi-segment npm scope
        ("npm", "@scope", "a/b"),  # slash in npm name
        ("npm", None, "@"),  # bare @
        ("npm", None, "@scope"),  # scope without /name
        ("npm", None, "@a/b/c"),  # multi-segment in name
        ("npm", None, "foo\x00bar"),  # control char
        ("npm", "bad\ngroup", "pkg"),  # control char in group
        ("maven", None, "artifact"),  # missing group
        ("maven", "com/bad", "artifact"),  # embedded / in group
        ("maven", "com.example", "art/bad"),  # embedded / in artifact
        ("go", None, "github.com//mod"),  # empty segment
        ("go", None, "/mod"),  # leading slash / empty segment
        ("go", None, "mod/"),  # trailing slash / empty segment
        ("go", None, "github.com\\mod"),  # backslash
        ("pypi", "ns", "pkg"),  # PyPI namespace disallowed
        ("pypi", None, "bad name with spaces"),  # invalid PEP 503
        ("pypi", None, "a/b"),  # slash in PyPI name
        ("unknown", None, "pkg"),  # unsupported ecosystem
    ]
    for eco, grp, name in invalid_cases:
        assert _fallback_component_identity(eco, grp, name) is None, (eco, grp, name)

    # Slash inside name (including traversal fragment) is rejected outright
    assert _fallback_component_identity("npm", None, "foo@9.9.9?arch=bad#../x") is None

    # Delimiter injection without '/' must be percent-encoded rather than parsed as qualifier/version/subpath
    res = _fallback_component_identity("npm", None, "foo@9.9.9?arch=bad#frag")
    assert res is not None
    assert res[0] == "pkg:npm/foo%409.9.9%3Farch%3Dbad%23frag"


def test_huge_int_wrapped_as_json_parse_and_diff_error() -> None:
    huge = '{"version":' + ("1" * 5000) + "}"
    with pytest.raises(JsonParseError):
        strict_json_loads(huge)
    with pytest.raises(DiffError):
        diff_sbom_texts(huge, DIFF_TARGET.read_text(encoding="utf-8"))


def test_five_consecutive_runs_byte_identical() -> None:
    digests: list[str] = []
    outputs: list[bytes] = []
    for _ in range(5):
        proc = subprocess.run(
            [
                sys.executable,
                "-m",
                "sbom_reconciler.cli",
                "diff",
                "--base",
                str(DIFF_BASE),
                "--target",
                str(DIFF_TARGET),
                "--snapshot",
                str(OSV_SNAPSHOT),
            ],
            capture_output=True,
            check=False,
        )
        assert proc.returncode == 0, proc.stderr.decode("utf-8", errors="replace")
        assert b"\r\n" not in proc.stdout
        digests.append(hashlib.sha256(proc.stdout).hexdigest())
        outputs.append(proc.stdout)

    assert len(set(digests)) == 1
    assert outputs[0] == (GOLDEN / "diff_with_findings.json").read_bytes()


def test_utf8_stdin_under_pythonutf8_zero(tmp_path: Path) -> None:
    base_bytes = (
        '{"bomFormat":"CycloneDX","specVersion":"1.6","version":1,'
        '"components":[{"type":"library","name":"café-日本語","version":"1.0.0",'
        '"properties":[{"name":"ecosystem","value":"npm"}]}]}\n'
    ).encode("utf-8")
    target_bytes = (
        '{"bomFormat":"CycloneDX","specVersion":"1.6","version":1,'
        '"components":[{"type":"library","name":"café-日本語","version":"2.0.0",'
        '"properties":[{"name":"ecosystem","value":"npm"}]}]}\n'
    ).encode("utf-8")
    target_file = tmp_path / "target_utf8.cdx.json"
    target_file.write_bytes(target_bytes)

    env = dict(os.environ)
    env["PYTHONUTF8"] = "0"
    env.pop("PYTHONIOENCODING", None)

    proc = subprocess.run(
        [
            sys.executable,
            "-m",
            "sbom_reconciler.cli",
            "diff",
            "--base",
            "-",
            "--target",
            str(target_file),
            "--out",
            "-",
        ],
        input=base_bytes,
        capture_output=True,
        env=env,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr.decode("utf-8", errors="replace")
    assert b"\r\n" not in proc.stdout
    assert "café-日本語".encode("utf-8") in proc.stdout


def test_error_exit_codes_and_strict_json(tmp_path: Path, capsys) -> None:
    # --config without --snapshot
    code = main(
        [
            "diff",
            "--base",
            str(DIFF_BASE),
            "--target",
            str(DIFF_TARGET),
            "--config",
            str(DEFAULT_CONFIG),
        ]
    )
    assert code == 2
    assert "--config requires --snapshot" in capsys.readouterr().err

    # Both --base and --target set to stdin '-'
    code = main(["diff", "--base", "-", "--target", "-"])
    assert code == 2
    assert "stdin" in capsys.readouterr().err

    # Malformed NaN JSON
    code = main(
        [
            "diff",
            "--base",
            str(FIXTURES / "cyclonedx_malformed_nan.cdx.json"),
            "--target",
            str(DIFF_TARGET),
        ]
    )
    assert code == 2
    assert "Non-standard JSON constant" in capsys.readouterr().err

    # Tampered snapshot fails closed with exit 2
    snap_copy = tmp_path / "tampered_snapshot"
    shutil.copytree(OSV_SNAPSHOT, snap_copy)
    (snap_copy / "npm.zip").write_bytes(b"corrupted")
    code = main(
        [
            "diff",
            "--base",
            str(DIFF_BASE),
            "--target",
            str(DIFF_TARGET),
            "--snapshot",
            str(snap_copy),
        ]
    )
    assert code == 2
    assert "Snapshot verification failed" in capsys.readouterr().err

    # Missing file
    code = main(
        [
            "diff",
            "--base",
            str(tmp_path / "missing.cdx.json"),
            "--target",
            str(DIFF_TARGET),
        ]
    )
    assert code == 2
    assert capsys.readouterr().err

    # --out pointing to an existing directory rejected before diff computation
    out_dir = tmp_path / "out_is_dir"
    out_dir.mkdir()
    code = main(
        [
            "diff",
            "--base",
            str(tmp_path / "missing.cdx.json"),
            "--target",
            str(DIFF_TARGET),
            "--out",
            str(out_dir),
        ]
    )
    assert code == 2
    assert "directory" in capsys.readouterr().err


def test_reparse_point_and_junction_guard(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target_dir = tmp_path / "real_dir"
    target_dir.mkdir()
    real_file = target_dir / "bom.cdx.json"
    _write_bom(real_file, [])
    real_cfg = target_dir / "matcher-config.json"
    shutil.copy2(DEFAULT_CONFIG, real_cfg)
    real_snap = target_dir / "snap"
    shutil.copytree(OSV_SNAPSHOT, real_snap)

    # Test real NTFS junctions on Windows (both leaf and ancestor traversal).
    if os.name == "nt":
        junction = tmp_path / "junction_dir"
        proc = subprocess.run(
            ["cmd", "/c", "mklink", "/J", str(junction), str(target_dir)],
            capture_output=True,
            check=False,
        )
        if proc.returncode == 0:
            try:
                assert is_reparse_point_or_symlink(junction) is True
                with pytest.raises(DiffError, match="symlink or junction"):
                    reject_symlink_or_junction(junction, "--snapshot")

                # Ancestor junction on --base
                assert (
                    main(
                        [
                            "diff",
                            "--base",
                            str(junction / "bom.cdx.json"),
                            "--target",
                            str(DIFF_TARGET),
                        ]
                    )
                    == 2
                )
                # Ancestor junction on --config
                assert (
                    main(
                        [
                            "diff",
                            "--base",
                            str(DIFF_BASE),
                            "--target",
                            str(DIFF_TARGET),
                            "--snapshot",
                            str(OSV_SNAPSHOT),
                            "--config",
                            str(junction / "matcher-config.json"),
                        ]
                    )
                    == 2
                )
                # Ancestor junction on --snapshot
                assert (
                    main(
                        [
                            "diff",
                            "--base",
                            str(DIFF_BASE),
                            "--target",
                            str(DIFF_TARGET),
                            "--snapshot",
                            str(junction / "snap"),
                        ]
                    )
                    == 2
                )
                # Ancestor junction on --out MUST NOT write into target_dir
                outside_out = target_dir / "escaped.json"
                assert (
                    main(
                        [
                            "diff",
                            "--base",
                            str(DIFF_BASE),
                            "--target",
                            str(DIFF_TARGET),
                            "--out",
                            str(junction / "escaped.json"),
                        ]
                    )
                    == 2
                )
                assert not outside_out.exists()
                # Lexical traversal through junction/../ must still be rejected
                with pytest.raises(DiffError, match="symlink or junction"):
                    reject_symlink_or_junction(
                        junction / ".." / "real_dir" / "bom.cdx.json", "--base"
                    )
            finally:
                subprocess.run(
                    ["cmd", "/c", "rmdir", str(junction)],
                    capture_output=True,
                    check=False,
                )

    # Also test cross-platform via mocked st_file_attributes reparse point flag.
    class _FakeStat:
        st_mode = 0o100644
        st_file_attributes = 0x0400  # FILE_ATTRIBUTE_REPARSE_POINT

    monkeypatch.setattr(os, "lstat", lambda _p: _FakeStat())
    assert is_reparse_point_or_symlink(real_file) is True
    with pytest.raises(DiffError, match="symlink or junction"):
        diff_sboms(real_file, DIFF_TARGET)
