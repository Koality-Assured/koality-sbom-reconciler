"""Tests for CycloneDX 1.6 reading, validation, normalization, and determinism."""

from __future__ import annotations

from pathlib import Path

import pytest

from sbom_reconciler.cyclonedx import (
    BomValidationError,
    compute_serial_number,
    load_envelope_v0_schema,
    normalize_bom,
    parse_bom_text,
    read_bom_file,
    serialize_bom,
    validate_bom,
)
from sbom_reconciler.json_io import JsonParseError

FIXTURES = Path(__file__).parent / "fixtures"
GOLDEN = Path(__file__).parent / "golden"


def test_unsorted_matches_golden_and_roundtrips_byte_identical() -> None:
    unsorted = read_bom_file(FIXTURES / "cyclonedx_unsorted.cdx.json")
    canonical_text = serialize_bom(unsorted)
    golden_path = GOLDEN / "cyclonedx_basic.cdx.json"
    expected_text = golden_path.read_text(encoding="utf-8")
    assert canonical_text == expected_text

    # Read -> write round-trip must be byte-identical.
    reread = read_bom_file(golden_path)
    assert serialize_bom(reread) == expected_text


def test_deterministic_serial_number_ignores_existing_serial() -> None:
    bom_a = read_bom_file(FIXTURES / "cyclonedx_unsorted.cdx.json")
    bom_b = read_bom_file(FIXTURES / "cyclonedx_unsorted.cdx.json")
    bom_a["serialNumber"] = "urn:uuid:00000000-0000-4000-8000-000000000001"
    bom_b["serialNumber"] = "urn:uuid:ffffffff-ffff-4fff-8fff-ffffffffffff"

    norm_a = normalize_bom(bom_a)
    norm_b = normalize_bom(bom_b)
    assert norm_a["serialNumber"] == norm_b["serialNumber"]
    assert norm_a["serialNumber"].startswith("urn:uuid:")
    assert compute_serial_number(norm_a) == norm_a["serialNumber"]


def test_component_order_independence() -> None:
    bom = read_bom_file(FIXTURES / "cyclonedx_unsorted.cdx.json")
    reversed_bom = dict(bom)
    reversed_bom["components"] = list(reversed(bom["components"]))
    reversed_bom["dependencies"] = list(reversed(bom["dependencies"]))

    assert serialize_bom(bom) == serialize_bom(reversed_bom)


@pytest.mark.parametrize("bad_token", ["NaN", "Infinity", "-Infinity"])
def test_rejects_non_rfc8259_constants(bad_token: str) -> None:
    raw = f'{{"bomFormat":"CycloneDX","specVersion":"1.6","version":1,"extra":{bad_token}}}'
    with pytest.raises(JsonParseError):
        parse_bom_text(raw)


def test_rejects_duplicate_json_keys() -> None:
    raw = '{"bomFormat":"CycloneDX","specVersion":"1.6","version":1,"version":2}'
    with pytest.raises(JsonParseError):
        parse_bom_text(raw)


def test_rejects_deeply_nested_json() -> None:
    depth = 1500
    raw = ("[" * depth) + "0" + ("]" * depth)
    with pytest.raises(JsonParseError, match="nesting depth exceeds"):
        parse_bom_text(raw)


def test_brackets_inside_json_string_do_not_trigger_depth_guard() -> None:
    brackets = "[" * 200
    raw = (
        '{"bomFormat":"CycloneDX","specVersion":"1.6","version":1,'
        f'"components":[{{"type":"library","name":"safe","description":"{brackets}\\"quote"}}]}}'
    )
    bom = parse_bom_text(raw)
    assert bom["components"][0]["name"] == "safe"


def test_rejects_invalid_schema_and_bad_purl() -> None:
    bad_spec = {"bomFormat": "CycloneDX", "specVersion": "1.5", "version": 1}
    assert validate_bom(bad_spec)

    bool_version = {"bomFormat": "CycloneDX", "specVersion": "1.6", "version": True}
    assert validate_bom(bool_version)

    unknown_top = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "version": 1,
        "unexpectedField": 123,
    }
    assert validate_bom(unknown_top)

    bad_purl_bom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "version": 1,
        "components": [
            {
                "type": "library",
                "name": "bad",
                "purl": "pkg:golang/example.com/mod#../escape",
            }
        ],
    }
    with pytest.raises(BomValidationError):
        normalize_bom(bad_purl_bom)


def test_vendored_findings_envelope_schema_loads() -> None:
    schema = load_envelope_v0_schema()
    assert schema["properties"]["envelope_version"]["const"] == "0"
    assert "^ext_[a-z0-9]+_[a-z0-9_]+$" in schema["patternProperties"]


@pytest.mark.parametrize("overflow_token", ["1e999", "-1e999"])
def test_rejects_numeric_overflow_float(overflow_token: str) -> None:
    raw = f'{{"bomFormat":"CycloneDX","specVersion":"1.6","version":1,"extra":{overflow_token}}}'
    with pytest.raises(JsonParseError, match="Non-finite JSON number"):
        parse_bom_text(raw)


@pytest.mark.parametrize(
    "bad_raw",
    [
        '{"bomFormat":"CycloneDX","specVersion":"1.6","version":1,"components":[{"type":"library","name":"\ud800"}]}',
        '{"bomFormat":"CycloneDX","specVersion":"1.6","version":1,"components":[{"type":"library","name":"\\uD800"}]}',
        '{"bomFormat":"CycloneDX","specVersion":"1.6","version":1,"components":[{"type":"library","name":"\\uDC00"}]}',
    ],
)
def test_rejects_lone_utf16_surrogates(bad_raw: str) -> None:
    with pytest.raises(JsonParseError, match="surrogate"):
        parse_bom_text(bad_raw)


def test_accepts_valid_utf16_surrogate_pair() -> None:
    raw = (
        '{"bomFormat":"CycloneDX","specVersion":"1.6","version":1,'
        '"components":[{"type":"library","name":"emoji-\\uD83D\\uDE00"}]}'
    )
    bom = parse_bom_text(raw)
    assert bom["components"][0]["name"] == "emoji-\U0001f600"


def test_dependencies_deduplicated_and_sorted() -> None:
    bom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "version": 1,
        "dependencies": [
            {
                "ref": "app-root",
                "dependsOn": ["pkg-b", "pkg-a", "pkg-b", "pkg-a"],
                "provides": ["cap-2", "cap-1", "cap-2"],
            }
        ],
    }
    norm = normalize_bom(bom)
    assert norm["dependencies"] == [
        {
            "ref": "app-root",
            "dependsOn": ["pkg-a", "pkg-b"],
            "provides": ["cap-1", "cap-2"],
        }
    ]
