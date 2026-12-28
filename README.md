<div align="center">

![Koality SBOM Reconciler Banner](assets/koality-sbom-reconciler-banner.svg)

# Koality SBOM Reconciler

<p align="center">
  <img src="assets/koality-sbom-reconciler-logo.svg" alt="Koality SBOM Reconciler Logo" width="128" height="128" />
</p>

**Reproducible CycloneDX SBOM and pinned OSV vulnerability reconciliation.**

[![CI](https://github.com/Koality-Assured/koality-sbom-reconciler/actions/workflows/ci.yml/badge.svg)](https://github.com/Koality-Assured/koality-sbom-reconciler/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Python >=3.11](https://img.shields.io/badge/python-%3E%3D3.11-blue.svg)](pyproject.toml)
[![Domain: Inventory](https://img.shields.io/badge/domain-inventory-blueviolet.svg)](https://github.com/Koality-Assured/koality-sbom-reconciler)
[![Conventional Commits](https://img.shields.io/badge/Conventional%20Commits-1.0.0-yellow.svg)](https://conventionalcommits.org)

</div>

---

## Status: Slice 0 (purl v1.1.1 + CycloneDX 1.6 Core)

This repository implements **Slice 0** of `koality-sbom-reconciler`:

- **Package-URL (`purl`) parser & canonicalizer** per purl-spec v1.1.1 (ECMA-427):
  - Lowercase `pkg` scheme and package `type`, strict percent-decoding/re-encoding (uppercase hex, `:` unencoded, `@` in npm scopes encoded as `%40`).
  - Ecosystem normalization: `npm` lowercases namespace and name; `pypi` normalizes per PEP 503 (`_` and `.` collapsed to `-`, lowercase, rejects namespace); `golang` and `maven` preserve casing.
  - Sorted lowercase qualifier keys with empty values dropped and duplicate keys rejected.
  - Subpath normalization rejecting empty segments and `..` traversal.
- **CycloneDX 1.6 JSON reader/writer**:
  - Strict RFC 8259 parsing rejecting `NaN`, `Infinity`, `-Infinity`, numeric overflow (`1e999` → `Infinity`), lone UTF-16 surrogates, duplicate object keys, and nesting deeper than `MAX_JSON_DEPTH = 128` (plus `RecursionError` defense in depth).
  - Schema validation against [`schemas/cyclonedx-1.6-subset.schema.json`](schemas/cyclonedx-1.6-subset.schema.json) (Draft 2020-12) plus recursive `purl` validation.
  - Deterministic content-derived `serialNumber` (`urn:uuid:<uuid5>`) with no wall-clock timestamps.
  - Canonical component, dependency, hash, property, and tag ordering; sorted JSON keys, 2-space indent, LF line endings, trailing newline.
- **Vendored shared findings envelope v0 schema** at [`schemas/findings-envelope-v0.schema.json`](schemas/findings-envelope-v0.schema.json) (provenance recorded in [`schemas/PROVENANCE.md`](schemas/PROVENANCE.md)) for Slice 3.
- **`sbvr` CLI** with `--version`, `sbvr sbom read`, and `sbvr sbom write`.
- **No LLM calls and no network calls** in the core path.

Slices 1–5 (ecosystem lockfile generators, pinned OSV snapshot tooling, deterministic matching engine, SBOM diff, and release packaging) are **planned and not yet implemented** — see [Roadmap](#roadmap) below.

## Install

Requires Python 3.11+.

```bash
git clone https://github.com/Koality-Assured/koality-sbom-reconciler.git
cd koality-sbom-reconciler
python -m pip install -e ".[dev]"
```

## CLI Usage

```bash
# Show version
sbvr --version

# Strictly parse and validate a CycloneDX 1.6 JSON SBOM
sbvr sbom read bom.cdx.json

# Validate and write a canonical, deterministic CycloneDX 1.6 JSON SBOM
sbvr sbom write bom.cdx.json --out canonical.cdx.json

# Read from stdin and write to stdout
cat bom.cdx.json | sbvr sbom write - --out -
```

### Exit Codes

| Code | Meaning |
| --- | --- |
| `0` | Success |
| `2` | Error (bad CLI arguments, missing file, invalid/non-RFC-8259 JSON, excessive nesting, schema failure, or invalid `purl`) |

## Development & Checks

```bash
ruff format --check
ruff check
pytest tests
```

## Roadmap

| Slice | Scope | Status |
| --- | --- | --- |
| Slice 0 | `purl` v1.1.1 canonicalizer, CycloneDX 1.6 reader/writer & subset schema, deterministic UUIDv5 `serialNumber`, `sbvr sbom read/write` CLI, vendored findings envelope v0 schema, golden tests | **Implemented** |
| Slice 1 | Ecosystem lockfile SBOM generators (`package-lock.json`, `uv.lock`/`poetry.lock`, `go.sum`) and pinned Syft passthrough | Planned |
| Slice 2 | Offline OSV snapshot fetch/pin/verify tooling with SHA-256 manifest | Planned |
| Slice 3 | Deterministic matching engine emitting shared findings envelope v0 | Planned |
| Slice 4 | SBOM-to-SBOM diff and findings delta | Planned |
| Slice 5 | Tagged release, published container image, reproducibility harness | Planned |

## Security

See [SECURITY.md](SECURITY.md). All test fixtures in this repository are synthetic and contain no credentials or real PII.

## License

MIT — see [LICENSE](LICENSE).
