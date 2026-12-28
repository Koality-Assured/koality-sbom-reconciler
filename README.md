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

## Status: Slices 0 & 2 Implemented

This repository implements **Slice 0** (`purl` + CycloneDX 1.6 core) and **Slice 2** (offline OSV snapshot fetch/pin/verify tooling) of `koality-sbom-reconciler`:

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
- **Offline OSV snapshot fetch/pin/verify tooling (manifest format v1)**:
  - `sbvr snapshot fetch` supports offline `--source-dir` fixtures (flat `<ecosystem>.zip` or `<OSV_NAME>/all.zip`) and opt-in `--allow-network` HTTPS fetches from `osv-vulnerabilities.storage.googleapis.com` (allowlisted host, redirects refused, default zero-network).
  - Defends against zip-slip path traversal, symlinks, encrypted/duplicate/non-JSON members, and zip bombs (member count, per-member size, total uncompressed size, and compression ratio caps).
  - `sbvr snapshot pin` writes deterministic `manifest.json` (`manifest_version: 1`, `snapshot_id` derived from sorted `(ecosystem, sha256, record_count)`, `snapshot_date`, and per-ecosystem metadata).
  - `sbvr snapshot verify` re-checks SHA-256 digests, sizes, record counts, canonical casing, and absence of extra unverified zips strictly offline (exit `0` intact, `1` integrity failure, `2` usage/malformed manifest error).
  - Ships a deterministic synthetic offline fixture (`tests/fixtures/osv_snapshot/`) with clearly fake `OSV-SYNTH-*` records for `npm`, `PyPI`, and `Go`.
- **Vendored shared findings envelope v0 schema** at [`schemas/findings-envelope-v0.schema.json`](schemas/findings-envelope-v0.schema.json) (provenance recorded in [`schemas/PROVENANCE.md`](schemas/PROVENANCE.md)) for Slice 3.
- **`sbvr` CLI** with `--version`, `sbvr sbom read/write`, and `sbvr snapshot fetch/pin/verify`.
- **No LLM calls and no network calls** in the default/offline path.

Slices 1, 3, 4, and 5 (ecosystem lockfile generators, deterministic matching engine, SBOM diff, and release packaging) are **planned and not yet implemented** — see [Roadmap](#roadmap) below.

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

# Fetch and pin an OSV snapshot offline from a local fixture directory
sbvr snapshot fetch --ecosystems npm,pypi,go --source-dir tests/fixtures/osv_snapshot --out ./snapshot --snapshot-date 2026-12-28

# Pin existing ecosystem zips in a directory into manifest.json (format v1)
sbvr snapshot pin --dir ./snapshot --snapshot-date 2026-12-28

# Verify a pinned snapshot strictly offline (0 intact, 1 tampered, 2 malformed/error)
sbvr snapshot verify --dir ./snapshot

# Live GCS fetch requires explicit opt-in (--allow-network)
sbvr snapshot fetch --ecosystems npm,pypi,go,maven --out ./snapshot --allow-network
```

### Exit Codes

| Code | Meaning |
| --- | --- |
| `0` | Success (snapshot intact for `verify`) |
| `1` | Snapshot integrity failure (`verify`: SHA-256 mismatch, size mismatch, missing file, record count mismatch, extra unverified zip, zip member safety violation) |
| `2` | Error (bad CLI arguments, network access disallowed without `--allow-network`, missing file, invalid/non-RFC-8259 JSON, excessive nesting, malformed manifest, schema failure, or invalid `purl`) |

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
| Slice 2 | Offline OSV snapshot fetch/pin/verify tooling with SHA-256 manifest format v1 and synthetic fixtures | **Implemented** |
| Slice 3 | Deterministic matching engine emitting shared findings envelope v0 | Planned |
| Slice 4 | SBOM-to-SBOM diff and findings delta | Planned |
| Slice 5 | Tagged release, published container image, reproducibility harness | Planned |

## Security

See [SECURITY.md](SECURITY.md). All test fixtures in this repository are synthetic and contain no credentials or real PII.

## License

MIT — see [LICENSE](LICENSE).
