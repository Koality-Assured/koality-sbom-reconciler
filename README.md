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

## Status: Slices 0, 2, 3 & 4 Implemented

This repository implements **Slice 0** (`purl` + CycloneDX 1.6 core), **Slice 2** (offline OSV snapshot fetch/pin/verify tooling), **Slice 3** (deterministic matching engine emitting findings envelope v0), and **Slice 4** (deterministic SBOM diff and offline findings delta) of `koality-sbom-reconciler`:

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
- **Deterministic matching engine (`sbvr reconcile`)**:
  - Always verifies the pinned snapshot offline first via `verify_snapshot()` (fails closed with exit `2` on missing or tampered snapshots).
  - Matches CycloneDX components by canonicalized `purl` (`high` confidence) and explicit fallback `(ecosystem, name, version)` properties (`medium` confidence); unresolvable components are counted honestly in `ext_sbom_unmatched_count` and never guessed.
  - Evaluates ecosystem-specific version ranges: strict SemVer 2.0.0 (`npm`, `Go` with optional leading `v` stripped) and PEP 440 via `packaging` (`PyPI`), handling `introduced: "0"`/`"*"`, exclusive `fixed` (`<`), inclusive `last_affected` (`<=`), prerelease boundaries, and exact `affected[].versions[]` lists.
  - Uses a bundled versioned matcher config ([`configs/matcher-config.json`](configs/matcher-config.json), `matcher_config_version: "1.0.0"`, separate from engine version) controlling enabled ecosystems, severity mapping/CVSS v3 thresholds, prerelease policy, and deterministic CVE ↔ GHSA alias deduplication.
  - Emits frozen findings envelope v0 validated against vendored [`schemas/findings-envelope-v0.schema.json`](schemas/findings-envelope-v0.schema.json) (provenance in [`schemas/PROVENANCE.md`](schemas/PROVENANCE.md)) with strict `\A...\Z` checks, additive `ext_sbom_*` fields, deterministic `finding_id`/`evidence_hash`, epoch sentinel `ingested_at` (`1970-01-01T00:00:00Z`), and raw UTF-8 LF stdout.
- **Deterministic SBOM diff & findings delta (`sbvr diff`)**:
  - Compares two CycloneDX 1.6 SBOMs into canonically sorted `added`, `removed`, and `version_bumped` component lists using `purl`-canonicalized identity (Go module path and Maven casing preserved; npm lowercase and PyPI PEP 503 normalized) with explicit `(ecosystem, name)` property fallback validated through `parse_purl()` when `purl` is absent.
  - Reports unresolvable components honestly in `components.summary.unmatched_base_count` / `unmatched_target_count` (missing valid `purl` and valid ecosystem fallback, or missing version) and collapsed `(base_purl, version)` duplicates (including qualifier/subpath variants) in `duplicate_base_count` / `duplicate_target_count`.
  - When `--snapshot <dir>` is supplied, verifies the snapshot once offline and runs the Slice 3 matching engine against both SBOMs using a fixed logical path (`sbom.cdx.json`). `findings_delta` (`introduced`, `resolved`, `unchanged`) correlates findings on `(rule_id, base_package_key)` (without version, qualifiers, or subpath) so still-vulnerable version bumps stay in `unchanged` instead of generating false `resolved`+`introduced` churn; intra-SBOM qualifier/subpath duplicates sharing `(rule_id, base_package_key, version)` collapse to stay aligned with `components`. Note that `findings_delta.summary.unmatched_*_count` reflects Slice 3 matcher eligibility (enabled ecosystems and parseable versions), which can exceed `components.summary.unmatched_*_count` when non-enabled ecosystems (e.g. `cargo`) are present.
  - Swap symmetry (`--base` ↔ `--target`): `added`↔`removed`, `from_*`↔`to_*`, `introduced`↔`resolved`, `base_*`↔`target_*`, `duplicate_*`, and `unmatched_*` invert strictly without reordering fields or arrays; for a finding persisting across a still-vulnerable version bump, `unchanged` emits the `target`-side Envelope v0 finding while preserving the exact count, `(rule_id, base_package_key)` multiset, and array order.
  - Rejects symlinks, NTFS junctions, and reparse points across **all ancestor directories and leaf paths** on `--base`, `--target`, `--snapshot`, `--config`, `--out`, snapshot `manifest.json`, and snapshot archives; reads with `O_NOFOLLOW`/`O_BINARY` where available and writes `--out` atomically via temp file + `os.replace`.
- **`sbvr` CLI** with `--version`, `sbvr sbom read/write`, `sbvr snapshot fetch/pin/verify`, `sbvr reconcile`, and `sbvr diff`.
- **No LLM calls and no network calls** in the default/offline path.

Slices 1 and 5 (ecosystem lockfile generators and release packaging) are **planned and not yet implemented** — see [Roadmap](#roadmap) below.

## Quick Demo (Offline POC)

```bash
sbvr reconcile --sbom tests/fixtures/demo_sbom.cdx.json --snapshot tests/fixtures/osv_snapshot
```

Reconciles the synthetic CycloneDX fixture against the pinned offline OSV snapshot (`npm`, `PyPI`, `Go`), reports 4 findings (including CVSS 9.8 critical severity, scoped npm case normalization, PEP 503 `_`→`-` normalization, and Go `v`-prefix stripping), excludes the exact fixed boundary version (`requests-synth@2.32.0`) and clean component (`clean-synth@1.0.0`), counts `mystery-unmatched-lib@0.1.0` in `ext_sbom_unmatched_count: 1`, and exits with code `1`.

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

# Reconcile an SBOM against a pinned offline snapshot (0 no findings, 1 findings, 2 error)
sbvr reconcile --sbom tests/fixtures/demo_sbom.cdx.json --snapshot tests/fixtures/osv_snapshot

# Reconcile with explicit matcher config, output file, and UTC ingested_at override
sbvr reconcile --sbom bom.cdx.json --snapshot ./snapshot --config configs/matcher-config.json --out findings.json --ingested-at 2026-12-28T00:00:00Z

# Diff two CycloneDX 1.6 SBOMs (components only; exits 0 on success, 2 on error)
sbvr diff --base base.cdx.json --target target.cdx.json --out diff.json

# Diff two SBOMs with offline findings delta against a pinned snapshot
sbvr diff --base base.cdx.json --target target.cdx.json --snapshot ./snapshot --config configs/matcher-config.json --out diff.json

# Live GCS fetch requires explicit opt-in (--allow-network)
sbvr snapshot fetch --ecosystems npm,pypi,go,maven --out ./snapshot --allow-network
```

### Exit Codes

| Command | `0` | `1` | `2` |
| --- | --- | --- | --- |
| `sbvr sbom read/write` | Success | — | Invalid JSON, schema failure, invalid `purl`, or I/O error |
| `sbvr snapshot verify` | Snapshot intact | Integrity failure (SHA-256/size/record count mismatch, extra zip, unsafe member) | Usage error or malformed manifest |
| `sbvr snapshot fetch/pin` | Success | — | Usage error, network disallowed without `--allow-network`, or invalid archive |
| `sbvr reconcile` | No findings | Findings present | Error (usage, invalid SBOM/config, or missing/tampered snapshot — fails closed) |
| `sbvr diff` | Success (diff computed, with or without changes) | — | Error (usage, `--config` without `--snapshot`, invalid JSON/SBOM/config, symlink/junction path, missing/tampered snapshot, or I/O error) |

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
| Slice 3 | Deterministic matching engine emitting shared findings envelope v0, versioned `matcher-config.json`, headline offline demo fixture | **Implemented** |
| Slice 4 | SBOM-to-SBOM diff and offline findings delta (`sbvr diff`), order-independence and golden diff tests | **Implemented** |
| Slice 5 | Tagged release, published container image, reproducibility harness | Planned |

## Security

See [SECURITY.md](SECURITY.md). All test fixtures in this repository are synthetic and contain no credentials or real PII.

## License

MIT — see [LICENSE](LICENSE).
