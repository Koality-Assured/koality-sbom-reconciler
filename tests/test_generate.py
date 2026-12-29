"""Tests for Slice 1: deterministic lockfile CycloneDX 1.6 generators and Syft adapter."""

from __future__ import annotations

import base64
import hashlib
import os
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

from sbom_reconciler.cli import main
from sbom_reconciler.cyclonedx import normalize_bom, validate_bom
from sbom_reconciler.generate import (
    SYFT_IMAGE,
    GenerateError,
    _run_bounded_subprocess,
    _sanitize_url,
    generate_bom_from_image,
    generate_bom_from_lockfile,
    generate_go_bom,
    generate_npm_bom,
    generate_poetry_bom,
    generate_uv_bom,
    normalize_syft_cyclonedx_json,
    validate_image_ref,
)
from sbom_reconciler.json_io import serialize_json

FIXTURES = Path(__file__).parent / "fixtures" / "lockfiles"


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _goh1(label: str) -> str:
    return f"h1:{base64.b64encode(hashlib.sha256(label.encode()).digest()).decode()}"


def _comp_map(bom: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {comp["purl"]: comp for comp in bom["components"]}


def test_npm_v3_generation_and_determinism() -> None:
    lockfile = FIXTURES / "npm_v3" / "package-lock.json"
    bom1 = generate_bom_from_lockfile(lockfile)
    bom2 = generate_bom_from_lockfile(lockfile)
    raw1 = serialize_json(bom1).encode("utf-8")
    raw2 = serialize_json(bom2).encode("utf-8")

    assert _sha256_bytes(raw1) == _sha256_bytes(raw2)
    assert validate_bom(bom1) == []
    assert bom1["bomFormat"] == "CycloneDX"
    assert bom1["specVersion"] == "1.6"
    assert "timestamp" not in bom1["metadata"]
    assert bom1["serialNumber"].startswith("urn:uuid:")
    assert bom1["metadata"]["component"] == {
        "name": "demo-npm-app",
        "type": "application",
        "version": "1.0.0",
    }

    # Idempotent under normalize_bom (sbvr sbom write).
    assert serialize_json(normalize_bom(bom1)).encode("utf-8") == raw1

    text = raw1.decode("utf-8")
    assert "SUPER_SECRET_NPM_TOKEN" not in text
    assert "QUERY_SECRET" not in text
    assert "fakeuser" not in text

    by_purl = _comp_map(bom1)
    assert set(by_purl) == {
        "pkg:npm/%40scope/helper@1.2.3",
        "pkg:npm/lodash-synth@4.17.20",
        "pkg:npm/lodash-synth@4.17.21",
        "pkg:npm/private-git-pkg@0.9.0",
        "pkg:npm/semver-synth@6.3.1",
        "pkg:npm/semver-synth@7.5.4",
    }
    # Root, workspace definition, and link:true entry excluded.
    assert not any("internal-ui" in p for p in by_purl)
    assert not any("demo-npm-app" in p for p in by_purl)

    # Scoped package normalized.
    scoped = by_purl["pkg:npm/%40scope/helper@1.2.3"]
    assert scoped["group"] == "@scope"
    assert scoped["name"] == "helper"
    assert scoped["scope"] == "optional"
    assert scoped["hashes"][0]["alg"] == "SHA-256"

    # Duplicate semver@7.5.4 (one dev, one prod) merges conservatively to prod.
    semver7 = by_purl["pkg:npm/semver-synth@7.5.4"]
    assert semver7["scope"] == "required"
    assert not any(
        p["name"] == "cdx:development" for p in semver7.get("properties", [])
    )

    # devOptional semver@6.3.1 keeps optional + development markers.
    semver6 = by_purl["pkg:npm/semver-synth@6.3.1"]
    assert semver6["scope"] == "optional"
    assert {"name": "cdx:development", "value": "true"} in semver6["properties"]

    # Private git URL sanitized.
    git_pkg = by_purl["pkg:npm/private-git-pkg@0.9.0"]
    assert {
        "name": "sbvr:source:url",
        "value": "git+https://github.com/example/private-git-pkg.git",
    } in git_pkg["properties"]


def test_npm_v2_generation() -> None:
    bom = generate_bom_from_lockfile(FIXTURES / "npm_v2" / "package-lock.json")
    assert validate_bom(bom) == []
    by_purl = _comp_map(bom)
    assert list(by_purl) == ["pkg:npm/clean-synth@1.0.0"]
    assert by_purl["pkg:npm/clean-synth@1.0.0"]["hashes"][0]["alg"] == "SHA-512"


def test_uv_lock_generation_and_determinism() -> None:
    lockfile = FIXTURES / "uv" / "uv.lock"
    raw1 = serialize_json(generate_bom_from_lockfile(lockfile)).encode("utf-8")
    raw2 = serialize_json(generate_bom_from_lockfile(lockfile)).encode("utf-8")
    assert _sha256_bytes(raw1) == _sha256_bytes(raw2)

    bom = generate_bom_from_lockfile(lockfile)
    assert validate_bom(bom) == []
    assert "timestamp" not in bom["metadata"]
    assert bom["metadata"]["component"] == {
        "name": "demo-uv-app",
        "type": "application",
        "version": "0.1.0",
    }

    text = raw1.decode("utf-8")
    assert "SUPER_SECRET_UV_TOKEN" not in text
    assert "UV_QUERY_SECRET" not in text

    by_purl = _comp_map(bom)
    assert set(by_purl) == {
        "pkg:pypi/demo-pkg@1.4.0",
        "pkg:pypi/local-helper@0.1.0",
        "pkg:pypi/numpy-synth@1.26.4",
        "pkg:pypi/numpy-synth@2.1.0",
        "pkg:pypi/opt-synth@0.5.0",
        "pkg:pypi/private-uv-git@0.2.0",
        "pkg:pypi/pytest-synth@8.0.0",
    }
    assert len(by_purl["pkg:pypi/demo-pkg@1.4.0"]["hashes"]) == 2
    assert by_purl["pkg:pypi/demo-pkg@1.4.0"]["scope"] == "required"
    assert by_purl["pkg:pypi/opt-synth@0.5.0"]["scope"] == "optional"
    assert by_purl["pkg:pypi/pytest-synth@8.0.0"]["scope"] == "optional"
    assert {"name": "cdx:development", "value": "true"} in by_purl[
        "pkg:pypi/pytest-synth@8.0.0"
    ]["properties"]
    assert {
        "name": "sbvr:source:url",
        "value": "https://git.example.test/org/private-uv-git.git",
    } in by_purl["pkg:pypi/private-uv-git@0.2.0"]["properties"]
    assert {
        "name": "sbvr:source:path",
        "value": "packages/local-helper",
    } in by_purl["pkg:pypi/local-helper@0.1.0"]["properties"]


def test_poetry_lock_generation_and_determinism() -> None:
    lockfile = FIXTURES / "poetry" / "poetry.lock"
    raw1 = serialize_json(generate_bom_from_lockfile(lockfile)).encode("utf-8")
    raw2 = serialize_json(generate_bom_from_lockfile(lockfile)).encode("utf-8")
    assert _sha256_bytes(raw1) == _sha256_bytes(raw2)

    bom = generate_bom_from_lockfile(lockfile)
    assert validate_bom(bom) == []
    assert "timestamp" not in bom["metadata"]

    text = raw1.decode("utf-8")
    assert "SUPER_SECRET_POETRY_TOKEN" not in text
    assert "POETRY_QUERY_SECRET" not in text

    by_purl = _comp_map(bom)
    assert set(by_purl) == {
        "pkg:pypi/dev-tool@3.1.0",
        "pkg:pypi/marker-dup@1.0.0",
        "pkg:pypi/marker-dup@2.0.0",
        "pkg:pypi/opt-lib@0.4.0",
        "pkg:pypi/requests-synth@2.32.0",
        "pkg:pypi/secret-git-pkg@0.3.0",
    }
    assert by_purl["pkg:pypi/dev-tool@3.1.0"]["scope"] == "optional"
    assert {"name": "poetry:group", "value": "dev"} in by_purl[
        "pkg:pypi/dev-tool@3.1.0"
    ]["properties"]
    assert {"name": "cdx:development", "value": "true"} in by_purl[
        "pkg:pypi/dev-tool@3.1.0"
    ]["properties"]
    assert by_purl["pkg:pypi/opt-lib@0.4.0"]["scope"] == "optional"
    assert len(by_purl["pkg:pypi/requests-synth@2.32.0"]["hashes"]) == 2
    assert {
        "name": "sbvr:source:url",
        "value": "https://github.com/example/secret-git.git",
    } in by_purl["pkg:pypi/secret-git-pkg@0.3.0"]["properties"]


def test_poetry_v1_metadata_files_hashes() -> None:
    digest = hashlib.sha256(b"legacy-wheel").hexdigest()
    poetry_v1 = f"""[[package]]
name = "My_Legacy.Pkg"
version = "1.2.3"
optional = false

[metadata]
lock-version = "1.1"

[metadata.files]
my-legacy-pkg = [
    {{file = "my_legacy_pkg-1.2.3.whl", hash = "sha256:{digest}"}},
]
"""
    bom = generate_poetry_bom(poetry_v1)
    assert validate_bom(bom) == []
    assert bom["components"][0]["hashes"] == [{"alg": "SHA-256", "content": digest}]


def test_go_sum_generation_dedup_escaping_and_determinism() -> None:
    lockfile = FIXTURES / "go" / "go.sum"
    raw1 = serialize_json(generate_bom_from_lockfile(lockfile)).encode("utf-8")
    raw2 = serialize_json(generate_bom_from_lockfile(lockfile)).encode("utf-8")
    assert _sha256_bytes(raw1) == _sha256_bytes(raw2)

    bom = generate_bom_from_lockfile(lockfile)
    assert validate_bom(bom) == []
    assert "timestamp" not in bom["metadata"]

    by_purl = _comp_map(bom)
    assert set(by_purl) == {
        "pkg:golang/github.com/Azure/azure-sdk-for-go@v1.11.1",
        "pkg:golang/github.com/example/legacy@v2.0.0%2Bincompatible",
        "pkg:golang/github.com/example/mixedCase@v0.5.0",
        "pkg:golang/github.com/example/pseudo@v0.0.0-20231010123456-0123456789ab",
        "pkg:golang/github.com/example/synthmod@v1.4.1",
    }
    synth = by_purl["pkg:golang/github.com/example/synthmod@v1.4.1"]
    assert synth["properties"] == [
        {"name": "go:sum:go-mod-h1", "value": _goh1("synthmod-mod")},
        {"name": "go:sum:h1", "value": _goh1("synthmod-zip")},
    ]
    azure = by_purl["pkg:golang/github.com/Azure/azure-sdk-for-go@v1.11.1"]
    assert azure["name"] == "github.com/Azure/azure-sdk-for-go"


def test_go_sum_empty_is_valid() -> None:
    bom = generate_go_bom("")
    assert validate_bom(bom) == []
    assert bom["components"] == []


def test_go_sum_crlf_and_bad_line_separators() -> None:
    h_zip = _goh1("a")
    h_mod = _goh1("a-mod")
    bom = generate_go_bom(
        f"github.com/example/a v1.0.0 {h_zip}\r\n"
        f"github.com/example/a v1.0.0/go.mod {h_mod}\r\n"
    )
    assert validate_bom(bom) == []
    assert len(bom["components"]) == 1
    with pytest.raises(GenerateError):
        generate_go_bom(f"github.com/example/a v1.0.0 {h_zip}\r")
    with pytest.raises(GenerateError):
        generate_go_bom(f"github.com/example/a v1.0.0 {h_zip}\u2028")


def test_syft_normalization_strips_volatile_fields_and_rewrites_deps() -> None:
    raw_a = (FIXTURES / "syft_cyclonedx_sample_a.cdx.json").read_text(encoding="utf-8")
    raw_b = (FIXTURES / "syft_cyclonedx_sample_b.cdx.json").read_text(encoding="utf-8")
    bom_a = normalize_syft_cyclonedx_json(raw_a)
    bom_b = normalize_syft_cyclonedx_json(raw_b)

    bytes_a = serialize_json(bom_a).encode("utf-8")
    bytes_b = serialize_json(bom_b).encode("utf-8")
    assert bytes_a == bytes_b
    assert validate_bom(bom_a) == []
    assert "timestamp" not in bom_a["metadata"]
    assert "package-id=" not in bytes_a.decode("utf-8")
    assert "syft:image:created" not in bytes_a.decode("utf-8")

    # Verify dependency refs point to rewritten component bom-refs.
    valid_refs = {bom_a["metadata"]["component"]["bom-ref"]} | {
        c["bom-ref"] for c in bom_a["components"]
    }
    for dep in bom_a["dependencies"]:
        assert dep["ref"] in valid_refs
        for target in dep.get("dependsOn", []):
            assert target in valid_refs


def test_generate_bom_from_image_mocked_docker() -> None:
    sample_bytes = (FIXTURES / "syft_cyclonedx_sample_a.cdx.json").read_bytes()
    captured: dict[str, Any] = {}

    def fake_runner(
        cmd: list[str], **kwargs: Any
    ) -> subprocess.CompletedProcess[bytes]:
        captured["cmd"] = cmd
        captured["kwargs"] = kwargs
        return subprocess.CompletedProcess(cmd, 0, stdout=sample_bytes, stderr=b"")

    bom = generate_bom_from_image(
        "ghcr.io/example/app:v1.0.0",
        docker_path="docker",
        runner=fake_runner,
    )
    assert validate_bom(bom) == []
    assert captured["cmd"] == [
        "docker",
        "run",
        "--rm",
        SYFT_IMAGE,
        "scan",
        "-o",
        "cyclonedx-json@1.6",
        "--",
        "ghcr.io/example/app:v1.0.0",
    ]
    assert captured["kwargs"]["shell"] is False


def test_generate_bom_from_image_fails_closed_without_docker(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr("sbom_reconciler.generate.shutil.which", lambda _name: None)
    with pytest.raises(GenerateError, match="Docker is not available"):
        generate_bom_from_image("ghcr.io/example/app:latest")


@pytest.mark.parametrize(
    "bad_ref",
    [
        "",
        "   ",
        "--privileged",
        "ghcr.io/example/app; rm -rf /",
        "ghcr.io/example/app\nlatest",
        "ghcr.io/example/app:latest ",
    ],
)
def test_validate_image_ref_rejects_bad_inputs(bad_ref: str) -> None:
    with pytest.raises(GenerateError):
        validate_image_ref(bad_ref)


def test_sanitize_url_strips_scp_and_query_secrets() -> None:
    assert (
        _sanitize_url("user:SUPER_SECRET@github.com:org/repo.git", "git")
        == "ssh://github.com/org/repo.git"
    )
    assert (
        _sanitize_url(
            "https://tok@example.com/repo.git?token=abc&keep=1&api_key=xyz#frag",
            "git",
        )
        == "https://example.com/repo.git?keep=1"
    )


@pytest.mark.parametrize(
    "bad_npm",
    [
        '{"lockfileVersion": 1, "packages": {}}',
        '{"lockfileVersion": true, "packages": {}}',
        '{"lockfileVersion": 3, "packages": {"": {}, "node_modules/a": {"version": "1.0.0", "integrity": "sha512-NOT_VALID!!"}}}',
        '{"lockfileVersion": 3, "packages": {"": {}, "node_modules/a": {"version": "1.0.0", "integrity": "md5-AAAA"}}}',
        '{"lockfileVersion": 3, "packages": {"": {}, "node_modules/a": {"version": "1.0.0"}, "node_modules/a": {"version": "2.0.0"}}}',
        '{"lockfileVersion": 3, "packages": {"..": {}}}',
        '{"lockfileVersion": 3, "packages": {"node_modules/a": {"version": "1.0\\u0000.0"}}}',
    ],
)
def test_negative_npm_lockfiles_rejected(bad_npm: str) -> None:
    with pytest.raises((GenerateError, ValueError)):
        generate_npm_bom(bad_npm)


def test_negative_uv_and_poetry_rejected() -> None:
    with pytest.raises(GenerateError):
        generate_uv_bom("version = 2\n")
    with pytest.raises(GenerateError):
        generate_uv_bom("version = 1\n" + "[" * 80 + "]" * 80)
    with pytest.raises(GenerateError):
        generate_uv_bom('version = 1\n[[package]]\nname = "a"\nversion = "1.0"\x00\n')
    with pytest.raises(GenerateError):
        generate_poetry_bom('[[package]]\nname = "a"\n')
    with pytest.raises(GenerateError):
        generate_poetry_bom(
            '[[package]]\nname = "a"\nversion = "1.0"\nfiles = [{hash = "sha256:bad"}]\n'
        )
    with pytest.raises(GenerateError):
        generate_uv_bom(
            'version = 1\n[[package]]\nname = "a"\nversion = "1.0"\nsource = { directory = "../escape" }\n'
        )


@pytest.mark.parametrize(
    "bad_go",
    [
        "github.com/example/a v1.0.0",  # missing hash
        "github.com/example/a v1.0.0 h1:abc extra",  # extra field
        "github.com/example/a\tv1.0.0 " + _goh1("x"),  # tab
        " github.com/example/a v1.0.0 " + _goh1("x"),  # leading space
        "github.com/example/a 1.0.0 " + _goh1("x"),  # missing v
        "github.com/example/a v1.0 " + _goh1("x"),  # short semver
        "github.com/!Azure/a v1.0.0 " + _goh1("x"),  # invalid ! escape
        "github.com/Azure/go-autorest v1.0.0 " + _goh1("x"),  # unescaped uppercase
        "github.com/example/a! v1.0.0 " + _goh1("x"),  # trailing !
        "github.com/../evil v1.0.0 " + _goh1("x"),  # traversal
        "github.com/example/a v1.0.0 h2:" + "A" * 43 + "=",  # wrong prefix
        "github.com/example/a v1.0.0 h1:" + "A" * 42 + "B=",  # non-canonical padding
        f"github.com/example/a v1.0.0 {_goh1('one')}\ngithub.com/example/a v1.0.0 {_goh1('two')}\n",  # conflict
    ],
)
def test_negative_go_sum_rejected(bad_go: str) -> None:
    with pytest.raises(GenerateError):
        generate_go_bom(bad_go)


def test_oversized_lockfile_rejected(tmp_path: Path) -> None:
    big = tmp_path / "go.sum"
    big.write_text("x" * 200, encoding="utf-8")
    with pytest.raises(GenerateError, match="maximum size limit"):
        generate_bom_from_lockfile(big, max_bytes=100)


def test_unknown_lockfile_name_returns_exit_2(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    unknown = tmp_path / "mystery.lock"
    unknown.write_text("", encoding="utf-8")
    code = main(["sbom", "generate", "--lockfile", str(unknown)])
    assert code == 2
    assert "Unsupported lockfile name" in capsys.readouterr().err


def test_cli_generate_roundtrip_and_utf8_stdio(tmp_path: Path) -> None:
    out_file = tmp_path / "out.cdx.json"
    go_sum = FIXTURES / "go" / "go.sum"
    code = main(["sbom", "generate", "--lockfile", str(go_sum), "--out", str(out_file)])
    assert code == 0

    env = dict(os.environ)
    env["PYTHONUTF8"] = "0"
    env.pop("PYTHONIOENCODING", None)
    proc = subprocess.run(
        [
            sys.executable,
            "-m",
            "sbom_reconciler.cli",
            "sbom",
            "generate",
            "--lockfile",
            str(go_sum),
            "--out",
            "-",
        ],
        capture_output=True,
        env=env,
        check=False,
    )
    assert proc.returncode == 0
    assert proc.stdout == out_file.read_bytes()

    # --out pointing to directory fails with exit 2.
    assert (
        main(["sbom", "generate", "--lockfile", str(go_sum), "--out", str(tmp_path)])
        == 2
    )

    # --format with --image fails with exit 2.
    assert (
        main(
            [
                "sbom",
                "generate",
                "--image",
                "ghcr.io/example/app:v1",
                "--format",
                "npm",
            ]
        )
        == 2
    )

    # Generated SBOM feeds directly into `sbvr diff`.
    assert main(["diff", "--base", str(out_file), "--target", str(out_file)]) == 0


def test_cli_generate_rejects_ntfs_junction_or_symlink(tmp_path: Path) -> None:
    target_dir = tmp_path / "real"
    target_dir.mkdir()
    real_file = target_dir / "go.sum"
    real_file.write_text("", encoding="utf-8")

    link_dir = tmp_path / "link"
    created = False
    if os.name == "nt":
        res = subprocess.run(
            ["cmd", "/c", "mklink", "/J", str(link_dir), str(target_dir)],
            capture_output=True,
            check=False,
        )
        created = res.returncode == 0
    else:
        try:
            link_dir.symlink_to(target_dir, target_is_directory=True)
            created = True
        except OSError:
            created = False

    if not created:
        pytest.skip("Host does not permit creating junction/symlink in tmp_path")

    code = main(["sbom", "generate", "--lockfile", str(link_dir / "go.sum")])
    assert code == 2


def test_r1_syft_malformed_types_and_duplicate_bom_ref_exit_2(
    tmp_path: Path,
) -> None:
    bad_null_comp = (
        '{"bomFormat":"CycloneDX","specVersion":"1.6","version":1,"components":[null]}'
    )
    bad_type_comp = (
        '{"bomFormat":"CycloneDX","specVersion":"1.6","version":1,'
        '"components":[{"type":"library","name":123,"version":"1.0"}]}'
    )
    dup_ref = (
        '{"bomFormat":"CycloneDX","specVersion":"1.6","version":1,'
        '"components":['
        '{"type":"library","name":"a","bom-ref":"same"},'
        '{"type":"library","name":"b","bom-ref":"same"}]}'
    )
    for payload in (bad_null_comp, bad_type_comp, dup_ref):
        with pytest.raises(GenerateError):
            normalize_syft_cyclonedx_json(payload)

    # Also verify CLI returns exit code 2 (not uncaught rc=1).
    bad_file = tmp_path / "bad.cdx.json"
    bad_file.write_text(bad_null_comp, encoding="utf-8")
    assert (
        main(["sbom", "generate", "--lockfile", str(bad_file), "--format", "npm"]) == 2
    )


def test_r1_syft_duplicate_identity_order_independence_and_volatile_props() -> None:
    import json

    c1 = {
        "type": "library",
        "name": "dup-lib",
        "version": "1.0.0",
        "purl": "pkg:npm/dup-lib@1.0.0",
        "bom-ref": "ref-alpha",
        "properties": [{"name": "origin", "value": "layer-1"}],
    }
    c2 = {
        "type": "library",
        "name": "dup-lib",
        "version": "1.0.0",
        "purl": "pkg:npm/dup-lib@1.0.0",
        "bom-ref": "ref-beta",
        "properties": [{"name": "origin", "value": "layer-2"}],
    }
    bom1 = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "version": 1,
        "properties": [
            {"name": "syft:metadata:timestamp", "value": "2026-01-01T00:00:00Z"}
        ],
        "metadata": {
            "properties": [
                {"name": "syft:cataloger:timestamp", "value": "2026-01-01T00:00:00Z"}
            ]
        },
        "components": [c1, c2],
        "dependencies": [{"ref": "ref-alpha", "dependsOn": ["ref-beta"]}],
    }
    bom2 = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "version": 1,
        "components": [c2, c1],
        "dependencies": [{"ref": "ref-alpha", "dependsOn": ["ref-beta"]}],
    }
    out1 = serialize_json(normalize_syft_cyclonedx_json(json.dumps(bom1)))
    out2 = serialize_json(normalize_syft_cyclonedx_json(json.dumps(bom2)))
    assert out1 == out2
    assert "syft:metadata:timestamp" not in out1
    assert "syft:cataloger:timestamp" not in out1


def test_r1_bounded_subprocess_kills_overflowing_child() -> None:
    cmd = [
        sys.executable,
        "-c",
        "import sys; sys.stdout.buffer.write(b'A' * 200_000)",
    ]
    with pytest.raises(GenerateError, match="maximum size limit"):
        _run_bounded_subprocess(
            cmd,
            timeout=10,
            max_stdout_bytes=1024,
            max_stderr_bytes=1024,
        )


def test_r1_bounded_subprocess_truncates_stderr_safely() -> None:
    cmd = [
        sys.executable,
        "-c",
        "import sys; sys.stderr.buffer.write(b'E' * 20_000); sys.exit(3)",
    ]
    rc, out, err = _run_bounded_subprocess(
        cmd,
        timeout=10,
        max_stdout_bytes=1024,
        max_stderr_bytes=512,
    )
    assert rc == 3
    assert out == b""
    assert len(err) == 512


def test_r1_sanitize_url_scp_and_expanded_query_keys_and_file() -> None:
    assert (
        _sanitize_url(
            "git@github.com:org/repo.git?token=SECRET123&x-goog-signature=SIG&authorization=BEARER&sas=SAS&ref=main#commit",
            "git",
        )
        == "ssh://github.com/org/repo.git?ref=main"
    )
    assert (
        _sanitize_url("https://host/repo.git?refresh_token=R&id_token=I&keep=ok", "git")
        == "https://host/repo.git?keep=ok"
    )
    assert _sanitize_url("file:///home/alice/secret/pkg", "npm") == "file:<redacted>"


def test_r1_toml_four_quote_close_and_dotted_keys_rejected() -> None:
    evil_four_quote = 'version = 1\na = """x""""\nb = ' + "[" * 80 + "0" + "]" * 80
    with pytest.raises(GenerateError, match="nesting depth"):
        generate_uv_bom(evil_four_quote)

    evil_six_quote = 'version = 1\na = """x""""""\n'
    with pytest.raises(GenerateError, match="excessive consecutive quotes"):
        generate_uv_bom(evil_six_quote)

    evil_dotted = "version = 1\n" + ".".join(["a"] * 100) + " = 1\n"
    with pytest.raises(GenerateError, match="key nesting depth"):
        generate_uv_bom(evil_dotted)


def test_r1_minor_hardening_regressions() -> None:
    # npm packages[""] non-dict rejected.
    with pytest.raises(GenerateError):
        generate_npm_bom('{"lockfileVersion": 3, "packages": {"": "bad"}}')

    # npm conflicting SRI digests on merged duplicate purl rejected.
    h1 = base64.b64encode(hashlib.sha256(b"one").digest()).decode()
    h2 = base64.b64encode(hashlib.sha256(b"two").digest()).decode()
    conflict_npm = (
        '{"lockfileVersion":3,"packages":{"":{},'
        f'"node_modules/a":{{"version":"1.0.0","integrity":"sha256-{h1}"}},'
        f'"node_modules/b/node_modules/a":{{"version":"1.0.0","integrity":"sha256-{h2}"}}}}}}'
    )
    with pytest.raises(GenerateError, match="Conflicting"):
        generate_npm_bom(conflict_npm)

    # npm non-canonical SRI base64 padding rejected.
    bad_b64 = "A" * 42 + "B="
    with pytest.raises(GenerateError, match="Non-canonical"):
        generate_npm_bom(
            f'{{"lockfileVersion":3,"packages":{{"":{{}},"node_modules/a":{{"version":"1.0.0","integrity":"sha256-{bad_b64}"}}}}}}'
        )

    # Windows drive / UNC local paths rejected in uv.lock and poetry.lock.
    for bad_path in ("C:/secret/dir", "D:relative", "//server/share/pkg"):
        with pytest.raises(GenerateError):
            generate_uv_bom(
                f'version = 1\n[[package]]\nname = "a"\nversion = "1.0"\nsource = {{ directory = "{bad_path}" }}\n'
            )
        with pytest.raises(GenerateError):
            generate_poetry_bom(
                f'[[package]]\nname = "a"\nversion = "1.0"\n[package.source]\ntype = "DIRECTORY"\nurl = "{bad_path}"\n'
            )

    # Poetry PEP 503 metadata.files collision & wrong field types rejected.
    with pytest.raises(GenerateError, match="Duplicate PEP 503"):
        generate_poetry_bom("[metadata.files]\nmy_pkg = []\nmy-pkg = []\n")
    with pytest.raises(GenerateError, match="description"):
        generate_poetry_bom(
            '[[package]]\nname = "a"\nversion = "1.0"\ndescription = 123\n'
        )
    with pytest.raises(GenerateError, match="source.type"):
        generate_poetry_bom(
            '[[package]]\nname = "a"\nversion = "1.0"\n[package.source]\ntype = 123\n'
        )

    # BiDi format characters rejected before strip.
    with pytest.raises(GenerateError, match="Control character"):
        generate_go_bom("github.com/example/a\u202e v1.0.0 " + _goh1("x"))
    with pytest.raises(GenerateError, match="Control character"):
        generate_npm_bom(
            '{"lockfileVersion":3,"packages":{"":{},'
            '"node_modules/a":{"version":"1.0.0\\u200b"}}}'
        )

    # Syft source schemes and traversal rejected in --image.
    for bad_img in (
        "dir:./app",
        "file:/tmp/img.tar",
        "oci-dir:./oci",
        "docker-archive:img.tar",
        "registry:ghcr.io/org/app:v1",
        "ghcr.io/../evil:latest",
    ):
        with pytest.raises(GenerateError):
            validate_image_ref(bad_img)
