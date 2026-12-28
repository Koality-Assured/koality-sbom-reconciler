"""Conformance and edge-case tests for purl-spec v1.1.1 (ECMA-427) parser."""

from __future__ import annotations

import pytest

from sbom_reconciler.purl import PurlError, canonicalize_purl, parse_purl


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        # Scheme, type, leading slashes normalization
        ("PKG://NPM/Lodash@4.17.21", "pkg:npm/lodash@4.17.21"),
        ("pkg:/npm/Express@4.19.2", "pkg:npm/express@4.19.2"),
        # npm scoped packages (%40 encoding and lowercase)
        ("pkg:npm/%40Angular/Core@17.3.0", "pkg:npm/%40angular/core@17.3.0"),
        ("pkg:npm/%40Scope/My-Pkg@1.0.0", "pkg:npm/%40scope/my-pkg@1.0.0"),
        ("pkg:npm/@Scope/My-Pkg@1.0.0", "pkg:npm/%40scope/my-pkg@1.0.0"),
        # PyPI PEP 503 normalization
        ("pkg:pypi/Django@5.1.0", "pkg:pypi/django@5.1.0"),
        (
            "pkg:pypi/Django_REST.Framework@3.15.2",
            "pkg:pypi/django-rest-framework@3.15.2",
        ),
        ("pkg:PYPI/Foo___..--Bar@1.0.0", "pkg:pypi/foo-bar@1.0.0"),
        # Go module path casing preserved + subpath normalization
        (
            "pkg:golang/github.com/Azure/azure-sdk-for-go@v1.11.1#sdk/./azcore/",
            "pkg:golang/github.com/Azure/azure-sdk-for-go@v1.11.1#sdk/azcore",
        ),
        (
            "pkg:golang/google.golang.org/genproto#googleapis/api/annotations",
            "pkg:golang/google.golang.org/genproto#googleapis/api/annotations",
        ),
        # Maven casing preserved + qualifiers sorted + colon unencoded
        (
            "pkg:maven/org.apache.XMLGraphics/Batik-Anim@1.9.1?repository_url=https://repo.spring.io/release&packaging=sources",
            "pkg:maven/org.apache.XMLGraphics/Batik-Anim@1.9.1?packaging=sources&repository_url=https:%2F%2Frepo.spring.io%2Frelease",
        ),
        # Qualifiers: lowercase keys, drop empty values, sort lexicographically
        (
            "pkg:pypi/requests@2.32.3?Z=last&empty=&A=first&Mid=val",
            "pkg:pypi/requests@2.32.3?a=first&mid=val&z=last",
        ),
        (
            "pkg:generic/openssl@3.0.13?checksum=sha256:abcdef",
            "pkg:generic/openssl@3.0.13?checksum=sha256:abcdef",
        ),
        # Uppercase percent-encoding normalization
        (
            "pkg:npm/%40angular/animation@12.3.1",
            "pkg:npm/%40angular/animation@12.3.1",
        ),
        (
            "pkg:maven/org.example/app@1.0?classifier=a%2fb",
            "pkg:maven/org.example/app@1.0?classifier=a%2Fb",
        ),
        # Trailing/leading slashes in subpath stripped
        ("pkg:generic/tool@1.0#/bin/tool/", "pkg:generic/tool@1.0#bin/tool"),
        # Single alphanumeric PyPI name is valid per PEP 503
        ("pkg:pypi/A@1.0.0", "pkg:pypi/a@1.0.0"),
    ],
)
def test_canonicalize_valid_purls(raw: str, expected: str) -> None:
    assert canonicalize_purl(raw) == expected
    # Idempotence check
    assert canonicalize_purl(expected) == expected


def test_parse_purl_fields() -> None:
    purl = parse_purl(
        "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1?classifier=sources&type=jar#META-INF/MANIFEST.MF"
    )
    assert purl.type == "maven"
    assert purl.namespace == "org.apache.logging.log4j"
    assert purl.name == "log4j-core"
    assert purl.version == "2.14.1"
    assert purl.qualifiers_dict() == {"classifier": "sources", "type": "jar"}
    assert purl.subpath == "META-INF/MANIFEST.MF"


@pytest.mark.parametrize(
    "raw",
    [
        "",
        "   ",
        "http:npm/lodash@4.17.21",
        "npm/lodash@4.17.21",
        "pkg:",
        "pkg:npm",
        "pkg:npm/",
        "pkg:1badtype/name@1.0",
        "pkg:pypi/ns/django@5.0",
        "pkg:pypi/___@1.0.0",
        "pkg:pypi/..@1.0.0",
        "pkg:pypi/-foo@1.0.0",
        "pkg:pypi/foo-@1.0.0",
        "pkg:maven/log4j-core@2.14.1",
        "pkg:npm/%40/pkg@1.0.0",
        "pkg:npm/@/pkg@1.0.0",
        "pkg:npm/scope/pkg@1.0.0",
        "pkg:npm/%40org/sub/pkg@1.0.0",
        "pkg:npm/lodash@",
        "pkg:npm/@scope/pkg",
        "pkg:npm/foo//bar@1.0",
        "pkg:npm/foo@1.0?badpair",
        "pkg:npm/foo@1.0?1key=val",
        "pkg:npm/foo@1.0?a=1&A=2",
        "pkg:golang/example.com/mod#../escape",
        "pkg:golang/example.com/mod#a/../b",
        "pkg:golang/example.com/mod#",
        "pkg:golang/example.com/mod#///",
        "pkg:golang/example.com/mod#./.",
        "pkg:golang/example.com/mod#a//b",
        "pkg:golang/example.com/mod#a/%2e%2e/b",
        "pkg:generic/foo%ZZ@1.0",
        "pkg:generic/foo%00@1.0",
        "pkg:generic/foo\x00@1.0",
        " pkg:pypi/django@5.0",
        "pkg:pypi/django@5.0\n",
        "pkg:generic/foo%2Fbar@1.0",
    ],
)
def test_invalid_purls_rejected(raw: str) -> None:
    with pytest.raises(PurlError):
        parse_purl(raw)
