"""CVSS calculator (checked against FIRST reference scores) and normalization."""

from __future__ import annotations

import pytest

from app.models.enums import AssetType, Severity
from app.services.cvss import CvssError, parse_vector, severity_for_score
from app.services.normalize import (
    NormalizationError,
    asset_natural_key,
    endpoint_identity,
    finding_fingerprint,
    normalize_cwe,
    normalize_hostname,
    normalize_ip,
    normalize_url,
)

REFERENCE = {
    "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H": 9.8,
    "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H": 10.0,
    "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N": 6.5,
    "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N": 6.1,
    "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N": 5.9,
    "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H": 7.8,
    "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N": 0.0,
    "CVSS:3.1/AV:P/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N": 1.6,
    "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H": 9.9,
    "CVSS:3.1/AV:A/AC:H/PR:L/UI:R/S:C/C:L/I:L/A:L": 5.1,
    "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H": 9.8,
}


@pytest.mark.parametrize(("vector", "score"), REFERENCE.items())
def test_v3_base_scores_match_reference(vector, score):
    assert parse_vector(vector).base_score == score


def test_bare_and_reordered_vectors_are_canonicalized():
    p = parse_vector("3.1/C:H/I:N/A:N/AV:N/AC:L/PR:N/UI:N/S:U")
    assert p.canonical == "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"
    assert p.base_score == 7.5


def test_temporal_metrics_accepted_but_not_scored():
    p = parse_vector("CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:L/I:L/A:N/E:P/RL:O")
    assert p.base_score == 3.8 and p.canonical.endswith("/E:P/RL:O")


@pytest.mark.parametrize(
    "bad",
    [
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H",  # missing A
        "CVSS:3.1/AV:X/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",  # bad value
        "CVSS:3.1/AV:N/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",  # duplicate
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/ZZ:Q",  # unknown metric
        "CVSS:5.0/AV:N",
        "not a vector",
        "",
    ],
)
def test_invalid_vectors_rejected(bad):
    with pytest.raises(CvssError):
        parse_vector(bad)


def test_v4_and_v2_recognised_without_scoring():
    v4 = parse_vector("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N")
    assert v4.version == "4.0" and v4.base_score is None
    v2 = parse_vector("AV:N/AC:L/Au:N/C:P/I:P/A:P")
    assert v2.version == "2.0" and v2.base_score is None


@pytest.mark.parametrize(
    ("score", "sev"),
    [
        (9.0, Severity.CRITICAL),
        (8.9, Severity.HIGH),
        (4.0, Severity.MEDIUM),
        (0.1, Severity.LOW),
        (0.0, Severity.INFO),
    ],
)
def test_severity_bands(score, sev):
    assert severity_for_score(score) == sev


def test_url_normalization_and_identity():
    assert (
        normalize_url("HTTPS://Portal.Example.COM:443/app/?x=1#frag")
        == "https://portal.example.com/app/?x=1"
    )
    assert normalize_url("http://h.test:8080") == "http://h.test:8080/"
    for bad in [
        "ftp://h.test/",
        "https://user:pw@h.test/",
        "javascript:alert(1)",
        "https:///nohost",
        "http://h.test:99999/",
    ]:
        with pytest.raises(NormalizationError):
            normalize_url(bad)
    k1 = asset_natural_key(
        AssetType.WEB_APPLICATION, "x", normalize_url("https://a.test/app/"), None
    )
    k2 = asset_natural_key(
        AssetType.WEB_APPLICATION, "y", normalize_url("https://A.test:443/app?q=2"), None
    )
    assert k1 == k2 == "https://a.test/app"


def test_hosts_ips_and_cwe():
    assert normalize_hostname("Portal.Example.com.") == "portal.example.com"
    assert normalize_hostname("*.example.com") == "*.example.com"
    for bad in ["bad host", "-x.test", "a..b", "x" * 64 + ".test"]:
        with pytest.raises(NormalizationError):
            normalize_hostname(bad)
    assert normalize_ip("2001:0db8::0001") == "2001:db8::1"
    with pytest.raises(NormalizationError):
        normalize_ip("999.1.1.1")
    assert normalize_cwe("79") == normalize_cwe("cwe-079") == "CWE-79"
    with pytest.raises(NormalizationError):
        normalize_cwe("XSS")


def test_fingerprint_ignores_title_when_weakness_known():
    common = dict(
        asset_id="a", endpoint="/API/Users/?id=1", http_method="get", parameter="ID", category=None
    )
    a = finding_fingerprint(title="Reflected XSS", cwe="CWE-79", **common)
    b = finding_fingerprint(title="Cross-site scripting (reflected)", cwe="CWE-79", **common)
    c = finding_fingerprint(title="Reflected XSS", cwe="CWE-89", **common)
    assert a == b != c
    assert endpoint_identity("https://H.test/a/b/?x") == "h.test/a/b"
