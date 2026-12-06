"""Large scanner exports (follow-up to release 1.0.0).

A Burp Suite XML export with requests and responses is often hundreds of MB.
Imports used to stop at 25 MB and parsed the whole file in memory; now the
upload is spooled to disk, XML is read element by element, JSON Lines and CSV
line by line, and there is no size limit unless the operator sets one."""

from __future__ import annotations

import base64
import io
import tracemalloc

import pytest

from app.core.config import Settings, get_settings
from app.models.enums import MemberRole, UserRole
from app.services.vulniq.importers.base import ImportFormatError, ImportSource
from app.services.vulniq.importers.burp import parse_burp_xml
from app.services.vulniq.importers.csv_import import parse_csv
from app.services.vulniq.importers.nuclei import parse_nuclei

URL = "/api/v1/imports"
HEADER = (
    '<?xml version="1.0"?>\n<!DOCTYPE issues [\n<!ELEMENT issues (issue*)>\n]>\n'
    '<issues burpVersion="2024.9.2">\n'
)


def burp_issue(n: int, response_bytes: int) -> str:
    body = base64.b64encode(b"HTTP/1.1 200 OK\r\n\r\n" + b"A" * response_bytes).decode()
    req = base64.b64encode(f"GET /item/{n} HTTP/1.1\r\nHost: shop.example.test\r\n".encode())
    return (
        f"<issue><serialNumber>{n}</serialNumber><type>5245344</type>"
        f'<name>Issue {n}</name><host ip="192.0.2.5">https://shop.example.test</host>'
        f"<path><![CDATA[/item/{n}]]></path><location><![CDATA[/item/{n}]]></location>"
        f"<severity>Medium</severity><confidence>Firm</confidence>"
        f'<requestresponse><request base64="true"><![CDATA[{req.decode()}]]></request>'
        f'<response base64="true"><![CDATA[{body}]]></response></requestresponse></issue>\n'
    )


def burp_file(issues: int, response_bytes: int) -> bytes:
    parts = [HEADER, *(burp_issue(n, response_bytes) for n in range(1, issues + 1)), "</issues>"]
    return "".join(parts).encode()


@pytest.fixture()
def team(f):
    org = f.org("Acme")
    a = f.assessment(org, "Shop VAPT")
    tester = f.user(org, "Tom", UserRole.SECURITY_ANALYST)
    f.member(a, tester, MemberRole.TESTER)
    return a, tester


def test_there_is_no_import_size_limit_by_default():
    s = Settings(_env_file=None)
    assert s.import_max_bytes == 0 and s.import_max_findings == 0


def test_a_burp_export_larger_than_the_old_25_mb_cap_imports(as_user, team, db):
    a, tester = team
    data = burp_file(40, 700_000)  # ~37 MB: each response is cut at the evidence limit
    assert len(data) > 25_000_000
    r = as_user(tester).post(
        URL,
        data={"assessment_id": str(a.id), "importer": "burp_xml"},
        files={"file": ("big.xml", data, "application/xml")},
    )
    assert r.status_code == 201, r.text[:300]
    assert r.json()["stats"]["findings_created"] == 40
    assert r.json()["size_bytes"] == len(data)


def test_burp_xml_is_parsed_without_holding_the_file_in_memory(tmp_path):
    """Peak memory stays far below the file size: issues are read one at a time
    and the parsed tree is dropped as it goes (the whole-document parser used
    several times the file size)."""
    path = tmp_path / "burp.xml"
    path.write_bytes(burp_file(60, 600_000))  # ~48 MB
    size = path.stat().st_size
    with path.open("rb") as fh:
        tracemalloc.start()
        result = parse_burp_xml(ImportSource(fh), "burp.xml")
        _, peak = tracemalloc.get_traced_memory()
        tracemalloc.stop()
    assert len(result.findings) == 60
    assert peak < size / 2, (peak, size)


def test_streamed_xml_still_refuses_entities_and_deep_nesting():
    xxe = b'<?xml version="1.0"?><!DOCTYPE issues [<!ENTITY x "y">]><issues>&x;</issues>'
    with pytest.raises(ImportFormatError, match="entities"):
        parse_burp_xml(xxe, "x.xml")
    deep = b"<issues>" + b"<a>" * 500 + b"</a>" * 500 + b"</issues>"
    with pytest.raises(ImportFormatError, match="nested too deeply"):
        parse_burp_xml(deep, "x.xml")
    with pytest.raises(ImportFormatError, match="malformed"):
        parse_burp_xml(HEADER.encode() + burp_issue(1, 10).encode(), "x.xml")  # cut short


def test_json_lines_and_csv_are_read_line_by_line_and_still_validated():
    lines = b"\n".join(
        b'{"template-id":"t%d","info":{"name":"T%d","severity":"low"},"matched-at":"https://a.example.test/%d"}'
        % (i, i, i)
        for i in range(500)
    )
    assert len(parse_nuclei(ImportSource(io.BytesIO(lines)), "n.jsonl").findings) == 500
    with pytest.raises(ImportFormatError, match="not UTF-8"):
        parse_csv(b"title,severity\nCaf\xe9,high\n", "f.csv")
    with pytest.raises(ImportFormatError, match="binary"):
        parse_csv(b"title,severity\nx\x00y,high\n", "f.csv")


def test_operators_can_still_set_limits(as_user, team, monkeypatch):
    a, tester = team
    monkeypatch.setenv("IMPORT_MAX_BYTES", "20000")
    get_settings.cache_clear()
    try:
        r = as_user(tester).post(
            URL,
            data={"assessment_id": str(a.id), "importer": "burp_xml"},
            files={"file": ("b.xml", burp_file(3, 10_000), "application/xml")},
        )
        assert r.status_code == 422 and "larger than" in r.json()["error"]["message"]
    finally:
        get_settings.cache_clear()
    with pytest.raises(ValueError):
        Settings(_env_file=None, import_max_bytes=5)


def test_whole_document_formats_have_their_own_cap(monkeypatch):
    monkeypatch.setenv("IMPORT_MAX_DOCUMENT_BYTES", "1000000")
    get_settings.cache_clear()
    try:
        big = b'{"issue_events": [' + b" " * 1_100_000 + b"]}"
        from app.services.vulniq.importers.burp import parse_burp_json

        with pytest.raises(ImportFormatError, match="read as one document"):
            parse_burp_json(big, "b.json")
    finally:
        get_settings.cache_clear()
