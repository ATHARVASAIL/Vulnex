"""OpenAPI importer (3.x and Swagger 2.0; JSON or YAML).

A specification describes attack surface, not vulnerabilities, so it creates
**assets only**: one API asset (named after `info.title`, with the first
absolute server URL) and one endpoint asset per path (with its operations and,
when the server is known, its URL), linked API → exposes → endpoint. No
findings are inferred from the document: whether an unauthenticated operation
is a problem is for an analyst to judge.
"""

from __future__ import annotations

from typing import Any
from urllib.parse import urlsplit

from app.models.enums import AssetRelationshipType, AssetType, FindingSource
from app.services.vulniq.importers.base import (
    LIMITS,
    AssetRecord,
    ImportFormatError,
    ImportSource,
    ParseResult,
    as_source,
    clean_line,
    clean_text,
    decode_text,
    load_json,
    load_yaml,
)

MAX_PATHS = 2_000
METHODS = ("get", "put", "post", "delete", "options", "head", "patch", "trace")


def _server_url(doc: dict[str, Any]) -> str | None:
    if isinstance(doc.get("servers"), list):
        for server in doc["servers"]:
            url = server.get("url") if isinstance(server, dict) else None
            if isinstance(url, str) and urlsplit(url).scheme.lower() in ("http", "https"):
                return url if "{" not in url else None  # templated servers need variables
        return None
    host = doc.get("host")
    if isinstance(host, str) and host:
        schemes = doc.get("schemes") if isinstance(doc.get("schemes"), list) else []
        scheme = "https" if "https" in schemes or not schemes else str(schemes[0])
        return f"{scheme}://{host}{doc.get('basePath') or ''}"
    return None


def parse_openapi(data: bytes | ImportSource, filename: str) -> ParseResult:
    text = decode_text(as_source(data).read_document("OpenAPI"), "OpenAPI")
    stripped = text.lstrip()
    doc = load_json(stripped, "OpenAPI") if stripped.startswith("{") else load_yaml(text, "OpenAPI")
    if not isinstance(doc, dict):
        raise ImportFormatError("This is not an OpenAPI document (expected a JSON/YAML object).")
    version = doc.get("openapi") or doc.get("swagger")
    if not isinstance(version, (str, int, float)) or not str(version).startswith(("2", "3")):
        raise ImportFormatError(
            "This is not an OpenAPI 3.x or Swagger 2.0 document (no 'openapi'/'swagger' version)."
        )
    paths = doc.get("paths")
    if not isinstance(paths, dict):
        raise ImportFormatError("The OpenAPI document has no 'paths' object.")
    if len(paths) > MAX_PATHS:
        raise ImportFormatError(
            f"The specification has {len(paths)} paths; at most {MAX_PATHS} can be imported."
        )
    info = doc.get("info") if isinstance(doc.get("info"), dict) else {}
    result = ParseResult(scanner=FindingSource.OPENAPI)
    api_name = (
        clean_line(info.get("title"), LIMITS["asset_name"]) or clean_line(filename, 200) or "API"
    )
    server = _server_url(doc)
    if server is None:
        result.warn(
            None, "No absolute http(s) server URL in the document; the API asset has no URL."
        )
    api_desc = [clean_text(info.get("description"), 2_000)]
    kind = "OpenAPI" if doc.get("openapi") else "Swagger"
    api_version = (
        f" (API version {clean_line(info.get('version'), 40)})" if info.get("version") else ""
    )
    api_desc.append(f"Imported from an {kind} {version} specification{api_version}.")
    api = result.add_asset(
        AssetRecord(
            name=api_name,
            asset_type=AssetType.API,
            url=server,
            technology=[f"OpenAPI {version}"],
            description="\n\n".join(p for p in api_desc if p),
        )
    )
    for n, (path, item) in enumerate(paths.items(), start=1):
        result.records += 1
        if not isinstance(path, str) or not path.startswith("/"):
            result.error(n, f"Path '{clean_line(path, 100)}' does not start with '/'; skipped.")
            continue
        if not isinstance(item, dict):
            result.error(n, f"Path {clean_line(path, 200)} is not an object; skipped.")
            continue
        ops = []
        for method in METHODS:
            op = item.get(method)
            if isinstance(op, dict):
                summary = clean_line(op.get("summary") or op.get("operationId"), 120)
                ops.append(f"{method.upper()}{f' — {summary}' if summary else ''}")
        if not ops:
            result.warn(
                n, f"Path {clean_line(path, 200)} defines no operations; imported without methods."
            )
        # An endpoint belongs to its API: /health of two APIs is two endpoints.
        # With a server URL the endpoint's URL identifies it; without one, the
        # API's name is part of the endpoint's name.
        clean_path = clean_line(path, 2000) or "/"
        endpoint = result.add_asset(
            AssetRecord(
                name=(clean_path if server else f"{api_name} {clean_path}")[: LIMITS["asset_name"]],
                asset_type=AssetType.ENDPOINT,
                url=f"{server.rstrip('/')}{clean_path}" if server else None,
                description=("Operations:\n" + "\n".join(f"- {o}" for o in ops)) if ops else None,
            )
        )
        result.relationships.append((api, endpoint, AssetRelationshipType.EXPOSES))
    return result
