"""Normalization helpers shared by assets, findings and (Phase 4) importers.

The natural key gives every asset a stable identity inside an assessment, so
"Portal.Example.com", "portal.example.com." and "https://portal.example.com:443/"
are recognised as the same thing instead of three assets.
"""

from __future__ import annotations

import hashlib
import ipaddress
import re
from urllib.parse import quote, urlsplit, urlunsplit

from app.models.enums import AssetType

_HOST_LABEL = re.compile(r"^(?!-)[a-z0-9_-]{1,63}(?<!-)$")
_CWE = re.compile(r"^(?:CWE-)?(\d{1,5})$", re.IGNORECASE)
# Characters left as-is when re-quoting a URL path/query (RFC 3986 reserved +
# unreserved + "%" so existing escapes survive); everything else is escaped.
_URL_SAFE = "/:@!$&'()*+,;=-._~%?"
HTTP_METHODS = ("GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS", "TRACE", "CONNECT")


class NormalizationError(ValueError):
    def __init__(self, field: str, message: str) -> None:
        super().__init__(message)
        self.field = field
        self.message = message


def normalize_ip(value: str, field: str = "ip_address") -> str:
    try:
        return str(ipaddress.ip_address(value.strip().strip("[]")))
    except ValueError as exc:
        raise NormalizationError(field, "Enter a valid IPv4 or IPv6 address.") from exc


def is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value.strip().strip("[]"))
        return True
    except ValueError:
        return False


def _ascii_host(host: str) -> str:
    """Internationalised names → punycode, so "exämple.com" and its xn-- form match."""
    try:
        return host.encode("idna").decode("ascii") if not host.isascii() else host
    except UnicodeError as exc:
        raise ValueError(host) from exc


def normalize_hostname(value: str, field: str = "name") -> str:
    host = value.strip().lower().rstrip(".")
    wildcard = host.startswith("*.")
    try:
        host = ("*." if wildcard else "") + _ascii_host(host[2:] if wildcard else host)
    except ValueError as exc:
        raise NormalizationError(field, "Enter a valid host name, e.g. app.example.com.") from exc
    labels = host[2:].split(".") if wildcard else host.split(".")
    if not host or len(host) > 253 or not all(_HOST_LABEL.match(lbl) for lbl in labels):
        raise NormalizationError(field, "Enter a valid host name, e.g. app.example.com.")
    return host


def normalize_url(value: str, field: str = "url") -> str:
    raw = value.strip()
    parts = urlsplit(raw)
    if parts.scheme.lower() not in ("http", "https"):
        raise NormalizationError(field, "URL must start with http:// or https://.")
    if not parts.hostname:
        raise NormalizationError(field, "URL must include a host.")
    if parts.username or parts.password:
        # Credentials in URLs end up in logs and reports; never store them.
        raise NormalizationError(field, "Remove credentials from the URL.")
    try:
        port = parts.port
    except ValueError as exc:
        raise NormalizationError(field, "URL has an invalid port.") from exc
    host = parts.hostname.lower().rstrip(".")
    if ":" in host:  # IPv6 literal
        host = f"[{normalize_ip(host, field)}]"
    elif not is_ip(host):
        try:
            host = normalize_hostname(host, field)
        except NormalizationError as exc:
            raise NormalizationError(field, "URL has an invalid host name.") from exc
    default = {"http": 80, "https": 443}[parts.scheme.lower()]
    netloc = host if port in (None, default) else f"{host}:{port}"
    # Spaces and other unsafe characters are escaped so "a b" and "a%20b" match.
    path = quote(parts.path or "/", safe=_URL_SAFE)
    query = quote(parts.query, safe=_URL_SAFE)
    return urlunsplit((parts.scheme.lower(), netloc, path, query, ""))


def url_identity(url: str) -> str:
    """Identity of a URL for de-duplication: no query, no trailing slash."""
    parts = urlsplit(url)
    path = parts.path.rstrip("/") or "/"
    return urlunsplit((parts.scheme, parts.netloc, path, "", ""))


def asset_natural_key(
    asset_type: AssetType, name: str, url: str | None, ip_address: str | None
) -> str:
    # Host-like assets are identified by their host name even when a URL is
    # recorded, so "acme.test" is one domain whether or not a URL was given.
    if asset_type in (AssetType.DOMAIN, AssetType.SUBDOMAIN, AssetType.HOST):
        return name.strip().lower().rstrip(".")
    if asset_type == AssetType.IP_ADDRESS and ip_address:
        return ip_address
    if url:
        return url_identity(url)
    return " ".join(name.strip().lower().split())


def normalize_cwe(value: str) -> str:
    m = _CWE.match(value.strip())
    if not m:
        raise NormalizationError("cwe", "Use the form CWE-79.")
    return f"CWE-{int(m.group(1))}"


def normalize_technology(items: list[str]) -> list[str]:
    seen: set[str] = set()
    out: list[str] = []
    for item in items:
        t = " ".join(item.split())
        if t and t.lower() not in seen:
            seen.add(t.lower())
            out.append(t)
    return out


def endpoint_identity(endpoint: str | None) -> str:
    """Path identity for fingerprints: lowercase, no query/fragment/trailing slash."""
    if not endpoint:
        return ""
    e = endpoint.strip()
    if "://" in e:
        parts = urlsplit(e)
        e = f"{(parts.hostname or '').lower()}{parts.path}"
    e = e.split("?", 1)[0].split("#", 1)[0]
    return e.rstrip("/").lower() or "/"


def finding_fingerprint(
    *,
    asset_id: str | None,
    endpoint: str | None,
    http_method: str | None,
    parameter: str | None,
    cwe: str | None,
    category: str | None,
    title: str,
) -> str:
    """Deduplication key on meaningful attributes (Phase 5 builds on this).

    Title is only used when there is no CWE *and* no category, so the same
    weakness reported by two scanners with different titles still matches.
    """
    weakness = (cwe or "").upper() or (category or "").strip().lower() or title.strip().lower()
    parts = [
        asset_id or "",
        endpoint_identity(endpoint),
        (http_method or "").upper(),
        (parameter or "").strip().lower(),
        weakness,
    ]
    return hashlib.sha256("\x1f".join(parts).encode()).hexdigest()
