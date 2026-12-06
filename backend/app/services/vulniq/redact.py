"""Masking of credential-like values.

Imported requests and responses often carry live session cookies, bearer
tokens, API keys or passwords. Stored evidence is kept exactly as imported
(original evidence is preserved); every read through the API masks these
values. A permissioned "reveal" belongs to the Evidence Library (Phase 9).

Text that VULNEX copies out of a scanner record into a finding (description,
remediation, endpoint, extracted values) is masked when it is imported, with
`prose=True`; the scanner's original record is kept with the finding.

What is masked:
* header lines whose name says credential (Authorization, Cookie, Set-Cookie,
  X-API-Key, Private-Token, X-Session-Token, …), also inside quoted curl
  arguments (`-H 'X-API-Key: …'`);
* `name=value` pairs and JSON/XML/HTML-form/multipart fields whose name
  contains password, secret, token, api key, session, … (`auth_token`,
  `accessToken`, `DB_PASSWORD`, `<password>`, `name="csrf_token" value=…`);
* bearer/basic credentials, JSON Web Tokens, AWS access key IDs, private-key
  blocks, passwords in URLs, and well-known token formats (GitHub, Slack,
  Google API, Stripe).

Masking is pattern-based: a secret under an unremarkable name in an unusual
place is shown as imported. All patterns are bounded, so masking stays linear
in the size of the text.
"""

from __future__ import annotations

import re

MASK = "[redacted]"

# Parts of names whose values are credentials, matched anywhere in the name
# (case-insensitive): `auth_token`, `accessToken`, `DB_PASSWORD`, `X-Session-Id`.
_PART = (
    r"pass(?:word|wd|phrase)|pwd|secret|token|api[-_]?key|access[-_]?key|private[-_]?key|"
    r"session|sessid|credential|signature|auth[-_]?code|cookie"
)
# Names that count only on their own, being common inside other words.
_EXACT = r"pass|pw|sid|key|sig|auth|authorization|proxy-authorization|jwt|otp|pin"
_NAME = rf"(?:[\w.-]{{0,40}}?(?:{_PART})[\w.-]{{0,40}}|(?:{_EXACT})(?![\w.-]))"

# Header names. Evidence: any header whose name contains a credential part.
# Prose (finding text): the explicit list only, so a sentence starting with
# "Session:" isn't mistaken for a header.
_HDR_EXPLICIT = (
    r"authorization|proxy-authorization|cookie|set-cookie|x-api-key|api-key|apikey|"
    r"x-auth-token|x-access-token|x-csrf-token|x-xsrf-token|x-amz-security-token|"
    r"private-token|x-session-token|x-refresh-token"
)
# CORS headers name credentials without carrying any ("Access-Control-Allow-Credentials: true"
# is the evidence of a finding), so they are left alone.
_HDR_BROAD = (
    rf"(?:{_HDR_EXPLICIT}"
    rf"|(?!access-control-)[\w-]{{0,40}}?(?:{_PART})[\w-]{{0,40}}"
    rf"|x-auth[\w-]{{0,40}})"
)

_NOT_MASKED = rf"(?!{re.escape(MASK)})"
_LINE_HEADER = {
    False: re.compile(
        rf"(?im)^([ \t]{{0,8}}{_HDR_BROAD}[ \t]{{0,5}}:[ \t]*){_NOT_MASKED}(\S[^\r\n]*)"
    ),
    True: re.compile(rf"(?im)^((?:{_HDR_EXPLICIT})[ \t]{{0,5}}:[ \t]*){_NOT_MASKED}(\S[^\r\n]*)"),
}
# -H 'X-API-Key: …' / "Authorization: …" inside a quoted argument.
_QUOTED_HEADER = re.compile(
    rf"(?i)(['\"])((?:{_HDR_BROAD})[ \t]{{0,5}}:[ \t]*){_NOT_MASKED}([^'\"\r\n]{{1,4096}})\1"
)
# name=value, "name": "value", 'name': value
_KV = re.compile(
    rf"(?i)((?<![\w.-])(?:{_NAME})[ \t]{{0,5}}=[ \t]{{0,5}}"
    rf"|[\"'](?:{_NAME})[\"'][ \t]{{0,5}}[:=][ \t]{{0,5}})"
    r"(?:\"((?:\\.|[^\"\\\r\n]){0,4096})\"|'((?:\\.|[^'\\\r\n]){0,4096})'"
    rf"|{_NOT_MASKED}([^&\s\"',;}}<>\[\]]{{1,4096}}))"
)
# <password>…</password>, <ns:sessionId attr="x">…</ns:sessionId>
_XML = re.compile(rf"(?i)<((?:[\w-]{{1,40}}:)?{_NAME})(\s[^<>]{{0,500}})?>([^<]{{1,4096}})</\1\s*>")
# <input type="hidden" name="csrf_token" value="…">
_FORM_INPUT = re.compile(
    rf"(?i)(\bname=[\"'](?:{_NAME})[\"'][^<>]{{0,300}}?\bvalue=)([\"'])([^\"'<>]{{0,4096}})\2"
)
# multipart/form-data: Content-Disposition: form-data; name="password" … blank line … value
_MULTIPART = re.compile(
    rf"(?i)(\bname=\"(?:{_NAME})\"[^\r\n]{{0,200}}\r?\n(?:[^\r\n]{{1,500}}\r?\n){{0,5}}\r?\n)([^\r\n]{{1,4096}})"
)
_BEARER = {
    False: re.compile(r"(?i)\b(bearer|basic)\s+(?!\[redacted\])[A-Za-z0-9._~+/=-]{8,}"),
    # In prose, a credential rather than the word: "Basic authentication" stays,
    # "Basic dXNlcjpw…" goes (a digit, "=" or a lower-to-upper case change).
    True: re.compile(
        r"(?i)\b(bearer|basic)\s+(?!\[redacted\])"
        r"(?=[A-Za-z._~+/=-]*?(?:[0-9=]|(?-i:[a-z][A-Z])))[A-Za-z0-9._~+/=-]{8,}"
    ),
}
_JWT = re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]*")
_AWS_KEY_ID = re.compile(r"\b(?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16}\b")
_PEM = re.compile(
    r"-----BEGIN ([A-Z0-9 ]{0,40}PRIVATE KEY(?: BLOCK)?)-----.*?(?:-----END \1-----|\Z)", re.DOTALL
)
_URL_PASSWORD = re.compile(r"(?i)\b([a-z][a-z0-9+.-]{1,20}://[^/\s:@]{1,200}:)([^@/\s]{1,200})@")
_KNOWN_TOKENS = re.compile(
    r"\b(?:gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{40,}|xox[abprs]-[A-Za-z0-9-]{10,}"
    r"|AIza[0-9A-Za-z_-]{35}|[sr]k_(?:live|test)_[0-9A-Za-z]{16,})\b"
)
_TOKEN_LIKE = re.compile(r"[A-Za-z0-9+/=_-]{20,}")


def _kv(m: re.Match[str]) -> str:
    if m.group(2) is not None:
        return f'{m.group(1)}"{MASK}"'
    if m.group(3) is not None:
        return f"{m.group(1)}'{MASK}'"
    return m.group(1) + MASK


def redact(text: str, *, prose: bool = False) -> tuple[str, bool]:
    """Returns (masked text, whether anything was masked).

    `prose=True` is for finding text (descriptions): only `=` pairs and quoted
    names count, and only well-known header names at a line start."""
    out = _PEM.sub(
        lambda m: f"-----BEGIN {m.group(1)}-----\n{MASK}\n-----END {m.group(1)}-----",
        text,
    )
    out = _LINE_HEADER[prose].sub(lambda m: m.group(1) + MASK, out)
    out = _QUOTED_HEADER.sub(lambda m: f"{m.group(1)}{m.group(2)}{MASK}{m.group(1)}", out)
    out = _MULTIPART.sub(lambda m: m.group(1) + MASK, out)
    out = _FORM_INPUT.sub(lambda m: f"{m.group(1)}{m.group(2)}{MASK}{m.group(2)}", out)
    out = _XML.sub(lambda m: f"<{m.group(1)}{m.group(2) or ''}>{MASK}</{m.group(1)}>", out)
    out = _KV.sub(_kv, out)
    out = _BEARER[prose].sub(lambda m: f"{m.group(1)} {MASK}", out)
    out = _URL_PASSWORD.sub(lambda m: f"{m.group(1)}{MASK}@", out)
    for pattern in (_JWT, _AWS_KEY_ID, _KNOWN_TOKENS):
        out = pattern.sub(MASK, out)
    return out, out != text


def looks_sensitive(text: str) -> bool:
    return redact(text)[1]


def mask_value(value: str) -> tuple[str, bool]:
    """A bare value a scanner extracted (Nuclei `extracted-results`).

    Masked when it contains a credential pattern, or when it looks like a
    token: 20+ characters of letters and digits (base64/hex alphabet) with no
    spaces, dots or leading slash. Versions, host names and paths stay."""
    masked, changed = redact(value)
    if changed:
        return masked, True
    v = value.strip()
    if (
        _TOKEN_LIKE.fullmatch(v)
        and not v.startswith("/")
        and re.search(r"\d", v)
        and re.search(r"[A-Za-z]", v)
    ):
        return MASK, True
    return value, False
