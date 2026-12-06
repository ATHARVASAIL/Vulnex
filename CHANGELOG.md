# Changelog

All notable changes are listed here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses [Semantic Versioning](https://semver.org/).

## [1.0.1] — 2026-12-06

### Changed
- **No size limit on scanner imports by default.** Uploads are spooled to disk and read as a stream: Burp Suite XML and Nmap XML element by element, Nuclei JSON Lines and CSV line by line, so memory stays flat however large the file (a 165 MB Burp export with 3,000 issues: 20–55 s, about 270 MB peak per worker). `IMPORT_MAX_BYTES` and `IMPORT_MAX_FINDINGS` now default to `0` (no limit) and can still be set. Formats that must be parsed as one document (Burp REST JSON, Nuclei JSON arrays, OpenAPI) have their own cap, `IMPORT_MAX_DOCUMENT_BYTES` (300 MB).
- Re-importing a file that was already imported answers at once, without parsing it again.
- Evidence files up to 100 MB (was 10 MB), text evidence up to 10 million characters (was 2 million), screenshots up to 65,535 px tall (was 16,384, which refused full-page captures), and no per-assessment storage quota by default.
- nginx streams scanner uploads to the API (no body limit, up to an hour to process); production spools uploads to a disk volume instead of the RAM-backed `/tmp`.
- Local Docker ports can be changed in `.env` (`API_PORT`, `WEB_PORT`, `DB_PORT`).

### Fixed
- A password piped to `create-user --password-stdin` from Windows PowerShell kept a trailing carriage return, so signing in with it failed.

## [1.0.0] — 2026-12-06

First public release.

### Platform
- One database, three engines: **VulnIQ**, **AttackGraph AI** and **ReportForge**.
- Workspaces with a clearly labelled, read-only demo workspace; assessment-level isolation enforced by composite foreign keys.
- Overview dashboard computed from database rows, with filters held in the URL.

### VulnIQ — vulnerability intelligence
- Asset intelligence: nine asset types, normalised identities, relationship map.
- Findings with the full common schema, server-side CVSS v3.x calculation (v2 and v4.0 validated), a status workflow and risk acceptance.
- File imports: Burp Suite XML/JSON, Nmap XML, Nuclei JSON/JSONL, OpenAPI JSON/YAML, CSV. Hardened parsers (XXE, entity expansion, YAML aliases, size limits), idempotent re-imports, undo, credential masking.
- Explainable duplicate suggestions, reversible merges and correlation groups.
- Contextual risk score (0–100, eight explained factors) next to the untouched official CVSS; attack-path risk; risk acceptances with expiry and renewal.
- Evidence Library: content-checked uploads, masked previews, audited reveal, restricted evidence, versions, comments.

### AttackGraph AI
- Potential attack paths from entry points to sensitive resources, rated by their weakest relationship.
- Four validation levels; evidence-confirmed requires linked evidence. Rule-based builder whose output is always unverified.
- Claude AI Security Analyst (optional): ten grounded analysis types, a citation validator, rejected answers kept for audit, token budgets and rate limits.

### ReportForge
- Nine report types, an editable section tree, report-only wording, reviewed AI drafts.
- Draft → review → final workflow with approval fingerprints; PDF, Word and Excel export; issued files with SHA-256 checksums.

### Collaboration
- Team management with temporary passwords, assessment assignments, finding comments, ownership and due dates, in-app notifications, audit-log viewer with CSV export, honest integrations page.

### Security and operations
- Argon2id passwords, server-side sessions, CSRF protection, account lockout, sign-in throttling shared by all workers, API rate limiting.
- Two-step sign-in (TOTP) with encrypted secrets, recovery codes, a workspace policy and administrator reset.
- Production start-up guard, nginx TLS configuration with a strict Content Security Policy, hardened Docker Compose deployment, backup and restore scripts with checksum verification.
- CI on SQLite and PostgreSQL, Playwright browser journeys, dependency audits.
