# Changelog

All notable changes are listed here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses [Semantic Versioning](https://semver.org/).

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
