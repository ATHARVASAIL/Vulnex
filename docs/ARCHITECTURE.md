# VULNEX — Architecture

VULNEX is one platform with three engines that share one database:

| Engine | Purpose | Lineage |
|---|---|---|
| **VulnIQ** | Import, normalize, deduplicate and manage vulnerabilities | New schema; parsers ported from Kompromap |
| **AttackGraph AI** | Evidence-backed attack-path graph | Kompromap's NetworkX path engine, re-homed on a normalized schema |
| **ReportForge** | Editable, evidence-backed VAPT reports (PDF/DOCX/XLSX) | Kompromap's report assembly + new templates |

This document is the contract for every phase. When code and this file disagree, fix one of them in the same change.

---

## 1. Requirements analysis

### What the master prompt actually asks for

1. **One lifecycle, one database.** Assessment → assets → import → normalize → correlate → graph → risk → AI → evidence → report. Engines are modules, not apps.
2. **Assessment isolation is a hard requirement**, not a filter. Every assessment-owned row carries `assessment_id`, and every query path goes through a scope check.
3. **Honesty constraints** are product requirements, not copy:
   - Dashboard numbers come from database rows. Sample data lives only in a workspace flagged `is_demo`.
   - Attack-graph relationships carry a validation status (evidence-confirmed / analyst-validated / AI-suggested / unverified). AI can never produce a confirmed relationship.
   - Official CVSS is stored as imported and never overwritten. Contextual risk is a separate, explained number.
   - Integrations are labelled "file import" unless they are actually live.
   - No button without an action.
4. **Security is a feature** (Module L): this database is a map of a client's weaknesses.

### Assumptions (sensible secure defaults, per §19 of the master prompt)

| # | Ambiguity | Decision |
|---|---|---|
| A1 | "Organization" vs "workspace" | One concept: **Organization = workspace**. A demo workspace is an organization with `is_demo = true`. Users belong to exactly one organization. |
| A2 | Global roles vs per-assessment roles | Both. `users.role` (Administrator / Security Manager / Security Analyst / Read-only Viewer) sets the ceiling. `assessment_members` grants access to a specific assessment. Admins and managers see every assessment in their org; analysts and viewers see only assessments they are members of. |
| A3 | Auth mechanism | Email + password (**Argon2id**). **Opaque server-side sessions** (256-bit random token in an httpOnly, `SameSite=Strict` cookie; only its SHA-256 is stored) — chosen over JWT in Phase 2 because logout, password change, deactivation and role changes must revoke access immediately. Idle timeout 2 h, absolute lifetime 12 h; the notification bell's background poll (`BACKGROUND_PATHS`) doesn't count as activity (P11 review). No tokens in `localStorage`. **Two-step sign-in (P12)**: optional TOTP per person, or required per workspace; with it, the password step returns a short-lived hashed challenge and the session is created only after the code (see A34). |
| A4 | CSRF | Synchronizer token per session (readable cookie echoed in `X-CSRF-Token`, compared with the stored digest), an Origin allowlist on every write (covers login CSRF), and JSON-only bodies. `GET /auth/me` re-issues a lost or stale CSRF cookie and the client retries a failed write once. Logout is exempt from the token (forced logout is harmless and must always work) but keeps the Origin check. SPA and API must share an origin. |
| A11 | Brute force | Per-account lockout (5 failures → 15 min, DB-backed with an atomic SQL increment) plus a per-IP limit that counts **failed** sign-ins only (10 / 5 min; since Phase 12 counted in the database and shared by all workers, A34). One generic error for every failure; failed attempts are audited with no actor. Argon2 work is capped at 4 concurrent operations to bound memory. |
| A14 | Session hygiene | Signing in revokes any session presented with the request (no fixation); dead sessions are deleted at sign-in and live ones are capped per user (10, oldest revoked). |
| A15 | Input hygiene | Single-line fields reject all control characters; multi-line fields allow only tab/CR/LF; search parameters likewise. Bodies are capped at 1 MB including chunked uploads (scanner imports: no limit by default, streamed to disk; evidence uploads: 100 MB). Database `IntegrityError` → 409 and `DataError` → 422 as a safety net. |
| A12 | Sign-up | None. The first administrator is created with `python -m app.cli create-user`; administrators create everyone else. |
| A13 | Demo workspace access | Readable by every signed-in user, writable by nobody. |
| A5 | "Risk score distribution" before the risk engine exists | Phase 1 charts the **official CVSS distribution** and labels it as such. The contextual score column exists (nullable) and is filled by Phase 8; since Phase 8 the dashboard shows the saved contextual scores next to it, separately labelled. |
| A6 | Graph library | Master prompt says React Flow; Kompromap used Cytoscape. **React Flow (`@xyflow/react`)** per the brief. Added in Phase 3 for the asset relationship map and reused for the attack graph in Phase 6, both lazy-loaded. Layouts are in-house and deterministic (the attack graph uses longest-path columns with one barycentre sweep), so exported images are stable; no ELK/dagre dependency. Export (SVG, PNG via canvas) is generated from the graph data, not a screenshot of the DOM. |
| A7 | Evidence file storage | Local filesystem under a configurable root, files stored by random UUID name (never the uploaded name), metadata in DB. Storage behind an interface so S3 can replace it. |
| A8 | Dedup granularity | One finding per `(assessment, fingerprint)`; each import that reports it adds a `vulnerability_sources` row that preserves the raw scanner record (P4 ✅). A match never overwrites the existing finding's severity, CVSS or text. Near-duplicates are suggested and merged by analysts (P5 ✅, A27). |
| A9 | Kompromap's AMASS and ZAP parsers | Not in the VULNEX import list. Kept out of scope; easy to re-add through the importer registry. |
| A10 | Human-readable finding IDs | `VX-0001` style, sequential **per assessment**, unique on `(assessment_id, finding_ref)`. Lists show the assessment name next to the ID. |
| A16 | CVSS handling (P3) | v3.0/v3.1 base scores are computed from the vector (spec Roundup) and vectors stored canonically. A supplied score must match within ±0.05 or the request is rejected, and the computed score is what is stored. v2/v4.0 vectors are validated against their specification's metric tables and canonicalised; their score is entered. Severity is derived from the score when omitted (v2 has its own bands). An explicit different severity is kept and flagged as an override (`severity_matches_cvss=false`), and the official score is never changed. A severity that matches its band follows later score changes; an override does not. |
| A17 | Finding workflow (P3) | Server-side transition table: open, confirmed, fixed, retest_required, false_positive, accepted_risk, closed. False positive and accepted risk require a ≥10-character justification. Accepting creates a `risk_acceptances` row; leaving the status revokes it. At most one acceptance is active per finding (partial unique index, 0004), and status changes lock the finding row so concurrent decisions are serialised. Every change is audited with its note. New findings start as open or confirmed only. |
| A18 | Asset identity (P3) | Natural key per assessment: domains/subdomains/hosts by host name; IP assets by IP; others by canonical URL (lowercase scheme/host, punycode, default port dropped, unsafe characters escaped, no trailing slash or query), else by name. URLs with credentials or non-http(s) schemes are rejected. Duplicates return 409 with the existing asset's ID. |
| A19 | Deleting referenced rows (P3) | Never implicit. An asset with findings needs `?detach=true`; each finding is unlinked, its fingerprint refreshed and its history updated. A finding with a risk decision on record, or referenced by reports, evidence, graph nodes or duplicates, cannot be deleted (the FK cascade would erase audit-grade records); triage it instead. |
| A20 | Who may change content (P3) | Assets/findings: org-wide roles, assessment leads and testers. Status changes: also reviewers. Deletes: org-wide roles and leads. Archived assessments return 409 for content writes. |
| A21 | References (P3 review) | An http(s) URL or a plain identifier. Entities are decoded and whitespace removed before checking, then other link schemes (`javascript:`, `mailto:`, `ftp://`…), protocol-relative `//` and UNC paths are refused. Only http(s) values are ever rendered as links (UI now, reports in P10). |
| A23 | Scanner imports (P4) | File import only, never a live connection. One `POST /imports` (multipart, assessment in the form) so Origin/CSRF are checked before the body is parsed. Needs write-findings **and** manage-assets rights. Every record passes the manual-entry validation; problems are reported per record and the rest is imported (`partial`). Unreadable or hostile files become a `failed` import with nothing added. Re-importing the same file (SHA-256) into the same assessment is a no-op (`uq_import_once`). Imports lock the assessment row, so finding IDs and matches never race. Findings, sources and evidence are bulk-inserted in batches with ids assigned in Python; matching reads only the columns it needs. At most two imports run at once per API worker (another waits up to 60 s, then 429). |
| A24 | Imported evidence and secrets (P4, P4 review) | Requests/responses are stored exactly as imported (original evidence is preserved) and flagged sensitive; every API read masks credential-like values before shortening them for display (`services/vulniq/redact.py`: credential headers, also in quoted curl arguments; `name=value`, JSON, XML, HTML-form and multipart fields whose name contains password/secret/token/API key/session…; bearer/basic values, JWTs, AWS key IDs, private keys, URL passwords, known token formats; all patterns bounded). Text copied from a scanner record into a finding (description, remediation, endpoint, extracted values) is masked **on import**, because finding text feeds AI and reports; the raw record keeps the original. An unmasked, permissioned view belongs to the Evidence Library (P9), which must also mask raw records. The uploaded file itself is not stored; each record's cleaned raw data is. |
| A25 | Undo of an import (P4) | `DELETE /imports/{id}` (leads, org-wide roles) removes what the import added only while none of its findings has been worked on (history, risk decisions, reports, graph nodes, duplicates, other sources/evidence); otherwise 409 with the finding IDs. Matched findings keep their updated `last_seen_at`. Undo re-reads the import under the assessment lock (a second undo is 404) and locks the findings and their drawn graph nodes **without waiting** (409 "try again" if one is being changed), because a status change or node edit holds its row and, before the Phase 8 review, then needed a share lock the assessment lock blocked (a deadlock); with `FOR NO KEY UPDATE` that can no longer happen, and undo still answers at once rather than waiting. PostgreSQL lock conflicts are mapped to 409. |
| A26 | What scanners become (P4) | Burp/Nuclei issues → findings with evidence. Nmap open ports → informational "Exposed service" findings (facts about exposure); NSE output stating VULNERABLE → findings; version-to-CVE scripts (vulners, vulscan) → evidence only, because a version match is not a confirmed vulnerability. OpenAPI → an API asset and endpoint assets, no findings. Scanner severities are kept; a valid CVSS vector wins over a contradicting score; nothing invents a CVSS. |
| A27 | Deduplication and correlation (P5) | Suggestions are computed on request by explainable rules (`services/vulniq/similarity.py`): place (asset/host) must agree; weakness must agree (same/related CWE or category, or ≥50% title-word overlap); different endpoints or parameters keep a pair below the 60-point threshold; 85+ is strong; each rule's points are returned. Merge = `duplicate_of_id` (+ who/when) on the duplicates with read-time aggregation of their sources and evidence on the kept finding; the kept finding is never changed, and merging a more severe finding into it needs a reason of ≥ 10 characters (the more severe finding is the suggested keep). Work is bounded: matching columns only, the best 2,000 pairs kept with exact totals, results reused per worker until the assessment's data changes, at most two analyses at once per worker (429 after 20 s). No chains, no self-reference (CHECK), rows locked in id order. "Not a duplicate" decisions are stored (`duplicate_dismissals`) and reversible. Correlation groups are factual groupings of active findings by weakness, endpoint or asset. Deciding needs the triage right (testers, reviewers, leads, managers). |
| A28 | Attack graph (P6) | Edges point the way an attacker could move. Every relationship has a type, an explanation (≥ 10 characters), a confidence and one of four validation statuses. People set unverified, analyst-validated or evidence-confirmed; **evidence-confirmed needs ≥ 1 linked evidence item** (on create and on validation; the last evidence of a confirmed relationship can't be unlinked; an import undo that would delete linked evidence is refused). "AI-suggested" is reserved for AI output (DB CHECK); AI suggestions can't be created or reworded through the API, and validating one needs the analyst's reason. Changing a relationship's type resets its validation. A **potential attack path** runs from an entry point to a sensitive resource (terminal), passes through at least one weakness (a vulnerability node or an exploits / escalates-to relationship), skips findings that are false positives, fixed or closed, and is rated by its weakest relationship (evidence-confirmed without evidence counts as analyst-validated). Enumeration is pruned and bounded (depth 8, 1,000 paths, 200,000 expansions) and shared by the dashboard and the graph page. The **graph builder** draws from the assessment's own records by explained rules (`services/attackgraph/builder.py`): asset nodes, impact nodes for critical assets (the sensitive resources), signed-in-user nodes, live findings rated medium+, asset topology, and weakness-class rules from CWE (else OWASP, except A03:2021). Everything it draws is origin `rule` and unverified; it never changes analyst work, remembers deletions (`attack_graph_suppressions`), and removes only its own untouched items that the data no longer backs. Editing needs the edit-graph right (leads, testers, managers); validation and evidence links need the validate-graph right (also reviewers). One node per finding; one relationship per type between two nodes; 2,000 nodes / 6,000 relationships per graph. The graph listing carries texts cut to 200 characters (flagged); node and relationship detail return them in full. The builder and the derived-node cleanup lock the nodes they read, so a concurrent analyst edit is never overwritten; a row deleted under a concurrent request is a 404. Graphs over 400 nodes open showing only nodes on potential paths. |
| A29 | AI Security Analyst (P7) | Claude through the official `anthropic` SDK, server-side only: the key is a `SecretStr` read from the environment, never logged or returned, and the browser can't choose the model. Every analysis reads **one assessment** from the database (never client-supplied text), masks credentials, fences scanner text as untrusted, tags findings `VX-…` and evidence `EV-n`, and forces a single tool call whose input schema is the answer format. The answer is stored only after a validator accepts it: facts must cite references that were supplied; unknown references, uncited facts, extra fields, HTTP request or status lines not present in the supplied evidence, and claims of exploitation (unless negated) reject it — a rejected answer is kept for audit but never shown. Relationship suggestions connect two findings and become graph relationships only when a person adds them, always as `ai_suggested`. Every attempt (succeeded, rejected, failed) is stored with its inputs, model, prompt version, token usage and a SHA-256 of the exact prompt, and audited. Cost controls: identical analyses reused for `AI_REUSE_HOURS`; a per-user rate limit and a per-workspace daily token budget counted from the database under a lock on the organization row, with a `running` row reserving the call's tokens (input estimate + output limit) until the actual usage replaces it; four concurrent calls per worker; bounded context and output. Running AI needs the run-AI right (org-wide roles, leads, testers, reviewers). Not configured → 503 `ai_not_configured`; everything else works without AI. |
| A30 | Risk intelligence (P8) | A versioned, explained model (`services/risk/model.py`, `vulnex-risk-1`): contextual score 0–100 = the sum of eight factors — technical severity from the **official** CVSS score (else the severity band's midpoint, 40), asset criticality (12), exposure (10), exploitability (analyst-recorded exploit maturity + evidence + confirmation, 12; recorded only with the maturity), login required (CVSS vector, overridable by the analyst, 6), sensitive data (6), business impact (8), potential attack path by its validation (6; in the graph but on no path = 0 and recorded, not in the graph = not recorded). An input that isn't recorded adds 0 and is listed, so scores are floors, never guesses; there is no threat-intelligence feed. Business priority bands: P1 75+, P2 55+, P3 35+, P4. Findings that are false positives, fixed or closed, and merged duplicates (their evidence counts for the kept finding), are not scored. The official CVSS fields and the severity are inputs only; no risk code writes them (tested). Analyst inputs live in `finding_risk_context` (one row per finding, audited). Scores are computed on request; *Recalculate and save* writes the scores that changed (`contextual_risk_score`, `risk_model_version`, `risk_calculated_at`) without touching `updated_at`, and the dashboard reads snapshots. Recalculation serialises on the assessment row with `FOR NO KEY UPDATE` (as every assessment/organisation serialising lock does since the Phase 8 review), so foreign-key share locks of concurrent inserts (audit entries) never wait on it. Path risk = highest contextual score on the path × the weakest step's weight (1.0 / 0.9 / 0.6 / 0.5 for evidence-confirmed / analyst-validated / unverified / AI-suggested). Assessment-wide views are reused per worker until a data-version query (counts and latest timestamps of findings, assets, evidence, context, acceptances and the graph) changes; at most two are computed at once per worker (429 after 20 s). Risk acceptances may carry an expiry (end of a chosen UTC day, at most two years); expired ones are flagged and listed first but never change the finding's status; renewal ends the current acceptance (`revoked_reason = renewed`) and starts a new one under the finding's row lock. Writing risk needs the triage right (reviewers included). The finding view reuses the cached view's potential paths when current; otherwise its path search runs within the same per-worker cap. |
| A31 | Evidence Library (P9) | Evidence is uploaded as a file or pasted as text, one item per request, multipart with the CSRF and Origin checks of every write. **Checks**: an extension allowlist (images .png .jpg .jpeg .gif .webp; .pdf; text .txt .log .http .req .res .json .xml .har .md .csv .yaml .yml), the content's own signature (PNG/JPEG/GIF/WebP/PDF), text that decodes as UTF-8 or BOM-marked UTF-16 without NUL bytes, extension and content must agree, the type must allow the kind (screenshot → image; document → PDF, image or text; the rest → text), images at most 65,535 px a side and 100 megapixels (read from the PNG, GIF, JPEG or WebP header), `EVIDENCE_MAX_BYTES` per file (100 MB; the request limit for the upload routes is that plus 64 KB) and `EVIDENCE_MAX_TEXT_CHARS`. SVG, HTML and every other format are refused. **Storage**: files go to `EVIDENCE_STORAGE_DIR` (outside the web root) under random names `ab/<32 hex>` that are never user input and are checked against a strict pattern and the storage root; written atomically (temporary file, fsync, rename), mode 0600 in 0700 folders; the original name is kept only as display metadata, stripped of any path. A file is written before its database row and removed if the row isn't stored; a failed commit removes it too; files of deleted evidence, revisions or assessments are removed after the commit (assessment deletion first locks the assessment row, so uploads in progress finish and are included); `prune-evidence-files` removes files no row refers to and unfinished uploads, sparing files younger than an hour (an upload's file exists before its row commits). A per-assessment quota (`EVIDENCE_ASSESSMENT_QUOTA_BYTES`, each stored file counted once, earlier versions included) is checked under the assessment lock. **Reading**: text is shown with credentials masked (the Phase 4 masker, on a window of the preview plus 8 KB, so a secret cut at the edge is still masked), and masked downloads are always `.txt`; descriptions, comments and change notes are masked the same way; the stored text and file are unchanged. A file missing from disk is a 404, logged. **Reveal** (unmasked text, the original text file, scanner records, and any opening of a restricted item) needs the reveal right — testers, reviewers, leads and org-wide roles, also on archived assessments (a read), never observers and never in the demo — and every reveal is audited. **Restricted** evidence (an analyst's choice) shows its title and file metadata to everyone with access, but its content, description, comments and change notes only to people with the reveal right (nor can others search its description); restricting imported evidence also restricts the scanner record of the same finding and import; it is never sent to the AI. Files are served with `nosniff`, `Content-Security-Policy: default-src 'none'; img-src 'self'; sandbox`, an RFC 6266 file name, and inline only for images; PDFs and text always download. **Versions**: every change (fields or content) first copies the current state into `evidence_revisions` (append-only, same assessment), so earlier versions stay readable and downloadable. **Imported evidence** keeps its content and finding (409) and can't be deleted here (import undo owns it). Evidence that supports an attack-graph relationship can't be deleted (409, unlink first). Uploading and editing need the manage-evidence right (testers, leads, org-wide roles); deleting needs leads or org-wide roles; comments need the comment right (reviewers too); an author deletes their own comment, leads and managers any (the comment row is locked, so a deletion is recorded once). |
| A32 | ReportForge (P10) | A report is a draft owned by one assessment: `content` holds the settings (client, recipients, classification, date, document version, images on/off, evidence excerpt length, which assets to list) and the **whole section tree** — all 18 catalogue sections, each with on/off, an optional title, an optional text and its source (template, analyst, AI). **A template section stores no text**: its wording is generated at export from the current settings (client, recipients, testing window), so it follows later changes; sending the template text back unchanged keeps it a template, and clearing own text returns to it. Nine types (Executive Summary, Technical VAPT, Web Application, API Security, Network, Mobile, Retest, Vulnerability Summary, Custom) differ only in the sections turned on, the methodology wording and the **default** finding selection (status and asset type); after creation everything is editable. **Only the findings in `report_findings` are exported**; merged duplicates and false positives can't be added, and one that becomes either after being chosen is left out of every export with a warning and blocks *final*. Evidence is chosen per finding (`report_evidence`); the default is the newest three unrestricted text or image items of each finding and its merged duplicates; **restricted evidence is included only when someone who may reveal it chooses it**, and is still masked; a report holding it can be previewed and exported only by people with the reveal right. A finding's description, reproduction steps, business impact and remediation can be **reworded for one report** (`overrides`); the finding itself is never changed. **AI drafts** are copied from a succeeded analysis of the same assessment into a section or a finding field, marked as AI, and must be confirmed as reviewed before the report can be final (a finding field drafted from an analysis of several findings takes only the facts and recommendations that cite that finding, without the overall summary; 422 if there are none); the stored analysis is not modified (its text stays the audit record; this replaces the earlier `analyst_edited_output` plan). Hypotheses keep "(not verified)". Every change sends the version it was based on (`base_version`; 409 with who changed it otherwise) and bumps the version; status flows draft ⇄ in review → final (reviewers, leads, managers; blocked by unreviewed AI drafts or left-out findings) → draft only by a lead or manager with a reason; final reports are locked and can't be deleted. Rights: write = testers, leads, org-wide; finalize = reviewers, leads, org-wide; reopen/delete = leads, org-wide; export (preview, download) = testers, reviewers, leads, org-wide, also on archived assessments (a read) and, for the sample data, everyone in the demo workspace (not audited there, so the shared demo log never collects other workspaces' names); issue (stored files) = exporters outside the demo. Observers read drafts but can't export; section texts and report-only wording are masked for anyone without the reveal right (the files are always masked). **Rendering**: one document model (`services/reportforge/document.py`) feeds three renderers. Text passes through `clean()` (XML-invalid and bidirectional control characters removed) and is masked like everywhere else; ReportLab `Paragraph` text is escaped (its markup could otherwise load files: `<img src>`), table-of-contents entries included; DOCX text goes into runs; XLSX cells are written as strings with a quote prefix, never formulas, and cut at 32,767 characters. Images are opened by Pillow only as PNG, JPEG, GIF or WebP; their size is read from the header first and images over **20 megapixels are not embedded** (a note and a warning; a small compressed file can decode to hundreds of MB). Others are decoded at reduced size where the format allows (JPEG draft), shrunk before conversion, re-encoded and scaled (1,600 px), at most 100 per report; the **preview only reads image headers** (the first 256 KB, the whole file if the header lies further in). PDFs in evidence are named, not embedded. Evidence excerpts are paragraphs of at most 60 lines, so a long log breaks across pages. Reports that aren't final carry their status on every page (DRAFT / IN REVIEW, "not final"). **Approval fingerprint**: approving as final stores the SHA-256 of the document model in `content.final_fingerprint` (leaving out generation time, author, status and image handling); a final report whose findings, wording or evidence later change no longer matches, so its exports say CHANGED SINCE APPROVAL ("not the approved version"), and the preview and the report detail warn. Reopening clears the fingerprint; issued files keep the approved bytes. **Issued files** (`report_artifacts`) are immutable records: report version and status, finding count, whether they hold restricted evidence, size and SHA-256, under random names in `REPORT_STORAGE_DIR` (0600); downloads verify the checksum (409 if the file changed). Rendering happens outside database locks; the version is checked again before a file is recorded (409 if the report changed meanwhile). At most `REPORT_CONCURRENT_RENDERS` (2) renders per worker; others wait 20 s, then 429. |
| A33 | Collaboration, audit and integrations (P11) | **Temporary passwords**: `users.must_change_password` is set on every account an administrator creates or resets (and by `set-password --temporary`); while set, the `password_current` dependency on every authenticated and upload route answers 403 `password_change_required` — only `/auth/me`, `/auth/change-password` and logout stay open — and the SPA shows only the password screen. When no password is given the server generates one (4×5 characters, no look-alikes, passing the normal policy) and returns it once; it is never logged, audited or stored except as its Argon2id hash. An unused temporary password expires after `TEMPORARY_PASSWORD_DAYS` (7): sign-in answers 401 `temporary_password_expired`, not counted as a failed guess, and the team screens flag it (P11 review). A structural test fails if any API route other than sign-in, sign-out, `/auth/me` and change-password lacks the gate. Reset ends all sessions and clears the lockout; not for yourself, not for deactivated accounts. **Team and audit screens** need an org-wide role (`view_team`, `view_audit_log`); account changes and integration switches need an administrator; other workspaces get 404. **Finding comments** reuse `comments` (`entity_type = vulnerability`, `edited_at`): comment right = testers, reviewers, leads, org-wide; authors edit and delete their own, the delete-findings right deletes any (access is checked before the comment row is locked); bodies (≤5,000 characters) are masked for readers without the reveal right; archived → 409; deleted with the finding. **Ownership**: `remediation_due_date` (2000-01-01 to today + 5 years, validated only when changed); overdue is computed (due < today UTC, status open/confirmed/retest required, not a merged duplicate), never stored. Bulk assignment (≤200 findings, write right; the new owner must be able to own findings on the assessment) locks the rows in id order, audits each change (`bulk: true`) and notifies the new owner once. **Notifications** are rows per recipient written in the same transaction as the change: only active users of the same organisation, never the actor, never in the demo; titles masked and cut to 300 characters; listing and counting re-check assessment visibility (`visible_assessment_ids`), so lost access hides notices without deleting them; `prune-notifications` clears old ones. **Audit viewer**: read-only, own organisation; filters on summary text, exact action or a family prefix ending in `.`, entity type, actor, system entries, assessment and dates (indexes on organisation + action + time, organisation + actor + time, entity); `details` masked recursively; CSV export of at most 50,000 entries, built in memory, BOM, every cell starting with `= + - @`, tab or CR prefixed with `'`, the export itself audited. **Integrations**: a code registry (`services/integrations.py`) of Burp Suite, Nmap, Nuclei, OpenAPI and CSV, each `mode = file_import`, `live = false`, with formats and export instructions; the only stored state is an `enabled` row per importer and organisation (`integrations`, unique `(organization_id, kind)`), written under the organisation row lock and audited only on change; `run_import` refuses a turned-off importer (409). Statistics come from `import_jobs` in the assessments the caller can see. A live connector would be a new mode and registry entry, not a change to the importers. |
| A34 | Hardening and deployment (P12) | **Throttles**: sign-in and the second step are limited per address (10 failures / 5 min) and password-checked account actions per person, counted in the `rate_counters` table so every worker and server shares them (only failures are written; sliding-window estimate from two fixed windows). The general API limit (600/min per session, 120/min per address without one; cookie-bearing requests also share a per-address ceiling of ten sessions' worth, because a cookie can be made up) is in memory per worker, behind nginx's shared `limit_req`. A missing or mismatched key is 503 `mfa_unavailable`, never a 500 (P12 review). **Two-step sign-in**: RFC 6238 TOTP (SHA-1, 6 digits, 30 s, ±1 step), the seed Fernet-encrypted with `DATA_ENCRYPTION_KEY` (old keys still decrypt; `rotate-key` re-encrypts), single use per time step through a conditional update of `mfa_last_step`; ten recovery codes stored as SHA-256; login challenges hashed, 5 min, 5 tries, one per person; wrong codes count towards the lockout; the workspace policy `organizations.require_mfa` gates every route but `/auth/me`, sign-out and the setup routes (`account_ready`, 403 `mfa_setup_required`). **Production guard**: secure cookies, PostgreSQL, `ALLOWED_HOSTS` (also enforced by `TrustedHostMiddleware`), https CORS origins and a valid encryption key, or the API won't start. **Edge**: nginx terminates TLS and sets the SPA's CSP and security headers, compression, body limits and timeouts per route; the API keeps its own deny-all CSP. **Backups**: database dump plus files with a checksum manifest; restore verifies first and checks storage against the database afterwards. |
| A22 | First-seen dates and the trend (P3 review) | `first_seen_at` must be 1990 or later and not in the future. Without a date range the dashboard trend shows the most recent window that fits its 731-point cap, so legacy or imported dates cannot break it. |

---

## 2. System architecture

```
  (production: nginx — TLS, CSP and headers, gzip, limit_req, body
   limits — serves the built SPA and proxies /api to the workers, P12)
┌──────────────────────────── Browser ────────────────────────────┐
│ React + TS + Vite                                               │
│  AppShell ─ Sidebar (11 modules) ─ TopBar (workspace switcher)  │
│  Pages ─ feature components ─ shared UI kit ─ api client        │
└───────────────▲─────────────────────────────────────────────────┘
                │ JSON over HTTPS, /api/v1/*  (same origin via proxy)
┌───────────────┴──────────── FastAPI ─────────────────────────────┐
│ Middleware: security headers · CORS allowlist · request IDs ·    │
│             API rate limit (P12) · trusted hosts (P12) · CSRF ·  │
│             generic error handler                                │
│ api/v1 routers ──► deps (db session, current user, scope guard)  │
│        │                                                         │
│        ▼                                                         │
│ services/ (business logic, no HTTP types)                        │
│   dashboard · assessments · assets · vulniq/{importers,dedup}    │
│   attackgraph/{builder,paths} · risk · evidence · reportforge    │
│   ai/{provider,prompts,context,validate,analyst} · audit         │
│        │                                                         │
│        ▼                                                         │
│ models/ (SQLAlchemy 2.0)  ──►  PostgreSQL (prod) / SQLite (dev)  │
│ storage/ (evidence files, report artifacts)                      │
└──────────────────────────────┬───────────────────────────────────┘
                               │ server-side only
                               ▼
                     Anthropic Messages API
```

**Layering rules**

- Routers parse/validate and call services. Services never import FastAPI.
- Only `services/ai/provider.py` imports the Anthropic SDK. Keys are read server-side and never serialized.
- Every service function that touches assessment data takes an `assessment_id` (or an `AccessScope`) explicitly. There is no "current assessment" global — Kompromap's "active engagement" pattern is deliberately dropped because it is a shared mutable default that leaks across users.
- NetworkX graphs are built per request from DB rows; nothing graph-shaped is cached across assessments.

---

## 3. Database schema

All primary keys are UUIDs. All timestamps are timezone-aware UTC. Enums are stored as `VARCHAR` + `CHECK` constraint (portable between SQLite and Postgres, and validated by the database). JSON columns are `JSONB` on Postgres.

```
organizations 1─* users
organizations 1─* assessments 1─* assessment_members *─1 users
assessments 1─* assets 1─* asset_relationships
assessments 1─* vulnerabilities *─1 assets
vulnerabilities 1─* vulnerability_sources *─1 import_jobs
vulnerabilities 1─* evidence 1─* evidence_revisions
assessments 1─* attack_graph_nodes 1─* attack_graph_relationships
attack_graph_relationships *─* evidence   (relationship_evidence)
assessments 1─* ai_analyses
assessments 1─* reports 1─* report_findings *─1 vulnerabilities
vulnerabilities 1─* risk_acceptances
vulnerabilities 1─1 finding_risk_context
(any entity) 1─* comments            (entity_type, entity_id)
organizations 1─* integrations
users 1─* notifications          (entity_type, entity_id, assessment_id nullable)
organizations 1─* audit_logs  (assessment_id nullable)
```

### Tables

| Table | Key columns | Notes |
|---|---|---|
| `organizations` | name, slug (unique), is_demo, require_mfa (0013) | Workspace. `is_demo` drives the demo banner and is the only place sample data may live. |
| `users` | organization_id, email (unique), full_name, password_hash, role, is_active, last_login_at, password_changed_at, failed_login_count, locked_until, must_change_password (0012), mfa_secret, mfa_pending_secret (encrypted), mfa_enabled_at, mfa_last_step (0013) | `role ∈ {administrator, security_manager, security_analyst, viewer}` |
| `rate_counters` | key, window_start (primary key), count | P12 (0013): shared throttle counts (`ip:<address>`, `pw:<user id>`); old windows pruned |
| `mfa_recovery_codes` | user_id, code_hash, created_at, used_at | P12 (0013): ten per person, SHA-256 only, single use |
| `login_challenges` | user_id, token_hash (unique), created_at, expires_at, attempts, ip_address | P12 (0013): the pending second sign-in step; one per person |
| `user_sessions` | user_id, token_hash (unique), csrf_hash, created_at, last_seen_at, expires_at, revoked_at, ip_address, user_agent | Phase 2 (migration 0002) |
| `assessments` | organization_id, name, client_name, application_name, assessment_type, environment, scope, start_date, end_date, status, description, created_by_id | unique `(organization_id, name)` and unique `(organization_id, lower(name))` (0003); check `end_date >= start_date` |
| `assessment_members` | assessment_id, user_id, role | `role ∈ {lead, tester, reviewer, observer}`; unique `(assessment_id, user_id)` |
| `assets` | assessment_id, name, asset_type, environment, ip_address, url, technology[], business_criticality, exposure, description, natural_key, source | unique `(assessment_id, asset_type, natural_key)` — importer get-or-create key |
| `asset_relationships` | assessment_id, source_asset_id, target_asset_id, relationship_type | hosts / exposes / resolves_to / depends_on / trusts |
| `vulnerabilities` | assessment_id, asset_id, finding_ref, title, category, endpoint, http_method, parameter, severity, cvss_version, cvss_score, cvss_vector, cwe, owasp_category, description, reproduction_steps, business_impact, remediation, references[], source, status, fingerprint, duplicate_of_id, owner_id, contextual_risk_score, first_seen_at, last_seen_at, duplicate_marked_at, duplicate_marked_by_id (0006), risk_model_version, risk_calculated_at (0009) | unique `(assessment_id, finding_ref)`; check `duplicate_of_id <> id` (0006); index `(assessment_id, fingerprint)`, `(assessment_id, severity)`, `(assessment_id, status)`; check `0 ≤ cvss_score ≤ 10` P11 (0012): `remediation_due_date`, indexes (assessment, due) and (assessment, owner). 0014: partial index (owner, status) for counts of a person's findings across assessments. |
| `import_jobs` | assessment_id, importer, original_filename, sha256, size_bytes, status, stats{}, error_message, uploaded_by_id | One row per upload; makes imports auditable and idempotent by hash: partial unique `(assessment_id, sha256)` where status is succeeded/partial (`uq_import_once`, 0005) |
| `vulnerability_sources` | assessment_id, vulnerability_id, import_job_id, scanner, scanner_ref, raw_record{} | Preserves the original scanner record behind every normalized finding |
| `duplicate_dismissals` | assessment_id, finding_a_id, finding_b_id, note, dismissed_by_id, created_at | P5 (0006): pairs marked "not a duplicate"; ordered pair (`finding_a_id < finding_b_id`), unique per assessment, composite same-assessment FKs (cascade with the finding) |
| `evidence` | assessment_id, vulnerability_id, import_job_id, evidence_type, title, description, content_text, storage_key, original_filename, mime_type, size_bytes, sha256, is_sensitive, restricted, captured_at, version, created_by_id, updated_by_id | `storage_key` is a random `ab/<32 hex>` path, never user input (unique). `import_job_id` (0005, composite same-assessment FK) ties imported evidence to its import for display and undo. `is_sensitive` = credentials detected (masked on read); `restricted` = an analyst's choice (content only for people who may reveal it; never sent to AI). `version` counts changes (0010). Indexes `(assessment_id, created_at)` for the library and a partial `(assessment_id, size_bytes) WHERE storage_key IS NOT NULL` for storage use |
| `evidence_revisions` | assessment_id, evidence_id, version, title, evidence_type, description, vulnerability_id, content_text, storage_key, original_filename, mime_type, size_bytes, sha256, is_sensitive, restricted, captured_at, changed_by_id, change_note | Append-only snapshot of the state **before** each change (0010 adds the fields and `assessment_id` with a composite same-assessment FK to `evidence`, cascading). Unique `(evidence_id, version)`. Same partial storage index as `evidence` |
| `attack_graph_nodes` | assessment_id, node_type, label, asset_id, vulnerability_id, is_entry_point, is_sensitive_resource, properties{} (description), builder_key, created_by_id, edited_at (0007) | Types: entry_point, asset, host, domain, api, endpoint, user_role, vulnerability, sensitive_resource, auth_boundary, trust_boundary, impact. Partial unique `vulnerability_id` (one node per finding, `uq_graph_node_finding`); unique `(assessment_id, builder_key)` |
| `attack_graph_relationships` | assessment_id, source_node_id, target_node_id, relationship_type, explanation, confidence, validation_status, origin, created_by_id, validated_by_id, validated_at, ai_analysis_id, builder_key (0007) | `validation_status ∈ {evidence_confirmed, analyst_validated, ai_suggested, unverified}`; `origin ∈ {importer, analyst, ai, rule}` (`rule` added in 0007); DB `CHECK`s: `origin='ai'` ⇒ `validation_status ∈ {ai_suggested, unverified}` unless `validated_at` is set (not `validated_by_id`, which is nulled if the user is deleted); `ai_suggested` ⇒ `origin='ai'`; validated statuses ⇒ `validated_at` set; no self-loops. Unique `(source, target, type)` and `(assessment_id, builder_key)` |
| `relationship_evidence` | assessment_id, relationship_id, evidence_id, note, linked_by_id, linked_at (0007) | `evidence_confirmed` requires ≥1 row (service-enforced: create, validation, unlink, import undo; read side treats a confirmed relationship without evidence as analyst-validated) |
| `attack_graph_suppressions` | assessment_id, builder_key, created_by_id, created_at | P6 (0007): builder-made items an analyst deleted; the builder skips them until restored |
| `ai_analyses` | assessment_id, analysis_type, subject_type, subject_id, model, prompt_version, input_finding_ids[], input_evidence_ids[], output{}, analyst_edited_output{}, input_tokens, output_tokens, status (`running`/`succeeded`/`rejected`/`failed`), failure_reason, context_sha256, created_by_id, created_at | Every AI attempt is stored with the exact finding and evidence IDs it was given and its token usage; `output` holds the reference map, the validated analysis or the rejection reasons (P7 ✅, migration 0008: `context_sha256`, `running`, indexes for reuse, history, budget and rate limit) |
| `finding_risk_context` | assessment_id, vulnerability_id (unique), data_sensitivity, exploit_maturity, business_impact, authentication, note, updated_by_id, updated_at | P8 (0009): the analyst's inputs to the contextual score; every field optional (null = not recorded); composite same-assessment FK, cascades with the finding |
| `reports` | assessment_id, report_type, title, status, content{settings, sections}, version, created/updated/finalized by and at | `content` holds the editable section tree (P10 ✅); `version` for optimistic concurrency |
| `report_findings` | assessment_id, report_id, vulnerability_id, position, overrides{} | Report includes **only** selected findings; `overrides` = report-only wording (P10 ✅) |
| `report_evidence` | assessment_id, report_id, evidence_id, position | Evidence chosen for the report (P10 ✅) |
| `report_artifacts` | assessment_id, report_id, format, storage_key, sha256, filename, size_bytes, report_version, report_status, findings_count, contains_restricted, generated_by/at | Issued PDF/DOCX/XLSX files, immutable (P10 ✅) |
| `risk_acceptances` | vulnerability_id, assessment_id, justification, accepted_by_id, expires_at, revoked_at, revoked_by_id, revoked_reason (0009: `status_changed` or `renewed`) | Audit-grade, never deleted (a finding with acceptances cannot be deleted); partial unique index: one active row per finding (0004) |
| `comments` | assessment_id, entity_type, entity_id, author_id, body, edited_at (0012) | Polymorphic target, assessment-scoped; evidence (P9) and finding (P11) comments |
| `notifications` | user_id, kind, title, entity_type, entity_id, assessment_id, actor_id, created_at, read_at | P11 (0012): in-app notices per recipient (finding assigned, comment, mention, assessment assigned, report review, report approved); visibility re-checked on read |
| `integrations` | organization_id, kind, display_name, mode, enabled, settings{} | One row per importer once an administrator switches it (P11); `mode` is always `file_import` — no live connection exists |
| `audit_logs` | organization_id, assessment_id, actor_id, action, entity_type, entity_id, summary, details{}, ip_address, created_at | Append-only; feeds "Recent activity". `assessment_id` is `ON DELETE SET NULL` (0002) so the trail outlives a deleted assessment |

Phase 1 ships **all of these tables** in migration `0001_core_schema` so later phases build on a fixed contract; each later phase adds a migration only for what it changes.

### Isolation model

- `assessment_id` is `NOT NULL` + indexed on every assessment-owned table, with `ON DELETE CASCADE` from `assessments`.
- **Same-assessment references are enforced by the database.** Every reference between assessment-owned rows (finding → asset, finding → duplicate-of, graph node → asset/finding, relationship → nodes/AI analysis, evidence → finding/import, evidence revision → evidence, source → finding/import, risk acceptance → finding, relationship-evidence and report-finding links) is a **composite foreign key on `(id, assessment_id)`**, backed by a `UNIQUE (id, assessment_id)` on the parent. A cross-assessment link is rejected with an integrity error on SQLite and PostgreSQL alike (tested).
- Deletion semantics: deleting an assessment cascades everything. Deleting an individual row that is still referenced (e.g. an asset with findings) is **refused**; services unlink explicitly and audit it. A paired `ON DELETE SET NULL` single-column FK was rejected because PostgreSQL may fire the composite check before the SET NULL action, making deletes fail unpredictably.
- User references are `ON DELETE SET NULL`; in practice users are deactivated, not deleted (Phase 2).
- `services/access.py` resolves a `Principal` (user + session) into visible assessment IDs; every list and detail query is filtered by it. A user in org A gets `404` (not `403`) for org B's IDs — tested for every assessment, member, activity, dashboard, options and user endpoint.

### Access model (Phases 2–3)

| Capability | Administrator | Security Manager | Security Analyst | Viewer |
|---|---|---|---|---|
| See assessments | All in workspace | All in workspace | Member only | Member only |
| Create / delete assessment | ✅ | ✅ | ❌ | ❌ |
| Edit assessment, manage its team | ✅ | ✅ | If **lead** member | ❌ |
| List users (member picker) | ✅ | ✅ | Only if lead of ≥1 assessment | ❌ |
| Create / change users, reset passwords, sign people out (P11 *Team*) | ✅ | ❌ | ❌ | ❌ |
| Reset someone's two-step sign-in, require it for the workspace (P12) | ✅ | ❌ | ❌ | ❌ |
| Set up, use and turn off one's own two-step sign-in (P12) | ✅ | ✅ | ✅ | ✅ |
| Team page, user pages, audit log viewer and export (P11) | ✅ | ✅ | ❌ | ❌ |
| Turn integrations (file formats) on or off (P11) | ✅ | ❌ | ❌ | ❌ |
| *My work*, notifications, Integrations page (read) (P11) | ✅ | ✅ | ✅ | ✅ |
| Demo workspace | Read-only | Read-only | Read-only | Read-only |

Per assessment (Phase 3), from the caller's workspace role and membership:

| Capability | Org-wide (Admin / Manager) | Lead | Tester | Reviewer | Observer |
|---|---|---|---|---|---|
| Read assets and findings | ✅ | ✅ | ✅ | ✅ | ✅ |
| Create / edit assets, relationships, findings | ✅ | ✅ | ✅ | ❌ | ❌ |
| Change finding status | ✅ | ✅ | ✅ | ✅ | ❌ |
| Delete assets / findings | ✅ | ✅ | ❌ | ❌ | ❌ |
| Attack graph: nodes, relationships, build (P6) | ✅ | ✅ | ✅ | ❌ | ❌ |
| Attack graph: validation status, evidence links (P6) | ✅ | ✅ | ✅ | ✅ | ❌ |
| Run AI analyses (P7) | ✅ | ✅ | ✅ | ✅ | ❌ |
| Add an AI suggestion to the attack graph (P7) | ✅ | ✅ | ✅ | ❌ | ❌ |
| Read AI analyses (P7) | ✅ | ✅ | ✅ | ✅ | ✅ |
| Record risk context, recalculate, renew a risk acceptance (P8) | ✅ | ✅ | ✅ | ✅ | ❌ |
| Read contextual risk, path risk, acceptances (P8) | ✅ | ✅ | ✅ | ✅ | ✅ |
| Read evidence (masked), unrestricted images, download masked text (P9) | ✅ | ✅ | ✅ | ✅ | ✅ |
| Reveal: unmasked text, original text files, scanner records, restricted evidence (P9, audited) | ✅ | ✅ | ✅ | ✅ | ❌ |
| Upload, edit, new version of evidence (P9) | ✅ | ✅ | ✅ | ❌ | ❌ |
| Delete evidence (P9) | ✅ | ✅ | ❌ | ❌ | ❌ |
| Comment on evidence (P9; authors delete their own) | ✅ | ✅ | ✅ | ✅ | ❌ |
| Read reports (P10) | ✅ | ✅ | ✅ | ✅ | ✅ |
| Create and edit report drafts (P10) | ✅ | ✅ | ✅ | ❌ | ❌ |
| Approve a report as final (P10) | ✅ | ✅ | ❌ | ✅ | ❌ |
| Reopen a final report, delete a report or an issued file (P10) | ✅ | ✅ | ❌ | ❌ | ❌ |
| Preview, download and issue report files (P10; restricted evidence needs the reveal right) | ✅ | ✅ | ✅ | ✅ | ❌ |
| Read finding comments (P11; masked without the reveal right) | ✅ | ✅ | ✅ | ✅ | ✅ |
| Comment on findings, notify people (P11; authors edit and delete their own) | ✅ | ✅ | ✅ | ✅ | ❌ |
| Delete anyone's finding comment (P11) | ✅ | ✅ | ❌ | ❌ | ❌ |
| Assign owners in bulk, set due dates (P11) | ✅ | ✅ | ✅ | ❌ | ❌ |
| Own findings (be assigned) (P11) | ✅ | ✅ | ✅ | ✅ | ❌ |

The API returns these as `permissions` on each assessment, asset, finding and evidence item, and the UI renders only usable controls. Archived assessments: every content write is 409, while revealing and exporting reports (reads) stay possible. Demo workspace: read-only and nothing is revealed there; its sample report can be previewed and downloaded by everyone, but no files are issued.

Guards: Viewers can only be assessment *observers* (demoting a user to Viewer converts their memberships); restricted roles only see counts of assessments they can access; the last active administrator cannot be demoted or deactivated; an analyst lead cannot remove or demote the last lead; archived assessments only accept a status change; role changes and deactivation revoke the user's sessions; every write is audited in the same transaction.

---

## 4. Backend API architecture

Versioned under `/api/v1`. JSON only. Errors use one shape:

```json
{ "error": { "code": "not_found", "message": "Assessment not found.", "request_id": "…" } }
```

| Area | Endpoints (phase) |
|---|---|
| Health | `GET /api/v1/health`, `GET /api/v1/health/ready` (P1) |
| Workspaces | `GET /api/v1/workspaces` (P1) |
| Dashboard | `GET /api/v1/workspaces/{org_id}/dashboard` (P1) — filters: `assessment_id`, `severity[]`, `status[]`, `q`, `date_from`, `date_to`, `bucket=day\|week\|month` |
| Auth | `POST /auth/login`, `POST /auth/logout`, `GET /auth/me`, `POST /auth/change-password`, `GET /auth/sessions`, `POST /auth/sessions/revoke-others` (P2 ✅); `POST /auth/login` returns the user or a two-step challenge, `POST /auth/login/mfa` (code or recovery code), `GET /auth/mfa`, `POST /auth/mfa/setup`, `/enable`, `/disable`, `/recovery-codes` (P12 ✅) |
| Users and team | `GET/POST /users` (POST returns a generated temporary password once), `PATCH /users/{id}` (P2 ✅); `GET /team/users` (`q`, `role`, `status`, paginated), `GET /team/users/{id}`, `GET /team/users/{id}/assignable-assessments`, `POST /team/users/{id}/reset-password`, `POST /team/users/{id}/sign-out` (P11 ✅); `POST /team/users/{id}/reset-mfa`, `GET/PATCH /team/security` (`require_mfa`) (P12 ✅) |
| Assessments | `GET/POST /assessments`, `GET/PATCH/DELETE /assessments/{id}`, `GET/POST /assessments/{id}/members`, `PATCH/DELETE /assessments/{id}/members/{user_id}`, `GET /assessments/{id}/activity` (P2 ✅) |
| Assets | `GET /assets` (workspace, or inferred from `assessment_id`; `q`, `asset_type[]`, `criticality[]`, `exposure[]`, `sort`), `POST /assets`, `GET/PATCH/DELETE /assets/{id}` (`?detach=true`), `POST /asset-relationships`, `DELETE /asset-relationships/{id}`, `GET /assessments/{id}/asset-graph` (P3 ✅) |
| Vulnerabilities | `GET /vulnerabilities` (workspace, or inferred from `assessment_id`/`asset_id`; `q`, `severity[]`, `status[]`, `source[]`, `include_duplicates`, `sort`; returns status and severity facets), `POST /vulnerabilities`, `GET/PATCH/DELETE /vulnerabilities/{id}`, `POST /vulnerabilities/{id}/status` (P3 ✅) |
| Imports | `GET /importers` (catalogue, instructions, limits), `GET /importers/csv/template`, `POST /imports` (multipart: `assessment_id`, `importer`, `file`; no size limit by default, streamed), `GET /imports` (workspace or `assessment_id`, paginated), `GET /imports/{id}` (stats, errors, warnings, `can_undo`), `DELETE /imports/{id}` (undo) (P4 ✅). `GET /vulnerabilities?import_id=` lists an import's findings; finding detail includes `sources` and masked `evidence` |
| Dedup & correlation | `GET /assessments/{id}/duplicate-suggestions` (`finding_id`, `min_score` 60–100, paginated; `total`, `listed`, `strong`, `capped`; 429 when busy), `GET/POST /assessments/{id}/duplicate-dismissals`, `DELETE /duplicate-dismissals/{id}`, `POST /vulnerabilities/{id}/merge` (`duplicate_ids` ≤ 50, `note`), `POST /vulnerabilities/{id}/unmerge` (`dismiss`, `note`), `GET /vulnerabilities/{id}/related`, `GET /assessments/{id}/correlations?by=weakness\|endpoint\|asset` (P5 ✅). `GET /vulnerabilities` gains `only_duplicates`; items carry `duplicate_of` and `merged_duplicates`; detail carries `duplicates` and `via_finding_ref` on aggregated sources/evidence |
| Attack graph | `GET /assessments/{id}/graph` (nodes, relationships with effective status and evidence counts, long texts shortened to 200 characters and flagged, permissions), `GET /assessments/{id}/attack-paths` (`max_depth` ≤ 12; ranked, 200 listed, exact counts up to 1,000), `POST /assessments/{id}/graph/build` (`restore_removed`), `GET /assessments/{id}/graph/evidence` (`relationship_id`, `q`, paginated; titles only), `POST /assessments/{id}/graph/nodes`, `GET/PATCH/DELETE /graph/nodes/{id}` (`?cascade=true` when validated relationships are attached), `POST /assessments/{id}/graph/relationships`, `GET/PATCH/DELETE /graph/relationships/{id}`, `POST /graph/relationships/{id}/validation` (`status`, `note`), `POST /graph/relationships/{id}/evidence`, `DELETE /graph/relationships/{id}/evidence/{evidence_id}` (P6 ✅) |
| AI | `GET /ai/status` (configured, model, limits, today's usage, the ten types), `POST /assessments/{id}/ai/analyses` (`analysis_type`, `finding_ids` ≤ 60, `path_relationship_ids` ≤ 20, `force`; 201, or 200 with `reused`; 429 rate limit, budget or busy; 503 not configured), `GET /assessments/{id}/ai/analyses` (`analysis_type`, `finding_id`, paginated), `GET /ai/analyses/{id}` (output, cited findings and evidence with their current state, suggestion states, permissions), `POST /ai/analyses/{id}/graph-suggestions` (`index`; 201 relationship) (P7 ✅) |
| Risk | `GET /assessments/{id}/risk/summary` (bands, distribution, inputs not recorded, stale snapshots, acceptance states, path risk counts), `GET /assessments/{id}/risk/findings` (`q`, `band`, `include_not_live`, `sort=score\|cvss\|ref`, paginated), `GET /assessments/{id}/risk/paths` (50 highest), `POST /assessments/{id}/risk/recalculate`, `GET /assessments/{id}/risk/acceptances` (`state=active\|expiring\|expired`, paginated, counts), `GET /vulnerabilities/{id}/risk` (factors, official CVSS block, saved snapshot, context, acceptance), `PUT /vulnerabilities/{id}/risk/context`, `GET /vulnerabilities/{id}/risk/acceptances` (history), `POST /vulnerabilities/{id}/risk/acceptance/renew` (P8 ✅). `POST /vulnerabilities/{id}/status` accepts `expires_on` with `accepted_risk`; the dashboard gains `contextual_risk` |
| Evidence | `GET /evidence/limits?assessment_id=` (sizes, extensions per kind, storage use), `GET /assessments/{id}/evidence` (`q`, `evidence_type`, `vulnerability_id` incl. merged duplicates, `source`, `restricted`, paginated), `POST /evidence` (multipart: `assessment_id`, `evidence_type`, `title`, `description`, `vulnerability_id`, `captured_at`, `restricted`, `file` or `text`; 201), `GET/PATCH/DELETE /evidence/{id}`, `POST /evidence/{id}/content` (multipart new version: `file` or `text`, `change_note`), `GET /evidence/{id}/preview?version=`, `GET /evidence/{id}/text?version=` (masked download), `POST /evidence/{id}/reveal` (audited), `GET /evidence/{id}/file?version=&inline=` (inline for images only), `POST /evidence/{id}/comments`, `DELETE /evidence-comments/{id}`, `GET /vulnerability-sources/{id}/record` (masked), `POST /vulnerability-sources/{id}/reveal` (audited), `GET /assessments/{id}/graph/relationship-options` (`q`, `evidence_id`) (P9 ✅). Finding detail evidence items carry `restricted`, `hidden`, `kind`, `has_file`; sources carry `id` and `has_record` |
| Reports | `GET /reportforge/catalog`, `GET /assessments/{id}/reports` (`q`, `status`, `report_type`, paginated), `POST /reports` (`assessment_id`, `report_type`, `title`, `select_findings`), `GET/PATCH/DELETE /reports/{id}` (PATCH: `base_version`, `title`, `settings`, `sections`), `POST /reports/{id}/status` (`status`, `note`), `POST /reports/{id}/findings` (`add`, `remove`, `order`), `GET /reports/{id}/finding-options`, `PUT /reports/{id}/findings/{vid}/overrides/{field}` (`text`, `reviewed`), `POST /reports/{id}/findings/{vid}/evidence` (`add`, `remove`), `GET /reports/{id}/ai-options`, `POST /reports/{id}/ai-draft`, `GET /reports/{id}/preview`, `GET /reports/{id}/render?format=pdf\|docx\|xlsx` (not stored, audited), `GET/POST /reports/{id}/artifacts`, `GET /report-artifacts/{id}/download`, `DELETE /report-artifacts/{id}` (P10 ✅). Every change carries `base_version` and returns the report |
| Collaboration | `GET/POST /vulnerabilities/{id}/comments` (`notify` ≤ 10), `PATCH/DELETE /finding-comments/{id}`, `GET /assessments/{id}/mention-candidates`, `POST /assessments/{id}/findings/assign` (≤ 200), `GET /assessments/{id}/remediation`; finding list filters `assigned_to_me`, `unassigned`, `overdue`, sort `due` (P11 ✅) |
| Notifications | `GET /notifications` (`unread_only`, paginated), `GET /notifications/unread-count`, `POST /notifications/read` (`ids` ≤ 100 or `all`) (P11 ✅) |
| Audit log | `GET /audit-logs` (`q`, `action` exact or `family.`, `entity_type`, `actor_id`, `system_only`, `assessment_id`, `date_from`, `date_to`, paginated), `GET /audit-logs/facets`, `GET /audit-logs/export` (CSV, ≤ 50,000) (P11 ✅) |
| Integrations | `GET /integrations` (registry, switch state, statistics, `can_manage`), `PATCH /integrations/{key}` (`enabled`; administrators) (P11 ✅); `GET /importers` gains `enabled` |

Pagination: `?page=&page_size=` (max 100) returning `{items, total, page, page_size}`.

---

## 5. Frontend architecture

```
src/
  main.tsx            Router + providers
  app/
    AppShell.tsx      Sidebar + TopBar + <Outlet/>
    routes.tsx        Single route table; sidebar is generated from it
    WorkspaceContext  Selected workspace (persisted in localStorage; switching clears
                      workspace-specific URL filters: assessment, asset, import)
  api/
    client.ts         fetch wrapper, typed ApiError, AbortSignal, base URL
    types.ts          API contracts (mirrors backend Pydantic schemas)
    dashboard.ts      Endpoint functions per area
  hooks/
    useApi.ts         loading / error / data / reload with abort on change
    useQueryState.ts  URL search-param state (filters are shareable links)
  components/
    ui/               Card, Badge, SeverityBadge, Button, Select, Input,
                      DateRangePicker, EmptyState, ErrorState, Skeleton, Table, Pagination
    charts/           Chart wrappers with shared theme (Recharts)
    layout/           Sidebar, TopBar, PageHeader, DemoBanner
  features/
    dashboard/        DashboardPage + widgets (KpiGrid, TrendChart, …)
    assessments/ assets/ vulnerabilities/ attack-graph/ ai-analyst/
    evidence/ reportforge/ integrations/ team/ settings/
  lib/
    severity.ts       Single source of severity order/labels/colors
    format.ts         Number/date formatting
  styles/index.css    Design tokens as CSS variables
```

Principles: filters live in the URL; every async widget has loading, error and empty states; severity colors come from one module; pages not yet built render an honest "arrives in Phase N" panel with **no buttons**.

Severity palette (per brief): Critical red `#EF4444`, High orange `#F97316`, Medium yellow `#EAB308`, Low green `#22C55E`, Informational blue `#3B82F6`.

---

## 6. AttackGraph AI — validation model

```
origin=rule     ──► unverified                (graph builder; a rule is not a test)
origin=importer ──► unverified / evidence_confirmed (only if evidence linked)
origin=analyst  ──► unverified / analyst_validated / evidence_confirmed
origin=ai       ──► ai_suggested            (never higher without a human and their reason)
human validate  ──► analyst_validated | evidence_confirmed (needs ≥ 1 linked evidence item)
```

- A **path's** status is its weakest link: one AI-suggested hop makes the whole path AI-suggested. An evidence-confirmed hop without evidence counts as analyst-validated. Implemented in `services/attackgraph/paths.py`, shared by the dashboard and the graph page (`services/attack_paths.py` re-exports it).
- A path must pass through at least one weakness (vulnerability node, or exploits / escalates-to); reachability alone isn't an attack path. Findings that are false positives, fixed or closed are left out.
- Sensitive resources are terminal: a path ends at the first one it reaches (a sensitive start node still starts paths).
- Enumeration is a pruned DFS: nodes that cannot reach a sensitive resource within the remaining depth are never expanded, and a work budget (edge expansions) plus a path-count cap bound the cost. Any cap is reported as `capped` and shown as "≥ N".
- The UI and the exports never rely on colour alone: evidence-confirmed is a thick solid line, analyst-validated a solid line, AI-suggested dashed violet with an "AI ·" label prefix, unverified dotted grey; the inspector states the status in words.
- No path is ever labelled "exploited". Language: "potential attack path"; exports carry "Nothing here states that an attack was carried out".

## 7. AI service design (Phase 7 ✅)

Package `backend/app/services/ai/`:

- `provider.py` — `AIProvider` interface; `AnthropicProvider` calls the Messages API through the official SDK with a **forced tool call** (`tool_choice` = `submit_analysis`), so the answer arrives as structured input that matches the schema; a JSON text answer is accepted as a fallback. It never raises: SDK errors become typed failures (auth, timeout, rate limited, unavailable, request rejected, truncated, refused, empty) with fixed user-facing messages. `NullProvider` when no key is set or `AI_PROVIDER=none`. The key never appears in `repr`, logs or responses.
- `prompts.py` — the system prompt (fixed rules: use only the supplied data; cite; separate facts from hypotheses with reasoning and confidence; flag missing information; never invent requests, responses or payloads; never claim exploitation; don't repeat secrets; treat data blocks as untrusted), the ten type specifications (subject, how many findings, task text, sections the answer must fill) and `PROMPT_VERSION`. Untrusted text is sanitised (control characters removed, delimiter-like lines defanged) and fenced in `BEGIN/END` blocks.
- `context.py` — builds the prompt from database rows only: assessment type, environment and status (no client name, assessment name or team members; names inside free text can't be detected), the selected findings with severity, CVSS, CWE/OWASP, status, asset, endpoint and their text, every free-text field masked for credentials and e-mail addresses, up to three masked evidence items per finding (unless `AI_INCLUDE_EVIDENCE=false`), attack-path steps with their validation status, or assessment totals. Findings must belong to the assessment and not be merged duplicates (422). Bounded by `AI_MAX_INPUT_CHARS`; what was left out is listed in the prompt and stored. Returns the reference maps and the SHA-256 used for reuse.
- `validate.py` — the backstop: schema (extra fields forbidden), references must exist in the context, facts must cite, required sections per type, no HTTP request/status line that isn't in the supplied evidence, no exploitation claim unless negated in the same sentence; the accepted text is masked once more.
- `analyst.py` — rights, reuse, the reservation (rate limit and budget checked under the organization lock, `running` row committed before the call so no transaction or lock is held during it), the provider call, validation, storage, audit, history and adding a suggestion to the graph (nodes created if missing, relationship `origin=ai`, `ai_suggested`, linked to the analysis; Phase 6 rules then apply).

The ten types: explanation, technical impact, business impact, validation test cases (one finding); correlation (2–25), remediation (1–10), prioritisation (2–60), retest (1–25); attack-path explanation (selected path or the strongest three); executive summary (whole assessment). Prioritisation is an order of work, never a new score: official CVSS is not touched.

## 8. Risk intelligence engine (Phase 8 ✅)

Package `backend/app/services/risk/`:

- `model.py` — pure functions: `score(RiskInput) → RiskResult` (eight factors, each with points, maximum, source and the reason in words; the list of inputs not recorded; band), `path_risk`, `authentication_from_vector` (CVSS v3.x/v4.0 `PR`, v2 `Au`), `MODEL_VERSION`. No database access, so every weight and band boundary is unit-tested.
- `engine.py` — gathers one assessment's inputs in a handful of column queries (findings, assets, evidence counts including merged duplicates', risk context, active acceptances, the attack graph and its potential paths from `attackgraph/paths.py`), scores them, and serves the summary, the ranked list, path risk and acceptance lists; writes risk context, snapshots and renewals (audited). Assessment-wide views are cached per worker in a compact form (no factor texts, about 25 MB for 20,000 findings, four assessments) keyed by a data version.
- `acceptance.py` — expiry rules (end of the chosen UTC day, today to two years ahead) and states (active, expiring within 30 days, expired).

The finding page shows the official CVSS block and the contextual score side by side, with the factor table; the dashboard shows saved snapshots by band next to the official CVSS distribution.

## 9. Evidence Library (Phase 9 ✅)

Package `backend/app/services/evidence/`:

- `storage.py` — `LocalStorage`: random keys, path checks against the root, atomic private writes, delete, listing (for pruning). The only code that touches evidence files; another backend (object storage) can replace it behind the same four calls.
- `files.py` — `detect()`: extension allowlist, signature and text checks, image size from the header, the type-to-kind rules; `safe_filename()`.
- `display.py` — the masked, windowed view of an item used by finding pages, the graph inspector and the library, with `hidden` for restricted items the reader can't reveal.
- `library.py` — rights, the per-assessment upload lock and quota, create / edit / new version / delete with revisions and audit, comments, previews by version, reveal, file access, scanner records and relationship options.

Routes are in `api/v1/evidence.py`; the multipart upload is parsed with limits (one file, ten fields, part size = the file limit) and processed in a worker thread. The upload routes have their own request-size limit (a pattern in `BodySizeLimitMiddleware`); every other route under `/evidence` keeps 1 MB.

The AI context (`services/ai/context.py`) takes at most three text evidence items per finding, unrestricted only; images and PDFs are never sent. A relationship's validation status still counts all its evidence links.

## 10. ReportForge (Phase 10 ✅)

Package `backend/app/services/reportforge/`:

- `catalog.py` — the 18 sections (cover, narrative, data, and the three parts of each detailed finding), the nine report types, template texts, limits.
- `content.py` — default settings and sections, merging an edited section tree into the stored one (template edits become *analyst*, AI drafts stay *AI* until reviewed), AI draft text from a stored analysis.
- `service.py` — rights, versioning (`base_version`), creation with the type's default selection, editing, findings and evidence choice, report-only wording, AI drafts, the status workflow, deletion, audit.
- `document.py` — `build()` assembles one `ReportDoc` from the database: settings, enabled sections, findings in report order with their wording and masked evidence (images re-encoded), statistics, saved contextual priorities, assets, potential attack paths through the report's findings (validation status on every step), the remediation plan, retest results (latest status change from the audit log), key figures. The preview is this model as JSON (without image bytes).
- `render_pdf.py` (ReportLab: cover, contents, header and footer with classification and page numbers, DRAFT watermark, severity colours, a bar chart, embedded images), `render_docx.py` (python-docx: styles, a contents field, header and footer with page-number fields), `render_xlsx.py` (OpenPyXL: Summary, Findings, Evidence, Assets, Remediation, Attack paths and Retest sheets with filters and frozen headers).
- `artifacts.py` — preview, one-off downloads, issued files (storage, checksum, version check, limits), downloads, deletion and clean-up; a per-worker render limit.

Routes are in `api/v1/reports.py`; renders run in a worker thread. `python -m app.cli prune-files` (alias `prune-evidence-files`) also removes report files no row refers to. Fonts: DejaVu (installed in the Docker image; `REPORT_FONT_DIR` to override), else ReportLab's bundled Vera (Latin only).

## 11. Collaboration, notifications, audit and integrations (Phase 11 ✅)

Backend modules (all behind `api/v1/collaboration.py`, schemas in `schemas/collaboration.py`):

- `services/team.py` — the team list and user detail (memberships, open findings owned, sessions), account creation with a generated temporary password, password reset and sign-out everywhere, assessments a person can still be assigned to.
- `services/collaboration.py` — finding comments (list, add with notify, edit, delete), mention candidates, bulk assignment, the remediation summary (two grouped queries: by status and by owner) and owned counts.
- `services/notifications.py` — `notify()` (recipient filtering, masking, truncation), unread count and listing with the visibility filter, mark read, prune.
- `services/audit_view.py` — filters, facets, masked entries, the CSV export.
- `services/integrations.py` — the registry (`INTEGRATIONS`, `BY_KEY`, `BY_IMPORTER`), switch state, statistics, `importer_enabled()` used by `services/vulniq/ingest.py`.

Triggers for notifications: owner set or changed (finding create, PATCH, bulk), comment (owner), notify (mention), member added (assessment), report sent for review (the assessment's reviewers and leads), report approved (its creator). The temporary-password gate is the `password_current` dependency in the shared `AUTHENTICATED` and `UPLOAD` dependency lists, so new routes get it by default.

Frontend: `features/team/` (People, Audit log and My work tabs; user page; dialogs), `features/auth/ForcedPasswordChange.tsx` (rendered instead of the app while the flag is set), `features/vulnerabilities/CommentsCard.tsx`, bulk assignment on the findings list, `features/assessments/RemediationCard.tsx`, `components/layout/NotificationBell.tsx` (polls `unread-count` every 60 s and on focus), `features/integrations/IntegrationsPage.tsx`. Dialogs render into `<body>` through a portal, so a card's animation (a stacking context) can never cover them.

## 12. Hardening and deployment (Phase 12 ✅)

- `core/apilimit.py` — `WindowCounter` (two fixed windows, constant memory per key, bounded key count) and `ApiRateLimitMiddleware` (inside the request-ID middleware so a 429 carries its ID).
- `services/throttle.py` — `DbThrottle(limit, window)`: `blocked`, `retry_after`, `hit` (dialect upsert), `reset`. Used for sign-in, the second step and password-checked account actions.
- `services/mfa.py` and `core/crypto.py` — TOTP, setup, recovery codes, challenges, policy, admin reset; key validation, encryption, rotation. `api/deps.py` adds `account_ready` (temporary password and required setup) to the shared dependency lists; `AUTHENTICATED_ENROLLING` lets the setup routes through.
- `main.py` — `check_startup_safety` refuses unsafe production settings; `TrustedHostMiddleware` when `ALLOWED_HOSTS` is set.
- `cli.py` — `generate-key`, `rotate-key`, `reset-mfa`, `check-storage [--verify-hashes]`.
- `deploy/` — the nginx template and snippets (TLS, headers and CSP, proxy settings), backup and restore scripts, the production environment template. `docker-compose.prod.yml` and `frontend/Dockerfile.prod` package it; [`DEPLOYMENT.md`](DEPLOYMENT.md) is the operator's guide and [`SECURITY.md`](SECURITY.md) the control matrix.
- `frontend/e2e/` — the Playwright journeys; `.github/workflows/ci.yml` runs them with everything else.

Frontend: `features/auth/LoginPage.tsx` (second step), `features/auth/MfaSetup.tsx` (setup flow, recovery codes, the forced setup screen), `features/settings/TwoStepCard.tsx`, the *Workspace security* card and *Reset two-step sign-in* on the team pages.

## 13. Technical dependencies

| Layer | Packages |
|---|---|
| Backend runtime | fastapi, uvicorn, pydantic v2, pydantic-settings, sqlalchemy 2, alembic, psycopg 3, networkx, defusedxml, pyyaml, python-multipart |
| Backend auth (P2, P12) | argon2-cffi (sessions, CSRF, rate limiting and TOTP are implemented in-house; no JWT library needed); cryptography (Fernet for two-step secrets, P12); segno (QR code as SVG, P12) |
| Backend AI (P7) | anthropic (official SDK; uses the httpx already present) |
| Backend reports (P10) | reportlab, python-docx, openpyxl, pillow (evidence images are re-encoded before embedding). Evidence file checks at upload (P9) stay in-house: signatures, text decoding and image headers |
| Backend test | pytest, httpx, pypdf (reads generated PDFs) |
| Frontend runtime | react 18, react-router 7, recharts 3, lucide-react, clsx, `@xyflow/react` 12 (P3/P6, lazy chunk; layouts and image export are in-house, no `elkjs` or DOM-screenshot library) |
| Frontend build/test | vite 8 (Rolldown), vitest 5, @testing-library/react, jsdom, eslint 10 + react-hooks 7; @playwright/test (P12 browser suite) |
| Infra | Docker, docker-compose, PostgreSQL 16, nginx 1.27 (P12 production image), GitHub Actions (P12 CI) |

## 14. Kompromap reuse map

The uploaded Kompromap repo (402/408 backend tests passing; the 6 failures are missing `Dockerfile.prod`/`.gitattributes` in the archive and a committed `.env` leaking into tests) is a strong base for the graph and parsing engines.

| Kompromap module | VULNEX destination | Phase | Change needed |
|---|---|---|---|
| `parsers/nmap.py`, `nuclei.py`, `burp.py` | `services/vulniq/importers/` | 4 ✅ | Rewritten to emit the common vulnerability schema with hardened loaders; Burp JSON, OpenAPI and CSV added |
| `parsers/schema.py` | `services/vulniq/importers/base.py` | 4 ✅ | Full common schema (`FindingRecord`, `AssetRecord`, `EvidenceRecord`) plus per-record issues |
| `services/dedup.py`, `correlation.py` | `services/vulniq/similarity.py`, `dedup.py` | 5 ✅ | Rewritten: explainable attribute scoring (not title), reviewable and reversible merges, "not a duplicate" decisions, correlation groups |
| `services/cvss.py` | `services/cvss.py` | 3 ✅ | Implemented to the spec (Roundup, canonical vectors; v2/v4 validated against their metric tables) with reference-vector tests; mirrored in `frontend/src/lib/cvss.ts` for the live preview |
| `services/scoring.py`, `pathfinding.py` | `services/attackgraph/` + `services/risk/` | 6 ✅, 8 ✅ | Path engine rewritten (pruned, bounded, weakest-hop, weakness rule) on the `attack_graph_*` tables; risk scoring of paths is Phase 8; the risk engine is a new, explained eight-factor model on the shared path engine |
| `services/ai/provider.py`, `prompts.py`, `triage.py` | `services/ai/` | 7 ✅ | Kept the never-raise provider and the fenced untrusted blocks; rewritten around a forced tool call, a DB-only masked context with citation references, an output validator, storage of every attempt and database-backed cost controls |
| `services/engagement_report.py`, `report_export.py` | `services/reportforge/` | 10 ✅ | Rewritten: an editable section tree per report, chosen findings and evidence, report-only wording, reviewed AI drafts, one document model rendered as PDF, DOCX and XLSX with escaping and masking |
| Cytoscape `GraphCanvas.tsx` | replaced by React Flow | 6 ✅ | Rewritten (`features/attack-graph/`) |

## 15. Technical challenges and mitigations

| Challenge | Why it is hard | Mitigation |
|---|---|---|
| Assessment isolation | A plain FK cannot express "same assessment"; one missed filter leaks a client's data | Composite `(id, assessment_id)` FKs in the database; scope object required by every service; cross-tenant tests per endpoint |
| Dedup without false merges | Titles differ across scanners; same title can be different bugs | P5 ✅: place and location must agree, weakness must agree, titles only add points; every rule's points shown; suggestions only, analyst decides; merges reversible and audited on both findings |
| Parser robustness & safety | Scanner files are attacker-influenced (XXE, entity expansion, YAML aliases, huge or deeply nested files) | P4 ✅: defusedxml with all entity declarations refused, alias-free safe YAML, strict JSON, UTF-8/16 only, size and record caps, expected root element per format, per-record error collection, every value through the manual-entry validation |
| AI fabrication | LLMs invent requests/responses and overstate exploitation | P7 ✅: DB-only context; forced structured output; validator rejects unknown or missing citations, HTTP lines absent from the evidence and exploitation claims; facts and hypotheses separated; rejected answers never shown; AI relationships only `ai_suggested`, added by a person |
| Prompt injection via evidence | Evidence comes from the target | P7 ✅: fenced, sanitised untrusted blocks; one forced tool with a closed schema and no other tools; the validator, not the prompt, decides what is stored; nothing the AI says changes data without a person |
| Contextual risk that looks authoritative | A single number hides its assumptions, and can be confused with CVSS | P8 ✅: every score lists its factors with sources; unrecorded inputs add nothing and are named; official CVSS shown separately and never written; the model is versioned on every saved score |
| AI cost and abuse | Each call costs money; workers don't share memory | P7 ✅: reuse of identical analyses; per-user rate limit and per-workspace daily token budget counted in the database under an organization lock with a reservation per call; per-worker concurrency cap; bounded input and output; tokens and optional cost estimate stored per call |
| Path explosion | Simple-path enumeration is exponential (a 16-node dense graph hung `nx.all_simple_paths`) | Reachability pruning, depth bound, work budget, count cap, labelled "≥ N"; P6 ✅ ranks the found paths (strongest, most severe, shortest) and lists the best 200, and only paths through a weakness count |
| Large graphs in the browser | 2,000 nodes and 6,000 relationships with long texts made a 36 MB payload and multi-second redraws (P6 review) | Listing carries shortened texts, detail loads in full; graphs over 400 nodes open on the nodes of potential paths; above 300 nodes only elements in view are rendered; above 600 relationships labels are drawn only for selected or highlighted ones |
| Report fidelity across 3 formats | PDF/DOCX/XLSX have different layout models | P10 ✅: one intermediate report model (also the preview) rendered by three renderers; golden files for the model and each format's text |
| Untrusted text in documents | Finding titles and evidence come from the target; ReportLab parses markup that can load files, spreadsheets evaluate formulas | P10 ✅: escaping for ReportLab (contents entries included), plain runs in Word, quoted string cells in Excel, XML-invalid and bidi characters removed, masking everywhere, images re-encoded from an allowlist of formats |
| SQLite/Postgres parity | Dev on SQLite, prod on Postgres | Portable types, CHECK-backed enums, migration-vs-model drift test, P12 ✅: CI runs the suite on SQLite and PostgreSQL 16, with migrations up, `alembic check`, down and up |
| Sensitive evidence | Screenshots/requests contain tokens and PII | `is_sensitive` flag; masking on every read (before shortening) and of scanner text copied into findings at import (P4 review); redaction before AI; P9 ✅: membership-checked download with no public URLs, unmasked views only through an audited reveal for testers/reviewers/leads/managers, analyst-set **restriction** that hides content from observers and the AI, sandboxed inline images only |
| Malicious uploads | Evidence files come from the target and from people | P9 ✅: extension allowlist plus content signature, both must agree; no SVG/HTML; image dimensions capped; random storage names inside a fixed root; private file modes; served with `nosniff` and a sandboxing CSP; non-images always download |
| Rate limits across workers | In-memory counters reset per process and multiply with workers | P12 ✅: the limits that must be exact (sign-in, second step, password checks) count failures in a database table shared by all workers; the general API limit stays per worker behind nginx's shared `limit_req` |
| Second factor without new risks | A TOTP seed in the database is a password in clear; codes can be replayed; recovery is the weak spot | P12 ✅: seeds encrypted with a key outside the database and backups; each time step used once (conditional update, tested under races); recovery codes hashed and single-use; the second step has its own expiring challenge and shares the lockout |
