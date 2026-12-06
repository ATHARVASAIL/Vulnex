# Deploying VULNEX

_Phase 12 · 2026-12-06_

This guide sets up VULNEX on one Linux server with Docker Compose. The stack has three services:
- PostgreSQL;
- the API (production mode, several workers);
- nginx, which terminates TLS, serves the app and proxies `/api`.

Only nginx is reachable from outside. Read `docs/SECURITY.md` for the controls this configuration relies on.

> **Tested here vs. not.** The nginx configuration, the production settings, the backup and restore scripts and the browser journeys were run on a test machine: nginx 1.24 with TLS, PostgreSQL 16 and the API with two workers. The **container images could not be built in that environment**, because Docker Hub isn't reachable from it. The Dockerfiles and compose files are validated, and CI builds the images and checks the nginx configuration inside them (`.github/workflows/ci.yml`, `deploy-config` job). Build and run them once on a staging server before going live.

## 1. Requirements

- A Linux server with Docker Engine 24+ and the Compose plugin, at least 2 CPUs and 4 GB RAM (more for large imports and reports), and disk space for the database and evidence.
- A DNS name for the server (`VULNEX_HOST`, e.g. `vulnex.example.com`).
- A TLS certificate for that name (Let's Encrypt or your own CA).
- Outbound internet only if you use the AI Security Analyst (Anthropic API). Everything else works offline.
- An encrypted disk or volume for `/var/lib/docker`. The database and evidence hold client weaknesses and secrets.

## 2. Configure

```bash
git clone <your copy of the repository> vulnex && cd vulnex
cp deploy/.env.production.example .env && chmod 600 .env
```

Fill in `.env`:

| Setting | Value |
|---|---|
| `VULNEX_HOST` | the public host name |
| `POSTGRES_PASSWORD` | a long random value: `openssl rand -base64 32` |
| `DATA_ENCRYPTION_KEY` | `docker compose -f docker-compose.prod.yml run --rm --no-deps backend python -m app.cli generate-key`. **Store a copy in your password manager**; backups don't contain it |
| `WEB_CONCURRENCY` | API workers (2 for small teams; each uses about 150–350 MB under load) |
| `ANTHROPIC_API_KEY` | optional; see §8 |

The API refuses to start in production without:
- secure cookies;
- PostgreSQL;
- `ALLOWED_HOSTS`;
- https origins;
- a valid `DATA_ENCRYPTION_KEY`.

The compose file sets all of these from `VULNEX_HOST` and `.env`.

## 3. TLS certificate

nginx reads `deploy/certs/fullchain.pem` and `deploy/certs/privkey.pem` (mounted read-only). The folder is git-ignored.

**Let's Encrypt (certbot on the host).** Before the first start, port 80 must be free:

```bash
sudo certbot certonly --standalone -d vulnex.example.com
sudo install -m 644 /etc/letsencrypt/live/vulnex.example.com/fullchain.pem deploy/certs/fullchain.pem
sudo install -m 600 /etc/letsencrypt/live/vulnex.example.com/privkey.pem deploy/certs/privkey.pem
```

**Renewals.** nginx serves `/.well-known/acme-challenge/` from the `acme` volume, so use certbot's webroot mode against that volume. Or use `--standalone` with a short `docker compose stop web`. Then copy the files again and run `docker compose -f docker-compose.prod.yml exec web nginx -s reload`. Put this in a cron job or a certbot deploy hook.

**Your own CA.** Place the chain (server certificate first) and the key in the same two files.

The configuration uses Mozilla's "intermediate" profile: TLS 1.2 and 1.3, HSTS for two years, and HTTP redirected to HTTPS. Connections for any other host name are refused at the TLS handshake. Only IPv4 listeners are configured; to serve IPv6, add `listen [::]:443 ssl;` and `listen [::]:80;` beside the existing ones in `deploy/nginx/vulnex.conf.template`.

## 4. Start

```bash
docker compose -f docker-compose.prod.yml up -d --build
docker compose -f docker-compose.prod.yml ps        # db and backend healthy, web running
```

The API applies database migrations and creates the workspace on start (`alembic upgrade head && python -m app.cli bootstrap`).

Create the first administrator. There is no public sign-up:

```bash
docker compose -f docker-compose.prod.yml exec backend \
  python -m app.cli create-user --email you@example.com --name "Your Name" --password-stdin
```

Then sign in at `https://VULNEX_HOST` and:
- Turn on two-step sign-in for your account (*Settings*).
- Create the team (*Team Management*): new accounts get a temporary password valid for 7 days.
- Consider *Require two-step sign-in* for the workspace.
- Optional: `python -m app.cli seed-demo` adds a clearly labelled demo workspace with sample data.

## 5. What the web server does

`deploy/nginx/vulnex.conf.template`, rendered by the nginx image with `VULNEX_HOST` and `VULNEX_API_UPSTREAM`:

| Area | Setting |
|---|---|
| Headers on the app | `Content-Security-Policy` (own scripts and styles only, no framing, images also from `data:`/`blob:`), HSTS, `nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, `Permissions-Policy`, COOP, CORP. The API adds its own deny-all CSP and `no-store` |
| Caching | Hashed assets for a year; `index.html` and app routes not cached |
| Compression | gzip for the app and API answers (tokens travel only in `SameSite=Strict` cookies, so BREACH-style guessing from another site isn't possible) |
| Body limits | 1 MB by default; **no limit for scanner imports** (streamed to the API without nginx buffering, up to an hour to process; the API enforces `IMPORT_MAX_BYTES` if you set one); 101 MB for evidence uploads |
| Upload space | Imports are spooled to the `uploads` volume (`TMPDIR=/var/lib/vulnex/tmp`), not to the RAM-backed `/tmp`; keep as much free disk as your largest scanner export |
| Timeouts | 120 s by default; 300 s for imports, AI analyses, report rendering and the audit export |
| Rate limits (per client address, shared by all workers) | sign-in 30 a minute (bursts of 20, so an office behind one address can sign in together); API 20 a second (bursts of 60); 50 connections |
| Error answers | Errors nginx itself produces on `/api` (request too large, rate limited, API unreachable) answer in the API's JSON error shape with `Retry-After` where it helps, so the app shows a readable message. Unknown host names are refused: plain HTTP connections closed, TLS handshakes rejected |
| Forwarded address | `X-Forwarded-For` is **replaced** with the connecting address, so the API's per-address throttles can't be dodged by a forged header |

If you put another proxy or load balancer in front, preserve the client address. Use nginx's `real_ip` module with your proxy's addresses, otherwise every request appears to come from the proxy and shares one rate-limit bucket.

## 6. Backups

`deploy/scripts/backup.sh` writes one folder per run. It contains:
- `db.dump` (`pg_dump -Fc`);
- `files.tar.gz` (evidence and issued reports);
- `INFO` (time and schema revision);
- `MANIFEST.sha256`.

The script checks that the dump and the archive can be read, and deletes runs older than `RETENTION_DAYS` (default 14). Folders are private (mode 700, files 600).

```bash
deploy/scripts/backup.sh --docker                    # from the repository root
BACKUP_DIR=/srv/backups RETENTION_DAYS=30 deploy/scripts/backup.sh --docker
```

Schedule it, for example daily at 02:30, with cron for the user that runs Docker:

```
30 2 * * * cd /opt/vulnex && BACKUP_DIR=/srv/backups deploy/scripts/backup.sh --docker >> /var/log/vulnex-backup.log 2>&1
```

Copy the backup folder off the server (another region or offline storage). **The encryption key and `.env` are not in the backup on purpose.** Keep them in your password manager or secrets vault.

### Restore

```bash
deploy/scripts/restore.sh /srv/backups/vulnex-20261206T023000Z --docker --yes
```

The script:
1. Verifies the manifest and refuses a damaged backup.
2. Stops the web server.
3. Replaces the database and the files.
4. Restarts the API (which applies any newer migrations).
5. Runs `check-storage --verify-hashes`, which confirms every evidence and report file the database refers to is present and unchanged.
6. Starts the web server again.

Everything after the backup is lost. Restore with the **same** `DATA_ENCRYPTION_KEY`. Otherwise two-step sign-in secrets can't be read, and each affected person needs `python -m app.cli reset-mfa --email …`.

Rehearse a restore on a spare server at least once a quarter.

## 7. Operations

| Task | Command (prefix with `docker compose -f docker-compose.prod.yml exec backend`) |
|---|---|
| Health | `curl -s https://VULNEX_HOST/api/v1/health` (also `/health/ready` checks the database) |
| Logs | `docker compose -f docker-compose.prod.yml logs -f backend web` |
| Upgrade | `git pull && docker compose -f docker-compose.prod.yml up -d --build` (migrations run on start; take a backup first) |
| Reset a password | `python -m app.cli set-password --email … --temporary` (or from the user's page) |
| Lost phone (two-step) | `python -m app.cli reset-mfa --email …` (or from the user's page) |
| Rotate the encryption key | put the old key in `DATA_ENCRYPTION_OLD_KEYS`, the new one in `DATA_ENCRYPTION_KEY`, restart, run `python -m app.cli rotate-key`, then remove the old key and restart |
| Clean up storage | `python -m app.cli prune-files --dry-run`, then without `--dry-run` |
| Check storage | `python -m app.cli check-storage --verify-hashes` |
| Old notifications | `python -m app.cli prune-notifications --days 180` (schedule monthly) |

Monitor:
- the health endpoint;
- disk space (database, evidence, backups);
- certificate expiry;
- `auth.login_failed` and `auth.mfa_*` entries in the audit log (*Team Management → Audit log*, exportable as CSV).

## 8. AI Security Analyst (optional)

The backend sits on an internal Docker network with no route to the internet. To use AI:
1. Set `ANTHROPIC_API_KEY` in `.env`.
2. Add the `public` network to the `backend` service in `docker-compose.prod.yml`.

Finding text and masked evidence are then sent to Anthropic; restricted evidence never is. Set `AI_INCLUDE_EVIDENCE=false` to send findings only. Without a key, everything else works and the AI pages say so.

## 9. Hardening checklist

- [ ] `.env` mode 600, not in version control; the encryption key stored separately
- [ ] TLS certificate valid; renewal automated
- [ ] Firewall: only 80 and 443 open (SSH restricted to your addresses)
- [ ] Encrypted disk for Docker volumes and backups
- [ ] Daily backups copied off the server; a restore rehearsed
- [ ] Every administrator uses two-step sign-in; consider requiring it for the workspace
- [ ] Monitoring for health, disk and certificate expiry
- [ ] Docker and the host OS kept updated; images rebuilt for security updates (`docker compose … build --pull`)
