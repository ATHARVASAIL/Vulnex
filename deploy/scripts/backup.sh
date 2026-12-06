#!/usr/bin/env bash
# VULNEX backup (Phase 12): the database plus the evidence and report files,
# with a SHA-256 manifest. One folder per run; old runs are pruned.
#
#   Docker Compose deployment (from the repository root):
#     deploy/scripts/backup.sh --docker
#   Direct install (PostgreSQL reachable, files on this machine):
#     PGHOST=… PGUSER=… PGPASSWORD=… PGDATABASE=… \
#     EVIDENCE_DIR=/var/lib/vulnex/evidence REPORTS_DIR=/var/lib/vulnex/reports \
#     deploy/scripts/backup.sh
#
# Settings (environment): BACKUP_DIR (default ./backups), RETENTION_DAYS
# (default 14; 0 keeps everything), COMPOSE_FILE (default docker-compose.prod.yml).
#
# Not included, on purpose: DATA_ENCRYPTION_KEY and the .env file. Back them up
# separately (a password manager or secrets vault); a backup is useless for
# two-step sign-in without the key, and the key must not travel with the data.
#
# Consistency: the database dump is a consistent snapshot; files are copied
# right after it. A file written in between is extra (prune-files removes it);
# run "python -m app.cli check-storage" after a restore to confirm nothing is
# missing.
set -euo pipefail
umask 077

MODE=direct
[ "${1:-}" = "--docker" ] && MODE=docker
BACKUP_DIR=${BACKUP_DIR:-./backups}
RETENTION_DAYS=${RETENTION_DAYS:-14}
COMPOSE_FILE=${COMPOSE_FILE:-docker-compose.prod.yml}
STAMP=$(date -u +%Y%m%dT%H%M%SZ)
OUT="$BACKUP_DIR/vulnex-$STAMP"
mkdir -p "$OUT"
trap 'echo "Backup FAILED; removing the incomplete $OUT" >&2; rm -rf "$OUT"' ERR

dc() { docker compose -f "$COMPOSE_FILE" "$@"; }

echo "Backing up to $OUT ($MODE)"
if [ "$MODE" = docker ]; then
  # shellcheck disable=SC2016  # expanded inside the container
  dc exec -T db sh -c 'pg_dump -U "$POSTGRES_USER" -d "$POSTGRES_DB" -Fc --no-owner' > "$OUT/db.dump"
  dc exec -T backend tar -C /var/lib/vulnex -czf - evidence reports > "$OUT/files.tar.gz"
  # shellcheck disable=SC2016
  DB_VERSION=$(dc exec -T db sh -c 'psql -U "$POSTGRES_USER" -d "$POSTGRES_DB" -Atc "select version_num from alembic_version"' 2>/dev/null || true)
else
  : "${EVIDENCE_DIR:?set EVIDENCE_DIR}" "${REPORTS_DIR:?set REPORTS_DIR}"
  pg_dump -Fc --no-owner > "$OUT/db.dump"
  STAGE=$(mktemp -d)
  ln -s "$(realpath "$EVIDENCE_DIR")" "$STAGE/evidence"
  ln -s "$(realpath "$REPORTS_DIR")" "$STAGE/reports"
  tar -C "$STAGE" -czhf "$OUT/files.tar.gz" evidence reports
  rm -rf "$STAGE"
  DB_VERSION=$(psql -Atc "select version_num from alembic_version" 2>/dev/null || true)
fi

# A dump that can't be listed is not a backup.
if [ "$MODE" = docker ]; then
  dc exec -T db pg_restore --list < "$OUT/db.dump" > /dev/null
else
  pg_restore --list "$OUT/db.dump" > /dev/null
fi
tar -tzf "$OUT/files.tar.gz" > /dev/null

{
  echo "created_utc=$STAMP"
  echo "mode=$MODE"
  echo "schema_revision=${DB_VERSION:-unknown}"
  echo "db_dump_bytes=$(wc -c < "$OUT/db.dump")"
  echo "files_archive_bytes=$(wc -c < "$OUT/files.tar.gz")"
} > "$OUT/INFO"
(cd "$OUT" && sha256sum db.dump files.tar.gz INFO > MANIFEST.sha256)
trap - ERR
echo "Done: $(du -sh "$OUT" | cut -f1) in $OUT"

if [ "$RETENTION_DAYS" -gt 0 ]; then
  find "$BACKUP_DIR" -maxdepth 1 -type d -name 'vulnex-*' -mtime +"$RETENTION_DAYS" -print -exec rm -rf {} + \
    | sed 's/^/Removed old backup /'
fi
