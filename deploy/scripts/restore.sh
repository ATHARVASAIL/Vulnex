#!/usr/bin/env bash
# VULNEX restore (Phase 12): replaces the database and the evidence and report
# files with a backup made by backup.sh. Destructive: everything newer than the
# backup is lost. Stop users first (the script stops the web container in
# Docker mode).
#
#   deploy/scripts/restore.sh BACKUP_FOLDER --docker --yes
#   PG…=… EVIDENCE_DIR=… REPORTS_DIR=… deploy/scripts/restore.sh BACKUP_FOLDER --yes
#
# After restoring: the DATA_ENCRYPTION_KEY in use must be the one of the backed
# up system (otherwise two-step sign-in secrets can't be read; reset them with
# "python -m app.cli reset-mfa --email …"). The API applies newer migrations at
# start, so a backup from an older version is upgraded automatically.
set -euo pipefail

SRC=${1:?usage: restore.sh BACKUP_FOLDER [--docker] --yes}
shift
MODE=direct
YES=no
for a in "$@"; do
  case "$a" in
    --docker) MODE=docker ;;
    --yes) YES=yes ;;
    *) echo "unknown option $a" >&2; exit 2 ;;
  esac
done
COMPOSE_FILE=${COMPOSE_FILE:-docker-compose.prod.yml}
dc() { docker compose -f "$COMPOSE_FILE" "$@"; }

echo "Checking $SRC"
(cd "$SRC" && sha256sum --check --quiet MANIFEST.sha256)
cat "$SRC/INFO"
if [ "$YES" != yes ]; then
  echo "This REPLACES the current database and files. Re-run with --yes to proceed." >&2
  exit 1
fi

if [ "$MODE" = docker ]; then
  dc stop web
  # shellcheck disable=SC2016  # expanded inside the container
  dc exec -T db sh -c 'pg_restore -U "$POSTGRES_USER" -d "$POSTGRES_DB" --clean --if-exists --no-owner --single-transaction' < "$SRC/db.dump"
  dc exec -T backend sh -c 'find /var/lib/vulnex/evidence /var/lib/vulnex/reports -mindepth 1 -delete && tar -C /var/lib/vulnex -xzf -' < "$SRC/files.tar.gz"
  dc restart backend
  dc exec -T backend python -m app.cli check-storage --verify-hashes
  dc start web
else
  : "${EVIDENCE_DIR:?set EVIDENCE_DIR}" "${REPORTS_DIR:?set REPORTS_DIR}"
  pg_restore -d "${PGDATABASE:?set PGDATABASE}" --clean --if-exists --no-owner --single-transaction "$SRC/db.dump"
  STAGE=$(mktemp -d)
  tar -C "$STAGE" -xzf "$SRC/files.tar.gz"
  for part in evidence reports; do
    dest=$([ $part = evidence ] && echo "$EVIDENCE_DIR" || echo "$REPORTS_DIR")
    mkdir -p "$dest"
    find "$dest" -mindepth 1 -delete
    cp -a "$STAGE/$part/." "$dest/"
    chmod 700 "$dest"
  done
  rm -rf "$STAGE"
  echo "Restored. Now run: python -m app.cli check-storage --verify-hashes (then restart the API)."
fi
