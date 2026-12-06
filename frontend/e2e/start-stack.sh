#!/usr/bin/env bash
# A fresh local stack for the browser journeys: SQLite, migrated, three
# accounts, the demo workspace, the API on :8000 and Vite on :5173.
#   PYTHON=path/to/venv/bin/python e2e/start-stack.sh
# Data lives in ${E2E_DATA:-/tmp/vulnex-e2e}; it is wiped on every start.
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
BACKEND="$HERE/../../backend"
FRONTEND="$HERE/.."
PY=${PYTHON:-python}
DATA=${E2E_DATA:-/tmp/vulnex-e2e}
pkill -f "uvicorn app.main:app --host 127.0.0.1 --port 8000" 2>/dev/null || true
pkill -f "vite --host 127.0.0.1 --port 5173" 2>/dev/null || true
sleep 1
rm -rf "$DATA" && mkdir -p "$DATA"
export DATABASE_URL="sqlite:///$DATA/e2e.db" ENVIRONMENT=development SESSION_COOKIE_SECURE=false \
  CORS_ORIGINS=http://127.0.0.1:5173 EVIDENCE_STORAGE_DIR="$DATA/evidence" REPORT_STORAGE_DIR="$DATA/reports" \
  DATA_ENCRYPTION_KEY="${DATA_ENCRYPTION_KEY:-$("$PY" -c 'import base64,os;print(base64.urlsafe_b64encode(os.urandom(32)).decode())')}" \
  AI_PROVIDER=none
cd "$BACKEND"
"$PY" -m alembic upgrade head > "$DATA/migrate.log" 2>&1
"$PY" -m app.cli bootstrap --name "Acme Security" > /dev/null
echo "admin passphrase 2026!" | "$PY" -m app.cli create-user --email ada@acme.test --name "Ada Admin" --password-stdin > /dev/null
echo "analyst passphrase 2026" | "$PY" -m app.cli create-user --email tom@acme.test --name "Tom Tester" --role security_analyst --password-stdin > /dev/null
echo "viewer passphrase 2026" | "$PY" -m app.cli create-user --email val@acme.test --name "Val Viewer" --role viewer --password-stdin > /dev/null
"$PY" -m app.cli seed-demo > /dev/null
nohup "$PY" -m uvicorn app.main:app --host 127.0.0.1 --port 8000 > "$DATA/api.log" 2>&1 &
cd "$FRONTEND"
nohup npx vite --host 127.0.0.1 --port 5173 > "$DATA/vite.log" 2>&1 &
for _ in $(seq 1 60); do
  curl -sf http://127.0.0.1:5173/ > /dev/null && curl -sf http://127.0.0.1:8000/api/v1/health > /dev/null && break
  sleep 1
done
echo "e2e stack ready: http://127.0.0.1:5173"
