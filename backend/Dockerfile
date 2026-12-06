FROM python:3.12-slim-bookworm
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /app
# DejaVu fonts: Unicode text in PDF reports (Phase 10).
RUN apt-get update && apt-get install -y --no-install-recommends fonts-dejavu-core \
    && rm -rf /var/lib/apt/lists/*
RUN useradd --create-home --uid 10001 vulnex
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY --chown=vulnex:vulnex . .
# Evidence files (Phase 9) and issued reports (Phase 10): volumes mounted here
# start with this ownership.
RUN mkdir -p /var/lib/vulnex/evidence /var/lib/vulnex/reports /var/lib/vulnex/tmp \
    && chown -R vulnex:vulnex /var/lib/vulnex \
    && chmod 700 /var/lib/vulnex/evidence /var/lib/vulnex/reports /var/lib/vulnex/tmp
USER vulnex
EXPOSE 8000
# Workers: WEB_CONCURRENCY (default 2). Forwarded headers are trusted only
# from FORWARDED_ALLOW_IPS (default 127.0.0.1); the production compose file
# sets it for its private network, where only the nginx container can connect.
HEALTHCHECK --interval=30s --timeout=5s --retries=3 \
  CMD python -c "import os,urllib.request as u; h=(os.environ.get('ALLOWED_HOSTS') or 'localhost').split(',')[0].strip(); u.urlopen(u.Request('http://127.0.0.1:8000/api/v1/health', headers={'Host': h}), timeout=4)" || exit 1
CMD ["sh", "-c", "alembic upgrade head && python -m app.cli bootstrap && exec uvicorn app.main:app --host 0.0.0.0 --port 8000 --workers ${WEB_CONCURRENCY:-2} --proxy-headers --forwarded-allow-ips ${FORWARDED_ALLOW_IPS:-127.0.0.1} --no-server-header"]
