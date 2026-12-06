from fastapi import APIRouter, Depends
from sqlalchemy import text
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.db import get_db
from app.core.errors import APIError

router = APIRouter(prefix="/health", tags=["health"])


class ServiceUnavailable(APIError):
    status_code = 503
    code = "service_unavailable"


@router.get("")
def health() -> dict:
    s = get_settings()
    return {"status": "ok", "app": s.app_name, "version": s.app_version}


@router.get("/ready")
def ready(db: Session = Depends(get_db)) -> dict:
    try:
        db.execute(text("SELECT 1"))
    except Exception as exc:  # noqa: BLE001 - report readiness, not internals
        raise ServiceUnavailable("Database is not reachable.") from exc
    return {"status": "ready"}
