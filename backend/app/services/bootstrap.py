"""First-run setup: make sure a real (non-demo) workspace exists."""

from __future__ import annotations

import re

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import Organization


def slugify(name: str) -> str:
    slug = re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-")
    return slug[:80] or "workspace"


def ensure_default_workspace(db: Session, name: str = "My Organization") -> Organization:
    existing = db.scalar(select(Organization).where(Organization.is_demo.is_(False)).limit(1))
    if existing is not None:
        return existing
    base = slugify(name)
    slug, n = base, 2
    while db.scalar(select(Organization.id).where(Organization.slug == slug)) is not None:
        slug, n = f"{base}-{n}", n + 1
    org = Organization(name=name, slug=slug, is_demo=False)
    db.add(org)
    db.flush()
    return org
