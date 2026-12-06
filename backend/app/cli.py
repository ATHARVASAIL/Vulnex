"""Operational commands.

    python -m app.cli bootstrap [--name "Acme Security"]
    python -m app.cli create-user --email a@b.c --name "Ana" --role administrator
          [--workspace <slug>] [--password-stdin]
    python -m app.cli seed-demo

There is no public sign-up: the first administrator is created here, and
administrators create everyone else (API now, UI in Phase 11).
"""

from __future__ import annotations

import argparse
import getpass
import sys
import time

from sqlalchemy import func, select

from app.core.db import SessionLocal
from app.core.errors import APIError
from app.models import Organization, User
from app.models.enums import UserRole
from app.services.auth import admin_set_password, create_user
from app.services.bootstrap import ensure_default_workspace
from app.services.demo_seed import seed_demo_workspace


def _read_password(from_stdin: bool) -> str:
    if from_stdin:
        return sys.stdin.readline().rstrip("\r\n")  # Windows pipes end lines with CRLF
    first = getpass.getpass("Password: ")
    if first != getpass.getpass("Repeat password: "):
        raise SystemExit("Passwords do not match.")
    return first


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="vulnex")
    sub = parser.add_subparsers(dest="cmd", required=True)
    b = sub.add_parser("bootstrap", help="Create the default (real) workspace if none exists.")
    b.add_argument("--name", default="My Organization")
    u = sub.add_parser("create-user", help="Create a user with a password.")
    u.add_argument("--email", required=True)
    u.add_argument("--name", required=True)
    u.add_argument(
        "--role", choices=[r.value for r in UserRole], default=UserRole.ADMINISTRATOR.value
    )
    u.add_argument("--workspace", help="Workspace slug (default: the first non-demo workspace).")
    u.add_argument("--password-stdin", action="store_true", help="Read the password from stdin.")
    r = sub.add_parser(
        "set-password", help="Reset a user's password (clears lockout, ends sessions)."
    )
    r.add_argument("--email", required=True)
    r.add_argument("--password-stdin", action="store_true", help="Read the password from stdin.")
    r.add_argument(
        "--temporary",
        action="store_true",
        help="The person must choose their own password at the next sign-in.",
    )
    sub.add_parser("seed-demo", help="(Re)build the clearly-labelled demo workspace.")
    sub.add_parser(
        "generate-key", help="Print a new DATA_ENCRYPTION_KEY (keep it secret; back it up)."
    )
    cs = sub.add_parser(
        "check-storage",
        help="Check that every evidence and report file the database refers to exists "
        "(after a restore, for example). Exit code 1 if any is missing or altered.",
    )
    cs.add_argument(
        "--verify-hashes", action="store_true", help="Also compare each file's SHA-256."
    )
    sub.add_parser(
        "rotate-key",
        help="Re-encrypt stored secrets with DATA_ENCRYPTION_KEY (the previous key must be "
        "in DATA_ENCRYPTION_OLD_KEYS).",
    )
    m = sub.add_parser(
        "reset-mfa", help="Turn off a user's two-step sign-in (lost phone); ends their sessions."
    )
    m.add_argument("--email", required=True)
    n = sub.add_parser(
        "prune-notifications", help="Delete in-app notifications older than a number of days."
    )
    n.add_argument("--days", type=int, default=180, help="Keep this many days (default 180).")
    g = sub.add_parser(
        "prune-files",
        aliases=["prune-evidence-files"],
        help="Delete stored evidence and report files that no database row refers to "
        "(left by a crash between writing a file and its row).",
    )
    g.add_argument("--dry-run", action="store_true", help="Only list them.")
    g.add_argument(
        "--min-age-minutes",
        type=int,
        default=60,
        help="Leave files younger than this alone: an upload or a report writes its file "
        "just before its row is committed (default 60).",
    )
    args = parser.parse_args(argv)
    if args.cmd == "generate-key":  # no database needed
        from app.core.crypto import generate_key

        print(generate_key())
        return 0

    with SessionLocal() as db:
        if args.cmd == "bootstrap":
            org = ensure_default_workspace(db, args.name)
            db.commit()
            print(f"Workspace ready: {org.name} ({org.slug})")
        elif args.cmd == "create-user":
            stmt = select(Organization).where(Organization.is_demo.is_(False))
            if args.workspace:
                stmt = select(Organization).where(Organization.slug == args.workspace)
            org = db.scalar(stmt.order_by(Organization.created_at))
            if org is None:
                print(
                    "No such workspace. Run `python -m app.cli bootstrap` first.", file=sys.stderr
                )
                return 1
            password = _read_password(args.password_stdin)
            try:
                user = create_user(
                    db,
                    org,
                    email=args.email,
                    full_name=args.name,
                    role=UserRole(args.role),
                    password=password,
                    actor=None,
                )
            except APIError as exc:
                msgs = [d["msg"] for d in exc.details] if isinstance(exc.details, list) else []
                print(" ".join([exc.message, *msgs]), file=sys.stderr)
                return 1
            db.commit()
            print(f"Created {user.role.value} {user.email} in {org.name}")
        elif args.cmd == "set-password":
            user = db.scalar(
                select(User).where(func.lower(User.email) == args.email.strip().lower())
            )
            if user is None:
                print("No such user.", file=sys.stderr)
                return 1
            try:
                n = admin_set_password(
                    db,
                    user,
                    _read_password(args.password_stdin),
                    actor=None,
                    temporary=args.temporary,
                )
            except APIError as exc:
                msgs = [d["msg"] for d in exc.details] if isinstance(exc.details, list) else []
                print(" ".join([exc.message, *msgs]), file=sys.stderr)
                return 1
            db.commit()
            print(f"Password reset for {user.email}; {n} session(s) signed out.")
        elif args.cmd == "check-storage":
            return _check_storage(db, verify=args.verify_hashes)
        elif args.cmd == "reset-mfa":
            from app.services.mfa import admin_reset

            user = db.scalar(
                select(User).where(func.lower(User.email) == args.email.strip().lower())
            )
            if user is None:
                print("No such user.", file=sys.stderr)
                return 1
            try:
                n = admin_reset(db, None, user, ip=None)
            except APIError as exc:
                print(exc.message, file=sys.stderr)
                return 1
            db.commit()
            print(f"Two-step sign-in turned off for {user.email}; {n} session(s) signed out.")
        elif args.cmd == "rotate-key":
            from app.core import crypto

            if not crypto.available():
                print("DATA_ENCRYPTION_KEY is not set or not valid.", file=sys.stderr)
                return 1
            changed = 0
            try:
                for user in db.scalars(
                    select(User).where(
                        User.mfa_secret.is_not(None) | User.mfa_pending_secret.is_not(None)
                    )
                ):
                    if user.mfa_secret:
                        user.mfa_secret = crypto.rotate(user.mfa_secret)
                    if user.mfa_pending_secret:
                        user.mfa_pending_secret = crypto.rotate(user.mfa_pending_secret)
                    changed += 1
            except crypto.DecryptionFailed as exc:
                db.rollback()
                print(f"{exc} Add the previous key to DATA_ENCRYPTION_OLD_KEYS.", file=sys.stderr)
                return 1
            db.commit()
            print(f"Re-encrypted the two-step sign-in secrets of {changed} account(s).")
        elif args.cmd == "prune-notifications":
            from app.services.notifications import prune

            if args.days < 1:
                print("--days must be at least 1.", file=sys.stderr)
                return 1
            removed = prune(db, days=args.days)
            db.commit()
            print(f"Deleted {removed} notification(s) older than {args.days} days.")
        elif args.cmd == "seed-demo":
            from app.services.evidence.library import remove_files
            from app.services.reportforge.artifacts import remove_files as remove_report_files

            org, old_files = seed_demo_workspace(db, return_old_files=True)
            db.commit()
            remove_files(old_files.evidence)
            remove_report_files(old_files.reports)
            print(f"Demo workspace seeded: {org.name} ({org.slug})")
        elif args.cmd in ("prune-files", "prune-evidence-files"):
            from app.models import ReportArtifact
            from app.services.evidence.library import referenced_keys
            from app.services.evidence.storage import get_storage
            from app.services.reportforge.artifacts import get_report_storage

            cutoff = time.time() - max(args.min_age_minutes, 0) * 60
            stores = [
                ("evidence", get_storage(), lambda: referenced_keys(db)),
                (
                    "report",
                    get_report_storage(),
                    lambda: set(db.scalars(select(ReportArtifact.storage_key))),
                ),
            ]
            verb = "would delete " if args.dry_run else "deleted "
            for label, storage, referenced in stores:
                # Files are listed before the rows are read, so a file whose row is
                # committed in between is seen as referenced; the age limit covers
                # uploads and reports still being written.
                old_files = [k for k, mtime in storage.entries() if mtime < cutoff]
                used = referenced()
                orphans = [k for k in old_files if k not in used]
                temporaries = storage.stale_temporaries(cutoff)
                for k in orphans:
                    print(f"{verb}{label} file {k}")
                    if not args.dry_run:
                        storage.delete(k)
                for path in temporaries:
                    print(f"{verb}{label} file {path.parent.name}/{path.name} (unfinished write)")
                    if not args.dry_run:
                        path.unlink(missing_ok=True)
                print(
                    f"{label.capitalize()} storage: {len(orphans)} unreferenced file(s) and "
                    f"{len(temporaries)} unfinished write(s) "
                    f"{'found' if args.dry_run else 'deleted'}."
                )
    return 0


def _check_storage(db, *, verify: bool) -> int:
    """Rows whose file is missing (or, with --verify-hashes, changed), and files
    no row refers to. Reads every file when verifying."""
    import hashlib

    from app.models import Evidence, EvidenceRevision, ReportArtifact
    from app.services.evidence.storage import get_storage
    from app.services.reportforge.artifacts import get_report_storage

    checks = [
        (
            "evidence",
            get_storage(),
            [
                *db.execute(
                    select(Evidence.storage_key, Evidence.sha256).where(
                        Evidence.storage_key.is_not(None)
                    )
                ),
                *db.execute(
                    select(EvidenceRevision.storage_key, EvidenceRevision.sha256).where(
                        EvidenceRevision.storage_key.is_not(None)
                    )
                ),
            ],
        ),
        (
            "report",
            get_report_storage(),
            list(db.execute(select(ReportArtifact.storage_key, ReportArtifact.sha256))),
        ),
    ]
    problems = 0
    for label, storage, rows in checks:
        expected = dict(rows)  # key -> sha256 (revisions share their item's file)
        missing = [k for k in expected if not storage.exists(k)]
        changed = []
        if verify:
            for k, digest in expected.items():
                if k in missing or not digest:
                    continue
                if hashlib.sha256(storage.read(k)).hexdigest() != digest:
                    changed.append(k)
        unreferenced = [k for k in storage.keys() if k not in expected]
        for k in missing:
            print(f"MISSING {label} file {k}")
        for k in changed:
            print(f"CHANGED {label} file {k} (SHA-256 differs from the database)")
        print(
            f"{label.capitalize()} storage: {len(expected)} file(s) referenced, "
            f"{len(missing)} missing, "
            + (f"{len(changed)} changed, " if verify else "")
            + f"{len(unreferenced)} unreferenced (remove with prune-files)."
        )
        problems += len(missing) + len(changed)
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
