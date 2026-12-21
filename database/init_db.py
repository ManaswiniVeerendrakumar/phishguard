"""Database initialisation CLI.

    python -m database.init_db                       # create tables (idempotent)
    python -m database.init_db --create-admin you@example.com   # also create/update an admin (prompts for a password)
    python -m database.init_db --schema-sql          # print the path of the reference PostgreSQL DDL
"""
from __future__ import annotations

import argparse
import getpass
import sys
from pathlib import Path

from sqlalchemy import select

from database import connection
from database.models import User


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--create-admin", metavar="EMAIL")
    ap.add_argument("--schema-sql", action="store_true")
    args = ap.parse_args(argv)
    if args.schema_sql:
        print(Path(__file__).with_name("schema.sql")); return 0
    connection.init_db()
    print(f"Tables ready on {connection.engine.url.render_as_string(hide_password=True)}")
    if args.create_admin:
        from backend.security.auth import hash_password
        pw = getpass.getpass("Admin password (min 10 chars): ")
        if len(pw) < 10:
            print("Password too short", file=sys.stderr); return 1
        with connection.SessionLocal() as db:
            u = db.scalar(select(User).where(User.email == args.create_admin.lower()))
            if u:
                u.password_hash, u.role, u.is_active = hash_password(pw), "admin", True
            else:
                db.add(User(email=args.create_admin.lower(), full_name="Administrator", role="admin", password_hash=hash_password(pw)))
            db.commit()
        print("Admin user saved.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
