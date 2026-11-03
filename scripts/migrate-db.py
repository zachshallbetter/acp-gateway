#!/usr/bin/env python3
"""Apply checked, versioned ACP PostgreSQL migrations."""
from __future__ import annotations

import json
import os
from pathlib import Path
import sys

if os.getenv("ACP_STORAGE_BACKEND", "postgres").strip().lower() != "postgres":
    raise SystemExit("scripts/migrate-db.py requires ACP_STORAGE_BACKEND=postgres")
os.environ["ACP_STORAGE_BACKEND"] = "postgres"

import psycopg

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from db_migrations import MigrationError, apply_migrations
import postgres_store


def apply(dsn: str) -> list[int]:
    dsn = postgres_store.secure_database_dsn(dsn)
    with psycopg.connect(dsn, connect_timeout=5) as connection:
        with connection.transaction():
            connection.execute("SET TRANSACTION ISOLATION LEVEL SERIALIZABLE")
            return apply_migrations(connection)


def main() -> int:
    dsn = os.getenv("ACP_DATABASE_MIGRATION_URL", "").strip()
    if not dsn:
        print("ACP_DATABASE_MIGRATION_URL is required", file=sys.stderr)
        return 2
    try:
        applied = apply(dsn)
    except MigrationError as exc:
        print(f"Migration refused: {exc}", file=sys.stderr)
        return 1
    except psycopg.Error as exc:
        state = getattr(exc, "sqlstate", None)
        detail = f" (SQLSTATE {state})" if state else ""
        print(f"Database migration failed{detail}", file=sys.stderr)
        return 1
    except (OSError, UnicodeError) as exc:
        print(f"Migration files could not be read ({type(exc).__name__})", file=sys.stderr)
        return 1
    print(json.dumps({"applied_versions": [f"{version:04d}" for version in applied],
                      "status": "ok"}, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
