"""Legacy ACP snapshot validation tests using synthetic data only."""
from __future__ import annotations

import json
import os
from pathlib import Path
import tempfile
import unittest

os.environ["ACP_STORAGE_BACKEND"] = "postgres"
import state_import


def fixture_files(directory: Path):
    record = {
        "event": "NOTICE_LOOKUP",
        "event_type": "NOTICE_LOOKUP",
        "event_id": "evt_synthetic_import_1",
        "timestamp": "2026-01-01T00:00:00Z",
        "timestamp_epoch": 1767225600,
        "severity": "INFO",
        "previous_hash": "",
        "resource_id": "example/repo",
    }
    record["event_hash"] = state_import.gateway.event_hash(record, "")
    security = {
        "chain:head": {"hash": record["event_hash"]},
        "resource:example/repo": {
            "key": "resource:example/repo",
            "authorization_state": "NORMAL",
            "security_version": 0,
            "violations": 0,
            "attempts": 0,
            "opened_at": 1767225600,
            "updated_at": 1767225600,
            "observations": [],
            "integrity": {
                "status": "MATCH",
                "unresolved": False,
                "checked_at": 1767225600,
                "checkpoint": "synthetic",
                "counts": {},
                "findings": [],
                "material": [],
                "mismatched": [],
                "remote_ok": True,
            },
        },
    }
    state_path, audit_path = directory / "security-state.json", directory / "audit.jsonl"
    state_path.write_text(json.dumps(security), encoding="utf-8")
    audit_path.write_text(json.dumps(record) + "\n", encoding="utf-8")
    return state_path, audit_path


class StateImportTests(unittest.TestCase):
    def test_normalizes_legacy_integrity_id_deterministically(self):
        with tempfile.TemporaryDirectory() as directory:
            state_path, audit_path = fixture_files(Path(directory))
            first = state_import.load_sources(state_path, audit_path)
            second = state_import.load_sources(state_path, audit_path)
            key = "resource:example/repo"
            self.assertEqual(first[0][key]["integrity"]["snapshot_id"], "legacy-v1:example/repo")
            self.assertEqual(first[0][key]["integrity"], second[0][key]["integrity"])
            self.assertEqual(first[1][0]["event_hash"], second[1][0]["event_hash"])

    def test_rejects_edited_audit_event(self):
        with tempfile.TemporaryDirectory() as directory:
            state_path, audit_path = fixture_files(Path(directory))
            row = json.loads(audit_path.read_text())
            row["resource_id"] = "example/edited"
            audit_path.write_text(json.dumps(row) + "\n", encoding="utf-8")
            with self.assertRaises(state_import.ImportError):
                state_import.load_sources(state_path, audit_path)

    def test_rejects_unknown_state_fields(self):
        with tempfile.TemporaryDirectory() as directory:
            state_path, audit_path = fixture_files(Path(directory))
            state = json.loads(state_path.read_text())
            state["resource:example/repo"]["unexpected"] = True
            state_path.write_text(json.dumps(state), encoding="utf-8")
            with self.assertRaises(state_import.ImportError):
                state_import.load_sources(state_path, audit_path)

    def test_rejects_duplicate_json_keys(self):
        with tempfile.TemporaryDirectory() as directory:
            state_path, audit_path = fixture_files(Path(directory))
            state_path.write_text('{"chain:head":{"hash":""},"chain:head":{"hash":""}}',
                                  encoding="utf-8")
            with self.assertRaises(state_import.ImportError):
                state_import.load_sources(state_path, audit_path)

    @unittest.skipUnless(os.getenv("ACP_RESTORE_TEST_DATABASE_URL"),
                         "requires a fresh disposable local *_test database")
    def test_schema_and_snapshot_restore_commit_together(self):
        dsn = os.environ["ACP_RESTORE_TEST_DATABASE_URL"]
        target = state_import.psycopg.conninfo.conninfo_to_dict(dsn)
        if (not target.get("dbname", "").endswith("_test")
                or target.get("host", "") not in ("", "localhost", "127.0.0.1", "::1")
                and not target.get("host", "").startswith("/")):
            self.fail("restore tests require a loopback disposable *_test database")
        with state_import.psycopg.connect(dsn) as connection:
            if connection.execute(
                    "SELECT to_regclass('public.schema_migrations') IS NOT NULL").fetchone()[0]:
                self.skipTest("restore target is already migrated; use a fresh disposable database")
        previous = {name: os.environ.get(name) for name in
                    ("ACP_DATABASE_URL", "POSTGRES_URL", "DATABASE_URL")}
        try:
            for name in previous:
                os.environ.pop(name, None)
            os.environ["ACP_DATABASE_URL"] = dsn
            with tempfile.TemporaryDirectory() as directory:
                state_path, audit_path = fixture_files(Path(directory))
                sources = state_import.load_sources(state_path, audit_path)
                applied = state_import.migrate_and_import_snapshot(*sources)
            self.assertEqual(applied, [1, 2, 3])
            with state_import.psycopg.connect(dsn) as connection:
                self.assertEqual(connection.execute(
                    "SELECT version FROM schema_migrations ORDER BY version").fetchall(), [(1,), (2,), (3,)])
                self.assertEqual(connection.execute("SELECT count(*) FROM security_state").fetchone()[0], 1)
                self.assertEqual(connection.execute("SELECT count(*) FROM audit_events").fetchone()[0], 1)
            with self.assertRaises(state_import.ImportError):
                state_import.migrate_and_import_snapshot(*sources)
            with state_import.psycopg.connect(dsn) as connection:
                self.assertEqual(connection.execute("SELECT count(*) FROM audit_events").fetchone()[0], 1)
        finally:
            for name, value in previous.items():
                if value is None:
                    os.environ.pop(name, None)
                else:
                    os.environ[name] = value

    @unittest.skipUnless(os.getenv("ACP_IMPORT_TEST_DATABASE_URL"),
                         "requires a disposable local database ending in _test")
    def test_database_import_is_atomic_and_refuses_replay(self):
        dsn = os.environ["ACP_IMPORT_TEST_DATABASE_URL"]
        target = state_import.psycopg.conninfo.conninfo_to_dict(dsn)
        if (not target.get("dbname", "").endswith("_test")
                or target.get("host", "") not in ("", "localhost", "127.0.0.1", "::1")
                and not target.get("host", "").startswith("/")):
            self.fail("import tests require a loopback disposable *_test database")
        os.environ["ACP_DATABASE_MIGRATION_URL"] = dsn
        with state_import.psycopg.connect(dsn) as connection:
            with connection.transaction():
                state_import.db_migrations.apply_migrations(connection)
            if any(connection.execute(
                    f"SELECT EXISTS (SELECT 1 FROM {table} LIMIT 1)").fetchone()[0]
                   for table in state_import.EMPTY_TABLES):
                self.skipTest("import target is already populated; use a fresh disposable *_test database")
        with tempfile.TemporaryDirectory() as directory:
            state_path, audit_path = fixture_files(Path(directory))
            sources = state_import.load_sources(state_path, audit_path)
            state_import.apply_snapshot(*sources)
            with state_import.psycopg.connect(dsn) as connection:
                self.assertEqual(connection.execute("SELECT count(*) FROM security_state").fetchone()[0], 1)
                self.assertEqual(connection.execute("SELECT count(*) FROM audit_events").fetchone()[0], 1)
                self.assertEqual(connection.execute(
                    "SELECT snapshot_id FROM integrity_snapshots").fetchone()[0],
                    "legacy-v1:example/repo")
            with self.assertRaises(state_import.ImportError):
                state_import.apply_snapshot(*sources)
            with state_import.psycopg.connect(dsn) as connection:
                self.assertEqual(connection.execute("SELECT count(*) FROM audit_events").fetchone()[0], 1)


if __name__ == "__main__":
    unittest.main()
