"""Runtime storage selection and PostgreSQL TLS configuration checks."""
from __future__ import annotations

import os
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent
os.environ["ACP_STORAGE_BACKEND"] = "postgres"

import postgres_store


class StorageConfigTests(unittest.TestCase):
    def test_vercel_defaults_to_shared_postgres(self):
        environment = os.environ.copy()
        environment.pop("ACP_STORAGE_BACKEND", None)
        environment["VERCEL"] = "1"
        result = subprocess.run(
            [sys.executable, "-c", "import postgres_store; assert postgres_store.enabled()"],
            cwd=ROOT, env=environment, capture_output=True, text=True, check=False)
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_vercel_rejects_file_authority(self):
        environment = os.environ.copy()
        environment["VERCEL"] = "1"
        environment["ACP_STORAGE_BACKEND"] = "file"
        result = subprocess.run(
            [sys.executable, "-c", "import postgres_store"],
            cwd=ROOT, env=environment, capture_output=True, text=True, check=False)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("Vercel requires PostgreSQL storage", result.stderr)

    def test_neon_integration_url_is_upgraded_to_hostname_verified_tls(self):
        names = ("ACP_DATABASE_URL", "POSTGRES_URL", "DATABASE_URL")
        previous = {name: os.environ.get(name) for name in names}
        try:
            for name in names:
                os.environ.pop(name, None)
            os.environ["POSTGRES_URL"] = (
                "postgresql://acp:synthetic-password@db.example.invalid/acp?sslmode=require")
            parsed = postgres_store.psycopg.conninfo.conninfo_to_dict(
                postgres_store._database_dsn())
            self.assertEqual(parsed["host"], "db.example.invalid")
            self.assertEqual(parsed["sslmode"], "verify-full")
            self.assertEqual(parsed["sslrootcert"], postgres_store.certifi.where())
        finally:
            for name, value in previous.items():
                if value is None:
                    os.environ.pop(name, None)
                else:
                    os.environ[name] = value

    def test_local_socket_dsn_does_not_require_tls(self):
        names = ("ACP_DATABASE_URL", "POSTGRES_URL", "DATABASE_URL")
        previous = {name: os.environ.get(name) for name in names}
        try:
            for name in names:
                os.environ.pop(name, None)
            os.environ["ACP_DATABASE_URL"] = "dbname=acp_gateway_test host=/tmp"
            parsed = postgres_store.psycopg.conninfo.conninfo_to_dict(
                postgres_store._database_dsn())
            self.assertEqual(parsed["host"], "/tmp")
            self.assertNotIn("sslmode", parsed)
        finally:
            for name, value in previous.items():
                if value is None:
                    os.environ.pop(name, None)
                else:
                    os.environ[name] = value


if __name__ == "__main__":
    unittest.main()
