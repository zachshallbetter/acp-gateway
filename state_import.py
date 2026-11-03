#!/usr/bin/env python3
"""Validate or explicitly import a verified legacy ACP file snapshot."""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import re
import stat
import sys

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))
os.environ.setdefault("ACP_STORAGE_BACKEND", "postgres")

import gateway
import postgres_store
import psycopg
import db_migrations
from db_migrations import MIGRATION_LOCK_KEY, migration_files


MAX_STATE_BYTES = 4 * 1024 * 1024
MAX_TRUST_BYTES = 4 * 1024 * 1024
MAX_AUDIT_BYTES = 64 * 1024 * 1024
MAX_AUDIT_EVENTS = 200_000
MAX_AUDIT_RECORD_BYTES = 64 * 1024
SUBJECT_KEY = re.compile(r"^(resource|actor|incident):[^\x00-\x20]+$")
HASH = re.compile(r"^[0-9a-f]{64}$")
AUTHORIZATION_STATES = {"NORMAL", "QUARANTINED", "LOCKED", "RECOVERY_AUTHORIZED", "VERIFY_RECOVERY"}
TRUST_STATES = {"VERIFIED", "SELF_REPORTED", "UNVERIFIED", "QUARANTINED"}
STATE_FIELDS = {
    "key", "authorization_state", "trust_state", "security_version", "violations", "attempts",
    "incident_id", "reason", "opened_at", "updated_at", "cleared_at", "expected_target",
    "recovery", "consumed", "counters", "signals", "baseline", "artifact_grants",
    "integrity", "observations",
}
INCIDENT_FIELDS = {
    "key", "incident_id", "status", "severity", "actor_id", "resource_id", "primary_reason",
    "recovery_required", "security_version", "related_event_count", "opened_at", "last_event_at",
    "resolved_at", "current_authorization_state", "current_trust_state", "authorization_id",
}
AUTHORIZATION_CODES = {"A0", "A1", "A2", "A3", "A4", "A5", "A6", "A7"}
TRUST_CODES = {"T0", "T1", "T2", "T3"}
SEVERITIES = {"INFO", "NOTICE", "WARNING", "HIGH", "CRITICAL"}
INCIDENT_STATUSES = {"OPEN", "CONTAINED", "RECOVERY_AUTHORIZED", "VERIFYING", "RESOLVED"}


class ImportError(RuntimeError):
    """An invalid source or unsafe target prevented state migration."""


def _timestamp(value):
    try:
        return postgres_store._timestamp(value)
    except (postgres_store.StorageError, TypeError, ValueError, OverflowError) as exc:
        raise ImportError("a source timestamp is invalid") from exc


def _object_without_duplicates(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON object key")
        result[key] = value
    return result


def _read(path: Path, maximum: int) -> bytes:
    try:
        metadata = path.lstat()
        if not stat.S_ISREG(metadata.st_mode) or metadata.st_size > maximum:
            raise ImportError("source must be a regular file within its size limit")
        return path.read_bytes()
    except OSError as exc:
        raise ImportError("a source file could not be read") from exc


def _json_bytes(data: bytes):
    try:
        return json.loads(data, object_pairs_hook=_object_without_duplicates)
    except (UnicodeError, ValueError) as exc:
        raise ImportError("a source file is not valid unambiguous JSON") from exc


def load_sources(state_path: Path, audit_path: Path, trust_path: Path | None = None):
    raw_state = _read(state_path, MAX_STATE_BYTES)
    state = _json_bytes(raw_state)
    if not isinstance(state, dict):
        raise ImportError("security-state root must be an object")
    records = {}
    chain_record = state.get("chain:head")
    if not isinstance(chain_record, dict) or set(chain_record) != {"hash"}:
        raise ImportError("security-state audit head is missing or ambiguous")
    expected_head = chain_record["hash"]
    if expected_head and (not isinstance(expected_head, str) or not HASH.fullmatch(expected_head)):
        raise ImportError("security-state audit head is malformed")
    for key, record in state.items():
        if key == "chain:head":
            continue
        if not isinstance(key, str) or not SUBJECT_KEY.fullmatch(key):
            raise ImportError("security-state contains an unknown record identity")
        if not isinstance(record, dict):
            raise ImportError("security-state records must be objects")
        kind = key.split(":", 1)[0]
        allowed = INCIDENT_FIELDS if kind == "incident" else STATE_FIELDS
        if set(record) - allowed:
            raise ImportError("security-state record contains unknown fields")
        if kind == "incident":
            if record.get("incident_id") != key.split(":", 1)[1]:
                raise ImportError("incident key and record identity differ")
            if "key" in record and record["key"] != key:
                raise ImportError("incident key and record identity differ")
            if not {"status", "severity", "opened_at", "last_event_at", "primary_reason"} <= set(record):
                raise ImportError("incident is missing required typed fields")
            if record["status"] not in INCIDENT_STATUSES or record["severity"] not in SEVERITIES:
                raise ImportError("incident status or severity is invalid")
            if (record["status"] == "RESOLVED") != (record.get("resolved_at") is not None):
                raise ImportError("incident resolution timestamp does not match its status")
            for field in ("opened_at", "last_event_at", "resolved_at"):
                if record.get(field) is not None:
                    _timestamp(record[field])
            for field in ("security_version", "related_event_count"):
                value = record.get(field, 0)
                if isinstance(value, bool) or not isinstance(value, int) or value < 0:
                    raise ImportError("incident counter or version is invalid")
            if record.get("current_authorization_state") is not None and record[
                    "current_authorization_state"] not in AUTHORIZATION_CODES:
                raise ImportError("incident authorization code is invalid")
            if record.get("current_trust_state") is not None and record["current_trust_state"] not in TRUST_CODES:
                raise ImportError("incident trust code is invalid")
            resource_id = record.get("resource_id")
            if resource_id is not None and (not isinstance(resource_id, str) or resource_id.count("/") != 1):
                raise ImportError("incident resource identity is invalid")
        else:
            if record.get("key") != key:
                raise ImportError("security-state key and record identity differ")
            required = {"key", "authorization_state", "security_version", "violations", "attempts",
                        "opened_at", "updated_at"}
            if not required <= set(record):
                raise ImportError("security-state record is missing required typed fields")
            if record.get("authorization_state") not in AUTHORIZATION_STATES:
                raise ImportError("security-state authorization state is invalid")
            if record.get("trust_state") is not None and record["trust_state"] not in TRUST_STATES:
                raise ImportError("security-state trust state is invalid")
            for field in ("security_version", "violations", "attempts"):
                value = record.get(field, 0)
                if isinstance(value, bool) or not isinstance(value, int) or value < 0:
                    raise ImportError("security-state counter or version is invalid")
            for field in ("opened_at", "updated_at", "cleared_at"):
                if field in record and record[field] is not None:
                    _timestamp(record[field])
            if kind == "actor" and set(record) & {
                    "expected_target", "recovery", "consumed", "baseline", "artifact_grants",
                    "integrity", "observations"}:
                raise ImportError("resource-only state appears on an actor record")
            counters = record.get("counters", {})
            if not isinstance(counters, dict) or set(counters) - set(gateway.COUNTERS):
                raise ImportError("security counter names are unsupported")
            if any(isinstance(value, bool) or not isinstance(value, int) or value < 0
                   for value in counters.values()):
                raise ImportError("security counter values are invalid")
            signals = record.get("signals", [])
            if not isinstance(signals, list) or any(not isinstance(signal, str) for signal in signals):
                raise ImportError("security signals have an unsupported shape")
            observations = record.get("observations", {})
            if observations not in ([], {}) and not isinstance(observations, dict):
                raise ImportError("legacy observations have an unsupported shape")
            integrity = record.get("integrity")
            if observations and not integrity:
                raise ImportError("resource observations without an integrity snapshot are ambiguous")
            if integrity is not None:
                if not isinstance(integrity, dict):
                    raise ImportError("integrity snapshot must be an object")
                if set(integrity) - {"snapshot_id", "request_id", "status", "unresolved", "checked_at",
                                     "checkpoint", "counts", "findings", "material", "mismatched", "remote_ok"}:
                    raise ImportError("integrity snapshot contains unknown fields")
                if "checked_at" in integrity:
                    _timestamp(integrity["checked_at"])
                if not isinstance(integrity.get("unresolved", False), bool):
                    raise ImportError("integrity unresolved flag is invalid")
                if not integrity.get("snapshot_id") and not integrity.get("request_id"):
                    integrity = dict(integrity)
                    integrity["snapshot_id"] = "legacy-v1:" + key.removeprefix("resource:")
                    record = {**record, "integrity": integrity}
        records[key] = record

    audit_bytes = _read(audit_path, MAX_AUDIT_BYTES)
    audit_records = []
    for line in audit_bytes.splitlines():
        if not line.strip():
            continue
        if len(line) > MAX_AUDIT_RECORD_BYTES:
            raise ImportError("an audit record exceeds the 64 KiB bound")
        record = _json_bytes(line)
        if not isinstance(record, dict) or not isinstance(record.get("event_type"), str):
            raise ImportError("audit record is missing its canonical event type")
        if record.get("event") != record.get("event_type"):
            raise ImportError("audit event discriminators do not match")
        if not isinstance(record.get("event_id"), str) or not record["event_id"]:
            raise ImportError("audit event identity is missing")
        for field in ("event_type", "timestamp", "severity", "request_id", "parent_request_id",
                      "incident_id", "actor_id", "agent_id", "resource_id", "policy_id"):
            if field in record and record[field] is not None and not isinstance(record[field], str):
                raise ImportError("audit record contains a malformed typed field")
        if not isinstance(record.get("severity"), str) or record["severity"] not in SEVERITIES:
            raise ImportError("audit severity is invalid")
        if not isinstance(record.get("event_hash"), str) or not HASH.fullmatch(record["event_hash"]):
            raise ImportError("every audit record must be hash chained")
        if (not isinstance(record.get("previous_hash"), str)
                or (record["previous_hash"] and not HASH.fullmatch(record["previous_hash"]))):
            raise ImportError("audit predecessor hash is malformed")
        _timestamp(record.get("timestamp"))
        policy_version = record.get("policy_version")
        if policy_version is not None and (isinstance(policy_version, bool)
                                           or not isinstance(policy_version, int) or policy_version < 1):
            raise ImportError("audit policy version is invalid")
        audit_records.append(record)
        if len(audit_records) > MAX_AUDIT_EVENTS:
            raise ImportError("audit event count exceeds the import bound")
    chain = gateway.verify_audit_chain(audit_records)
    if not chain.get("valid") or chain.get("length") != len(audit_records):
        raise ImportError("audit chain verification failed")
    final_head = audit_records[-1]["event_hash"] if audit_records else ""
    if expected_head != final_head:
        raise ImportError("security-state and audit-file heads differ")
    incident_ids = {key.split(":", 1)[1] for key in records if key.startswith("incident:")}
    if any(record.get("incident_id") and record["incident_id"] not in incident_ids
           for record in audit_records):
        raise ImportError("audit history references an incident absent from the snapshot")

    trust_records = {}
    if trust_path is not None:
        trust = _json_bytes(_read(trust_path, MAX_TRUST_BYTES))
        if not isinstance(trust, dict):
            raise ImportError("trust-state root must be an object")
        for key, record in trust.items():
            if (not isinstance(key, str) or key.count("/") != 1 or not isinstance(record, dict)
                    or set(record) - {"installed", "verified_at"}):
                raise ImportError("trust-state record has an unsupported identity or shape")
            if record.get("installed") is not True or "verified_at" not in record:
                raise ImportError("only positive, timestamped trust observations can be imported")
            _timestamp(record["verified_at"])
            trust_records[key] = record
            if len(trust_records) > postgres_store.MAX_STATE_ROWS:
                raise ImportError("trust observation count exceeds the configured bound")
    if len(records) > postgres_store.MAX_STATE_ROWS:
        raise ImportError("security-state record count exceeds the configured bound")
    return records, audit_records, trust_records


EMPTY_TABLES = (
    "policy_heads", "incidents", "security_state", "security_counters", "security_signals", "recovery_grants",
    "consumed_capabilities", "trust_observations", "artifact_baselines", "artifact_change_grants",
    "integrity_snapshots", "audit_events", "request_idempotency", "notification_outbox",
)


def _database_dsn():
    dsn = os.getenv("ACP_DATABASE_MIGRATION_URL", "").strip()
    if not dsn:
        raise ImportError("ACP_DATABASE_MIGRATION_URL is required for --apply")
    try:
        return postgres_store.secure_database_dsn(dsn)
    except psycopg.Error as exc:
        raise ImportError("ACP_DATABASE_MIGRATION_URL is invalid") from exc


def apply_snapshot(records, audit_records, trust_records):
    dsn = _database_dsn()
    try:
        with psycopg.connect(dsn, connect_timeout=5, row_factory=psycopg.rows.dict_row) as connection:
            with connection.transaction():
                connection.execute("SET TRANSACTION ISOLATION LEVEL SERIALIZABLE")
                connection.execute("SELECT pg_advisory_xact_lock(%s)", (MIGRATION_LOCK_KEY,))
                _apply_snapshot_in_transaction(connection, records, audit_records, trust_records)
    except ImportError:
        raise
    except (psycopg.Error, OSError, ValueError, TypeError) as exc:
        raise ImportError("database import failed; transaction was rolled back") from exc


def migrate_and_import_snapshot(records, audit_records, trust_records):
    """Apply schema and restore a verified snapshot in one transaction."""
    try:
        dsn = postgres_store._database_dsn()
        with psycopg.connect(dsn, connect_timeout=5, row_factory=psycopg.rows.dict_row) as connection:
            with connection.transaction():
                connection.execute("SET TRANSACTION ISOLATION LEVEL SERIALIZABLE")
                connection.execute("SET LOCAL statement_timeout = '30000ms'")
                connection.execute("SET LOCAL lock_timeout = '5000ms'")
                connection.execute("SET LOCAL idle_in_transaction_session_timeout = '30000ms'")
                connection.execute("SELECT pg_advisory_xact_lock(%s)", (MIGRATION_LOCK_KEY,))
                applied = db_migrations.apply_migrations(connection, acquire_lock=False)
                _apply_snapshot_in_transaction(connection, records, audit_records, trust_records)
                return applied
    except ImportError:
        raise
    except db_migrations.MigrationError as exc:
        raise ImportError("database migration refused; transaction was rolled back") from exc
    except postgres_store.StorageError as exc:
        raise ImportError("runtime database binding is unavailable") from exc
    except (psycopg.Error, OSError, ValueError, TypeError) as exc:
        raise ImportError("database restore failed; transaction was rolled back") from exc


def _apply_snapshot_in_transaction(connection, records, audit_records, trust_records):
    expected_migrations = [(version, digest) for version, _name, digest, _sql in migration_files()]
    actual = [(row["version"], row["checksum"].strip()) for row in connection.execute(
        "SELECT version, checksum FROM schema_migrations ORDER BY version").fetchall()]
    if actual != expected_migrations:
        raise ImportError("target migration history does not match this release")
    for table in EMPTY_TABLES:
        if connection.execute(
                f"SELECT EXISTS (SELECT 1 FROM {table} LIMIT 1) AS present").fetchone()["present"]:
            raise ImportError("target ACP state tables must be empty before import")
    head = connection.execute(
        "SELECT sequence, head_hash FROM audit_chain_heads WHERE chain_id='primary' FOR UPDATE"
    ).fetchone()
    other_heads = connection.execute(
        "SELECT count(*) AS count FROM audit_chain_heads WHERE chain_id <> 'primary'"
    ).fetchone()["count"]
    if (not head or head["sequence"] != 0 or head["head_hash"].strip()
            or other_heads):
        raise ImportError("target audit chain is not empty")

    store = postgres_store.PostgresStore(connection)
    for key, record in records.items():
        store.set_state(key, record)
    store.flush()
    for key, record in trust_records.items():
        store.remember_trust(key, record)
    audit_sql = (
        "INSERT INTO audit_events (sequence,event_id,event_type,occurred_at,severity,request_id,"
        "parent_request_id,incident_id,actor_id,agent_id,resource_id,policy_id,policy_version,"
        "evidence_version,evidence,previous_hash,event_hash) "
        "VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,1,%s::jsonb,%s,%s)")
    for offset in range(0, len(audit_records), postgres_store.MAX_AUDIT_BATCH):
        batch = audit_records[offset:offset + postgres_store.MAX_AUDIT_BATCH]
        rows = []
        for sequence, record in enumerate(batch, offset + 1):
            evidence = postgres_store._json({"version": 1, "record": record})
            rows.append((sequence, record["event_id"], record["event_type"],
                         _timestamp(record["timestamp"]), record["severity"],
                         record.get("request_id"), record.get("parent_request_id"),
                         record.get("incident_id"), record.get("actor_id"),
                         record.get("agent_id"), record.get("resource_id"),
                         record.get("policy_id"), record.get("policy_version"),
                         evidence, record["previous_hash"], record["event_hash"]))
        connection.cursor().executemany(audit_sql, rows)
    final_head = audit_records[-1]["event_hash"] if audit_records else ""
    connection.execute(
        "UPDATE audit_chain_heads SET sequence=%s, head_hash=%s, updated_at=CURRENT_TIMESTAMP "
        "WHERE chain_id='primary' AND sequence=0 AND head_hash=''",
        (len(audit_records), final_head))
    subject_count = sum(not key.startswith("incident:") for key in records)
    incident_count = len(records) - subject_count
    if connection.execute("SELECT count(*) AS count FROM security_state").fetchone()["count"] != subject_count:
        raise ImportError("security-state row count changed during import")
    if connection.execute("SELECT count(*) AS count FROM incidents").fetchone()["count"] != incident_count:
        raise ImportError("incident row count changed during import")
    if connection.execute("SELECT count(*) AS count FROM trust_observations").fetchone()["count"] != len(trust_records):
        raise ImportError("trust observation count changed during import")
    if connection.execute("SELECT count(*) AS count FROM audit_events").fetchone()["count"] != len(audit_records):
        raise ImportError("audit row count changed during import")
    actual_head = connection.execute(
        "SELECT sequence, head_hash FROM audit_chain_heads WHERE chain_id='primary'"
    ).fetchone()
    if actual_head["sequence"] != len(audit_records) or actual_head["head_hash"].strip() != final_head:
        raise ImportError("audit chain head changed during import")
    loaded_chain = gateway.verify_audit_chain(
        postgres_store.PostgresStore(connection).audit_chain_batches())
    if not loaded_chain.get("valid") or loaded_chain.get("length") != len(audit_records):
        raise ImportError("imported database audit chain did not verify")

def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--security-state", required=True, type=Path)
    parser.add_argument("--audit-log", required=True, type=Path)
    parser.add_argument("--trust-state", type=Path)
    parser.add_argument("--apply", action="store_true", help="import into an empty migrated database")
    args = parser.parse_args()
    try:
        records, events, trust = load_sources(args.security_state, args.audit_log, args.trust_state)
        if args.apply:
            apply_snapshot(records, events, trust)
        print(json.dumps({"audit_events": len(events), "applied": args.apply,
                          "incidents": sum(key.startswith("incident:") for key in records),
                          "security_records": sum(not key.startswith("incident:") for key in records),
                          "status": "validated", "trust_observations": len(trust)}, sort_keys=True))
    except (ImportError, OSError, ValueError) as exc:
        print(f"State import refused: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
