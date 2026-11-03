"""Integration smoke tests for the opt-in PostgreSQL backend.

Set ACP_TEST_DATABASE_URL to a migrated, disposable local database whose name
ends in _test. This test refuses remote and non-test database targets.
"""
from __future__ import annotations

import os
import secrets
import json
import hashlib
import hmac
import http.client
import threading
import time
from datetime import datetime, timezone
from http.server import ThreadingHTTPServer
from urllib.error import HTTPError
from urllib.request import Request, urlopen

dsn = os.getenv("ACP_TEST_DATABASE_URL", "").strip()
if not dsn:
    raise SystemExit("ACP_TEST_DATABASE_URL is required for PostgreSQL integration tests")
os.environ["ACP_STORAGE_BACKEND"] = "postgres"
os.environ["ACP_DATABASE_URL"] = dsn
os.environ["ACP_AUDIT_HASH_CHAIN"] = "1"
os.environ["ACP_GATEWAY_TOKEN"] = "synthetic-idempotency-gateway-token"
os.environ["ACP_CAPABILITY_SIGNING_KEY"] = "synthetic-idempotency-capability-key"
os.environ["ACP_POLICY_SIGNING_KEY"] = ""

import psycopg
from psycopg.conninfo import conninfo_to_dict

connection = conninfo_to_dict(dsn)
database_name = connection.get("dbname", "")
database_host = connection.get("host", "")
if not database_name.endswith("_test"):
    raise SystemExit("PostgreSQL tests require a database name ending in _test")
if database_host not in ("", "localhost", "127.0.0.1", "::1") and not database_host.startswith("/"):
    raise SystemExit("PostgreSQL tests require loopback or a local Unix socket")

import gateway
import postgres_store

postgres_store.validate_schema()
suffix = secrets.token_hex(4)
owner, repository = "acp-test-" + suffix, "adapter"
policy_id = "active-test-" + suffix
os.environ["ACP_POLICY_SIGNING_KEY"] = "synthetic-policy-signing-key"
policy_body = gateway.validated_policy({
    "policy_id": policy_id,
    "version": 1,
    "status": "active",
    "repository": {"owner": owner, "name": repository,
                   "canonical_remote": f"https://github.com/{owner}/{repository}.git"},
})
policy_digest = gateway.policy_digest(policy_body)
policy_body.update({"signature": gateway.policy_signature(policy_digest),
                    "signing_key_id": gateway.signing_key_id()})
activated_at = datetime.now(timezone.utc)
receipt_body = {
    "schema": "acp-policy-activation-receipt-v1", "status": "ACTIVE",
    "repository": f"{owner}/{repository}", "policy_id": policy_id, "policy_version": 1,
    "policy_digest": policy_digest, "baseline_digest": gateway.policy_baseline_digest(),
    "acp_release_id": "synthetic-test", "signing_key_id": gateway.signing_key_id(),
    "source": {"pull_number": 1, "merge_sha": "d" * 40,
               "path": "policy-proposals/active-test.json"},
    "activated_by": {"github_user_id": 1, "github_login": "synthetic-operator"},
    "activated_at": activated_at.isoformat().replace("+00:00", "Z"),
}
receipt_signature = hmac.new(os.environ["ACP_POLICY_SIGNING_KEY"].encode(),
                             gateway.canonical_bytes(receipt_body), hashlib.sha256).hexdigest()
receipt = {**receipt_body, "signature": receipt_signature}
with postgres_store.transaction() as store:
    assert postgres_store.transaction_active()
    assert store.active_policy_versions() == []
    saved_receipt, newly_activated = store.activate_policy_version({
        "owner": owner, "repository": repository, "policy_id": policy_id, "policy_version": 1,
        "digest": policy_digest, "policy_body": policy_body,
        "baseline_digest": gateway.policy_baseline_digest(), "source_pull_number": 1,
        "source_merge_sha": "d" * 40, "source_path": "policy-proposals/active-test.json",
        "activated_by_user_id": 1, "activated_by_login": "synthetic-operator",
        "receipt": receipt, "receipt_signature": receipt_signature,
        "signing_key_id": gateway.signing_key_id(), "activated_at": activated_at,
    })
    assert newly_activated is True
    assert saved_receipt == receipt
    duplicate_receipt, duplicate_activation = store.activate_policy_version({
        "owner": owner, "repository": repository, "policy_id": policy_id, "policy_version": 1,
        "digest": policy_digest, "policy_body": policy_body,
        "baseline_digest": gateway.policy_baseline_digest(), "source_pull_number": 1,
        "source_merge_sha": "d" * 40, "source_path": "policy-proposals/active-test.json",
        "activated_by_user_id": 1, "activated_by_login": "synthetic-operator",
        "receipt": receipt, "receipt_signature": receipt_signature,
        "signing_key_id": gateway.signing_key_id(), "activated_at": activated_at,
    })
    assert duplicate_activation is False
    assert duplicate_receipt == receipt
    assert store.grant_console_platform_role({
        "github_user_id": 1, "github_login": "synthetic-operator", "role": "acp_operator",
        "granted_by_user_id": 1, "granted_by_login": "bootstrap", "created_at": activated_at,
    }) is True
    assert store.has_console_platform_role(1, "acp_operator")
    active_policy = gateway.policy_registry()["policies"][policy_id]
    assert active_policy["state"] == "ACTIVE"
    assert active_policy["digest"] == policy_digest
    assert active_policy["policy"]["repository"]["owner"] == owner
    notice = gateway.notice_lookup(owner, repository)
    assert notice["governed"] is True
    assert notice["policy_id"] == policy_id
assert not postgres_store.transaction_active()
os.environ["ACP_POLICY_SIGNING_KEY"] = ""
resource_key = f"resource:{owner}/{repository}"
actor_key = "actor:acp-test-actor-" + suffix
incident_id = "inc_test_" + suffix
now = time.time()
resource_id = f"{owner}/{repository}"
artifact_id = "artifact_test_" + suffix
capability_id = "cap_test_" + suffix

with postgres_store.transaction():
    gateway.write_security([resource_key, actor_key], now,
                           authorization_state="LOCKED", trust_state="QUARANTINED",
                           incident_id=incident_id, reason="synthetic integration fixture",
                           violations=2, security_version=3,
                           counters={"ordinary_denial_count": 2}, signals=["synthetic-test"],
                           baseline={"AGENTS.md": {"sha256": "a" * 64,
                               "authorization_id": "baseline_test_" + suffix,
                               "authorized_by": "synthetic-test", "at": now}},
                           artifact_grants={artifact_id: {
                               "authorization_id": artifact_id, "artifact": "README.md",
                               "expected_old_sha256": None, "authorized_new_sha256": "b" * 64,
                               "authorized_by": "synthetic-test", "expires_at": now + 3600,
                               "single_use": True, "consumed": False}})
    gateway.note_event([resource_key, actor_key], now, "LOCKED_ENTERED",
                       incident_id=incident_id, reason="synthetic integration fixture")
    gateway.touch_incident(incident_id, now, status="CONTAINED", severity="CRITICAL",
                           actor_id=actor_key.removeprefix("actor:"), resource_id=resource_id,
                           primary_reason="synthetic integration fixture", security_version=3,
                           recovery_required=True, current_authorization_state="A5")
    gateway.remember_trust(f"{owner}/{repository}", installed=True, verified_at=now)
    gateway.consume_capability([resource_key, actor_key], now, capability_id, now + 3600)

with postgres_store.transaction():
    record = gateway.security_record([resource_key, actor_key])
    assert record["authorization_state"] == "LOCKED"
    assert record["counters"]["ordinary_denial_count"] == 2
    assert record["signals"] == ["synthetic-test"]
    assert record["baseline"]["AGENTS.md"]["sha256"] == "a" * 64
    assert record["artifact_grants"][artifact_id]["artifact"] == "README.md"
    assert postgres_store.TRUST_STATE.get(f"{owner}/{repository}")["installed"] is True
    assert gateway.capability_consumed([resource_key, actor_key], capability_id, now)
    incident = gateway.get_incident(incident_id)
    assert incident["status"] == "CONTAINED" and incident["resource_id"] == resource_id
    page = gateway.query_events({"incident_id": incident_id}, limit=10, retain=False)
    assert page["matched"] == 1 and page["events"][0]["event"] == "LOCKED_ENTERED"
    assert gateway.verify_audit_chain(postgres_store.current().audit_chain_batches())["valid"]

rollback_key = "resource:" + owner + "/rollback"
try:
    with postgres_store.transaction():
        gateway.write_security([rollback_key], now, authorization_state="LOCKED",
                               security_version=1, reason="rollback fixture")
        raise RuntimeError("exercise transaction rollback")
except RuntimeError:
    pass

with postgres_store.transaction():
    assert gateway.security_record([rollback_key]) is None

class KeepAliveHandler(gateway.Handler):
    protocol_version = "HTTP/1.1"


server = ThreadingHTTPServer(("127.0.0.1", 0), KeepAliveHandler)
worker = threading.Thread(target=server.serve_forever, daemon=True)
worker.start()
original_policy_key = os.environ["ACP_POLICY_SIGNING_KEY"]
original_require_controls = os.environ.get("ACP_REQUIRE_PRODUCTION_CONTROLS")
os.environ["ACP_POLICY_SIGNING_KEY"] = "synthetic-policy-signing-key"
os.environ["ACP_REQUIRE_PRODUCTION_CONTROLS"] = "1"
try:
    with urlopen(f"http://127.0.0.1:{server.server_port}/ready", timeout=5) as response:
        readiness_status, readiness = response.status, json.load(response)
finally:
    os.environ["ACP_POLICY_SIGNING_KEY"] = original_policy_key
    if original_require_controls is None:
        os.environ.pop("ACP_REQUIRE_PRODUCTION_CONTROLS", None)
    else:
        os.environ["ACP_REQUIRE_PRODUCTION_CONTROLS"] = original_require_controls
assert readiness_status == 200 and readiness["status"] == "ready", readiness
request_key = "idempotency-test-" + suffix
report = {
    "event_type": "SESSION_STARTED",
    "principal": {"actor_id": "test-actor-" + suffix, "agent_id": "idempotency-test",
                  "client_type": "integration-test"},
    "resource": {"owner": owner, "name": repository,
                 "remote_url": f"https://github.com/{owner}/{repository}.git"},
    "evidence": {"checkpoint": "SESSION_START"},
}


def post_report(body, key=request_key):
    request = Request(
        f"http://127.0.0.1:{server.server_port}/internal/report",
        data=json.dumps(body, separators=(",", ":")).encode(),
        headers={"Authorization": "Bearer " + os.environ["ACP_GATEWAY_TOKEN"],
                 "Content-Type": "application/json", "Idempotency-Key": key},
    )
    try:
        with urlopen(request, timeout=5) as response:
            return response.status, json.load(response)
    except HTTPError as response:
        return response.code, json.load(response)


try:
    invalid_key_status, invalid_key_body = post_report(report, "too-short")
    assert invalid_key_status == 400 and invalid_key_body["error"] == "INVALID_IDEMPOTENCY_KEY"
    with postgres_store.transaction() as store:
        before = store.audit_count()
    first_status, first_body = post_report(report)
    replay_status, replay_body = post_report(report)
    with postgres_store.transaction() as store:
        after_replay = store.audit_count()
    assert first_status == replay_status == 200
    assert first_body == replay_body
    assert after_replay == before + 1

    changed = {**report, "detail": "different payload"}
    conflict_status, conflict_body = post_report(changed)
    with postgres_store.transaction() as store:
        after_conflict = store.audit_count()
    assert conflict_status == 409 and conflict_body["error"] == "IDEMPOTENCY_KEY_REUSED"
    assert after_conflict == after_replay

    keepalive = http.client.HTTPConnection("127.0.0.1", server.server_port, timeout=5)

    def post_keepalive(body, key):
        keepalive.request("POST", "/internal/report", body=json.dumps(body, separators=(",", ":")),
                          headers={"Authorization": "Bearer " + os.environ["ACP_GATEWAY_TOKEN"],
                                   "Content-Type": "application/json", "Idempotency-Key": key})
        response = keepalive.getresponse()
        return response.status, json.loads(response.read())

    try:
        first_key = "idempotency-keepalive-a-" + suffix
        second_key = "idempotency-keepalive-b-" + suffix
        second_report = {**report, "event_type": "SESSION_RESUMED"}
        first_response = post_keepalive(report, first_key)
        first_replay = post_keepalive(report, first_key)
        second_response = post_keepalive(second_report, second_key)
        second_replay = post_keepalive(second_report, second_key)
        assert first_response == first_replay
        assert second_response == second_replay
        assert second_response[0] == 200
    finally:
        keepalive.close()
    with postgres_store.transaction() as store:
        after_keepalive = store.audit_count()
    assert after_keepalive == after_replay + 2

    concurrent_key = "idempotency-race-" + suffix
    original_report = gateway.report_event
    start_together = threading.Barrier(2)

    def synchronized_report(body, *args, **kwargs):
        start_together.wait(timeout=5)
        return original_report(body, *args, **kwargs)

    gateway.report_event = synchronized_report
    try:
        from concurrent.futures import ThreadPoolExecutor
        with postgres_store.transaction() as store:
            before_race = store.audit_count()
        with ThreadPoolExecutor(max_workers=2) as executor:
            futures = [executor.submit(post_report, report, concurrent_key) for _ in range(2)]
            race_results = [future.result(timeout=10) for future in futures]
        retry_status, retry_body = post_report(report, concurrent_key)
        with postgres_store.transaction() as store:
            after_race = store.audit_count()
        assert retry_status == 200 and retry_body["accepted"] is True
        assert sum(status == 200 for status, _ in race_results) >= 1
        assert all(status in (200, 503) for status, _ in race_results)
        assert after_race == before_race + 1
    finally:
        gateway.report_event = original_report

    import hashlib
    override_id = "owner_override_test_" + suffix
    override_now = time.time()
    override_grant = {
        "authorization_id": override_id,
        "idempotency_key": hashlib.sha256(("override-race-" + suffix).encode()).hexdigest(),
        "resource_owner": owner,
        "resource_name": repository,
        "canonical_remote": f"https://github.com/{owner}/{repository}.git",
        "ref_pattern": "refs/heads/test",
        "environment": "preview",
        "actions": ["git.remote.update"],
        "max_uses": 1,
        "authorized_by": "synthetic-test",
        "reason": "exercise concurrent shared override consumption",
        "created_at": override_now,
        "expires_at": override_now + 3600,
    }
    override_grant["grant_signature"] = gateway.owner_override_signature(override_grant)
    with postgres_store.transaction() as store:
        created, stored_override = store.create_owner_override(override_grant)
    assert created and stored_override["uses"] == 0

    override_barrier = threading.Barrier(2)
    override_claim = {"owner": owner, "name": repository,
                      "remote_url": override_grant["canonical_remote"]}
    override_context = {"owner_override_id": override_id,
                        "ref": override_grant["ref_pattern"],
                        "environment": override_grant["environment"]}

    def consume_override():
        try:
            with postgres_store.transaction():
                override_barrier.wait(timeout=5)
                accepted, problem = gateway.owner_override_for(
                    override_claim, "git.remote.update", override_context, time.time())
            return "consumed" if accepted and problem is None else "rejected"
        except postgres_store.StorageError:
            return "rejected"

    with ThreadPoolExecutor(max_workers=2) as executor:
        override_results = list(executor.map(lambda _: consume_override(), range(2)))
    with postgres_store.transaction() as store:
        stored_override = store.owner_override(override_id)
    assert sorted(override_results) == ["consumed", "rejected"]
    assert stored_override["uses"] == stored_override["max_uses"] == 1

    with postgres_store.transaction() as store:
        before_unavailable = store.audit_count()
    encryption_key = os.environ.pop("ACP_CAPABILITY_SIGNING_KEY")
    try:
        unavailable_status, _ = post_report(report, "idempotency-no-key-" + suffix)
    finally:
        os.environ["ACP_CAPABILITY_SIGNING_KEY"] = encryption_key
    with postgres_store.transaction() as store:
        after_unavailable = store.audit_count()
    assert unavailable_status == 503
    assert after_unavailable == before_unavailable
finally:
    server.shutdown()
    server.server_close()
    worker.join(timeout=5)

postgres_store.close_pool()
print("PostgreSQL adapter integration checks passed")
