"""Exercise the recovery runtime against a disposable local PostgreSQL database.

ACP_TEST_DATABASE_URL must name a loopback database ending in _test. The caller
creates that database; this script applies only this release's migrations.
"""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from http.server import ThreadingHTTPServer
import json
import os
import threading
import time
import unittest
from urllib.error import HTTPError
import uuid
from unittest.mock import patch
from urllib.request import Request, urlopen

import psycopg
from psycopg.conninfo import conninfo_to_dict
from psycopg.rows import dict_row

DSN = os.getenv("ACP_TEST_DATABASE_URL", "").strip()
if not DSN:
    raise SystemExit("ACP_TEST_DATABASE_URL is required; no database tests were run")
target = conninfo_to_dict(DSN)
if (not target.get("dbname", "").endswith("_test")
        or target.get("host") not in ("localhost", "127.0.0.1", "::1")
        or target.get("hostaddr") not in (None, "127.0.0.1", "::1")
        or target.get("service")):
    raise SystemExit("Database tests require an explicit loopback host and a _test database")

# Never inherit a real policy, credential, notification destination, or file store.
for key in list(os.environ):
    if key.startswith("ACP_") or key == "VERCEL":
        del os.environ[key]
os.environ.update({
    "ACP_STORAGE_BACKEND": "postgres", "ACP_DATABASE_URL": DSN,
    "ACP_AUDIT_HASH_CHAIN": "1", "ACP_GATEWAY_TOKEN": "synthetic-test-bearer",
    "ACP_CAPABILITY_SIGNING_KEY": "synthetic-test-capability-signing-key",
})

import gateway
import postgres_store
from db_migrations import apply_migrations, migration_files


class PostgresStoreTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with psycopg.connect(DSN) as connection:
            apply_migrations(connection)
        postgres_store.validate_schema()

    @classmethod
    def tearDownClass(cls):
        postgres_store.close_pool()

    def test_dns_grant_exact_value_and_durable_single_use(self):
        context = {"dns_provider": "vercel", "dns_team_id": "team_Test123",
                   "dns_domain": "example.com", "dns_name": "@", "dns_type": "TXT",
                   "dns_value": "fixture", "dns_ttl": "300"}
        claim = {"owner": "synthetic", "name": "dns"}
        now = time.time()
        with postgres_store.transaction():
            keys = gateway.security_keys(claim, "dns-fixture")
            _, token = gateway.build_capability("authorization", {"actor_id": "dns-fixture"}, claim,
                {"policy_id": "test", "version": 1}, "dns.record.create", context, now, keys)
        body = {"capability_token": token, "action": "dns.record.create", "context": context}
        with postgres_store.transaction():
            mismatch = {**body, "context": {**context, "dns_value": "different"}}
            self.assertEqual(gateway.consume_dns_capability(mismatch)["reason"], "AUTHORIZED_ACTION_MISMATCH")
        def attempt():
            try:
                with postgres_store.transaction():
                    return gateway.consume_dns_capability(body)["valid"]
            except postgres_store.StorageError:
                return False
        with ThreadPoolExecutor(max_workers=2) as pool:
            self.assertEqual(sorted(pool.map(lambda _: attempt(), range(2))), [False, True])
        postgres_store.close_pool()
        with postgres_store.transaction():
            self.assertEqual(gateway.consume_dns_capability(body)["reason"], "CONSUMED")

    def test_migrations_are_repeatable_and_checksum_drift_is_refused(self):
        with psycopg.connect(DSN, row_factory=dict_row) as connection:
            self.assertEqual(apply_migrations(connection), [])
            connection.execute("UPDATE schema_migrations SET checksum=%s WHERE version=1", ("0" * 64,))
            with self.assertRaisesRegex(postgres_store.StorageError, "migration history"):
                postgres_store._validate_schema_connection(connection)
            connection.rollback()
        postgres_store.validate_schema()

    def test_state_and_audit_rollback_together(self):
        key = "resource:synthetic/rollback"
        with postgres_store.transaction() as store:
            before = store.audit_count()
        with self.assertRaisesRegex(RuntimeError, "synthetic rollback"):
            with postgres_store.transaction():
                gateway.write_security([key], time.time(), authorization_state="LOCKED",
                                       security_version=1, reason="synthetic fixture")
                gateway.note_event([key], time.time(), "LOCKED_ENTERED")
                raise RuntimeError("synthetic rollback")
        with postgres_store.transaction() as store:
            self.assertIsNone(gateway.security_record([key]))
            self.assertEqual(store.audit_count(), before)

    def test_containment_trust_and_audit_survive_reconnection(self):
        key = "resource:synthetic/reconnect"
        with postgres_store.transaction():
            gateway.write_security([key], time.time(), authorization_state="LOCKED",
                                   security_version=2, reason="synthetic fixture")
            gateway.remember_trust("synthetic/reconnect", installed=True, verified_at=time.time())
            gateway.note_event([key], time.time(), "LOCKED_ENTERED")
        postgres_store.close_pool()
        with postgres_store.transaction() as store:
            self.assertEqual(gateway.security_record([key])["authorization_state"], "LOCKED")
            self.assertTrue(postgres_store.TRUST_STATE.get("synthetic/reconnect")["installed"])
            self.assertTrue(gateway.verify_audit_chain(store.audit_chain_batches())["valid"])
            self.assertGreater(store.audit_head()[0], 0)

    def test_concurrent_capability_consumption_commits_once(self):
        keys = ["resource:synthetic/replay", "actor:synthetic-actor"]
        jti = f"synthetic-concurrent-capability-{uuid.uuid4().hex}"
        barrier = threading.Barrier(2)
        now = time.time()

        def consume():
            try:
                with postgres_store.transaction() as store:
                    barrier.wait(timeout=5)
                    store.consume_capability(keys, jti, now, now + 60)
                return "committed"
            except postgres_store.StorageError:
                return "refused"

        with ThreadPoolExecutor(max_workers=2) as executor:
            results = list(executor.map(lambda _: consume(), range(2)))
        self.assertEqual(sorted(results), ["committed", "refused"])
        with postgres_store.transaction() as store:
            self.assertTrue(store.capability_consumed(keys, jti, now))

    def test_a_static_recovery_grant_is_consumed_per_resource(self):
        jti = f"static:synthetic/static:{uuid.uuid4().hex}"
        now = time.time()
        with postgres_store.transaction() as store:
            store.consume_capability(["resource:synthetic/static"], jti, now, now + 60)
        with postgres_store.transaction() as store:
            self.assertTrue(store.capability_consumed(["resource:synthetic/static"], jti, now))
            self.assertTrue(store.capability_consumed(["resource:synthetic/static", "actor:someone-else"], jti, now))

    def test_a_recovery_consumption_needs_and_records_an_expiry(self):
        keys = ["resource:synthetic/recovery", "actor:synthetic-actor"]
        now = time.time()
        with self.assertRaises(postgres_store.StorageError):
            with postgres_store.transaction() as store:
                store.consume_capability(keys, f"no-expiry-{uuid.uuid4().hex}", now, None)
        jti = f"with-expiry-{uuid.uuid4().hex}"
        with postgres_store.transaction() as store:
            store.consume_capability(keys, jti, now, int(now) + 300)
        with postgres_store.transaction() as store:
            self.assertTrue(store.capability_consumed(keys, jti, now))

    def test_incident_actor_keys_come_from_the_incident_not_a_scan(self):
        incident = f"inc-{uuid.uuid4().hex[:12]}"
        actor = f"actor:synthetic-{uuid.uuid4().hex[:8]}"
        now = time.time()
        with postgres_store.transaction():
            gateway.touch_incident(incident, now, status="OPEN")
            gateway.write_security([actor], now, incident_id=incident)
        with postgres_store.transaction() as store:
            self.assertEqual(store.actor_keys_for_incidents({incident, None}), [actor])
            self.assertEqual(store.actor_keys_for_incidents(set()), [])

    def _ledger_row(self, key, sha, now, request_id=None):
        return {"record_key": key, "request_id": request_id or uuid.uuid4().hex, "action": "hosted_build",
                "provider": "vercel", "resource_owner": "synthetic", "resource_name": "metered",
                "ref": "refs/heads/feature", "sha": sha, "caller_kind": "lane", "caller_id": "lane-a",
                "reason": "synthetic budget test", "reason_code": "WITHIN_BUDGET", "counted": True,
                "budget_day": time.strftime("%Y-%m-%d", time.gmtime(now)), "grant_id": None,
                "evidence_digest": None, "created_at": now, "project": None}

    def test_ledger_rows_record_their_account_and_lend_only_within_it(self):
        now = time.time()
        day = time.strftime("%Y-%m-%d", time.gmtime(now))
        client, owned, legacy = (f"prj_{uuid.uuid4().hex[:12]}" for _ in range(3))
        account = f"vercel:team_{uuid.uuid4().hex[:12]}"
        with postgres_store.transaction() as store:
            store.ledger_insert({**self._ledger_row(uuid.uuid4().hex * 2, "a" * 40, now), "project": client,
                                 "account": account})
            store.ledger_insert({**self._ledger_row(uuid.uuid4().hex * 2, "b" * 40, now), "project": owned,
                                 "account": "vercel:team_owner"})
            store.ledger_insert({**self._ledger_row(uuid.uuid4().hex * 2, "c" * 40, now), "project": legacy})
        with postgres_store.transaction() as store:
            self.assertEqual(store.ledger_projects(["hosted_build"], "vercel", [day], account=account), [client])
            self.assertIn(legacy, store.ledger_projects(["hosted_build"], "vercel", [day]))
            self.assertNotIn(client, store.ledger_projects(["hosted_build"], "vercel", [day]))
            self.assertEqual(store.ledger_count(day, ["hosted_build"], provider="vercel", account=account), 1)
        with self.assertRaisesRegex(postgres_store.StorageError, "23514"), postgres_store.transaction() as store:
            store.ledger_insert({**self._ledger_row(uuid.uuid4().hex * 2, "d" * 40, now), "project": client,
                                 "account": "github:someone"})

    def test_a_refusal_is_one_row_whose_attempts_rise(self):
        now = time.time()
        day = time.strftime("%Y-%m-%d", time.gmtime(now))
        key = uuid.uuid4().hex * 2
        row = {"record_key": key, "action": "hosted_build", "decision": "DENY", "reason_code": "CI_FAILED",
               "resource_owner": "synthetic", "resource_name": "refused", "ref": "refs/heads/main", "sha": "e" * 40,
               "trigger": "cli_deploy", "caller_kind": "lane", "caller_id": "lane-a",
               "builds": [{"provider": "vercel", "project_id": "prj_x", "project": "x", "account": None}],
               "budget_day": day, "first_request_id": "req-first", "created_at": now}
        with postgres_store.transaction() as store:
            store.refusal_record(row)
            store.refusal_record({**row, "first_request_id": "req-second", "created_at": now + 60})
        with postgres_store.transaction() as store:
            [stored] = [r for r in store.refusal_day(day) if r["record_key"] == key]
        self.assertEqual((stored["attempts"], stored["first_request_id"]), (2, "req-first"))
        self.assertEqual(stored["builds"], row["builds"])
        self.assertAlmostEqual(stored["last_at"], now + 60, delta=1)
        with self.assertRaisesRegex(postgres_store.StorageError, "23514"), postgres_store.transaction() as store:
            store.refusal_record({**row, "record_key": uuid.uuid4().hex * 2, "decision": "ALLOW"})

    def test_project_queries_pace_and_budget_one_project(self):
        now = time.time()
        day = time.strftime("%Y-%m-%d", time.gmtime(now))
        yesterday = time.strftime("%Y-%m-%d", time.gmtime(now - 86400))
        project, owner = f"prj_{uuid.uuid4().hex[:12]}", f"proj-{uuid.uuid4().hex[:8]}"
        rows = [(now - 4000, day, "1"), (now - 60, day, "2"), (now - 86400, yesterday, "3")]
        with postgres_store.transaction() as store:
            for at, budget_day, sha in rows:
                store.ledger_insert({**self._ledger_row(uuid.uuid4().hex + uuid.uuid4().hex, sha * 40, at),
                                     "budget_day": budget_day, "project": project, "resource_owner": owner})
            store.ledger_insert({**self._ledger_row(uuid.uuid4().hex + uuid.uuid4().hex, "2" * 40, now - 30),
                                 "project": project, "resource_owner": owner, "ref": "refs/heads/other",
                                 "reason_code": "PRIORITY_GRANTED"})
        with postgres_store.transaction() as store:
            self.assertEqual(store.ledger_count(day, ["hosted_build"], provider="vercel", project=project), 3)
            self.assertEqual(store.ledger_count(day, ["hosted_build"], project=project,
                                                reason_code="PRIORITY_GRANTED"), 1)
            recent = store.ledger_recent(["hosted_build"], "vercel", project, now - 3600)
            self.assertEqual([round(t) for t in recent], [round(now - 60), round(now - 30)])
            self.assertEqual(store.ledger_project_days(["hosted_build"], "vercel", project, [yesterday]),
                             {yesterday: 1})
            # A workflow path is shared by many repositories: owner and name narrow it to one.
            self.assertEqual(len(store.ledger_recent(["hosted_build"], "vercel", project, now - 3600,
                                                     owner=owner.upper(), name="Metered")), 2)
            self.assertEqual(store.ledger_recent(["hosted_build"], "vercel", project, now - 3600,
                                                 owner="someone-else", name="metered"), [])
            self.assertEqual(store.ledger_project_days(["hosted_build"], "vercel", project, [yesterday],
                                                       owner=owner, name="metered"), {yesterday: 1})
            self.assertEqual(store.ledger_project_days(["hosted_build"], "vercel", project, [yesterday],
                                                       owner="someone-else", name="metered"), {})
            self.assertEqual(store.ledger_sha_refs(["hosted_build"], owner, "metered", "2" * 40),
                             ["refs/heads/feature", "refs/heads/other"])
            self.assertEqual(store.ledger_repositories(day, ["hosted_build"], project=project),
                             [{"repository": f"{owner}/metered", "used": 3}])
            self.assertEqual(store.ledger_get(store.connection.execute(
                "SELECT record_key FROM spend_ledger WHERE project = %s LIMIT 1", (project,)).fetchone()
                ["record_key"])["project"], project)

    def test_actions_minutes_are_summed_per_account_and_day(self):
        now, account = time.time(), f"github_actions:synthetic-{uuid.uuid4().hex[:8]}"
        day = time.strftime("%Y-%m-%d", time.gmtime(now))
        with postgres_store.transaction() as store:
            self.assertEqual(store.ledger_minutes(day, account), 0)
            for minutes, changes in ((24, {}), (6, {}), (None, {}), (50, {"counted": False, "reason_code": "NO_HOSTED_BUILD"}),
                                     (70, {"account": account + "-other"})):
                store.ledger_insert({**self._ledger_row(uuid.uuid4().hex * 2, "e" * 40, now),
                                     "provider": "github_actions", "account": account,
                                     "estimated_minutes": minutes, **changes})
            self.assertEqual(store.ledger_minutes(day, account), 30)
            self.assertEqual(store.ledger_minutes("2020-01-01", account), 0)
            store.ledger_insert({**self._ledger_row(uuid.uuid4().hex * 2, "e" * 40, now), "provider": "github_actions",
                                 "account": account, "estimated_minutes": 9, "budget_day": "2020-01-31"})
            self.assertEqual(store.ledger_minutes("2020-01-31", account, since="2020-01-01"), 9)
            self.assertEqual(store.ledger_minutes("2020-02-01", account, since="2020-02-01"), 0)
            self.assertEqual(store.ledger_minutes(day, account, since="2020-01-01"), 39)

    def test_metered_record_is_written_once_and_counted(self):
        now = time.time()
        key = uuid.uuid4().hex + uuid.uuid4().hex
        day = time.strftime("%Y-%m-%d", time.gmtime(now))
        with postgres_store.transaction() as store:
            before = store.ledger_count(day, ["hosted_build"], owner="Synthetic", name="Metered")
            store.ledger_insert(self._ledger_row(key, "d" * 40, now))
        with self.assertRaises(postgres_store.StorageError):
            with postgres_store.transaction() as store:
                store.ledger_insert(self._ledger_row(key, "d" * 40, now))
        with postgres_store.transaction() as store:
            self.assertEqual(store.ledger_get(key)["reason_code"], "WITHIN_BUDGET")
            self.assertEqual(store.ledger_count(day, ["hosted_build"], owner="Synthetic", name="Metered"),
                             before + 1)

    def test_an_admitted_build_is_recorded_in_the_ledger(self):
        now = time.time()
        key = uuid.uuid4().hex + uuid.uuid4().hex
        row = {**self._ledger_row(key, None, now), "action": "build_admission", "provider": "local",
               "ref": None, "resource_owner": None, "resource_name": None, "caller_kind": "coordinator",
               "reason": "reg build peel: ./scripts/conformance.sh"}
        with postgres_store.transaction() as store:
            store.ledger_insert(row)
        with postgres_store.transaction() as store:
            self.assertEqual(store.ledger_get(key)["action"], "build_admission")

    def test_ledger_constraints_refuse_inconsistent_rows(self):
        now = time.time()
        for change in ({"reason_code": "NO_HOSTED_BUILD"}, {"sha": "not-a-sha"}, {"reason": "short"},
                       {"resource_name": None}, {"grant_id": "g-0000000000000000"}):
            with self.subTest(change=change):
                row = {**self._ledger_row(uuid.uuid4().hex + uuid.uuid4().hex, "e" * 40, now), **change}
                with self.assertRaises(postgres_store.StorageError):
                    with postgres_store.transaction() as store:
                        store.ledger_insert(row)

    def test_last_budget_slot_is_taken_once_under_concurrency(self):
        import metering
        now = time.time()
        day = time.strftime("%Y-%m-%d", time.gmtime(now))
        owner = f"race-{uuid.uuid4().hex[:8]}"
        barrier = threading.Barrier(2)

        def take(index):
            try:
                with postgres_store.transaction() as store:
                    used = store.ledger_count(day, ["hosted_build"], owner=owner, name="repo")
                    barrier.wait(timeout=5)
                    if used >= 1:
                        return "over"
                    row = self._ledger_row(metering.record_key("race", owner, index), str(index) * 40, now)
                    store.ledger_insert({**row, "resource_owner": owner, "resource_name": "repo"})
                return "committed"
            except postgres_store.StorageError:
                return "refused"

        with ThreadPoolExecutor(max_workers=2) as executor:
            results = sorted(executor.map(take, range(2)))
        self.assertEqual(results.count("committed"), 1, results)
        with postgres_store.transaction() as store:
            self.assertEqual(store.ledger_count(day, ["hosted_build"], owner=owner, name="repo"), 1)

    @staticmethod
    def _reservation(account, key, sha, now, micro_per_cpu=3500, project="prj_spend"):
        return {"reservation_key": key, "account": account, "project_id": project, "resource_owner": "race-org",
                "resource_name": "repo", "sha": sha, "target": "preview", "operation": "acp_deploy",
                "rebuild": False, "request_id": key[:16], "caller_id": "lane-a", "state": "reserved",
                "bound_minutes": 18, "bound_vcpus": 4, "bound_cpu_minutes": 72, "rate_micro_usd": micro_per_cpu,
                "bound_micro_usd": 72 * micro_per_cpu, "grant_id": None,
                "budget_day": time.strftime("%Y-%m-%d", time.gmtime(now)), "created_at": now}

    def test_two_deploys_at_the_dollar_cap_reserve_once(self):
        # #215: the account lock serializes reservations, so two requests that each fit alone cannot both commit.
        import metering
        now = time.time()
        day = time.strftime("%Y-%m-%d", time.gmtime(now))
        account = f"vercel:race_{uuid.uuid4().hex[:8]}"
        limit = 72 * 3500 + 1                                               # room for one build, not two
        barrier = threading.Barrier(2)

        def reserve(index):
            barrier.wait(timeout=5)
            try:
                with postgres_store.transaction() as store:
                    store.spend_lock(account)
                    if store.spend_reserved_micro_usd(account, day) + 72 * 3500 > limit:
                        return "capped"
                    key = metering.record_key("spend-race", account, index)
                    store.spend_reserve(self._reservation(account, key, str(index) * 40, now))
                return "reserved"
            except postgres_store.StorageError:
                return "refused"

        with ThreadPoolExecutor(max_workers=2) as executor:
            results = sorted(executor.map(reserve, range(2)))
        self.assertEqual(results.count("reserved"), 1, results)
        with postgres_store.transaction() as store:
            self.assertEqual(store.spend_reserved_micro_usd(account, day), 72 * 3500)

    def test_a_capped_deploy_reserves_submits_and_settles_in_the_shared_store(self):
        # #259: the request the HTTP route makes, with its default ledger, against PostgreSQL.
        import metering
        with patch.dict(os.environ):                                        # these modules set a test token
            import test_gateway_spend as spend
        account = f"vercel:team_{uuid.uuid4().hex[:8]}"
        now = time.time() // 86400 * 86400 + 43200                          # midday, so one budget day holds it all
        day = metering.budget_day(now)
        with patch.multiple(spend, TEAM=account.removeprefix("vercel:"), ACCOUNT=account), spend.capped():
            spend.fresh()
            vercel = spend.Vercel()

            def ask(sha, at):
                return spend.deploy(spend.body(sha=sha), vercel, gateway.DEFAULT_LEDGER, now=at,
                                    transaction=postgres_store.transaction)
            sha, sha2 = uuid.uuid4().hex + "0" * 8, uuid.uuid4().hex + "0" * 8
            first = ask(sha, now)
            self.assertEqual(first["decision"], "ALLOW", first)
            refused = ask(sha2, now + 600)
            self.assertEqual(refused["reason"], "SPEND_CAP_REACHED", refused)
            with postgres_store.transaction() as store:
                [row] = [r for r in store.spend_day(day) if r["account"] == account]
            self.assertEqual((row["state"], row["deployment_id"]), ("submitted", "dpl_1"))
            vercel.bill = {"state": "READY", "billable_minutes": 5, "cpu_minutes": 20}
            vercel.live = {**vercel.get("dpl_1"), "state": "READY"}
            self.assertEqual(ask(sha, now + 1200)["reason"], "ALREADY_DEPLOYED")
            with postgres_store.transaction() as store:
                self.assertEqual(store.spend_reserved_micro_usd(account, day), 20 * 3500)
        self.assertEqual(vercel.created, ["prj_widget"])

    def test_a_reservation_moves_forward_settles_and_keeps_every_receipt(self):
        import metering
        now = time.time()
        day = time.strftime("%Y-%m-%d", time.gmtime(now))
        account = f"vercel:life_{uuid.uuid4().hex[:8]}"
        key = metering.record_key("spend-life", account)
        with postgres_store.transaction() as store:
            store.spend_reserve(self._reservation(account, key, "d" * 40, now))
            store.spend_mark(key, "submitted", now)
            store.spend_attach(key, "dpl_life", now)
            self.assertEqual([r["reservation_key"] for r in store.spend_open(account, 5)], [key])
            store.spend_settle(key, {"source": "vercel", "billable_minutes": 19, "cpu_minutes": 38,
                                     "micro_usd": 38 * 3500, "recorded_at": now + 60})
            store.spend_settle(key, {"source": "vercel", "billable_minutes": 20, "cpu_minutes": 40,
                                     "micro_usd": 40 * 3500, "recorded_at": now + 120})
            self.assertEqual([r["cpu_minutes"] for r in store.spend_settlements(key)], [38, 40])
            self.assertEqual(store.spend_reserved_micro_usd(account, day), 40 * 3500)
            row = store.spend_reservation_get(key)
            self.assertEqual((row["state"], row["deployment_id"], row["settlements"]), ("settled", "dpl_life", 2))
        with self.assertRaises(postgres_store.StorageError):
            with postgres_store.transaction() as store:
                store.spend_mark(key, "released", now)                     # a settled build never un-happens
        with self.assertRaises(Exception):
            with postgres_store.transaction() as store:                    # the bound must be minutes x cores x rate
                store.spend_reserve({**self._reservation(account, metering.record_key("bad", account), "e" * 40,
                                                         now), "bound_micro_usd": 1})

    def test_a_spend_grant_is_used_once_by_its_exact_build(self):
        import metering
        now = time.time()
        account = f"vercel:grant_{uuid.uuid4().hex[:8]}"
        grant_id = "sg-" + uuid.uuid4().hex[:16]
        with postgres_store.transaction() as store:
            issued = store.spend_grant_issue({
                "grant_id": grant_id, "account": account, "project_id": "prj_spend", "resource_owner": "race-org",
                "resource_name": "repo", "sha": "f" * 40, "target": "preview", "max_micro_usd": 72 * 3500,
                "issued_at": now, "expires_at": now + 600, "issued_by": "owner", "reason": "synthetic spend grant"})
            self.assertTrue(issued["created"])
            take = lambda acct, sha, key: store.spend_grant_take(acct, "prj_spend", "race-org", "repo", sha,
                                                                 "preview", 72 * 3500, key, now)
            self.assertIsNone(take("vercel:other_team", "f" * 40, "1" * 64))
            self.assertIsNone(take(account, "e" * 40, "2" * 64))
            self.assertEqual(take(account, "f" * 40, "3" * 64), grant_id)
            self.assertIsNone(take(account, "f" * 40, "4" * 64))

    def test_grant_uses_and_lease_release(self):
        now = time.time()
        grant_id = "g-" + uuid.uuid4().hex[:16]
        with postgres_store.transaction() as store:
            first = store.grant_issue({"grant_id": grant_id, "action": "production_merge",
                                       "resource_owner": "synthetic", "resource_name": "granted", "uses_total": 1,
                                       "uses_left": 1, "issued_at": now, "expires_at": now + 600,
                                       "issued_by": "owner", "reason": "synthetic release"})
            self.assertTrue(first["created"])
        with postgres_store.transaction() as store:
            again = store.grant_issue({"grant_id": grant_id, "action": "production_merge",
                                       "resource_owner": "synthetic", "resource_name": "granted", "uses_total": 1,
                                       "uses_left": 1, "issued_at": now + 5, "expires_at": now + 605,
                                       "issued_by": "owner", "reason": "synthetic release"})
            self.assertFalse(again["created"])
            self.assertAlmostEqual(again["expires_at"], now + 600, places=3)
        with postgres_store.transaction() as store:
            self.assertTrue(store.grant_available("production_merge", "Synthetic", "Granted", now))
            self.assertTrue(store.grant_available("production_merge", "synthetic", "granted", now),
                            "looking takes no use")
            self.assertEqual(store.grant_take("production_merge", "Synthetic", "Granted", now), grant_id)
        with postgres_store.transaction() as store:
            self.assertFalse(store.grant_available("production_merge", "synthetic", "granted", now))
            self.assertIsNone(store.grant_take("production_merge", "synthetic", "granted", now))
        lease = uuid.uuid4().hex + uuid.uuid4().hex
        session = "session-" + uuid.uuid4().hex[:8]
        with postgres_store.transaction() as store:
            store.lease_open({"lease_key": lease, "session_id": session, "model": "claude-opus-5-5",
                              "reason": "synthetic heavy work", "opened_at": now, "expires_at": now + 7200})
            self.assertEqual(store.leases_open(session, now), 1)
        with postgres_store.transaction() as store:
            self.assertTrue(store.lease_release(lease, now + 1))
            self.assertFalse(store.lease_release(lease, now + 2))
            self.assertEqual(store.leases_open(session, now + 3), 0)

    def test_provider_snapshot_latest_wins(self):
        now = time.time()
        subject = "synthetic/" + uuid.uuid4().hex[:8]
        with postgres_store.transaction() as store:
            store.snapshot_put("vercel", subject, "1" * 64, {"vercel": [{"name": "old"}]}, now - 60)
            store.snapshot_put("vercel", subject, "2" * 64, {"vercel": [{"name": "new"}]}, now)
        with postgres_store.transaction() as store:
            body, fetched = store.snapshot_latest("vercel", subject)
            self.assertEqual(store.snapshot_latest_all("vercel")[subject], body)
            self.assertAlmostEqual(store.snapshot_times("vercel")[subject], fetched, delta=0.001)
            self.assertEqual(body["vercel"][0]["name"], "new")
            self.assertAlmostEqual(fetched, now, delta=1)

    def test_runtime_accepts_only_additive_newer_migrations(self):
        with psycopg.connect(DSN) as connection:
            connection.execute("INSERT INTO schema_migrations (version, checksum, applied_at, additive) "
                               "VALUES (22, %s, CURRENT_TIMESTAMP, true)", ("a" * 64,))
        try:
            postgres_store.validate_schema()             # a newer, additive migration: still runs
            with psycopg.connect(DSN) as connection:
                connection.execute("UPDATE schema_migrations SET additive = false WHERE version = 22")
            with self.assertRaises(postgres_store.StorageError):
                postgres_store.validate_schema()         # not additive: refuses
        finally:
            with psycopg.connect(DSN) as connection:
                connection.execute("DELETE FROM schema_migrations WHERE version = 22")
        postgres_store.validate_schema()

    def test_applied_migration_records_whether_it_is_additive(self):
        with psycopg.connect(DSN, row_factory=dict_row) as connection:
            rows = {r["version"]: r["additive"] for r in
                    connection.execute("SELECT version, additive FROM schema_migrations").fetchall()}
        self.assertTrue(rows[4])
        self.assertTrue(rows[5])
        self.assertTrue(rows[6])
        self.assertFalse(rows[1])

    def test_signed_documents_are_versioned_and_read_from_the_database(self):
        def signed(caller_id, version=1):
            doc = {"callers_id": "acp-callers", "version": version, "callers": [
                {"caller_id": caller_id, "kind": "lane", "repos": ["synthetic/*"], "token_sha256": "a" * 64}]}
            return {**doc, "signature": gateway.policy_signature(gateway.policy_digest(doc))}

        saved = {k: os.environ.get(k) for k in ("ACP_POLICY_SIGNING_KEY", "ACP_POLICY_ADMIN_TOKEN", "ACP_CALLERS",
                                                "ACP_DOCUMENT_TTL_SECONDS")}
        os.environ.update(ACP_POLICY_SIGNING_KEY="synthetic-policy-key", ACP_POLICY_ADMIN_TOKEN="synthetic-admin",
                          ACP_DOCUMENT_TTL_SECONDS="0")
        os.environ["ACP_CALLERS"] = json.dumps(signed("lane-seed"))
        gateway._DOCUMENTS.clear()
        server = ThreadingHTTPServer(("127.0.0.1", 0), gateway.Handler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        base = f"http://127.0.0.1:{server.server_port}"

        def call(method, path, body=None, admin=True):
            from urllib.request import Request
            headers = {"Authorization": "Bearer synthetic-test-bearer", "Content-Type": "application/json"}
            if admin:
                headers["X-ACP-Admin-Authorization"] = "Bearer synthetic-admin"
            request = Request(base + path, method=method, headers=headers,
                              data=json.dumps(body).encode() if body is not None else None)
            try:
                with urlopen(request, timeout=10) as response:
                    return response.status, json.load(response)
            except HTTPError as exc:
                return exc.code, json.load(exc)

        try:
            with postgres_store.transaction():
                self.assertEqual([c["caller_id"] for c in gateway.callers_registry()["callers"]], ["lane-seed"])
            self.assertEqual(call("GET", "/internal/documents/callers")[1]["source"], "env:ACP_CALLERS")
            status, stored = call("POST", "/internal/documents",
                                  {"name": "callers", "expected_version": 0, "document": signed("lane-db", 2)})
            self.assertEqual((status, stored["version"], stored["source"]), (200, 1, "db:callers@v1"))
            with postgres_store.transaction():
                self.assertEqual([c["caller_id"] for c in gateway.callers_registry()["callers"]], ["lane-db"])
            status, view = call("GET", "/internal/documents/callers")
            self.assertEqual((view["version"], view["document"]["callers"][0]["caller_id"]), (1, "lane-db"))
            status, stale = call("POST", "/internal/documents",
                                 {"name": "callers", "expected_version": 0, "document": signed("lane-late", 3)})
            self.assertEqual((status, stale["error"]), (409, "STALE_DOCUMENT_VERSION"))
            status, rollback = call("POST", "/internal/documents",
                                    {"name": "callers", "expected_version": 1, "document": signed("lane-seed")})
            self.assertEqual((status, rollback["error"]), (409, "DOCUMENT_ROLLBACK"))
            forged = {**signed("lane-forged", 3), "signature": "0" * 64}
            status, invalid = call("POST", "/internal/documents",
                                   {"name": "callers", "expected_version": 1, "document": forged})
            self.assertEqual((status, invalid["error"]), (422, "DOCUMENT_INVALID"))
            status, denied = call("POST", "/internal/documents",
                                  {"name": "callers", "expected_version": 1, "document": signed("x")}, admin=False)
            self.assertEqual((status, denied["error"]), (403, "ADMIN_REQUIRED"))
            self.assertEqual(postgres_store.latest_document("callers")["version"], 1)
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=5)
            with psycopg.connect(DSN) as connection:
                # Append-only in production (0008); the synthetic test rows are cleared around the trigger.
                connection.execute("ALTER TABLE signed_documents DISABLE TRIGGER signed_documents_append_only")
                connection.execute("DELETE FROM signed_documents")
                connection.execute("ALTER TABLE signed_documents ENABLE TRIGGER signed_documents_append_only")
            for key, value in saved.items():
                if value is None:
                    os.environ.pop(key, None)
                else:
                    os.environ[key] = value
            gateway._DOCUMENTS.clear()

    def test_ci_reports_keep_one_row_per_commit_and_command_and_record_the_check_once(self):
        row = {"record_key": "f" * 64, "resource_owner": "example-org", "resource_name": "widget",
               "ref": "refs/heads/feature", "sha": "a" * 40, "command": "make test", "exit_code": 0,
               "duration_seconds": 12.5, "log_sha256": "c" * 64, "machine_id": "mac-1", "receipt_id": None,
               "caller_kind": "lane", "caller_id": "lane-a", "check_run_id": None, "created_at": 1_800_000_000.0,
               "tree_sha": "b" * 40, "gate_name": "full", "toolchain_digest": "d" * 64, "source": "reported",
               "job_id": None}
        try:
            with postgres_store.transaction() as store:
                store.ci_report_insert(row)
            with self.assertRaises(postgres_store.StorageError):
                with postgres_store.transaction() as store:
                    store.ci_report_insert(row)
            with postgres_store.transaction() as store:
                store.ci_report_set_check(row["record_key"], 7)
                store.ci_report_set_check(row["record_key"], 8)       # a recorded check run is kept
            with postgres_store.transaction() as store:
                stored = store.ci_report_get(row["record_key"])
            self.assertEqual((stored["check_run_id"], stored["exit_code"], stored["created_at"]),
                             (7, 0, row["created_at"]))
            with postgres_store.transaction() as store:
                found = store.ci_result_lookup("Example-Org", "widget", "b" * 40, "full", "d" * 64)
                self.assertEqual(found["record_key"], row["record_key"])
                self.assertIsNone(store.ci_result_lookup("example-org", "widget", "b" * 40, "full", "e" * 64))
            run = {**row, "record_key": "e" * 64, "tree_sha": "c" * 40, "caller_kind": "runner", "caller_id": "mac-1",
                   "source": "run", "job_id": "1" * 64}
            with postgres_store.transaction() as store:
                store.ci_report_insert(run)                         # a runner's result for a claimed job
                self.assertEqual(store.ci_report_get(run["record_key"])["caller_kind"], "runner")
            for statement in ("UPDATE ci_reports SET exit_code = 1", "UPDATE ci_reports SET check_run_id = 9",
                              "UPDATE ci_reports SET tree_sha = repeat('c', 40)",
                              "DELETE FROM ci_reports", "TRUNCATE ci_reports"):
                with psycopg.connect(DSN) as connection, self.subTest(statement=statement):
                    with self.assertRaises(psycopg.Error):
                        connection.execute(statement)
        finally:
            with psycopg.connect(DSN) as connection:
                connection.execute("ALTER TABLE ci_reports DISABLE TRIGGER ci_reports_append_only")
                connection.execute("DELETE FROM ci_reports")
                connection.execute("ALTER TABLE ci_reports ENABLE TRIGGER ci_reports_append_only")

    def test_ci_logs_keep_one_location_per_result_and_history_reads_results(self):
        row = {"record_key": "f" * 64, "resource_owner": "example-org", "resource_name": "widget",
               "ref": "refs/heads/feature", "sha": "a" * 40, "command": "make test", "exit_code": 1,
               "duration_seconds": 12.5, "log_sha256": "c" * 64, "machine_id": "mac-1", "receipt_id": None,
               "caller_kind": "runner", "caller_id": "mac-1", "check_run_id": None, "created_at": 1_800_000_000.0,
               "tree_sha": "b" * 40, "gate_name": "fast", "toolchain_digest": None, "source": "run", "job_id": None}
        log = {"record_key": "f" * 64, "resource_owner": "example-org", "resource_name": "widget",
               "url": "https://abc123.private.blob.vercel-storage.com/ci-logs/example-org/widget/x.log",
               "stored_sha256": "d" * 64, "stored_bytes": 10, "raw_bytes": 12, "redactions": 1,
               "uploaded_at": 1_800_000_010.0, "expires_at": 1_800_000_010.0 + 30 * 86400}
        try:
            with postgres_store.transaction() as store:
                store.ci_report_insert(row)
                store.ci_report_insert({**row, "record_key": "e" * 64, "sha": "9" * 40, "created_at": 1_800_000_100.0})
                self.assertTrue(store.ci_log_insert(log))
                self.assertFalse(store.ci_log_insert({**log, "url": log["url"] + "2"}), "one location per result")
            with postgres_store.transaction() as store:
                self.assertEqual(store.ci_log_get("f" * 64), log)
                self.assertIsNone(store.ci_log_get("e" * 64))
                self.assertEqual([r["record_key"] for r in store.ci_reports_list("Example-Org", "Widget")],
                                 ["e" * 64, "f" * 64])
                self.assertEqual([r["record_key"] for r in store.ci_reports_list("example-org", "widget", "a" * 40)],
                                 ["f" * 64])
                self.assertEqual(len(store.ci_reports_since(1_800_000_050.0)), 1)
                self.assertEqual(store.ci_jobs_since(1_800_000_000.0), [])
            with self.assertRaises(psycopg.Error), psycopg.connect(DSN) as connection:
                connection.execute("INSERT INTO ci_logs SELECT 'a' || substr(record_key, 2), resource_owner, "
                                   "resource_name, url, stored_sha256, stored_bytes, raw_bytes, redactions, "
                                   "uploaded_at, expires_at FROM ci_logs")       # no result for that key
            for statement in ("UPDATE ci_logs SET redactions = 0", "DELETE FROM ci_logs", "TRUNCATE ci_logs",
                              "UPDATE ci_logs SET url = 'https://evil.example/x'"):
                with psycopg.connect(DSN) as connection, self.subTest(statement=statement):
                    with self.assertRaises(psycopg.Error):
                        connection.execute(statement)
        finally:
            with psycopg.connect(DSN) as connection:
                connection.execute("ALTER TABLE ci_logs DISABLE TRIGGER ci_logs_append_only")
                connection.execute("DELETE FROM ci_logs")
                connection.execute("ALTER TABLE ci_logs ENABLE TRIGGER ci_logs_append_only")
                connection.execute("ALTER TABLE ci_reports DISABLE TRIGGER ci_reports_append_only")
                connection.execute("DELETE FROM ci_reports")
                connection.execute("ALTER TABLE ci_reports ENABLE TRIGGER ci_reports_append_only")

    def test_a_release_deployment_is_recorded_once_and_kept(self):
        t = 1_800_000_000.0
        row = {"deployment_id": "dpl_A1", "project_id": "prj_widget", "resource_owner": "example-org",
               "resource_name": "widget", "tag": "v1.2.3", "sha": "a" * 40, "manifest_sha256": "b" * 64,
               "archive_sha256": "c" * 64, "request_id": "0123456789abcdef", "caller_kind": "coordinator",
               "caller_id": "coord", "created_at": t}
        newer = {**row, "deployment_id": "dpl_B2", "created_at": t + 5}
        try:
            with postgres_store.transaction() as store:
                for item in (row, newer, {**row, "deployment_id": "dpl_C3", "project_id": "prj_other"}):
                    store.release_deployment_insert(item)
            with postgres_store.transaction() as store:
                self.assertEqual(store.release_deployment_get("dpl_A1"), row)
                self.assertIsNone(store.release_deployment_get("dpl_none"))
                self.assertEqual(store.release_deployments_list("prj_widget"), [newer, row])
                self.assertEqual(store.release_deployments_list("prj_widget", 1), [newer])
            for change in ({}, {"deployment_id": "dpl_D4", "caller_kind": "lane"}, {"deployment_id": "nope"},
                           {"deployment_id": "dpl_D4", "sha": "short"}):
                with self.subTest(change=change), self.assertRaises(postgres_store.StorageError):
                    with postgres_store.transaction() as store:
                        store.release_deployment_insert({**row, **change})
            for statement in ("UPDATE release_deployments SET tag = 'v9'", "DELETE FROM release_deployments",
                              "TRUNCATE release_deployments"):
                with psycopg.connect(DSN) as connection, self.subTest(statement=statement):
                    with self.assertRaises(psycopg.Error):
                        connection.execute(statement)
        finally:
            with psycopg.connect(DSN) as connection:
                connection.execute("ALTER TABLE release_deployments DISABLE TRIGGER release_deployments_append_only")
                connection.execute("DELETE FROM release_deployments")
                connection.execute("ALTER TABLE release_deployments ENABLE TRIGGER release_deployments_append_only")

    def test_a_failure_set_aside_is_kept_once_and_its_jobs_can_be_queued_again(self):
        t = 1_800_000_000.0
        failed = {"record_key": "f" * 64, "resource_owner": "example-org", "resource_name": "widget",
                  "ref": "refs/heads/feature", "sha": "a" * 40, "command": "make test", "exit_code": 1,
                  "duration_seconds": 12.5, "log_sha256": "c" * 64, "machine_id": "mac-1", "receipt_id": None,
                  "caller_kind": "runner", "caller_id": "mac-1", "check_run_id": None, "created_at": t,
                  "tree_sha": "b" * 40, "gate_name": "fast", "toolchain_digest": None, "source": "run",
                  "job_id": "1" * 64}
        passed = {**failed, "record_key": "e" * 64, "gate_name": "full", "exit_code": 0, "job_id": None}
        aside = {"record_key": "f" * 64, "resource_owner": "example-org", "resource_name": "widget",
                 "reason": "The runner's disk was full.", "caller_kind": "coordinator", "caller_id": "coord-acp",
                 "created_at": t + 10}
        job = {"job_id": "1" * 64, "resource_owner": "example-org", "resource_name": "widget",
               "ref": "refs/heads/feature", "sha": "a" * 40, "tree_sha": "b" * 40, "gate_name": "fast",
               "command": "make test", "runner": "linux", "requires": [], "timeout_minutes": 10,
               "toolchain_digest": None, "reason": "pull_request", "state": "queued", "attempts": 0,
               "claimed_by": None, "lease_until": None, "outcome": None, "created_at": t, "updated_at": t}
        other = {**job, "job_id": "2" * 64, "gate_name": "full"}
        latest = ("Example-Org", "widget", "b" * 40, "fast", None)
        try:
            with postgres_store.transaction() as store:
                for row in (failed, passed):
                    store.ci_report_insert(row)
                for row in (job, other):
                    store.ci_job_insert(row)
                    store.ci_job_finish(row["job_id"], "done", "failure", t)
                self.assertFalse(store.ci_job_insert(job), "a finished job stays finished")
                self.assertEqual(store.ci_result_latest(*latest)["record_key"], "f" * 64)
                self.assertTrue(store.ci_set_aside_insert(aside))
                self.assertFalse(store.ci_set_aside_insert({**aside, "reason": "Another reason."}))
                self.assertEqual(store.ci_jobs_set_aside("Example-Org", "widget", "b" * 40, "fast", t + 10), 1)
            with postgres_store.transaction() as store:
                self.assertEqual(store.ci_set_aside_get("f" * 64), aside)
                self.assertIsNone(store.ci_set_aside_get("e" * 64))
                self.assertEqual(store.ci_set_asides_list("Example-Org", "Widget"), [aside])
                self.assertIsNone(store.ci_result_latest(*latest))
                self.assertIsNone(store.ci_result_lookup(*latest), "nothing passed")
                self.assertEqual(store.ci_report_get("f" * 64)["exit_code"], 1, "the failure is kept")
                self.assertEqual(store.ci_job_get("2" * 64)["state"], "done", "another gate's job is untouched")
                self.assertTrue(store.ci_job_insert({**job, "created_at": t + 20}))
                self.assertEqual(store.ci_job_get("1" * 64)["state"], "queued")
            for change in ({"record_key": "e" * 64}, {"record_key": "9" * 64}, {"caller_kind": "lane"}):
                with self.subTest(change=change), self.assertRaises(postgres_store.StorageError):
                    with postgres_store.transaction() as store:      # a pass, no result, or a lane
                        store.connection.execute("ALTER TABLE ci_result_set_asides DISABLE TRIGGER "
                                                 "ci_result_set_asides_append_only")
                        store.connection.execute("DELETE FROM ci_result_set_asides")
                        store.ci_set_aside_insert({**aside, **change})
            for statement in ("UPDATE ci_result_set_asides SET reason = 'something else'",
                              "DELETE FROM ci_result_set_asides", "TRUNCATE ci_result_set_asides"):
                with psycopg.connect(DSN) as connection, self.subTest(statement=statement):
                    with self.assertRaises(psycopg.Error):
                        connection.execute(statement)
        finally:
            with psycopg.connect(DSN) as connection:
                for table in ("ci_result_set_asides", "ci_reports"):
                    connection.execute(f"ALTER TABLE {table} DISABLE TRIGGER {table}_append_only")
                    connection.execute(f"DELETE FROM {table}")
                    connection.execute(f"ALTER TABLE {table} ENABLE TRIGGER {table}_append_only")
                connection.execute("DELETE FROM ci_jobs")

    def test_enrollment_rows_record_decisions_and_lease_adoptions(self):
        t = 1_800_000_000.0
        try:
            with postgres_store.transaction() as store:
                self.assertEqual(store.enrollment_count(), 0)
                row, new = store.enrollment_seen("Example-Org/Widget", "main", t)
                self.assertTrue(new)
                self.assertEqual((row["resource_owner"], row["repository"], row["decision"], row["first_seen"]),
                                 ("example-org", "Example-Org/Widget", "none", t))
                row, new = store.enrollment_seen("Example-Org/Widget", "trunk", t + 5)
                self.assertFalse(new, "a repository is recorded once")
                self.assertEqual((row["default_branch"], row["first_seen"]), ("trunk", t))
                snoozed = store.enrollment_update("example-org/widget", {"decision": "later",
                                                                        "snoozed_until": t + 60}, t + 1)
                self.assertEqual((snoozed["decision"], snoozed["snoozed_until"]), ("later", t + 60))
                with self.assertRaises(postgres_store.StorageError):
                    store.enrollment_update("example-org/widget", {"repository": "x/y"}, t)
                store.enrollment_update("Example-Org/Widget", {"decision": "none", "snoozed_until": None,
                                                              "adopt_state": "queued", "attempts": 0}, t + 2)
                self.assertEqual([r["repository"] for r in store.enrollment_queued()], ["Example-Org/Widget"])
                self.assertTrue(store.enrollment_claim("Example-Org/Widget", "titan-1", t + 3, t + 100))
                self.assertFalse(store.enrollment_claim("Example-Org/Widget", "titan-2", t + 3, t + 100))
                store.enrollment_requeue_expired(t + 200)
                self.assertEqual(store.enrollment_get("example-org/widget")["adopt_state"], "queued")
                for attempt in range(2):
                    store.enrollment_claim("Example-Org/Widget", "titan-1", t + 300 + attempt * 200,
                                           t + 400 + attempt * 200)
                    store.enrollment_requeue_expired(t + 450 + attempt * 200)
                failed = store.enrollment_get("Example-Org/Widget")
                self.assertEqual((failed["adopt_state"], failed["attempts"]), ("failed", 3))
                done = store.enrollment_update("Example-Org/Widget", {"adopt_state": "pr_open", "pr_number": 7,
                                                                     "pr_url": "https://github.com/e/w/pull/7"}, t + 900)
                self.assertEqual((done["pr_number"], done["updated_at"]), (7, t + 900))
                self.assertIsNone(store.enrollment_update("example-org/missing", {"decision": "never"}, t))
        finally:
            with psycopg.connect(DSN) as connection:
                connection.execute("DELETE FROM enrollment_repositories")

    def test_ci_jobs_queue_claim_supersede_requeue_and_finish(self):
        base = {"resource_owner": "example-org", "resource_name": "widget", "ref": "refs/heads/feature",
                "tree_sha": "b" * 40, "command": "make test", "runner": "linux", "requires": ["docker"],
                "timeout_minutes": 10, "toolchain_digest": None, "reason": "pull_request", "state": "queued",
                "attempts": 0, "claimed_by": None, "lease_until": None, "outcome": None,
                "created_at": 1_800_000_000.0, "updated_at": 1_800_000_000.0}
        one = {**base, "job_id": "1" * 64, "sha": "a" * 40, "gate_name": "fast"}
        two = {**base, "job_id": "2" * 64, "sha": "c" * 40, "gate_name": "fast", "created_at": 1_800_000_001.0}
        try:
            with postgres_store.transaction() as store:
                self.assertTrue(store.ci_job_insert(one))
                self.assertFalse(store.ci_job_insert(one), "the same job is queued once")
                self.assertTrue(store.ci_job_insert(two))
                self.assertEqual(store.ci_job_cancel_ref("Example-Org", "widget", "refs/heads/feature", "c" * 40,
                                                         1_800_000_002.0), 1)
                candidates = store.ci_job_candidates(["linux"])
                self.assertEqual([c["job_id"] for c in candidates], ["2" * 64])
                self.assertEqual(candidates[0]["requires"], ["docker"])
                self.assertTrue(store.ci_job_claim("2" * 64, "titan-1", 1_800_000_003.0, 1_800_000_100.0))
                self.assertFalse(store.ci_job_claim("2" * 64, "titan-2", 1_800_000_003.0, 1_800_000_100.0))
                store.ci_job_requeue_expired(1_800_000_200.0)
                self.assertEqual(store.ci_job_get("2" * 64)["state"], "queued", "an expired lease requeues it")
                store.ci_job_claim("2" * 64, "titan-1", 1_800_000_201.0, 1_800_000_300.0)
                store.ci_job_finish("2" * 64, "done", "success", 1_800_000_250.0)
                self.assertFalse(store.ci_job_cancel("2" * 64, 1_800_000_260.0), "a finished job stays finished")
                three = {**base, "job_id": "3" * 64, "sha": "d" * 40, "gate_name": "fast", "ref": "refs/heads/old"}
                self.assertTrue(store.ci_job_insert(three))
                store.ci_job_claim("3" * 64, "titan-1", 1_800_000_261.0, 1_800_000_400.0)
                self.assertTrue(store.ci_job_cancel("3" * 64, 1_800_000_262.0), "a claimed job can be cancelled")
                self.assertEqual(store.ci_job_get("3" * 64)["outcome"], "CANCELLED")
                store.ci_job_requeue_expired(1_800_000_500.0)
                self.assertEqual(store.ci_job_get("3" * 64)["state"], "cancelled", "a cancelled job is not requeued")
                self.assertFalse(store.ci_job_insert(three), "an explicit cancel is not undone by queuing again")
                store.ci_job_drop("2" * 64, "ALREADY_PASSED", 1_800_000_501.0)
                self.assertEqual(store.ci_job_get("2" * 64)["state"], "done", "only a queued job is dropped")
                four = {**base, "job_id": "4" * 64, "sha": "e" * 40, "gate_name": "fast", "ref": "refs/heads/landed"}
                self.assertTrue(store.ci_job_insert(four))
                store.ci_job_drop("4" * 64, "ALREADY_PASSED", 1_800_000_502.0)
                dropped = store.ci_job_get("4" * 64)
                self.assertEqual((dropped["state"], dropped["outcome"]), ("cancelled", "ALREADY_PASSED"))
                self.assertTrue(store.ci_job_insert({**four, "reason": "pre_merge", "created_at": 1_800_000_503.0}))
                again = store.ci_job_get("4" * 64)
                self.assertEqual((again["state"], again["outcome"], again["reason"], again["requires"],
                                  again["created_at"]), ("queued", None, "pre_merge", ["docker"], 1_800_000_503.0))
                self.assertFalse(store.ci_job_insert(four), "a queued job is still queued once")
                store.ci_job_cancel("4" * 64, 1_800_000_504.0)
                listed = store.ci_jobs_list("Example-Org", "widget")
                self.assertEqual({j["job_id"]: j["state"] for j in listed}, {"1" * 64: "cancelled", "2" * 64: "done",
                                                                          "3" * 64: "cancelled",
                                                                          "4" * 64: "cancelled"})
        finally:
            with psycopg.connect(DSN) as connection:
                connection.execute("DELETE FROM ci_jobs")

    def test_a_read_only_request_never_conflicts_with_a_decision_and_cannot_write(self):
        with postgres_store.transaction(read_only=True) as store:
            self.assertEqual(store.connection.execute("SHOW transaction_isolation").fetchone()
                             ["transaction_isolation"], "repeatable read")
            stamp = "SELECT updated_at FROM audit_chain_heads WHERE chain_id='primary'"
            before = store.connection.execute(stamp).fetchone()
            with psycopg.connect(DSN, row_factory=dict_row) as writer:
                writer.execute("SET TRANSACTION ISOLATION LEVEL SERIALIZABLE")
                writer.execute("UPDATE audit_chain_heads SET updated_at=CURRENT_TIMESTAMP WHERE chain_id='primary'")
            self.assertEqual(store.connection.execute(stamp).fetchone(), before, "one snapshot per request")
        with self.assertRaises(postgres_store.StorageError) as caught:
            with postgres_store.transaction(read_only=True) as store:
                store.connection.execute("UPDATE audit_chain_heads SET updated_at=CURRENT_TIMESTAMP")
        self.assertEqual(caught.exception.sqlstate, "25006")
        with postgres_store.transaction() as store:
            self.assertEqual(store.connection.execute("SHOW transaction_isolation").fetchone()
                             ["transaction_isolation"], "serializable", "a decision keeps its isolation")

    def test_a_burst_of_reads_waits_for_the_one_connection(self):
        postgres_store.close_pool()
        requests = 16
        together = threading.Barrier(requests)

        def read(_):
            together.wait(timeout=10)
            with postgres_store.transaction(read_only=True) as store:
                return store.audit_head() is not None

        try:
            with patch.dict(os.environ, {"ACP_DATABASE_POOL_MAX": "1"}), \
                    ThreadPoolExecutor(max_workers=requests) as executor:
                self.assertEqual(list(executor.map(read, range(requests))), [True] * requests)
        finally:
            postgres_store.close_pool()

    def test_every_read_only_route_answers_without_writing(self):
        bearer = {"Authorization": "Bearer synthetic-test-bearer",
                  "X-ACP-Admin-Authorization": "Bearer synthetic-test-admin"}
        routes = sorted(gateway.READ_ONLY_ROUTES) + [
            "/internal/policies/none", "/internal/documents/policy"] + [
            "/internal/security/" + tail for tail in (
                "status", "summary", "events", "incidents", "incidents/none", "audit-chain",
                "integrity?owner=synthetic&name=reads")]
        server = ThreadingHTTPServer(("127.0.0.1", 0), gateway.Handler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            with patch.dict(os.environ, {"ACP_POLICY_ADMIN_TOKEN": "synthetic-test-admin"}):
                for route in routes:
                    request = Request(f"http://127.0.0.1:{server.server_port}{route}", headers=bearer)
                    with self.subTest(route=route):
                        try:
                            with urlopen(request, timeout=10) as response:
                                status, body = response.status, json.load(response)
                        except HTTPError as refused:
                            status, body = refused.code, json.load(refused)
                        self.assertLess(status, 500, body)
                        self.assertNotIn(status, (401, 403), body)
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=5)

    def test_signed_documents_cannot_be_rewritten_or_removed(self):
        for statement in ("UPDATE signed_documents SET written_by = 'x'", "DELETE FROM signed_documents",
                          "TRUNCATE signed_documents"):
            with psycopg.connect(DSN) as connection, self.subTest(statement=statement):
                with self.assertRaises(psycopg.Error):
                    connection.execute(statement)

    def test_readiness_refuses_missing_schema_without_losing_liveness(self):
        server = ThreadingHTTPServer(("127.0.0.1", 0), gateway.Handler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        base = f"http://127.0.0.1:{server.server_port}"
        try:
            with urlopen(base + "/ready", timeout=5) as response:
                self.assertEqual(json.load(response), {"status": "ready", "storage": "postgres",
                                                       "release": gateway.VERSION})
            with psycopg.connect(DSN) as connection:
                connection.execute("ALTER TABLE schema_migrations RENAME TO synthetic_missing_migrations")
            gateway._ANONYMOUS["ready"].clear()          # past the readiness cache's few seconds
            try:
                with self.assertRaises(HTTPError) as caught:
                    urlopen(base + "/ready", timeout=10)
                self.assertEqual(caught.exception.code, 503)
                self.assertEqual(json.load(caught.exception),
                                 {"status": "not_ready", "storage": "unavailable"})
                with urlopen(base + "/health", timeout=5) as response:
                    self.assertEqual(json.load(response)["status"], "ok")
            finally:
                with psycopg.connect(DSN) as connection:
                    connection.execute("ALTER TABLE synthetic_missing_migrations RENAME TO schema_migrations")
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=5)
        self.assertEqual([version for version, *_ in migration_files()], [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21])
        postgres_store.validate_schema()


if __name__ == "__main__":
    unittest.main()
