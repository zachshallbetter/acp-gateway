"""scripts/ff-merge.py and scripts/release.py against local git repositories and fakes for ACP, the
owner's harness, Vercel and Railway. No network, Keychain or real CLI is reached."""
from __future__ import annotations

import argparse
import contextlib
import importlib.util
import io
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import unittest
import urllib.error
from unittest.mock import patch

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT / "scripts"))
import acp_ops
from acp_ops import Stop


def load(name, filename):
    spec = importlib.util.spec_from_file_location(name, ROOT / "scripts" / filename)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


ff = load("ff_merge_under_test", "ff-merge.py")
release = load("release_under_test", "release.py")
release.sleep = lambda seconds: None
READ_UNRECORDED = release.client_releases.unrecorded
release.client_releases.unrecorded = lambda *a, **k: []    # no test reads the real tag list


def sh(cwd, *args):
    return subprocess.run(args, cwd=cwd, check=True, capture_output=True, text=True).stdout.strip()


class Repos:
    """A bare 'GitHub' remote and a clone with main at one commit."""

    def __init__(self):
        self.tmp = tempfile.TemporaryDirectory()
        base = Path(self.tmp.name)
        self.remote, self.clone = base / "remote.git", base / "clone"
        sh(base, "git", "init", "-q", "--bare", "-b", "main", str(self.remote))
        sh(base, "git", "init", "-q", "-b", "main", str(self.clone))
        for key, value in (("user.name", "t"), ("user.email", "t@example.invalid"), ("commit.gpgsign", "false")):
            sh(self.clone, "git", "config", key, value)
        sh(self.clone, "git", "remote", "add", "origin", str(self.remote))
        self.main = self.commit("base")
        sh(self.clone, "git", "push", "-q", "origin", "main")

    def commit(self, message):
        sh(self.clone, "git", "commit", "-q", "--allow-empty", "-m", message)
        return sh(self.clone, "git", "rev-parse", "HEAD")

    def remote_main(self):
        return sh(self.remote, "git", "rev-parse", "refs/heads/main")

    def close(self):
        self.tmp.cleanup()


def allow(action, **scope):
    return {"decision": "ALLOW", "reason": "VERIFIED_AND_PERMITTED", "request_id": "r1",
            "authorized_action": {"action": action, **scope}}


class FFMergeTests(unittest.TestCase):
    def setUp(self):
        self.repos = Repos()
        patcher = patch.object(acp_ops, "github_repository", lambda checkout, remote: ("owner", "repo"))
        patcher.start()
        self.addCleanup(patcher.stop)
        self.addCleanup(self.repos.close)

    def published_feature(self):
        sh(self.repos.clone, "git", "checkout", "-q", "-b", "feature")
        new = self.repos.commit("change")
        sh(self.repos.clone, "git", "push", "-q", "origin", "feature")
        return new

    def test_plan_names_the_exact_update(self):
        new = self.published_feature()
        update = ff.plan(self.repos.clone, "origin", "refs/heads/main", "HEAD")
        self.assertEqual(update, {"owner": "owner", "name": "repo", "remote": "origin", "ref": "refs/heads/main",
                                  "old_sha": self.repos.main, "new_sha": new})

    def test_plan_refuses_an_unpublished_revision(self):
        sh(self.repos.clone, "git", "checkout", "-q", "-b", "feature")
        self.repos.commit("local only")
        with self.assertRaisesRegex(Stop, "Push the branch"):
            ff.plan(self.repos.clone, "origin", "refs/heads/main", "HEAD")

    def test_plan_refuses_a_revision_that_is_not_a_fast_forward(self):
        new = self.published_feature()
        sh(self.repos.clone, "git", "checkout", "-q", "main")
        self.repos.commit("main moved")
        sh(self.repos.clone, "git", "push", "-q", "origin", "main")
        with self.assertRaisesRegex(Stop, "Rebase onto origin/main"):
            ff.plan(self.repos.clone, "origin", "refs/heads/main", new)

    def test_plan_refuses_a_short_ref_and_a_no_op(self):
        with self.assertRaisesRegex(Stop, "full branch ref"):
            ff.plan(self.repos.clone, "origin", "main", "HEAD")
        with self.assertRaisesRegex(Stop, "nothing to fast-forward"):
            ff.plan(self.repos.clone, "origin", "refs/heads/main", "HEAD")

    def update(self):
        self.published_feature()
        return ff.plan(self.repos.clone, "origin", "refs/heads/main", "HEAD")

    def test_an_exact_allow_pushes_the_reviewed_revision(self):
        update = self.update()
        scope = {k: update[k] for k in ("ref", "old_sha", "new_sha")}
        with patch.object(acp_ops, "authorize", return_value=allow("git.protected_ref.update", **scope)) as asked, \
                patch("sys.stdout", io.StringIO()):
            ff.merge(self.repos.clone, update, "token", "owner/repo#1")
        self.assertEqual(self.repos.remote_main(), update["new_sha"])
        context = asked.call_args.args[5]
        self.assertEqual(context, {**scope, "work_item": "owner/repo#1"})

    def test_the_authorization_check_is_posted_before_the_push(self):
        update = self.update()
        scope = {k: update[k] for k in ("ref", "old_sha", "new_sha")}

        def authorize(*args, on_capability):
            on_capability("cap")
            return allow("git.protected_ref.update", **scope)

        def check(token, capability):
            self.assertEqual((token, capability, self.repos.remote_main()), ("token", "cap", update["old_sha"]))
            return {"posted": True}
        with patch.object(acp_ops, "authorize", authorize), patch.object(acp_ops, "capability_check", check), \
                patch("sys.stdout", io.StringIO()) as printed:
            ff.merge(self.repos.clone, update, "token", "owner/repo#1", post_check=True)
        self.assertEqual(self.repos.remote_main(), update["new_sha"])
        self.assertNotIn("cap\"", printed.getvalue())

    def test_a_check_that_cannot_be_posted_stops_the_push(self):
        update = self.update()
        scope = {k: update[k] for k in ("ref", "old_sha", "new_sha")}
        with patch.object(acp_ops, "authorize", return_value=allow("git.protected_ref.update", **scope)), \
                patch("sys.stdout", io.StringIO()):
            with self.assertRaisesRegex(Stop, "nothing was pushed"):
                ff.merge(self.repos.clone, update, "token", "owner/repo#1", post_check=True)
        self.assertEqual(self.repos.remote_main(), update["old_sha"])

    def test_a_refusal_or_a_different_scope_leaves_the_ref_alone(self):
        update = self.update()
        refused = {"decision": "AUTH_REQUIRED", "reason": "OWNER_REQUIRED", "remedy": "ask the owner"}
        other = allow("git.protected_ref.update", ref=update["ref"], old_sha=update["old_sha"], new_sha="0" * 40)
        for decision, message in ((refused, "OWNER_REQUIRED. ask the owner"), (other, "did not authorize")):
            with self.subTest(decision=decision["decision"]), \
                    patch.object(acp_ops, "authorize", return_value=decision), patch("sys.stdout", io.StringIO()):
                with self.assertRaisesRegex(Stop, message):
                    ff.merge(self.repos.clone, update, "token", "owner/repo#1")
            self.assertEqual(self.repos.remote_main(), self.repos.main)

    def test_dry_run_asks_nobody(self):
        self.published_feature()
        with patch.object(acp_ops, "authorize") as asked, patch.object(acp_ops, "harness_gate") as gate, \
                patch("os.getcwd", return_value=str(self.repos.clone)), patch("sys.stdout", io.StringIO()):
            code = ff.main(["--work-item", "owner/repo#1", "--dry-run"])
        self.assertEqual(code, 0)
        asked.assert_not_called()
        gate.assert_not_called()


class HarnessTests(unittest.TestCase):
    def setUp(self):
        self.home = tempfile.TemporaryDirectory()
        self.addCleanup(self.home.cleanup)
        self.env = patch.dict(os.environ, {"HARNESS_HOME": self.home.name})
        self.env.start()
        self.addCleanup(self.env.stop)

    def test_without_the_harness_acp_is_the_only_gate(self):
        with patch.dict(os.environ, {"HARNESS_HOME": str(Path(self.home.name, "absent"))}):
            self.assertIn("ACP is the only gate", acp_ops.harness_gate("repo"))

    def test_the_hold_refuses(self):
        Path(self.home.name, "HOLD").write_text("incident\n")
        with self.assertRaisesRegex(Stop, "on hold \\(incident\\)"):
            acp_ops.harness_gate("repo")

    def test_an_empty_hold_file_still_refuses(self):
        Path(self.home.name, "HOLD").write_text("")
        with self.assertRaisesRegex(Stop, "on hold"):
            acp_ops.harness_gate("repo")

    def test_no_approval_window_is_needed(self):
        self.assertEqual(acp_ops.harness_gate("repo"), "not on hold")

    def test_harness_code_is_never_executed(self):
        marker = Path(self.home.name, "ran")
        Path(self.home.name, "guard_common.py").write_text(
            f"open({str(marker)!r}, 'w').write('x')\ndef held():\n    return None\n")
        acp_ops.harness_gate("repo")
        self.assertFalse(marker.exists())


class BearerTests(unittest.TestCase):
    def test_the_environment_comes_before_the_keychain(self):
        with patch.dict(os.environ, {"ACP_GATEWAY_TOKEN": "from-env"}), patch.object(acp_ops, "run") as ran:
            self.assertEqual(acp_ops.bearer("ACP_GATEWAY_TOKEN"), "from-env")
        ran.assert_not_called()

    def test_an_unresolved_reference_names_the_fix(self):
        # Latchkey's scheme, and Pistachio's after the rename, are both references, never values.
        for scheme in ("latchkey://", "pistachio://", "pist://"):
            with patch.dict(os.environ, {"ACP_GATEWAY_TOKEN": f"{scheme}acp-gateway/production/ACP_GATEWAY_TOKEN"}):
                with self.assertRaisesRegex(Stop, "pistachio run --env-file"):
                    acp_ops.bearer("ACP_GATEWAY_TOKEN")

    def test_neither_source_names_the_fix(self):
        with patch.dict(os.environ, {"ACP_GATEWAY_TOKEN": ""}), \
                patch.object(acp_ops, "run", return_value=completed("", 44)):
            with self.assertRaisesRegex(Stop, "neither in the environment nor in the Keychain"):
                acp_ops.bearer("ACP_GATEWAY_TOKEN")


class AuthorizeTests(unittest.TestCase):
    def test_returns_decision_fields_only(self):
        body = {"decision": "ALLOW", "reason": "VERIFIED_AND_PERMITTED", "capability_token": "secret",
                "authorized_action": {"action": "a"}}

        class Response(io.BytesIO):
            status = 200

            def __enter__(self):
                return self

            def __exit__(self, *exc):
                return False

        with patch.object(acp_ops, "urlopen", return_value=Response(json.dumps(body).encode())):
            decision = acp_ops.authorize("t", "o", "n", "a", "1" * 40, {}, "s", "agent")
        self.assertNotIn("capability_token", decision)
        self.assertEqual(decision["decision"], "ALLOW")

    def test_an_http_refusal_carries_its_remedy(self):
        error = urllib.error.HTTPError("u", 400, "bad", {}, io.BytesIO(json.dumps(
            {"error": "INVALID_REQUEST", "detail": "bad ref", "remedy": "use a full ref"}).encode()))
        with patch.object(acp_ops, "urlopen", side_effect=error):
            with self.assertRaisesRegex(Stop, "400 INVALID_REQUEST: bad ref use a full ref"):
                acp_ops.authorize("t", "o", "n", "a", "1" * 40, {}, "s", "agent")


def completed(stdout="", returncode=0, stderr=""):
    return subprocess.CompletedProcess([], returncode, stdout, stderr)


class MigrationTests(unittest.TestCase):
    def test_current_database_needs_no_step(self):
        self.assertIsNone(release.pending_plan({"status": "current", "pending_versions": []}))

    def test_additive_pending_migrations_are_planned(self):
        step = release.pending_plan({"applied_versions": ["0001", "0002", "0003"], "pending_versions": ["0004"]})
        self.assertEqual(step, {"from": "0003", "to": "0004", "versions": ["0004"]})

    def test_a_non_additive_pending_migration_stops_the_release(self):
        with self.assertRaisesRegex(Stop, "0003 are not marked additive"):
            release.pending_plan({"applied_versions": ["0001", "0002"], "pending_versions": ["0003", "0004"]})

    def test_the_check_needs_a_database_url(self):
        with patch.dict(os.environ, {"ACP_DATABASE_READ_URL": "", "ACP_DATABASE_MIGRATION_URL": ""}):
            with self.assertRaisesRegex(Stop, "ACP_DATABASE_READ_URL is not set"):
                release.migration_state()
        reference = "latchkey://acp-gateway/production/ACP_DATABASE_MIGRATION_URL"
        with patch.dict(os.environ, {"ACP_DATABASE_READ_URL": "", "ACP_DATABASE_MIGRATION_URL": reference}), \
                patch.object(acp_ops, "run") as ran:
            with self.assertRaisesRegex(Stop, "Pistachio reference.*pistachio run --env-file"):
                release.migration_state()
        ran.assert_not_called()

    def test_the_read_only_url_is_enough_to_check(self):
        with patch.dict(os.environ, {"ACP_DATABASE_READ_URL": "set", "ACP_DATABASE_MIGRATION_URL": ""}), \
                patch.object(acp_ops, "run", return_value=completed('{"status": "current"}')) as ran:
            self.assertEqual(release.migration_state(), (0, {"status": "current"}))
        self.assertEqual(ran.call_args.args[2], "--check")

    def test_a_conflicting_history_stops_before_anything_changes(self):
        with patch.dict(os.environ, {"ACP_DATABASE_MIGRATION_URL": "set"}), \
                patch.object(acp_ops, "run", return_value=completed('{"status": "conflict"}', 1)):
            with self.assertRaisesRegex(Stop, "migration check failed"):
                release.migration_state()

    def test_migrate_binds_the_exact_scope(self):
        update = {"owner": "o", "name": "n", "new_sha": "a" * 40}
        step = {"from": "0003", "to": "0004", "versions": ["0004"]}
        expected = {"source_database": f"{release.DATABASE_ID}-at-0003",
                    "target_database": f"{release.DATABASE_ID}-at-0004", "work_item": "o/n#1",
                    "environment": "production", "ref": "refs/heads/feature", "new_sha": "a" * 40}
        with patch.object(acp_ops, "authorize", return_value=allow("database.migrate", **expected)) as asked, \
                patch.object(acp_ops, "run", return_value=completed('{"status": "ok"}')) as ran, \
                patch.object(release, "migration_state", return_value=(0, {"status": "current"})), \
                patch("sys.stdout", io.StringIO()):
            release.migrate(update, "feature", "t", "o/n#1", step)
        self.assertEqual(asked.call_args.args[5], expected)
        self.assertTrue(ran.call_args.args[1].endswith("scripts/migrate-db.py"))

    def test_migrate_does_not_run_without_an_exact_allow(self):
        update = {"owner": "o", "name": "n", "new_sha": "a" * 40}
        step = {"from": "0003", "to": "0004", "versions": ["0004"]}
        with patch.object(acp_ops, "authorize", return_value={"decision": "DENY", "reason": "X"}), \
                patch.object(acp_ops, "run") as ran, patch("sys.stdout", io.StringIO()):
            with self.assertRaisesRegex(Stop, "did not authorize database.migrate"):
                release.migrate(update, "feature", "t", "o/n#1", step)
        ran.assert_not_called()


SHA = "c" * 40


def vercel_listing(*states):
    return [completed(json.dumps({"deployments": [] if state is None else [
        {"url": "dpl-new.vercel.app", "state": state, "meta": {"githubCommitSha": SHA}},
        {"url": "dpl-old.vercel.app", "state": "READY", "meta": {"githubCommitSha": "d" * 40}}]}))
        for state in states]


class VercelTests(unittest.TestCase):
    def test_waits_for_the_build_of_this_revision(self):
        with patch.object(acp_ops, "run", side_effect=vercel_listing(None, "BUILDING", "READY")):
            build = release.vercel_build(SHA, 60)
        self.assertEqual(build["url"], "dpl-new.vercel.app")

    def test_a_failed_build_stops_before_railway(self):
        with patch.object(acp_ops, "run", side_effect=vercel_listing("ERROR")):
            with self.assertRaisesRegex(Stop, "alias stays on the previous deployment"):
                release.vercel_build(SHA, 60)

    def test_a_signed_out_cli_stops_at_once(self):
        signed_out = completed(json.dumps({"status": "error", "reason": "login_required",
                                           "message": "You're not logged in."}))
        with patch.object(acp_ops, "run", return_value=signed_out) as run:
            with self.assertRaisesRegex(Stop, "login_required.*vercel login"):
                release.vercel_build(SHA, 600)
            with self.assertRaisesRegex(Stop, "login_required"):
                release.vercel_current()
        self.assertEqual(run.call_count, 2)

    def test_the_alias_must_point_at_the_new_build(self):
        with patch.object(acp_ops, "run", return_value=completed(json.dumps({"url": "dpl-old.vercel.app"}))):
            with self.assertRaisesRegex(Stop, "points at dpl-old"):
                release.vercel_alias({"url": "dpl-new.vercel.app"})


class RailwayTests(unittest.TestCase):
    def setUp(self):
        self.repos = Repos()
        self.addCleanup(self.repos.close)
        self.uploaded = []

    def fake_run(self, listings, upload='{"deploymentId":"new"}'):
        def run(*args, cwd=None, input=None):
            if args[:3] == ("railway", "deployment", "list"):
                return completed(json.dumps(listings.pop(0)))
            if args[:2] == ("railway", "up"):
                assert {"--path-as-root", "--detach", "--json"} <= set(args), args
                self.uploaded.append(sorted(p.name for p in Path(args[2]).iterdir()))
                return completed(upload)
            raise AssertionError(args)
        return run

    ALLOWED = {"decision": "ALLOW", "builds": [{"provider": "railway", "project_id": release.RAILWAY_PROJECT,
                                                "would_build": True}]}

    def scoped(self, answer, sha):
        """`answer` naming the exact Railway build of sha, as ACP answers an ALLOW."""
        return {**answer, "authorized_action": {"action": "hosted_build", "trigger": "railway_up",
                                                "ref": "refs/heads/main", "new_sha": sha}}

    def ask(self, answers, timeout=600, invocation=None):
        """authorize_railway against these answers in turn. Returns (invocation, contexts sent, seconds waited)."""
        sent, waited, answers = [], [], list(answers)
        invocation = invocation or release.railway_invocation()

        def authorize(token, owner, name, action, sha, context, summary, agent):
            sent.append(context)
            answer = answers.pop(0)
            if isinstance(answer, Exception):
                raise answer
            return answer
        update = {"owner": "zachshallbetter", "name": "acp-gateway", "ref": "refs/heads/main", "new_sha": SHA}
        with patch.object(acp_ops, "authorize", authorize), patch.object(release, "sleep", waited.append), \
                patch("sys.stdout", io.StringIO()):
            release.authorize_railway(update, "coord", "zachshallbetter/acp-gateway#225", invocation, timeout)
        return invocation, sent, waited

    def test_the_request_is_one_the_gateway_accepts(self):
        import gateway
        bodies = []

        def urlopen(request, timeout):
            bodies.append(json.loads(request.data))
            raise urllib.error.HTTPError("u", 400, "stop", {}, io.BytesIO(b"{}"))
        update = {"owner": "zachshallbetter", "name": "acp-gateway", "ref": "refs/heads/main", "new_sha": SHA}
        with patch.object(acp_ops, "urlopen", urlopen), self.assertRaises(Stop):
            release.authorize_railway(update, "coord", "zachshallbetter/acp-gateway#225",
                                      release.railway_invocation(), 60)
        parsed = gateway.parse_authorization_request(bodies[0])
        self.assertEqual(parsed["action"], "hosted_build")

    def test_waits_when_acp_says_when_to_ask_again(self):
        paced = {"decision": "REVERIFY_REQUIRED", "reason": "BUILD_PACED", "retry_after": 45}
        unread = {"decision": "REVERIFY_REQUIRED", "reason": "PROVIDER_EVIDENCE_UNAVAILABLE",
                  "provider_error": {"provider": "railway"}}
        _, sent, waited = self.ask([paced, acp_ops.Unreachable("no answer"), unread, self.scoped(self.ALLOWED, SHA)])
        self.assertEqual(waited, [45, release.POLL_SECONDS, release.EVIDENCE_RETRY_SECONDS])
        self.assertEqual(len({context["tool_use_id"] for context in sent}), 1, "one upload, one invocation")

    def test_does_not_wait_for_what_waiting_cannot_clear(self):
        missing = {"decision": "REVERIFY_REQUIRED", "reason": "PROVIDER_EVIDENCE_UNAVAILABLE",
                   "provider_error": {"provider": "railway", "missing_setting": "ACP_RAILWAY_TOKEN"}}
        too_long = {"decision": "REVERIFY_REQUIRED", "reason": "BUILD_BURST", "retry_after": 1700}
        refused = {"decision": "AUTH_REQUIRED", "reason": "SERVICE_LIMIT_REACHED", "retry_after": 5}
        for answer in (missing, too_long, refused):
            with self.assertRaisesRegex(Stop, answer["reason"]):
                self.ask([answer])

    def test_a_confirmation_repeats_the_invocation_until_acps_replay_window_closes(self):
        allow = self.scoped(self.ALLOWED, SHA)
        invocation, first, _ = self.ask([allow])
        _, again, _ = self.ask([allow], invocation=invocation)
        self.assertEqual(again[0]["tool_use_id"], first[0]["tool_use_id"])
        invocation["allowed_at"] -= release.INVOCATION_REUSE_SECONDS + 1
        _, late, _ = self.ask([allow], invocation=invocation)
        self.assertNotEqual(late[0]["tool_use_id"], first[0]["tool_use_id"])

    def test_a_failed_upload_says_why(self):
        def run(*args, cwd=None, input=None):
            return completed(returncode=1, stderr="service is paused")
        update = {"owner": "zachshallbetter", "name": "acp-gateway", "ref": "refs/heads/main",
                  "new_sha": self.repos.main}
        with patch.object(acp_ops, "run", run), patch.object(release, "authorize_railway", lambda *a: None):
            with self.assertRaisesRegex(Stop, "service is paused"):
                release.railway_deploy(self.repos.clone, update, "coord", "w", release.railway_invocation(), 60)

    def deploy(self, sha, listings, timeout=60, answer=None, upload='{"deploymentId":"new"}'):
        scope = {"trigger": "railway_up", "ref": "refs/heads/main", "new_sha": sha}
        update = {"owner": "zachshallbetter", "name": "acp-gateway", "ref": scope["ref"], "new_sha": sha}
        if answer is None:
            answer = self.scoped(self.ALLOWED, sha)
        with patch.object(acp_ops, "run", side_effect=self.fake_run(listings, upload)), \
                patch.object(acp_ops, "authorize", return_value=answer) as authorize, \
                patch("sys.stdout", io.StringIO()):
            result = release.railway_deploy(self.repos.clone, update, "coord", "zachshallbetter/acp-gateway#225",
                                            release.railway_invocation(), timeout)
        self.assertEqual(authorize.call_args.args[:5],
                         ("coord", "zachshallbetter", "acp-gateway", "hosted_build", sha))
        self.assertLessEqual(scope.items(), authorize.call_args.args[5].items())
        return result

    def test_deploys_the_archived_revision_and_waits_for_success(self):
        Path(self.repos.clone, "tracked.txt").write_text("x")
        sh(self.repos.clone, "git", "add", "tracked.txt")
        sha = self.repos.commit("tracked")
        Path(self.repos.clone, "local-only.json").write_text("{}")
        listings = [[{"id": "other", "status": "SUCCESS"}],
                    [{"id": "other", "status": "SUCCESS"}, {"id": "new", "status": "BUILDING"}],
                    [{"id": "other", "status": "SUCCESS"}, {"id": "new", "status": "SUCCESS"}]]
        deployment = self.deploy(sha, listings)
        self.assertEqual(deployment["id"], "new")
        self.assertEqual(self.uploaded, [["tracked.txt"]])

    def test_a_failed_deployment_is_reported(self):
        listings = [[{"id": "other", "status": "SUCCESS"}, {"id": "new", "status": "FAILED"}]]
        with self.assertRaisesRegex(Stop, "deployment new ended FAILED"):
            self.deploy(self.repos.main, listings)

    def test_an_unrelated_success_cannot_complete_the_release(self):
        with self.assertRaisesRegex(Stop, "deployment new.*not observed"):
            self.deploy(self.repos.main, [[{"id": "other", "status": "SUCCESS"}]], timeout=0)

    def test_missing_upload_id_stops_without_guessing_from_the_list(self):
        with self.assertRaisesRegex(Stop, "returned no deployment ID"):
            self.deploy(self.repos.main, [], upload="{}")

    def test_denial_and_wrong_project_stop_before_upload(self):
        scope = {"action": "hosted_build", "trigger": "railway_up",
                 "ref": "refs/heads/main", "new_sha": self.repos.main}
        for answer in ({"decision": "DENY", "reason": "BUDGET_EXCEEDED"},
                       {"decision": "ALLOW", "authorized_action": scope,
                        "builds": [{"provider": "railway", "project_id": "wrong", "would_build": True}]}):
            with self.assertRaisesRegex(Stop, "did not authorize"):
                self.deploy(self.repos.main, [], answer=answer)
        self.assertEqual(self.uploaded, [])


class ReleaseOrderTests(unittest.TestCase):
    def run_release(self, dry_run=False, step=None, skip_railway=False, resuming=False, railway_fails=False,
                    merge_fails=False, owner=True, railway_refused=False):
        calls = self.calls = []
        update = {"owner": "zachshallbetter", "name": "acp-gateway", "remote": "origin", "ref": "refs/heads/main",
                  "old_sha": "b" * 40, "new_sha": SHA}

        def git(checkout, *args):
            if args[0] in ("status", "fetch"):
                return ""
            if args[0] == "rev-parse":
                return SHA if args[1] == "HEAD" or resuming else "b" * 40
            if args[0] == "ls-remote":
                return f"{SHA}\trefs/heads/feature"
            raise AssertionError(args)

        def note(name, value=None):
            def record(*args, **kwargs):
                calls.append(name)
                return value
            return record

        args = argparse.Namespace(work_item="zachshallbetter/acp-gateway#1", branch="feature", dry_run=dry_run,
                                  token_account="ACP_GATEWAY_TOKEN", deploy_account="ACP_GATEWAY_TOKEN_COORD",
                                  timeout=60, skip_railway=skip_railway)
        state = {"status": "pending" if step else "current", "pending_versions": step["versions"] if step else []}
        owner_env = {"ACP_DATABASE_MIGRATION_URL": "set" if owner else ""}
        with patch.object(release, "git", git), patch.dict(os.environ, owner_env), \
                patch.object(release.ff_merge, "plan", note("plan", update)), \
                patch.object(release, "migration_state", note("check", (3 if step else 0, state))), \
                patch.object(release, "pending_plan", lambda s: step), \
                patch.object(acp_ops, "harness_gate", note("harness", "approved")), \
                patch.object(acp_ops, "bearer", note("bearer", "t")), \
                patch.object(release, "migrate", note("migrate")), \
                patch.object(release.ff_merge, "merge", self.failing("ACP could not be reached") if merge_fails
                             else note("merge")), \
                patch.object(release, "request_build", note("build", {"decision": "ALLOW"})), \
                patch.object(release, "vercel_build", note("vercel", {"url": "dpl-new.vercel.app"})), \
                patch.object(release, "vercel_alias", note("alias")), \
                patch.object(release, "authorize_railway", self.failing("SERVICE_LIMIT_REACHED.") if railway_refused
                             else note("railway-decision")), \
                patch.object(release, "railway_deploy", self.failing("railway down") if railway_fails
                             else note("railway", {"id": "new"})), \
                patch.object(release, "vercel_current", lambda: {"url": "dpl-old.vercel.app"}), \
                patch.object(release, "railway_deployments", lambda: [{"id": "old-railway"}]), \
                patch.object(release, "verify", note("verify")), patch("sys.stdout", io.StringIO()):
            release.release(args, ROOT)
        return calls

    def test_migrates_before_merging_and_deploys_railway_after_vercel(self):
        step = {"from": "0003", "to": "0004", "versions": ["0004"]}
        self.assertEqual(self.run_release(step=step),
                         ["plan", "check", "harness", "bearer", "migrate", "merge", "bearer", "railway-decision",
                          "build", "vercel", "alias", "railway", "verify"])

    def test_a_railway_refusal_stops_before_either_host_is_deployed(self):
        with self.assertRaisesRegex(Stop, "SERVICE_LIMIT_REACHED.*Vercel and Railway were not deployed"):
            self.run_release(railway_refused=True)
        self.assertIn("merge", self.calls)
        self.assertFalse({"build", "vercel", "railway"} & set(self.calls), self.calls)

    @staticmethod
    def failing(message):
        def fail(*args, **kwargs):
            raise Stop(message)
        return fail

    def test_a_stop_after_the_merge_names_how_to_return_to_the_previous_release(self):
        with self.assertRaises(Stop) as stopped:
            self.run_release(railway_fails=True)
        message = str(stopped.exception)
        self.assertIn("railway down", message)
        self.assertIn("vercel rollback dpl-old.vercel.app", message)
        self.assertIn("old-railway", message)

    def test_a_stop_before_the_merge_names_no_rollback(self):
        with self.assertRaises(Stop) as stopped:
            self.run_release(merge_fails=True)
        self.assertNotIn("rollback", str(stopped.exception))

    def test_a_current_database_skips_the_migration(self):
        self.assertNotIn("migrate", self.run_release())

    def test_skip_railway_releases_to_vercel_only(self):
        self.assertFalse({"railway", "railway-decision"} & set(self.run_release(skip_railway=True)))

    def test_a_rerun_after_the_merge_resumes_with_the_deploys(self):
        self.assertEqual(self.run_release(resuming=True),
                         ["check", "harness", "bearer", "railway-decision", "build", "vercel", "alias", "railway",
                          "verify"])

    def test_a_rerun_with_pending_migrations_stops(self):
        step = {"from": "0003", "to": "0004", "versions": ["0004"]}
        with self.assertRaisesRegex(Stop, "missing its migrations"):
            self.run_release(resuming=True, step=step)

    def test_pending_migrations_without_the_owner_credential_stop_before_anything_changes(self):
        step = {"from": "0003", "to": "0004", "versions": ["0004"]}
        with self.assertRaises(Stop) as stopped:
            self.run_release(step=step, owner=False)
        message = str(stopped.exception)
        self.assertIn("0004 are pending", message)
        self.assertIn("ACP_DATABASE_MIGRATION_URL=pistachio://acp-gateway/development/ACP_DATABASE_MIGRATION_URL", message)
        self.assertIn("--work-item zachshallbetter/acp-gateway#1", message)

    def test_a_current_database_releases_without_the_owner_credential(self):
        self.assertIn("merge", self.run_release(owner=False))

    def test_dry_run_changes_nothing(self):
        step = {"from": "0003", "to": "0004", "versions": ["0004"]}
        self.assertEqual(self.run_release(dry_run=True, step=step), ["plan", "check"])


class RequestBuildTests(unittest.TestCase):
    UPDATE = {"owner": "zachshallbetter", "name": "acp-gateway", "new_sha": "1" * 40}

    def test_asks_acp_for_the_production_build_and_waits_out_pending_ci(self):
        answers = [{"decision": "REVERIFY_REQUIRED", "reason": "CI_PENDING", "retry_after": 1},
                   {"decision": "ALLOW", "reason": "WITHIN_BUDGET", "deployments": [{"url": "https://d"}]}]
        asked = []

        def deploy(token, owner, name, sha, target, reason):
            asked.append((token, owner, name, sha, target))
            return answers.pop(0)
        with patch.object(acp_ops, "deploy", deploy), patch.object(release, "sleep", lambda s: None), \
                patch("sys.stdout", io.StringIO()):
            out = release.request_build(self.UPDATE, "coord", "zachshallbetter/acp-gateway#1", 600)
        self.assertEqual(out["decision"], "ALLOW")
        self.assertEqual(asked, [("coord", "zachshallbetter", "acp-gateway", "1" * 40, "production")] * 2)

    def test_a_refusal_stops_before_any_host_is_deployed(self):
        refusal = {"decision": "AUTH_REQUIRED", "reason": "OWNER_REQUIRED", "remedy": "Use a coordinator."}
        with patch.object(acp_ops, "deploy", lambda *a: refusal), patch("sys.stdout", io.StringIO()):
            with self.assertRaisesRegex(Stop, "OWNER_REQUIRED. Use a coordinator.*were not deployed"):
                release.request_build(self.UPDATE, "lane", "zachshallbetter/acp-gateway#1", 600)


class VerifyTests(unittest.TestCase):
    def test_reports_every_unhealthy_route(self):
        answers = {"https://a/health": (200, {"status": "ok"}), "https://a/ready": (503, {"status": "not_ready"})}
        with patch.object(acp_ops, "get_json", side_effect=lambda url: answers[url]):
            with self.assertRaisesRegex(Stop, "https://a/ready answered 503 not_ready"):
                release.verify(["https://a"], "1.2.3", attempts=1)


    def test_hosts_reporting_different_state_ids_fail_verification(self):
        answers = {"https://a/health": (200, {"status": "ok"}), "https://b/health": (200, {"status": "ok"}),
                   "https://a/ready": (200, {"status": "ready", "release": "1.2.3", "state_authority_id": "acp-one"}),
                   "https://b/ready": (200, {"status": "ready", "release": "1.2.3"})}
        with patch.object(acp_ops, "get_json", side_effect=lambda url: answers[url]):
            with self.assertRaisesRegex(Stop, "different state_authority_id"):
                release.verify(["https://a", "https://b"], "1.2.3", attempts=1)
        answers["https://b/ready"] = (200, {"status": "ready", "release": "1.2.3", "state_authority_id": "acp-one"})
        with patch.object(acp_ops, "get_json", side_effect=lambda url: answers[url]):
            release.verify(["https://a", "https://b"], "1.2.3")

    def test_a_host_still_warming_up_is_asked_again(self):
        answers = iter([(503, {"status": "not_ready"}), (200, {"status": "ok"}), (200, {"status": "ready", "release": "1.2.3"})])
        with patch.object(acp_ops, "get_json", side_effect=lambda url: (200, {"status": "ok"})
                          if url.endswith("/health") else next(answers)), patch.object(release, "sleep", lambda s: None):
            release.verify(["https://a"], "1.2.3", attempts=3)

    def test_a_host_on_another_release_fails_verification(self):
        for running, named in (({"release": "1.2.2"}, "1.2.2"), ({}, "unknown")):
            with patch.object(acp_ops, "get_json", side_effect=lambda url: (200, {"status": "ok"})
                              if url.endswith("/health") else (200, {"status": "ready", **running})):
                with self.assertRaisesRegex(Stop, f"https://a runs release {named}, not 1.2.3"):
                    release.verify(["https://a"], "1.2.3", attempts=1)

    def test_the_version_is_one_value_in_the_code_the_package_and_the_changelog(self):
        version = release.release_version(ROOT)
        self.assertRegex(version, r"^\d+\.\d+\.\d+$")
        self.assertIn(f'\nversion = "{version}"\n', (ROOT / "pyproject.toml").read_text())
        self.assertEqual(re.findall(r"^## (\S+)", (ROOT / "CHANGELOG.md").read_text(), re.M)[0], version)


class ClientReleases(unittest.TestCase):
    def test_a_published_release_acp_does_not_list_is_named_and_never_stops_a_release(self):
        releases = release.client_releases
        with tempfile.TemporaryDirectory() as tmp:
            repo, target = Path(tmp) / "bootstrap", Path(tmp) / "client_releases.json"
            sh(Path(tmp), "git", "init", "-q", str(repo))
            sh(repo, "git", "-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "commit.gpgsign=false",
               "commit", "-q", "--allow-empty", "-m", "r")
            for tag in ("v0.8.9", "v0.8.10", "v0.9.0-rc1", "other"):
                sh(repo, "git", "update-ref", f"refs/tags/{tag}", "HEAD")
            target.write_text(json.dumps({"releases": {"0.8.9": {}}}))
            self.assertEqual(READ_UNRECORDED(str(repo), target), ["0.8.10"])
            target.write_text(json.dumps({"releases": {"0.8.9": {}, "0.8.10": {}}}))
            self.assertEqual(READ_UNRECORDED(str(repo), target), [])
        for effect, status in ((["0.9.0"], "behind"), ([], "current"),
                               (subprocess.CalledProcessError(128, "git"), "unchecked")):
            out = io.StringIO()
            with patch.object(releases, "unrecorded", **({"side_effect": effect} if isinstance(effect, Exception)
                                                         else {"return_value": effect})), \
                    contextlib.redirect_stdout(out):
                release.report_client_releases()
            self.assertEqual(json.loads(out.getvalue())["status"], status)


if __name__ == "__main__":
    unittest.main()
