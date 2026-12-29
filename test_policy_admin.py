"""scripts/policy-admin.py with the Keychain, ACP's document store and the gateway replaced by fakes."""
from __future__ import annotations

import argparse
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from unittest.mock import patch

ROOT = Path(__file__).resolve().parent
os.environ.setdefault("ACP_GATEWAY_TOKEN", "policy-admin-test")
spec = importlib.util.spec_from_file_location("policy_admin", ROOT / "scripts/policy-admin.py")
admin = importlib.util.module_from_spec(spec)
spec.loader.exec_module(admin)
rp = admin.load_register_policy()

KEY = "test-signing-key"

def signed(policy):
    return rp.sign(policy, KEY, admin.KEY_ID)


class FakeStore:
    """ACP's signed-document store: one document per name at a stored version."""

    def __init__(self, document, version=7, name="policy"):
        self.documents = {name: (version, document)}
        self.patched, self.writes = None, []

    def read(self, name):
        return self.documents.get(name, (0, None))

    def write(self, name, version, document):
        current = self.documents.get(name, (0, None))[0]
        assert version == current, f"signed on v{version}, store holds v{current}"
        self.documents[name] = (version + 1, document)
        self.patched = document
        self.writes.append((name, version))
        return {"name": name, "version": version + 1}

    def patches(self):
        return {"read_document": self.read, "write_signed": self.write}


def existing():
    return [signed({"policy_id": "o-a", "version": 1, "status": "active",
                    "repository": {"owner": "o", "name": "a", "canonical_remote": "https://github.com/o/a.git"},
                    "protected_actions": ["git.remote.update"]})]


class DNSAdminTests(unittest.TestCase):
    def test_exact_scopes_apply_once_and_preserve_existing_policy(self):
        fake = FakeStore(existing())
        args = argparse.Namespace(repository="o/a", team_id="team_Test123", domain=["example.com"], apply=False)
        with tempfile.TemporaryDirectory() as tmp, patch.object(admin, "keychain", return_value=KEY), \
             patch.multiple(admin, **fake.patches()), \
             patch.object(admin, "POLICY_FILE", Path(tmp) / "policy.json"), redirect_stdout(io.StringIO()):
            self.assertEqual(admin.cmd_dns_scope(args), 0)
            self.assertEqual(fake.writes, [])
            args.apply = True
            self.assertEqual(admin.cmd_dns_scope(args), 0)
            self.assertEqual(fake.patched[0]["repository"], existing()[0]["repository"])
            self.assertIn("git.remote.update", fake.patched[0]["protected_actions"])
            self.assertEqual(fake.patched[0]["dns_scopes"], [{"provider": "vercel", "team_id": "team_Test123", "domain": "example.com"}])
            self.assertEqual(admin.cmd_dns_scope(args), 0)
            self.assertEqual(len(fake.writes), 1)


class RegisterTests(unittest.TestCase):
    def run_register(self, document, *repositories, apply=False, key=KEY):
        fake = FakeStore(document)
        out = io.StringIO()
        with tempfile.TemporaryDirectory() as tmp, \
                patch.object(admin, "keychain", return_value=key), \
                patch.multiple(admin, **fake.patches()), \
                patch.object(admin, "POLICY_FILE", Path(tmp) / "production.json"), redirect_stdout(out):
            args = argparse.Namespace(repositories=list(repositories), board=[], apply=apply)
            try:
                code = admin.cmd_register(args)
            except SystemExit as exc:
                return str(exc), fake, None
            target = Path(tmp) / "production.json"
            written = target.read_text() if target.exists() else None
        return code, fake, written, out.getvalue()

    def test_dry_run_signs_and_validates_without_writing(self):
        code, fake, written, out = self.run_register(existing(), "SnackStudio/erosion-lab")
        self.assertEqual(code, 0)
        self.assertIsNone(fake.patched)
        self.assertIn("add snackstudio-erosion-lab v1", out)
        self.assertIn("accepts all 2 policies", out)

    def test_apply_stores_the_document_and_the_repository_copy_identically(self):
        code, fake, written, _ = self.run_register(existing(), "SnackStudio/erosion-lab", "o/b", apply=True)
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(written), fake.patched)
        self.assertEqual(written, json.dumps(fake.patched, separators=(",", ":"), sort_keys=True) + "\n")
        states = rp.validate(fake.patched, KEY, admin.KEY_ID)
        self.assertEqual({r["state"] for r in states.values()}, {"ACTIVE"})
        self.assertEqual(sorted(states), ["o-a", "o-b", "snackstudio-erosion-lab"])
        self.assertNotIn("artifact_manifest", fake.patched[-1])

    def test_apply_is_one_store_write_signed_on_the_version_read(self):
        code, fake, written, _ = self.run_register(existing(), "o/b", apply=True)
        self.assertEqual(code, 0)
        self.assertEqual(fake.writes, [("policy", 7)])

    def test_dry_run_stores_nothing(self):
        code, fake, written, _ = self.run_register(existing(), "o/b")
        self.assertEqual((fake.writes, written), ([], None))

    def test_the_document_goes_to_the_gateway_route_with_both_credentials(self):
        calls = []

        def gateway(path, bearer, admin_token=None, body=None):
            calls.append((path, bearer, admin_token, body))
            return {"name": "policy", "version": 4}

        with patch.object(admin, "keychain", side_effect=lambda account: f"<{account}>"), \
                patch.object(admin, "gateway_call", gateway), redirect_stdout(io.StringIO()):
            admin.write_signed("policy", 3, ["doc"])
        self.assertEqual(calls, [("/internal/documents", "<ACP_GATEWAY_TOKEN>", "<ACP_POLICY_ADMIN_TOKEN>",
                                  {"name": "policy", "expected_version": 3, "document": ["doc"]})])

    def test_registering_an_unchanged_repository_again_changes_nothing(self):
        code, fake, written, _ = self.run_register(existing(), "o/b", apply=True)
        again, fake2, _, out = self.run_register(fake.patched, "o/b", apply=True)
        self.assertEqual(again, 0)
        self.assertIsNone(fake2.patched)
        self.assertIn("unchanged o-b v1", out)
        self.assertIn("nothing to change", out)

    def test_a_signing_key_that_does_not_verify_production_changes_nothing(self):
        message, fake, _ = self.run_register(existing(), "o/b", apply=True, key="some-other-key")
        self.assertIn("does not verify production's policies", message)
        self.assertNotIn("some-other-key", message)
        self.assertIsNone(fake.patched)


class GrantTests(unittest.TestCase):
    def test_grants_only_pinned_paths_that_change_from_what_acp_expects(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            subprocess.run(["git", "init", "-q", str(repo)], check=True)
            (repo / "AGENTS.md").write_text("same\n")
            (repo / "scripts").mkdir()
            (repo / "scripts/acp.py").write_text("new client\n")
            subprocess.run(["git", "-C", str(repo), "add", "-A"], check=True)
            subprocess.run(["git", "-C", str(repo), "-c", "user.name=t", "-c", "user.email=t@example.invalid",
                            "-c", "commit.gpgSign=false", "commit", "-q", "-m", "x"], check=True)
            digest = lambda text: hashlib.sha256(text.encode()).hexdigest()
            policy = signed({"policy_id": "o-a", "version": 1, "status": "active",
                             "repository": {"owner": "o", "name": "a"},
                             "artifact_manifest": {"artifact_manifest_version": 1, "artifacts": [
                                 {"id": "agents.md", "path": "AGENTS.md", "kind": "control_instruction",
                                  "change_policy": "authorize_and_report", "required": True,
                                  "expected_sha256": digest("same\n")},
                                 {"id": "scripts-acp.py", "path": "scripts/acp.py", "kind": "client_control",
                                  "change_policy": "authorize_and_report", "required": True,
                                  "expected_sha256": digest("pinned client\n")}]}})
            calls = []

            def gateway(path, bearer, admin_token=None, body=None):
                calls.append((path, body))
                if path.startswith("/internal/security/integrity"):
                    return {"baseline_overrides": {"scripts/acp.py": {"sha256": digest("advanced client\n")}}}
                return {"artifact_change": {"authorization_id": "artifact_1"}}

            releases = Path(tmp) / "releases.json"
            releases.write_text(json.dumps({"releases": {"9.9.9": {"AGENTS.md": digest("same\n")}}}))
            out = io.StringIO()
            with patch.dict(os.environ, {"ACP_CLIENT_RELEASES_FILE": str(releases)}), \
                    patch.object(admin, "keychain", return_value="secret"), \
                    patch.multiple(admin, **FakeStore([policy]).patches()), \
                    patch.object(admin, "gateway_call", gateway), redirect_stdout(out):
                args = argparse.Namespace(repository="o/a", checkout=str(repo), ref="HEAD", authorized_by="owner",
                                          reason="upgrade", apply=True)
                self.assertEqual(admin.cmd_grant(args), 0)
            grants = [body for path, body in calls if path == "/internal/recover"]
            self.assertEqual(len(grants), 1)
            self.assertEqual(grants[0]["artifact"], "scripts/acp.py")
            self.assertEqual(grants[0]["expected_old_sha256"], digest("advanced client\n"))
            self.assertEqual(grants[0]["authorized_new_sha256"], digest("new client\n"))
            self.assertNotIn("secret", out.getvalue())


class GrantReleaseTests(unittest.TestCase):
    def test_a_released_client_file_needs_no_grant(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "repo"
            subprocess.run(["git", "init", "-q", str(repo)], check=True)
            (repo / "scripts").mkdir()
            (repo / "scripts/acp.py").write_text("released client\n")
            (repo / "PROJECT_PROFILE.json").write_text("{}\n")
            subprocess.run(["git", "-C", str(repo), "add", "-A"], check=True)
            subprocess.run(["git", "-C", str(repo), "-c", "user.name=t", "-c", "user.email=t@example.invalid",
                            "-c", "commit.gpgSign=false", "commit", "-q", "-m", "x"], check=True)
            digest = lambda text: hashlib.sha256(text.encode()).hexdigest()
            releases = Path(tmp) / "releases.json"
            releases.write_text(json.dumps({"releases": {"0.6.3": {"scripts/acp.py": digest("released client\n")}}}))
            pin = lambda path, text, kind: {"id": path, "path": path, "kind": kind, "required": True,
                                            "change_policy": "authorize_and_report", "expected_sha256": digest(text)}
            policy = signed({"policy_id": "o-a", "version": 1, "status": "active",
                             "repository": {"owner": "o", "name": "a"},
                             "artifact_manifest": {"artifact_manifest_version": 1, "artifacts": [
                                 pin("scripts/acp.py", "old client\n", "client_control"),
                                 pin("PROJECT_PROFILE.json", "old profile\n", "bootstrap")]}})
            calls = []

            def gateway(path, bearer, admin_token=None, body=None):
                calls.append((path, body))
                return {"baseline_overrides": {}} if body is None else {"artifact_change": {"authorization_id": "a1"}}

            out = io.StringIO()
            with patch.dict(os.environ, {"ACP_CLIENT_RELEASES_FILE": str(releases)}), \
                    patch.object(admin, "keychain", return_value="secret"), \
                    patch.multiple(admin, **FakeStore([policy]).patches()), \
                    patch.object(admin, "gateway_call", gateway), redirect_stdout(out):
                args = argparse.Namespace(repository="o/a", checkout=str(repo), ref="HEAD", authorized_by="owner",
                                          reason="upgrade", apply=True)
                self.assertEqual(admin.cmd_grant(args), 0)
            grants = [body["artifact"] for path, body in calls if path == "/internal/recover"]
            self.assertEqual(grants, ["PROJECT_PROFILE.json"])
            self.assertIn("scripts/acp.py: bootstrap 0.6.3 client file, accepted without a grant", out.getvalue())


class RepinUnregisterTests(unittest.TestCase):
    def pinned(self):
        digest = lambda text: hashlib.sha256(text.encode()).hexdigest()
        return signed({"policy_id": "o-a", "version": 3, "status": "active", "repository": {"owner": "o", "name": "a"},
                       "artifact_manifest": {"artifact_manifest_version": 1, "artifacts": [
                           {"id": "scripts-acp.py", "path": "scripts/acp.py", "kind": "client_control",
                            "required": True, "change_policy": "authorize_and_report",
                            "expected_sha256": digest("old client\n")},
                           {"id": "agents.md", "path": "AGENTS.md", "kind": "control_instruction",
                            "required": True, "change_policy": "authorize_and_report",
                            "expected_sha256": digest("rules\n")}],
                           "patterns": [{"id": "deviations", "pattern": "records/deviations.jsonl",
                                         "kind": "control_tree", "change_policy": "report_only"}]}})

    def test_repin_moves_pinned_paths_to_the_contained_layout(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "repo"
            (repo / ".agents/acp/lib").mkdir(parents=True)
            (repo / ".agents/acp/lib/acp.py").write_text("new client\n")
            (repo / "AGENTS.md").write_text("rules\n")
            subprocess.run(["git", "init", "-q", str(repo)], check=True)
            # -f: a global excludesFile commonly ignores .agents/
            subprocess.run(["git", "-C", str(repo), "add", "-f", "-A", "."], check=True)
            subprocess.run(["git", "-C", str(repo), "-c", "user.name=t", "-c", "user.email=t@example.invalid",
                            "-c", "commit.gpgSign=false", "commit", "-q", "-m", "x"], check=True)
            fake = FakeStore([self.pinned()])
            out = io.StringIO()
            with patch.object(admin, "keychain", return_value=KEY), patch.multiple(admin, **fake.patches()), \
                    patch.object(admin, "POLICY_FILE", Path(tmp) / "production.json"), redirect_stdout(out):
                code = admin.cmd_repin(argparse.Namespace(repository="o/a", checkout=str(repo), ref="HEAD", apply=True))
            self.assertEqual(code, 0, out.getvalue())
            policy = fake.patched[0]
            self.assertEqual(policy["version"], 4)
            paths = {item["path"]: item["expected_sha256"] for item in policy["artifact_manifest"]["artifacts"]}
            self.assertEqual(paths[".agents/acp/lib/acp.py"], hashlib.sha256(b"new client\n").hexdigest())
            self.assertIn("AGENTS.md", paths)
            self.assertEqual(policy["artifact_manifest"]["patterns"][0]["pattern"], ".agents/records/deviations.jsonl")
            states = rp.validate(fake.patched, KEY, admin.KEY_ID)
            self.assertEqual({r["state"] for r in states.values()}, {"ACTIVE"})

    def test_unregister_removes_only_that_policy(self):
        fake = FakeStore([self.pinned(), signed({"policy_id": "o-b", "version": 1, "status": "active",
                                                 "repository": {"owner": "o", "name": "b"}})])
        with tempfile.TemporaryDirectory() as tmp, patch.object(admin, "keychain", return_value=KEY), \
                patch.multiple(admin, **fake.patches()), patch.object(admin, "POLICY_FILE", Path(tmp) / "p.json"), \
                redirect_stdout(io.StringIO()):
            self.assertEqual(admin.cmd_unregister(argparse.Namespace(repository="o/a", apply=True)), 0)
        self.assertEqual([p["policy_id"] for p in fake.patched], ["o-b"])


class DeploymentDocumentTests(unittest.TestCase):
    def test_budget_policy_is_signed_verified_and_stored_on_the_version_read(self):
        fake = FakeStore(None, version=0, name="budget")
        with patch.object(admin, "keychain", return_value=KEY), patch.multiple(admin, **fake.patches()), \
                redirect_stdout(io.StringIO()):
            self.assertEqual(admin.cmd_budget_policy(argparse.Namespace(limits=None, accounts=None, apply=True)), 0)
        self.assertEqual(fake.writes, [("budget", 0)])
        with patch.dict(os.environ, {"ACP_POLICY_SIGNING_KEY": KEY}):
            text = json.dumps(fake.patched, separators=(",", ":"), sort_keys=True)
            self.assertIsNone(rp.gateway.document_errors("budget", text))

    def test_budget_policy_signs_accounts_and_keeps_what_a_later_change_leaves_out(self):
        accounts = {"vercel:team_Client1": {"label": "Client", "payer": "client", "credential": "ACP_VERCEL_TOKEN_CLIENT",
                                            "hosted_build": {"per_provider_per_day": 150, "project_ceiling": 150}}}
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "accounts.json"
            path.write_text(json.dumps(accounts))
            limits = Path(tmp) / "limits.json"
            limits.write_text(json.dumps({"hosted_build": {"burst_builds": 4}}))
            fake = FakeStore(None, version=0, name="budget")
            out = io.StringIO()
            with patch.object(admin, "keychain", return_value=KEY), patch.multiple(admin, **fake.patches()), \
                    redirect_stdout(out):
                self.assertEqual(admin.cmd_budget_policy(argparse.Namespace(limits=str(limits), accounts=str(path),
                                                                            apply=True)), 0)
                self.assertEqual(admin.cmd_budget_policy(argparse.Namespace(limits=None, accounts=None, apply=True)), 0)
        self.assertIn("account vercel:team_Client1 (Client, client)", out.getvalue())
        self.assertIn("reads with ACP_VERCEL_TOKEN_CLIENT", out.getvalue())
        self.assertEqual((fake.patched["accounts"], fake.patched["limits"], fake.patched["version"]),
                         (accounts, {"hosted_build": {"burst_builds": 4}}, 2))
        with patch.dict(os.environ, {"ACP_POLICY_SIGNING_KEY": KEY}):
            loaded = rp.gateway.load_budget(json.dumps(fake.patched))
        self.assertIsNone(loaded["error"])
        self.assertEqual(loaded["missing_credentials"], ["ACP_VERCEL_TOKEN_CLIENT"])
        self.assertEqual(loaded["limits"]["accounts"]["vercel:team_Client1"]["hosted_build"]["per_provider_per_day"], 150)

    def test_budget_policy_sets_keeps_and_clears_the_client_minimum(self):
        releases = rp.gateway.release_versions()
        fake = FakeStore(None, version=0, name="budget")
        ns = lambda minimum=None: argparse.Namespace(limits=None, accounts=None, client_minimum=minimum, apply=True)
        with patch.object(admin, "keychain", return_value=KEY), patch.multiple(admin, **fake.patches()), \
                redirect_stdout(io.StringIO()):
            self.assertEqual(admin.cmd_budget_policy(ns("default")), 0)
            self.assertEqual(fake.patched["client_minimum"], releases[-2], "default is one behind the latest")
            self.assertEqual(admin.cmd_budget_policy(ns()), 0)
            self.assertEqual(fake.patched["client_minimum"], releases[-2], "left out, it stays as stored")
            with patch.dict(os.environ, {"ACP_POLICY_SIGNING_KEY": KEY}):
                self.assertEqual(rp.gateway.load_budget(json.dumps(fake.patched))["client_minimum"], releases[-2])
            self.assertEqual(admin.cmd_budget_policy(ns("none")), 0)
            self.assertNotIn("client_minimum", fake.patched)
            with self.assertRaisesRegex(SystemExit, "not a recorded release"):
                admin.cmd_budget_policy(ns("9.9.9"))

    def test_budget_policy_refuses_an_account_it_cannot_load(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "accounts.json"
            path.write_text(json.dumps({"railway:ws-1": {"label": "R", "payer": "client",
                                                         "credential": "ACP_VERCEL_TOKEN_R"}}))
            fake = FakeStore(None, version=0, name="budget")
            with patch.object(admin, "keychain", return_value=KEY), patch.multiple(admin, **fake.patches()), \
                    redirect_stdout(io.StringIO()), self.assertRaisesRegex(SystemExit, "ACP's own railway credential"):
                admin.cmd_budget_policy(argparse.Namespace(limits=None, accounts=str(path), apply=True))
        self.assertEqual(fake.writes, [])

    def test_a_document_that_does_not_verify_is_never_sent(self):
        fake = FakeStore(None, version=0, name="callers")
        with patch.object(rp.gateway, "document_errors", return_value="signature does not verify"), \
                self.assertRaisesRegex(SystemExit, "does not verify"):
            admin.signed_document({"callers_id": "acp-callers", "version": 1, "callers": []}, KEY, "callers", rp)
        self.assertEqual(fake.writes, [])


class EnrollTests(unittest.TestCase):
    def test_enroll_registers_and_meters_with_discovered_vercel_projects_in_one_write(self):
        fake = FakeStore(existing())
        linked = {"o/b": [("team_Two", "prj_b1"), ("team_Two", "prj_b2")]}
        with tempfile.TemporaryDirectory() as tmp, patch.object(admin, "keychain", return_value=KEY), \
                patch.multiple(admin, **fake.patches()), patch.object(admin, "vercel_projects_by_repo", return_value=linked), \
                patch.object(admin, "POLICY_FILE", Path(tmp) / "p.json"), redirect_stdout(io.StringIO()):
            args = argparse.Namespace(repositories=["o/a", "o/b"], vercel=[], vercel_team=None, railway_project=None,
                                      railway_service=[], railway_map=None, production_branch=[], apply=True)
            self.assertEqual(admin.cmd_enroll(args), 0)
        self.assertEqual(fake.writes, [("policy", 7)])
        by_id = {p["policy_id"]: p for p in fake.patched}
        self.assertEqual(by_id["o-a"]["metered"]["providers"], {})
        self.assertEqual(by_id["o-b"]["metered"]["providers"],
                         {"vercel": {"project_ids": ["prj_b1", "prj_b2"], "team_id": "team_Two"}})
        self.assertIn("hosted_build", by_id["o-b"]["protected_actions"])
        states = rp.validate(fake.patched, KEY, admin.KEY_ID)
        self.assertEqual({r["state"] for r in states.values()}, {"ACTIVE"})

    def test_a_railway_map_adds_services_and_keeps_the_vercel_projects_metered(self):
        metered = signed({"policy_id": "o-site", "version": 2, "status": "active",
                          "repository": {"owner": "o", "name": "site"},
                          "protected_actions": ["hosted_build", "manual_ci", "production_merge"],
                          "metered": {"production_branches": ["main"], "providers": {
                              "vercel": {"project_ids": ["prj_cli"], "team_id": "team_One"}}}})
        fake = FakeStore([metered, *existing()])
        with tempfile.TemporaryDirectory() as tmp:
            mapping = Path(tmp) / "railway.json"
            mapping.write_text(json.dumps({"o/site": {"project_id": "11111111-1111-4111-8111-111111111111", "service_ids": ["33333333-3333-4333-8333-333333333333", "22222222-2222-4222-8222-222222222222"]}}))
            with patch.object(admin, "keychain", return_value=KEY), patch.multiple(admin, **fake.patches()), \
                    patch.object(admin, "vercel_projects_by_repo", return_value={}), \
                    patch.object(admin, "POLICY_FILE", Path(tmp) / "p.json"), redirect_stdout(io.StringIO()) as out:
                args = argparse.Namespace(repositories=["o/site", "o/a"], vercel=[], vercel_team=None,
                                          railway_project=None, railway_service=[], railway_map=str(mapping),
                                          production_branch=[], apply=True)
                self.assertEqual(admin.cmd_enroll(args), 0)
        site = next(p for p in fake.patched if p["policy_id"] == "o-site")
        self.assertEqual(site["version"], 3)
        self.assertEqual(site["metered"]["providers"], {
            "vercel": {"project_ids": ["prj_cli"], "team_id": "team_One"},
            "railway": {"project_id": "11111111-1111-4111-8111-111111111111", "service_ids": ["22222222-2222-4222-8222-222222222222", "33333333-3333-4333-8333-333333333333"]}})

    def test_an_unchanged_repository_is_left_at_its_version(self):
        metered = signed({"policy_id": "o-a", "version": 4, "status": "active", "repository": {"owner": "o", "name": "a"},
                          "protected_actions": ["hosted_build", "manual_ci", "production_merge"],
                          "metered": {"production_branches": ["main"], "providers": {}}})
        fake = FakeStore([metered])
        with patch.object(admin, "keychain", return_value=KEY), patch.multiple(admin, **fake.patches()), \
                patch.object(admin, "vercel_projects_by_repo", return_value={}), redirect_stdout(io.StringIO()) as out:
            args = argparse.Namespace(repositories=["o/a"], vercel=[], vercel_team=None, railway_project=None,
                                      railway_service=[], railway_map=None, production_branch=[], apply=False)
            self.assertEqual(admin.cmd_enroll(args), 0)
        self.assertIn("unchanged o-a v4", out.getvalue())

    def test_vercel_output_after_a_hint_line_still_parses(self):
        printed = subprocess.CompletedProcess([], 0, '<claude-code-hint v="1" />\n{"teams": [{"id": "team_A"}]}\n', "")
        with patch.object(admin.subprocess, "run", return_value=printed):
            self.assertEqual(admin.vercel_json("teams", "ls", "--format", "json"), {"teams": [{"id": "team_A"}]})

    def test_explicit_projects_name_one_repository(self):
        args = argparse.Namespace(repositories=["o/a", "o/b"], vercel=["prj_x"], vercel_team=None,
                                  railway_project=None, railway_service=[], railway_map=None, production_branch=[],
                                  apply=False)
        with patch.object(admin, "keychain", return_value=KEY), patch.multiple(admin, **FakeStore(existing()).patches()), \
                redirect_stdout(io.StringIO()), self.assertRaisesRegex(SystemExit, "enroll it on its own"):
            admin.cmd_enroll(args)


class PrintedMeterCommandTests(unittest.TestCase):
    """`meter` replaces the providers, so a command ACP prints must name everything the policy already meters."""

    def run_printed(self, policy, **adding):
        import shlex
        printed = rp.gateway.metering.meter_arguments("o", "site", policy["metered"], **adding)
        fake = FakeStore([policy])
        with tempfile.TemporaryDirectory() as tmp, patch.object(admin, "keychain", return_value=KEY), \
                patch.multiple(admin, **fake.patches()), patch.object(admin, "POLICY_FILE", Path(tmp) / "p.json"), \
                patch.object(sys, "argv", ["policy-admin.py", *shlex.split(printed)]), \
                redirect_stdout(io.StringIO()):
            self.assertEqual(admin.main(), 0)
        return fake.patched[0]

    def test_running_the_printed_command_adds_the_project_and_drops_nothing(self):
        railway = {"project_id": "11111111-1111-4111-8111-111111111111",
                   "service_ids": ["22222222-2222-4222-8222-222222222222"]}
        vercel = {"project_ids": ["prj_a", "prj_b"], "preview_project_ids": ["prj_p"],
                  "release_project_ids": ["prj_b"], "team_id": "team_One"}
        metered = {"production_branches": ["release/$x", "main"], "hosted_build": {"per_day": 7},
                   "providers": {"vercel": vercel, "railway": railway}}
        policy = signed({"policy_id": "o-site", "version": 4, "status": "active",
                         "repository": {"owner": "o", "name": "site"},
                         "protected_actions": ["hosted_build", "manual_ci", "production_merge"], "metered": metered})
        for adding, field, expected in (({"preview": ["prj_new"]}, "preview_project_ids", ["prj_p", "prj_new"]),
                                        ({"release": ["prj_a"]}, "release_project_ids", ["prj_b", "prj_a"]),
                                        ({"vercel": ["prj_c", "prj_a"]}, "project_ids", ["prj_a", "prj_b", "prj_c"])):
            with self.subTest(field=field):
                self.assertEqual(self.run_printed(policy, **adding)["metered"],
                                 {**metered, "providers": {"vercel": {**vercel, field: expected}, "railway": railway}})
        self.assertIn("production.deploy", self.run_printed(policy, protect=["production.deploy"])["protected_actions"])

    def test_a_first_provider_keeps_the_other_one(self):
        railway = {"project_id": "11111111-1111-4111-8111-111111111111", "service_ids": []}
        policy = signed({"policy_id": "o-site", "version": 1, "status": "active",
                         "repository": {"owner": "o", "name": "site"}, "protected_actions": ["hosted_build"],
                         "metered": {"production_branches": ["main"], "providers": {"railway": railway}}})
        self.assertEqual(self.run_printed(policy, vercel=["prj_a"])["metered"]["providers"],
                         {"vercel": {"project_ids": ["prj_a"]}, "railway": railway})


def metered_policy_doc(version=4, actions=("hosted_build", "manual_ci", "production_merge")):
    return signed({"policy_id": "o-site", "version": version, "status": "active",
                   "repository": {"owner": "o", "name": "site"}, "protected_actions": list(actions),
                   "metered": {"production_branches": ["main"], "providers": {
                       "vercel": {"project_ids": ["prj_v"], "team_id": "team_One"},
                       "railway": {"project_id": "11111111-1111-4111-8111-111111111111",
                                   "service_ids": ["22222222-2222-4222-8222-222222222222"]}}}})


class RecoverTests(unittest.TestCase):
    GITHUB = {("repos/o/site", ".default_branch"): "main",
              ("repos/o/site/git/ref/heads/main", ".object.sha"): "c" * 40, ("user", ".id"): "949434"}

    def recover(self, document, action="repository.transfer", apply=True, **extra):
        fields = {"repository": "o/site", "action": action, "ref": None, "target": None, "hours": 24,
                  "apply": apply, **extra}
        fake, out = FakeStore(document), io.StringIO()
        with tempfile.TemporaryDirectory() as tmp, patch.object(admin, "keychain", return_value=KEY), \
                patch.multiple(admin, **fake.patches()), patch.object(admin, "POLICY_FILE", Path(tmp) / "p.json"), \
                patch.object(admin, "github_read", lambda path, field: self.GITHUB[(path, field)]), \
                redirect_stdout(out):
            try:
                code = admin.cmd_recover(argparse.Namespace(**fields))
            except SystemExit as exc:
                return str(exc), fake, out.getvalue()
        return code, fake, out.getvalue()

    def test_recover_stores_one_single_use_grant_built_from_github(self):
        expired = {"recovery_id": "rec-old", "expires_at": "2000-01-01T00:00:00Z"}
        before = metered_policy_doc()
        before = signed({**{k: v for k, v in before.items() if k not in ("signature", "signing_key_id")},
                         "recovery_authorizations": [expired]})
        code, fake, out = self.recover([before, *existing()])
        self.assertEqual(code, 0)
        site = next(p for p in fake.patched if p["policy_id"] == "o-site")
        self.assertEqual(site["version"], 5)
        [grant] = site["recovery_authorizations"]           # the expired grant is dropped
        self.assertEqual({k: v for k, v in grant.items() if k != "expires_at"}, {
            "recovery_id": f"rec-site-repository-transfer-{'c' * 12}", "policy_id": "o-site",
            "repository": {"owner": "o", "name": "site"}, "ref": "refs/heads/main",
            "observed_sha": "c" * 40, "target_sha": "c" * 40, "principal": "github-user:949434",
            "actions": ["repository.transfer"], "single_use": True})
        self.assertEqual(rp.validate(fake.patched, KEY, admin.KEY_ID)["o-site"]["state"], "ACTIVE")
        self.assertIn(f"recovery_authorization_id rec-site-repository-transfer-{'c' * 12}", out)

    def test_recover_dry_run_stores_nothing(self):
        code, fake, out = self.recover([metered_policy_doc()], apply=False)
        self.assertEqual((code, fake.writes), (0, []))
        self.assertIn("repository.transfer on refs/heads/main", out)
        self.assertIn("dry run", out)

    def test_recover_refuses_what_it_cannot_grant(self):
        self.assertIn("not a recovery action", self.recover([metered_policy_doc()], action="production.deploy")[0])
        self.assertIn("--target", self.recover([metered_policy_doc()], action="git.history.rewrite")[0])
        self.assertIn("1 to 72", self.recover([metered_policy_doc()], hours=200)[0])
        self.assertIn("no production policy governs o/site", self.recover(existing())[0])


class OwnerCommandTests(unittest.TestCase):
    def test_the_command_has_absolute_paths_the_secret_reference_and_the_typed_arguments(self):
        with patch.dict(os.environ, {}, clear=False):
            os.environ.pop("ACP_GRANT_COMMAND_PREFIX", None)
            command = admin.owner_command(["protect", "o/site", "database.migrate", "--apply"])
        self.assertTrue(command.startswith(
            "ACP_POLICY_SIGNING_KEY=pistachio://ACP_POLICY_SIGNING_KEY pistachio run --env-file "))
        here = admin.HERE
        env_file = admin.checkout_file(".env.local") or here / ".env.local"
        python = admin.checkout_file(".venv/bin/python") or Path(sys.executable)
        self.assertIn(f"{env_file} -- {python} {here}/scripts/policy-admin.py "
                      "protect o/site database.migrate --apply", command)
        self.assertTrue(here.is_absolute())

    def test_a_linked_worktree_points_at_the_main_checkouts_env_file_and_python(self):
        with tempfile.TemporaryDirectory() as tmp:
            main, worktree = Path(tmp) / "main", Path(tmp) / "wt"
            (main / ".venv/bin").mkdir(parents=True)
            (main / ".env.local").write_text("")
            (main / ".venv/bin/python").write_text("")
            subprocess.run(["git", "init", "-q", str(main)], check=True)
            subprocess.run(["git", "-C", str(main), "commit", "-q", "--allow-empty", "-m", "x"], check=True,
                           env={**os.environ, "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@t",
                                "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@t"})
            subprocess.run(["git", "-C", str(main), "worktree", "add", "-q", "--detach", str(worktree)], check=True)
            with patch.object(admin, "HERE", worktree.resolve()), patch.dict(os.environ, {}, clear=False):
                os.environ.pop("ACP_GRANT_COMMAND_PREFIX", None)
                command = admin.owner_command(["meter", "o/a"])
            real = main.resolve()
            self.assertIn(f"--env-file {real}/.env.local -- {real}/.venv/bin/python {worktree.resolve()}/scripts/",
                          command)

    def test_the_grant_command_prefix_replaces_the_runner(self):
        with patch.dict(os.environ, {"ACP_GRANT_COMMAND_PREFIX": "runner /srv/acp/policy-admin.py"}):
            self.assertEqual(admin.owner_command(["meter", "o/a"]), "runner /srv/acp/policy-admin.py meter o/a")

    def test_credential_errors_print_that_command(self):
        reference = "latchkey://ACP_POLICY_SIGNING_KEY"
        with patch.dict(os.environ, {"ACP_POLICY_SIGNING_KEY": reference}), \
                patch.object(admin.sys, "argv", ["policy-admin.py", "protect", "o/site", "x.y"]):
            with self.assertRaises(SystemExit) as caught:
                admin.keychain("ACP_POLICY_SIGNING_KEY")
        message = str(caught.exception)
        self.assertIn("ACP_POLICY_SIGNING_KEY=pistachio://ACP_POLICY_SIGNING_KEY pistachio run --env-file", message)
        self.assertIn(f"{admin.checkout_file('.env.local') or admin.HERE / '.env.local'}", message)
        self.assertTrue(message.endswith("protect o/site x.y"))
        for scheme in ("pistachio://", "pist://"):           # Pistachio's schemes are references too
            with patch.dict(os.environ, {"ACP_POLICY_SIGNING_KEY": f"{scheme}ACP_POLICY_SIGNING_KEY"}):
                with self.assertRaises(SystemExit):
                    admin.keychain("ACP_POLICY_SIGNING_KEY")

    def test_a_missing_credential_prints_that_command_too(self):
        missing = subprocess.CompletedProcess([], 44, "", "")
        with patch.dict(os.environ, {}, clear=False), patch.object(admin.shutil, "which", return_value="/usr/bin/security"), \
                patch.object(admin.subprocess, "run", return_value=missing), \
                patch.object(admin.sys, "argv", ["policy-admin.py", "coverage"]):
            os.environ.pop("ACP_POLICY_ADMIN_TOKEN", None)
            os.environ.pop("ACP_GRANT_COMMAND_PREFIX", None)
            with self.assertRaisesRegex(SystemExit, r"run exactly: ACP_POLICY_SIGNING_KEY=pistachio://.* coverage$"):
                admin.keychain("ACP_POLICY_ADMIN_TOKEN")


class CoverageTeamsTests(unittest.TestCase):
    def test_coverage_names_each_team_it_could_not_read_and_why(self):
        result = {"summary": {"METERED": 1}, "projects": [{"status": "METERED"}], "errors": [
            {"provider": "vercel", "team_id": "team_sso", "kind": "UNAVAILABLE", "detail": "HTTP 403"}],
            "teams": [{"team_id": "team_a", "slug": "a", "source": "credential", "read": True, "reason": None},
                      {"team_id": "team_sso", "slug": "locked", "source": "credential", "read": False,
                       "reason": "HTTP 403"}]}
        out = io.StringIO()
        with patch.object(admin, "gateway_call", lambda *a, **k: result), \
                patch.object(admin, "keychain", lambda name: "x"), redirect_stdout(out):
            code = admin.print_coverage()
        self.assertEqual(code, 1)
        self.assertIn("teams: 1 read of 2", out.getvalue())
        self.assertIn("NOT READ locked: HTTP 403", out.getvalue())


class ProtectMeterTests(unittest.TestCase):
    def run_command(self, command, document, **fields):
        fake = FakeStore(document)
        out = io.StringIO()
        with tempfile.TemporaryDirectory() as tmp, patch.object(admin, "keychain", return_value=KEY), \
                patch.multiple(admin, **fake.patches()), patch.object(admin, "POLICY_FILE", Path(tmp) / "p.json"), \
                redirect_stdout(out):
            try:
                code = command(argparse.Namespace(**fields))
            except SystemExit as exc:
                return str(exc), fake, out.getvalue()
        return code, fake, out.getvalue()

    def protect(self, document, action="database.migrate", apply=True):
        return self.run_command(admin.cmd_protect, document, repository="o/site", action=action, apply=apply)

    def test_protect_adds_the_action_and_keeps_the_metered_block(self):
        before = metered_policy_doc()
        code, fake, out = self.protect([before, *existing()])
        self.assertEqual(code, 0)
        site = next(p for p in fake.patched if p["policy_id"] == "o-site")
        self.assertEqual(site["version"], 5)
        self.assertEqual(site["metered"], before["metered"])
        self.assertEqual(site["protected_actions"],
                         ["database.migrate", "hosted_build", "manual_ci", "production_merge"])
        self.assertEqual(rp.validate(fake.patched, KEY, admin.KEY_ID)["o-site"]["state"], "ACTIVE")
        self.assertEqual(next(p for p in fake.patched if p["policy_id"] == "o-a"), existing()[0])

    def test_protect_dry_run_prints_the_added_action_and_stores_nothing(self):
        code, fake, out = self.protect([metered_policy_doc(), *existing()], apply=False)
        self.assertEqual(code, 0)
        self.assertEqual(fake.writes, [])
        self.assertIn("protected actions: +database.migrate", out)
        self.assertNotIn("provider", out)
        self.assertIn("dry run", out)

    def test_protect_refuses_to_apply_an_action_the_policy_already_has(self):
        message, fake, _ = self.protect([metered_policy_doc(), *existing()], action="hosted_build")
        self.assertIn("would not change", message)
        self.assertEqual(fake.writes, [])

    def test_protect_dry_run_of_an_action_already_present_says_nothing_to_change(self):
        code, fake, out = self.protect([metered_policy_doc(), *existing()], action="hosted_build", apply=False)
        self.assertEqual((code, fake.writes), (0, []))
        self.assertIn("nothing to change", out)

    def test_protect_needs_a_governed_repository_and_a_valid_action(self):
        message, fake, _ = self.protect(existing())
        self.assertIn("no production policy governs o/site", message)
        message, fake, _ = self.protect([metered_policy_doc()], action="Not An Action")
        self.assertIn("is not an action name", message)

    def meter(self, document, apply=True, vercel=(), protect=(), builds=None, merges=None):
        return self.run_command(admin.cmd_meter, document, repository="o/site", vercel=list(vercel),
                                vercel_team=None, railway_project=None, railway_service=[],
                                production_branch=[], protect=list(protect), apply=apply,
                                builds_per_day=builds, merges_per_day=merges)

    def test_meter_sets_daily_budgets_and_a_later_meter_keeps_them(self):
        code, fake, out = self.meter([metered_policy_doc(), *existing()], vercel=["prj_v"], builds=120, merges=20)
        self.assertEqual(code, 0)
        self.assertIn('hosted_build budget: null -> {"per_day": 120}', out)
        self.assertIn('production_merge budget: null -> {"per_day": 20}', out)
        written = next(p for p in fake.patched if p["policy_id"] == "o-site")
        self.assertEqual((written["metered"]["hosted_build"], written["metered"]["production_merge"]),
                         ({"per_day": 120}, {"per_day": 20}))
        code, fake, out = self.meter(fake.patched, vercel=["prj_v"], protect=["database.migrate"])
        written = next(p for p in fake.patched if p["policy_id"] == "o-site")
        self.assertEqual(written["metered"]["hosted_build"], {"per_day": 120})
        self.assertNotIn("budget", out)

    def test_meter_refuses_a_budget_outside_0_to_500(self):
        message, fake, _ = self.meter([metered_policy_doc(), *existing()], builds=501)
        self.assertIn("0..500", message)
        self.assertEqual(fake.writes, [])

    def test_meter_dry_run_prints_the_provider_it_would_drop(self):
        code, fake, out = self.meter([metered_policy_doc(), *existing()], apply=False, protect=["database.migrate"])
        self.assertEqual(code, 0)
        self.assertIn("protected actions: +database.migrate", out)
        self.assertIn('provider vercel: {"project_ids": ["prj_v"], "team_id": "team_One"} -> null', out)
        self.assertIn("provider railway:", out)

    def test_meter_refuses_to_apply_identical_content(self):
        site = metered_policy_doc()
        site_same = {k: v for k, v in site.items() if k not in ("signature", "signing_key_id")}
        site_same["metered"] = {"production_branches": ["main"], "providers": {}}
        document = [signed(site_same), *existing()]
        message, fake, _ = self.meter(document, apply=True)
        self.assertIn("would not change", message)
        self.assertEqual(fake.writes, [])
        code, fake, out = self.meter(document, apply=False)
        self.assertEqual((code, fake.writes), (0, []))
        self.assertIn("nothing to change", out)

    def test_enroll_refuses_to_apply_when_nothing_changes_and_prints_provider_changes_otherwise(self):
        metered = signed({"policy_id": "o-a", "version": 4, "status": "active", "repository": {"owner": "o", "name": "a"},
                          "protected_actions": ["hosted_build", "manual_ci", "production_merge"],
                          "metered": {"production_branches": ["main"], "providers": {}}})
        fields = dict(repositories=["o/a"], vercel=[], vercel_team=None, railway_project=None, railway_service=[],
                      railway_map=None, production_branch=[])
        with patch.object(admin, "vercel_projects_by_repo", return_value={}):
            message, fake, _ = self.run_command(admin.cmd_enroll, [metered], apply=True, **fields)
            self.assertIn("would not change", message)
            self.assertEqual(fake.writes, [])
        with patch.object(admin, "vercel_projects_by_repo", return_value={"o/a": [("team_Two", "prj_a")]}):
            code, fake, out = self.run_command(admin.cmd_enroll, [metered], apply=False, **fields)
            self.assertEqual(code, 0)
            self.assertIn('provider vercel: null -> {"project_ids": ["prj_a"], "team_id": "team_Two"}', out)


class CredentialTests(unittest.TestCase):
    def test_the_environment_comes_before_the_keychain(self):
        with patch.dict(os.environ, {"ACP_POLICY_SIGNING_KEY": "from-env"}), patch.object(subprocess, "run") as ran:
            self.assertEqual(admin.keychain("ACP_POLICY_SIGNING_KEY"), "from-env")
        ran.assert_not_called()

    def test_an_unresolved_latchkey_reference_names_the_fix(self):
        reference = "latchkey://ACP_POLICY_SIGNING_KEY"
        with patch.dict(os.environ, {"ACP_POLICY_SIGNING_KEY": reference}):
            with self.assertRaisesRegex(SystemExit, "pistachio run --env-file"):
                admin.keychain("ACP_POLICY_SIGNING_KEY")


class GatewayHostTests(unittest.TestCase):
    def test_a_self_hosted_deployment_names_its_own_hosts(self):
        env = {**os.environ, "ACP_GATEWAY_HOSTS": "acp.example.com", "ACP_GATEWAY_URL": "https://acp.example.com"}
        env.pop("ACP_RAILWAY_URL", None)
        code = ("import importlib.util,sys;s=importlib.util.spec_from_file_location('a',sys.argv[1]);"
                "m=importlib.util.module_from_spec(s);s.loader.exec_module(m);print(m.GATEWAY, m.RAILWAY_URL);"
                "m.checked_gateway('https://acp-gateway.vercel.app')")
        out = subprocess.run([sys.executable, "-c", code, str(ROOT / "scripts/policy-admin.py")], env=env,
                             capture_output=True, text=True)
        self.assertIn("https://acp.example.com None", out.stdout)
        self.assertIn("refusing to send a token", out.stderr, "a host outside ACP_GATEWAY_HOSTS is refused")


class CallerTokenTests(unittest.TestCase):
    def test_the_token_reaches_the_keychain_on_stdin_never_on_argv(self):
        fake = FakeStore(None, version=0, name="callers")
        keychain = {}

        def security(argv, **kwargs):
            if argv == ["security", "-i"]:
                keychain["token"] = kwargs["input"].rsplit("-w ", 1)[1].strip().strip('"')
                return subprocess.CompletedProcess(argv, 0, "", "")
            return subprocess.CompletedProcess(argv, 0, keychain.get("token", "") + "\n", "")
        args = argparse.Namespace(caller_id="lane-1", kind="lane", repo=["o/a"], apply=True)
        with patch.object(admin, "keychain", return_value=KEY), patch.multiple(admin, **fake.patches()), \
                patch.object(subprocess, "run", side_effect=security) as ran, redirect_stdout(io.StringIO()):
            self.assertEqual(admin.cmd_caller(args), 0)
        argv = ran.call_args_list[0].args[0]
        self.assertEqual(argv, ["security", "-i"])
        for call in ran.call_args_list:
            self.assertNotIn(keychain["token"], " ".join(call.args[0]))
        sent = ran.call_args_list[0].kwargs["input"]
        self.assertTrue(sent.startswith("add-generic-password -U -s "))
        token = sent.rsplit("-w ", 1)[1].strip().strip('"')
        self.assertGreaterEqual(len(token), 32)
        self.assertNotIn(token, " ".join(argv))
        self.assertEqual(len(fake.writes), 1)

    def test_a_token_file_replaces_the_keychain_and_is_owner_only(self):
        fake = FakeStore(None, version=0, name="callers")
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "lane-1.token")
            args = argparse.Namespace(caller_id="lane-1", kind="lane", repo=["o/a"], apply=True, token_file=path)
            with patch.object(admin, "keychain", return_value=KEY), patch.multiple(admin, **fake.patches()), \
                    patch.object(subprocess, "run") as ran, redirect_stdout(io.StringIO()):
                self.assertEqual(admin.cmd_caller(args), 0)
            ran.assert_not_called()                                    # no macOS Keychain involved
            token = open(path).read().strip()
            self.assertGreaterEqual(len(token), 32)
            self.assertEqual(os.stat(path).st_mode & 0o777, 0o600)
            stored = fake.documents["callers"][1]["callers"][0]
            self.assertEqual(stored["token_sha256"], hashlib.sha256(token.encode()).hexdigest())

    def test_a_runner_credential_says_when_it_clones_with_acp_tokens(self):
        fake, shown = FakeStore(None, version=0, name="callers"), io.StringIO()
        with tempfile.TemporaryDirectory() as tmp:
            args = argparse.Namespace(caller_id="titan-1", kind="runner", label=["linux"], clone="acp", repo=["o/a"],
                                      apply=True, token_file=os.path.join(tmp, "titan-1.token"))
            with patch.object(admin, "keychain", return_value=KEY), patch.multiple(admin, **fake.patches()), \
                    redirect_stdout(shown):
                self.assertEqual(admin.cmd_caller(args), 0)
                args.kind, args.label = "lane", []
                args.token_file += "-2"
                with self.assertRaisesRegex(SystemExit, "--clone is for a runner"):
                    admin.cmd_caller(args)
        self.assertIn("clone acp", shown.getvalue())
        self.assertEqual(fake.documents["callers"][1]["callers"][0]["clone"], "acp")

    def test_a_token_file_never_overwrites_an_existing_file(self):
        fake = FakeStore(None, version=0, name="callers")
        with tempfile.NamedTemporaryFile() as existing_file:
            args = argparse.Namespace(caller_id="lane-1", kind="lane", repo=["o/a"], apply=True,
                                      token_file=existing_file.name)
            with patch.object(admin, "keychain", return_value=KEY), patch.multiple(admin, **fake.patches()), \
                    redirect_stdout(io.StringIO()), self.assertRaisesRegex(SystemExit, "already exists"):
                admin.cmd_caller(args)
        self.assertEqual(fake.writes, [])

    def test_a_keychain_failure_stores_nothing_in_acp(self):
        fake = FakeStore(None, version=0, name="callers")
        failed = subprocess.CompletedProcess([], 1, "", "boom")
        args = argparse.Namespace(caller_id="lane-1", kind="lane", repo=["o/a"], apply=True)
        with patch.object(admin, "keychain", return_value=KEY), patch.multiple(admin, **fake.patches()), \
                patch.object(subprocess, "run", return_value=failed), redirect_stdout(io.StringIO()), \
                self.assertRaisesRegex(SystemExit, "Keychain"):
            admin.cmd_caller(args)
        self.assertEqual(fake.writes, [])

    def test_a_silent_keychain_failure_is_caught_by_reading_the_item_back(self):
        fake = FakeStore(None, version=0, name="callers")
        silent = subprocess.CompletedProcess([], 0, "", "")             # exit 0, nothing stored
        args = argparse.Namespace(caller_id="lane-1", kind="lane", repo=["o/a"], apply=True)
        with patch.object(admin, "keychain", return_value=KEY), patch.multiple(admin, **fake.patches()), \
                patch.object(subprocess, "run", return_value=silent), redirect_stdout(io.StringIO()), \
                self.assertRaisesRegex(SystemExit, "Keychain"):
            admin.cmd_caller(args)
        self.assertEqual(fake.writes, [])


class PreviewProjectTests(unittest.TestCase):
    def ns(self, vercel, preview):
        return argparse.Namespace(vercel=vercel, vercel_preview=preview, vercel_team="team_Test123",
                                  railway_project=None, railway_service=[])

    def test_a_preview_only_project_is_bound_beside_the_deploy_projects(self):
        providers = admin.explicit_providers(self.ns(["prj_site"], ["prj_rehearsal"]))
        self.assertEqual(providers["vercel"], {"project_ids": ["prj_site"], "preview_project_ids": ["prj_rehearsal"],
                                               "team_id": "team_Test123"})
        self.assertNotIn("preview_project_ids", admin.explicit_providers(self.ns(["prj_site"], []))["vercel"])

    def test_a_release_project_is_one_of_the_deploy_projects(self):
        args = self.ns(["prj_site", "prj_docs"], [])
        args.vercel_release = ["prj_site"]
        self.assertEqual(admin.explicit_providers(args)["vercel"],
                         {"project_ids": ["prj_site", "prj_docs"], "release_project_ids": ["prj_site"],
                          "team_id": "team_Test123"})
        args.vercel_release = ["prj_elsewhere"]
        with self.assertRaises(SystemExit):
            admin.explicit_providers(args)

    def test_a_preview_only_project_alone_is_refused(self):
        with self.assertRaises(SystemExit):
            admin.explicit_providers(self.ns([], ["prj_rehearsal"]))


class ExemptTests(unittest.TestCase):
    def run_exempt(self, state, *flags):
        """(result, requests that wrote) of `exempt o/new` against an ACP that lists it in `state`."""
        sent = []

        def call(path, bearer, admin_token=None, body=None):
            if body is None:
                return {"repositories": [{"repository": "O/New", "state": state, "policy_id": "o-new"}]}
            sent.append((path, body))
            return {"repository": "O/New", "state": "DECLINED" if body["decision"] == "never" else "NOT_SET_UP"}

        args = argparse.Namespace(repository="o/new", undo="undo" in flags, apply="apply" in flags)
        with patch.object(admin, "keychain", return_value=KEY), patch.object(admin, "gateway_call", side_effect=call), \
                redirect_stdout(io.StringIO()):
            try:
                return admin.cmd_exempt(args), sent
            except SystemExit as exc:
                return str(exc), sent

    def test_it_is_a_dry_run_until_apply(self):
        self.assertEqual(self.run_exempt("NOT_SET_UP"), (0, []))
        self.assertEqual(self.run_exempt("NOT_SET_UP", "apply"),
                         (0, [("/internal/enrollment", {"repository": "O/New", "decision": "never"})]))
        self.assertEqual(self.run_exempt("DECLINED", "undo", "apply"),
                         (0, [("/internal/enrollment", {"repository": "O/New", "decision": "ask"})]))

    def test_it_writes_nothing_when_nothing_changes(self):
        self.assertEqual(self.run_exempt("DECLINED", "apply"), (0, []))
        self.assertEqual(self.run_exempt("NOT_SET_UP", "undo", "apply"), (0, []))

    def test_a_governed_or_unlisted_repository_is_refused(self):
        why, sent = self.run_exempt("GOVERNED", "apply")
        self.assertIn("unregister O/New --apply", why)
        self.assertEqual(sent, [])
        with patch.object(admin, "keychain", return_value=KEY), \
                patch.object(admin, "gateway_call", return_value={"repositories": []}), self.assertRaises(SystemExit):
            admin.cmd_exempt(argparse.Namespace(repository="o/none", undo=False, apply=True))


if __name__ == "__main__":
    unittest.main()
