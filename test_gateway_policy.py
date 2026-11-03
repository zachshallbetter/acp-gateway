"""Tests for the policy channel: ACP decides, and keeps deciding without GitHub.

Every test that needs provider evidence injects a fake verifier. Nothing here
touches the network, GitHub, or a real credential -- which is itself part of the
point: the policy must be evaluable when GitHub is not there at all.
"""
import hashlib, hmac, http.client, json, os, sys, threading
from http.server import ThreadingHTTPServer
from pathlib import Path
from unittest.mock import patch

root = Path(__file__).parent
sys.path.insert(0, str(root))
os.environ.setdefault("ACP_GATEWAY_TOKEN", "test-token")
import gateway  # noqa: E402

OWNER, REPO = "Example-Org", "Infinite-Verse"
REMOTE = f"https://github.com/{OWNER}/{REPO}.git"
NOTICE = hashlib.sha256(b"NOTICE\n").hexdigest()
SIGNING_KEY = "policy-signing-key-that-is-long-enough"


def policy(**overrides):
    body = {"policy_id": "notice-enforcer", "version": 1, "status": "active",
            "repository": {"owner": OWNER, "name": REPO, "canonical_remote": REMOTE},
            "notice": {"sha256": NOTICE},
            "protected_actions": list(gateway.DEFAULT_PROTECTED_ACTIONS)}
    body.update(overrides)
    return body


def signed(body, key=SIGNING_KEY):
    digest = gateway.policy_digest(body)
    return {**body, "signature": hmac.new(key.encode(), digest.encode(), hashlib.sha256).hexdigest()}


def env(**extra):
    """A deployment holding one signed policy, and nothing else."""
    base = {"ACP_GATEWAY_TOKEN": "test-token-long-enough-to-scrub",
            "ACP_POLICY": json.dumps(signed(policy())),
            "ACP_POLICY_SIGNING_KEY": SIGNING_KEY,
            "ACP_POLICY_SCOPE": OWNER}
    base.update(extra)
    return patch.dict(os.environ, base, clear=False)


def fresh():
    gateway._REGISTRY.update(key=None, value=None)
    gateway._TRUST_STATE.update(loaded=True, repositories={})
    gateway._SECURITY.update(loaded=True, records={}, degraded=None)
    gateway._LAST_DENIAL.clear()
    gateway._PROVIDER.update(status="UNKNOWN", changed_at=None)
    del gateway.AUDIT[:]


def claim(**overrides):
    body = {"owner": OWNER, "name": REPO, "remote_url": REMOTE, "notice_sha256": NOTICE, "head_sha": "abc123"}
    body.update(overrides)
    return body


def request(action, **overrides):
    body = {"agent_id": "claude-session-abc", "actor_id": "github-user:12345",
            "repository_claim": claim(), "action": action, "context": {}}
    body.update(overrides)
    return body


def github_mutation_request(action, **context):
    body = request(action)
    body["schema_version"] = gateway.GITHUB_MUTATION_SCHEMA
    body["context"] = {"operation_id": "op_0123456789abcdef0123456789",
                       "payload_sha256": "a" * 64, **context}
    return body


def verifier(available=True, installed=True, notice=NOTICE, ref_sha=None, fast_forward=None, reason=None, **extra):
    """A stand-in for GitHub. Absent one, ACP has no independent evidence."""
    def verify(claimed, context=None, policy_body=None):
        return {"available": available, "installed": installed,
                "repository": {"owner": OWNER, "name": REPO, "default_branch": "main"} if available else None,
                "notice_sha256": notice, "reason": reason,
                "ref": {"name": (context or {}).get("ref"), "sha": ref_sha} if ref_sha else None,
                "fast_forward": fast_forward, **extra}
    return verify


def assert_explanation(result):
    explanation = result["explanation"]
    assert explanation["authorization"] == {
        "decision": result["decision"], "reason": result["reason"],
        "state": result["authorization_state"], "policy_effect": result["policy_effect"]}
    assert explanation["project_readiness"]["status"] == "NOT_EVALUATED"
    assert explanation["github_review_and_deployment"]["status"] == "NOT_EVALUATED"
    assert explanation["evidence_checked"]
    assert explanation["responsible_role"]
    assert explanation["next_step"]
    assert isinstance(explanation["unmet_conditions"], list)
    if result["decision"] in ("ALLOW", "RECOVERY_AUTHORIZED"):
        assert explanation["unmet_conditions"] == []


# ---- 1. the existing read side is untouched -------------------------------
def test_existing_get_endpoints_are_unchanged():
    for route in ("GET /health", "GET /internal/app-status", "GET /internal/app-probe?owner=",
                  "GET /internal/installations", "GET /internal/projects?owner=",
                  "GET /internal/project-context?owner=&project="):
        assert route in gateway.ENDPOINTS, route
    assert "POST /internal/authorize" in gateway.ENDPOINTS
    # and the read-side entry points still exist with their old signatures
    assert gateway.project_context.__code__.co_varnames[:2] == ("owner", "project")
    assert gateway.project_list.__code__.co_argcount == 1


# ---- 2-4. the POST boundary ------------------------------------------------
class Served:
    """The real handler on a loopback port -- the only way to test the HTTP
    contract (auth, media type, Content-Length bounds) rather than the engine."""

    def __enter__(self):
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), gateway.Handler)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        return self

    def __exit__(self, *_):
        self.server.shutdown(); self.server.server_close()

    def post(self, body, token="test-token-long-enough-to-scrub", media="application/json",
             length=None, path="/internal/authorize", admin=None):
        raw = body if isinstance(body, bytes) else json.dumps(body).encode()
        connection = http.client.HTTPConnection(*self.server.server_address, timeout=10)
        headers = {"Content-Length": str(length if length is not None else len(raw))}
        if media:
            headers["Content-Type"] = media
        if token:
            headers["Authorization"] = "Bearer " + token
        if admin:
            headers["X-ACP-Admin-Authorization"] = "Bearer " + admin
        connection.request("POST", path, body=raw, headers=headers)
        response = connection.getresponse()
        payload = json.loads(response.read())
        connection.close()
        return response.status, payload

    def get(self, path, token="test-token-long-enough-to-scrub", admin=None):
        connection = http.client.HTTPConnection(*self.server.server_address, timeout=10)
        headers = {"Authorization": "Bearer " + token} if token else {}
        if admin:
            headers["X-ACP-Admin-Authorization"] = "Bearer " + admin
        connection.request("GET", path, headers=headers)
        response = connection.getresponse()
        payload = json.loads(response.read())
        connection.close()
        return response.status, payload


def test_authorize_requires_the_acp_bearer_token():
    fresh()
    with env(), Served() as served:
        status, body = served.post(request("repository.read"), token=None)
        assert status == 401 and body["error"] == "UNAUTHORIZED", body
        status, body = served.post(request("repository.read"), token="wrong-token-entirely")
        assert status == 401, body


def test_github_mutation_requires_idempotency_header_for_both_action_envelopes():
    fresh()
    with env(), Served() as served:
        for body in (github_mutation_request("github.issue.create"),
                     {**github_mutation_request("github.issue.create"),
                      "action": None,
                      "operation": {"normalized_operation": "github.issue.create"}}):
            status, response = served.post(body)
            assert status == 400 and response["error"] == "IDEMPOTENCY_KEY_REQUIRED", response
        status, body = served.post(request("repository.read"))
        assert status == 200 and body["decision"] == "ALLOW", body


def test_malformed_json_is_rejected_without_echoing_it():
    fresh()
    with env(), Served() as served:
        status, body = served.post(b'{"action": "repository.read"')
        assert status == 400 and body["error"] == "INVALID_JSON", body
        assert "repository.read" not in json.dumps(body), "a rejected body must not come back"
        status, body = served.post(request("repository.read"), media="text/plain")
        assert status == 415 and body["error"] == "UNSUPPORTED_MEDIA_TYPE", body
        status, body = served.post({"action": "repository.read", "wat": 1})
        assert status == 400 and body["error"] == "INVALID_REQUEST", body


def test_oversized_and_unmeasured_requests_are_rejected():
    fresh()
    with env(), Served() as served:
        status, body = served.post(b"x" * 16, length=gateway.MAX_BODY_BYTES + 1)
        assert status == 413 and body["error"] == "REQUEST_TOO_LARGE", body
        assert body["max_bytes"] == gateway.MAX_BODY_BYTES
        for bad in ({"owner": ["Example-Org"]}, {"owner": True}, {"name": 7}):
            status, body = served.post(request("repository.read", repository_claim=bad))
            assert status == 400 and body["error"] == "INVALID_REQUEST", (bad, body)
        status, body = served.post(request("repository.read", context={"force": "yes"}))
        assert status == 400 and body["field"] == "context.force", body
        status, body = served.post(request("repository.read", context={"signals": "all of them"}))
        assert status == 400 and body["field"] == "context.signals", body
        oversized = request("repository.read")
        oversized["agent_id"] = "a" * (gateway.MAX_FIELD_CHARS + 1)
        status, body = served.post(oversized)
        assert status == 400 and body["error"] == "INVALID_REQUEST", body


def test_get_and_post_share_one_error_contract():
    fresh()
    with env(), Served() as served:
        status, body = served.get("/internal/authorize")
        assert status == 405 and body["error"] == "METHOD_NOT_ALLOWED", body
        status, body = served.post(request("repository.read"), path="/internal/nope")
        assert status == 404 and body["error"] == "NOT_FOUND", body
        status, body = served.get("/health", token=None)
        assert status == 200 and body["status"] == "ok", body


# ---- 5-7. verification is what protected actions turn on -------------------
def test_local_work_needs_no_github_verification():
    fresh()
    with env():
        for action in sorted(gateway.LOCAL_ACTIONS):
            out = gateway.authorize(request(action), verifier=None)
            assert out["decision"] == "ALLOW" and out["reason"] == "NOT_PROTECTED_ACTION", out
            assert out["action_class"] == "local"
            assert out["repository_trust"] == "SELF_REPORTED", out
            assert_explanation(out)


def test_self_reported_cannot_authorize_a_protected_ref_update():
    fresh()
    with env():
        out = gateway.authorize(request("git.protected_ref.update",
                                        context={"ref": "refs/heads/main", "old_sha": "abc123",
                                                 "new_sha": "def456"}), verifier=None)
    assert out["decision"] == "DENY", out
    assert out["reason"] == "PROTECTED_ACTION_REQUIRES_VERIFICATION"
    assert out["repository_trust"] == "SELF_REPORTED"
    assert out["policy_effect"] == "FAIL_CLOSED_FOR_PROTECTED_ACTIONS"
    assert_explanation(out)


def test_verified_may_authorize_a_permitted_protected_action():
    fresh()
    with env():
        out = gateway.authorize(request("git.protected_ref.update",
                                        context={"ref": "refs/heads/main", "old_sha": "abc123",
                                                 "new_sha": "def456"}),
                                verifier=verifier(ref_sha="abc123", fast_forward=True))
    assert out["decision"] == "ALLOW" and out["reason"] == "VERIFIED_AND_PERMITTED", out
    assert out["repository_trust"] == "VERIFIED"
    # an ALLOW authorizes exactly one thing
    assert out["authorized_action"] == {"action": "git.protected_ref.update", "ref": "refs/heads/main",
                                        "old_sha": "abc123", "new_sha": "def456"}
    assert_explanation(out)


def test_a_moved_ref_is_reverified_not_allowed():
    fresh()
    with env():
        out = gateway.authorize(request("git.protected_ref.update",
                                        context={"ref": "refs/heads/main", "old_sha": "abc123",
                                                 "new_sha": "def456"}),
                                verifier=verifier(ref_sha="999999", fast_forward=True))
    assert out["decision"] == "REVERIFY_REQUIRED" and out["reason"] == "STALE_REF_STATE", out
    assert_explanation(out)


# ---- 8-9. losing GitHub downgrades trust; it does not remove policy --------
def test_losing_the_installation_asks_for_reverification():
    fresh()
    with env():
        # first ACP verifies -- that is what makes the later loss a state change
        ok = gateway.authorize(request("git.remote.update"), verifier=verifier())
        assert ok["decision"] == "ALLOW", ok
        out = gateway.authorize(request("git.remote.update"),
                                verifier=verifier(available=False, installed=False,
                                                  reason="GITHUB_INSTALLATION_REMOVED"))
    assert out["decision"] == "REVERIFY_REQUIRED", out
    assert out["reason"] == "GITHUB_INSTALLATION_REMOVED"
    # and the actor is not accused of anything
    assert out["decision"] != "QUARANTINE"


def test_an_owner_never_verified_is_denied_not_reverified():
    fresh()
    with env():
        out = gateway.authorize(request("git.remote.update"),
                                verifier=verifier(available=False, installed=False))
    assert out["decision"] == "DENY", out
    assert out["reason"] == "PROTECTED_ACTION_REQUIRES_VERIFICATION"


def test_provider_loss_does_not_remove_the_policy():
    fresh()
    with env():
        out = gateway.authorize(request("production.deploy"), verifier=None)
    assert out["policy_id"] == "notice-enforcer" and out["policy_version"] == 1, out
    assert out["decision"] in ("DENY", "REVERIFY_REQUIRED")
    assert out["policy_effect"] == "FAIL_CLOSED_FOR_PROTECTED_ACTIONS"
    # ...and the local half of the same repository still works
    assert gateway.authorize(request("repository.read"), verifier=None)["decision"] == "ALLOW"


def test_github_auth_requirement_is_returned_structurally():
    fresh()
    with env():
        out = gateway.authorize(request("git.remote.update"),
                                verifier=verifier(available=False, installed=False,
                                                  reason="GITHUB_AUTH_REQUIRED",
                                                  auth={"provider": "github", "method": "device_or_oauth",
                                                        "verification_uri": "https://github.com/login/device",
                                                        "user_code": "ABCD-1234", "expires_in": 900}))
    assert out["decision"] == "AUTH_REQUIRED" and out["auth"]["provider"] == "github", out
    assert out["policy_effect"] == "AUTHENTICATION_REQUIRED_BEFORE_RETRY"
    assert_explanation(out)


def test_explanation_keeps_out_of_scope_allow_distinct_from_governed_authorization():
    fresh()
    with env(ACP_POLICY_SCOPE="different-owner"):
        out = gateway.authorize(request("production.deploy", repository_claim={
            "owner": "outside-owner", "name": "unrelated", "remote_url":
                "https://github.com/outside-owner/unrelated.git"}), verifier=None)
    assert out["decision"] == "ALLOW" and out["policy_effect"] == "NOT_GOVERNED"
    assert out["explanation"]["responsible_role"] == "none"
    assert out["explanation"]["project_readiness"]["status"] == "NOT_EVALUATED"
    assert_explanation(out)


def test_policy_not_found_explains_who_can_propose_and_activate_it():
    fresh()
    with env(ACP_POLICY_SCOPE=OWNER):
        out = gateway.authorize(request("production.deploy", repository_claim={
            "owner": OWNER, "name": "missing-policy", "remote_url":
                f"https://github.com/{OWNER}/missing-policy.git"}), verifier=None)
    assert out["decision"] == "DENY" and out["reason"] == "POLICY_NOT_FOUND"
    assert out["explanation"]["responsible_role"] == "project_policy_maintainer"
    assert "proposal PR" in out["explanation"]["next_step"]
    assert_explanation(out)


# ---- 10-11. the claim is evidence, and it has to line up -------------------
def test_a_notice_mismatch_denies_a_protected_action():
    fresh()
    with env():
        out = gateway.authorize(request("git.remote.update", repository_claim=claim(notice_sha256="0" * 64)),
                                verifier=verifier())
    assert out["decision"] == "DENY" and out["reason"] == "NOTICE_MISMATCH", out


def test_a_notice_mismatch_observed_by_acp_quarantines():
    fresh()
    with env():
        out = gateway.authorize(request("git.remote.update"), verifier=verifier(notice="1" * 64))
    assert out["decision"] == "QUARANTINE" and out["reason"] == "NOTICE_MISMATCH", out
    assert out["repository_trust"] == "QUARANTINED"


def test_a_remote_mismatch_denies():
    fresh()
    with env():
        out = gateway.authorize(
            request("git.protected_ref.update",
                    repository_claim=claim(remote_url="https://github.com/someone-else/Infinite-Verse.git",
                                           notice_sha256=None),
                    context={"ref": "refs/heads/main", "old_sha": "a", "new_sha": "b"}),
            verifier=verifier())
    assert out["decision"] == "DENY" and out["reason"] == "REMOTE_MISMATCH", out


def test_a_fork_of_the_governed_repository_is_not_the_governed_repository():
    fresh()
    with env():
        # matched by canonical remote, but the caller is standing somewhere else
        out = gateway.authorize(request("git.remote.update",
                                        repository_claim=claim(owner=OWNER, name="Infinite-Verse-fork",
                                                               notice_sha256=None)),
                                verifier=verifier())
    assert out["decision"] == "DENY" and out["reason"] == "REPOSITORY_MISMATCH", out


def test_a_repository_acp_cannot_recognise_is_denied():
    fresh()
    def elsewhere(claimed, context=None, policy_body=None):
        return {"available": True, "installed": True, "notice_sha256": NOTICE,
                "repository": {"owner": OWNER, "name": "Something-Else"}}
    with env():
        out = gateway.authorize(request("git.remote.update"), verifier=elsewhere)
    assert out["decision"] == "DENY" and out["reason"] == "REPOSITORY_MISMATCH", out


def test_an_unrelated_repository_is_not_governed_here():
    fresh()
    with env():
        out = gateway.authorize(request("git.protected_ref.update",
                                        repository_claim={"owner": "some-other-org", "name": "thing"},
                                        context={"ref": "refs/heads/main", "old_sha": "a", "new_sha": "b"}))
    assert out["decision"] == "ALLOW" and out["reason"] == "OUT_OF_POLICY_SCOPE", out
    assert out["policy_effect"] == "NOT_GOVERNED"


def test_an_in_scope_repository_with_no_policy_fails_closed():
    fresh()
    with env():
        out = gateway.authorize(request("production.deploy",
                                        repository_claim={"owner": OWNER, "name": "Unregistered"}),
                                verifier=verifier())
    assert out["decision"] == "DENY" and out["reason"] == "POLICY_NOT_FOUND", out


def test_an_unknown_action_fails_closed():
    fresh()
    with env():
        out = gateway.authorize(request("git.something.new"), verifier=verifier())
    assert out["decision"] == "DENY" and out["reason"] == "ACTION_NOT_RECOGNIZED", out


# ---- 12-14. recovery is separate from containment --------------------------
RECOVERY = [{"recovery_id": "rec-001", "policy_id": "notice-enforcer",
             "repository": {"owner": OWNER, "name": REPO}, "ref": "refs/heads/main",
             "observed_sha": "bad0001", "target_sha": "good002",
             "principal": "github-user:12345", "expires_at": 4102444800,
             "actions": ["git.history.rewrite"]}]


def rewrite(**context):
    body = {"ref": "refs/heads/main", "old_sha": "bad0001", "new_sha": "good002"}
    body.update(context)
    return request("git.history.rewrite", context=body)


def test_history_rewrite_requires_a_recovery_authorization():
    fresh()
    with env():
        out = gateway.authorize(rewrite(), verifier=verifier())
    assert out["decision"] == "DENY" and out["reason"] == "RECOVERY_AUTHORIZATION_REQUIRED", out
    assert out["repository_trust"] == "VERIFIED", "verification alone must not authorize a rewrite"


def test_an_exact_recovery_authorization_is_honoured():
    fresh()
    with env(ACP_RECOVERY_AUTHORIZATIONS=json.dumps(RECOVERY)):
        out = gateway.authorize(rewrite(recovery_authorization_id="rec-001"), verifier=verifier())
    assert out["decision"] == "ALLOW" and out["reason"] == "RECOVERY_AUTHORIZED", out
    assert out["authorizing_principal"] == "github-user:12345"
    assert out["authorized_action"]["ref"] == "refs/heads/main"


def test_a_recovery_authorization_cannot_reach_another_ref_or_sha():
    fresh()
    with env(ACP_RECOVERY_AUTHORIZATIONS=json.dumps(RECOVERY)):
        for context in ({"ref": "refs/heads/release"}, {"new_sha": "other99"}, {"old_sha": "moved55"}):
            out = gateway.authorize(rewrite(recovery_authorization_id="rec-001", **context),
                                    verifier=verifier())
            assert out["decision"] == "DENY", (context, out)
            assert out["reason"] == "RECOVERY_AUTHORIZATION_REQUIRED", (context, out)
        expired = [{**RECOVERY[0], "expires_at": 1000}]
    with env(ACP_RECOVERY_AUTHORIZATIONS=json.dumps(expired)):
        out = gateway.authorize(rewrite(recovery_authorization_id="rec-001"), verifier=verifier())
    assert out["decision"] == "DENY" and "expired" in out["detail"], out


def test_database_migration_capability_binds_source_target_and_work_item():
    fresh()
    migration_actions = sorted(set(gateway.DEFAULT_PROTECTED_ACTIONS) | {"database.migrate"})
    migration_policy = signed(policy(protected_actions=migration_actions))
    target_sha = "a" * 40
    context = {"source_database": "zach-core/production", "target_database": "zach-core-data/production",
               "work_item": "#6", "environment": "production",
               "ref": "refs/heads/main", "new_sha": target_sha}
    body = request("database.migrate", context=context,
                   repository_claim=claim(head_sha=target_sha))
    with env(ACP_POLICY=json.dumps(migration_policy), ACP_CAPABILITY_SIGNING_KEY="test-capability-signing-key"):
        out = gateway.authorize(body, verifier=verifier(ref_sha=target_sha))
        assert out["decision"] == "ALLOW", out
        assert out["authorized_action"] == {"action": "database.migrate", **context}, out
        checked = gateway.verify_capability(out["capability_token"])
        assert checked["valid"] is True, checked
        assert checked["capability"]["operation"] == "database.migrate"
        assert checked["capability"]["scope"] == context
        assert gateway.AUDIT[-1]["action_context"] == context
        assert out["explanation"]["evidence_checked"][-1] == {
            "check": "migration_revision", "status": "CHECKOUT_AND_GITHUB_REF_MATCH"}


def test_database_migrate_is_added_only_to_the_site_policy_proposal():
    import runpy

    module = runpy.run_path(str(root / "scripts" / "prepare-policy-approval.py"),
                            run_name="policy_proposal_test")
    proposals = [module["proposal"](target, sorted(set(gateway.DEFAULT_PROTECTED_ACTIONS)
                                                   | set(target.get("additional_actions", []))))["policy"]
                 for target in module["TARGETS"]]
    migration_policies = [policy for policy in proposals
                          if "database.migrate" in policy["protected_actions"]]
    assert len(migration_policies) == 1, migration_policies
    assert migration_policies[0]["repository"]["name"] == "zachshallbetter.com"
    assert set(migration_policies[0]["protected_actions"]) == \
        set(gateway.DEFAULT_PROTECTED_ACTIONS) | {"database.migrate"}
    assert set(next(policy for policy in proposals if policy["repository"]["name"] == "acp-gateway")[
        "protected_actions"]) == set(gateway.DEFAULT_PROTECTED_ACTIONS)
    module["_REGISTRATION"]["validate"](proposals, "", "")


def test_database_migration_rejects_missing_or_secret_context():
    target_sha = "a" * 40
    base = {"source_database": "zach-core/production", "target_database": "zach-core-data/production",
            "work_item": "#6", "environment": "production", "ref": "refs/heads/main",
            "new_sha": target_sha}
    invalid_contexts = [
        {key: value for key, value in base.items() if key != "new_sha"},
        {**base, "source_database": "postgresql://user:secret@source/db"},
        {**base, "source_database": "source", "target_database": "source"},
        {**base, "target_database": "https://example.test/target"},
        {**base, "environment": "production-eu"},
        {**base, "work_item": "ready"},
        {**base, "ref": "main"},
        {**base, "ref": "refs/heads/../main"},
        {**base, "ref": "refs/heads/release.lock"},
        {**base, "new_sha": "abc123"},
    ]
    for context in invalid_contexts:
        try:
            gateway.authorize(request("database.migrate", context=context,
                                      repository_claim=claim(head_sha=target_sha)), verifier=verifier(ref_sha=target_sha))
        except gateway.TargetError as error:
            assert error.code == "INVALID_REQUEST", error
        else:
            raise AssertionError(f"database.migrate accepted invalid context: {list(context)}")


def test_database_migration_requires_exact_checkout_and_provider_ref():
    fresh()
    migration_actions = sorted(set(gateway.DEFAULT_PROTECTED_ACTIONS) | {"database.migrate"})
    migration_policy = signed(policy(protected_actions=migration_actions))
    target_sha = "a" * 40
    context = {"source_database": "zach-core/production", "target_database": "zach-core-data/production",
               "work_item": "#6", "environment": "production", "ref": "refs/heads/main",
               "new_sha": target_sha}
    with env(ACP_POLICY=json.dumps(migration_policy), ACP_CAPABILITY_SIGNING_KEY="test-capability-signing-key"):
        for checked_out_sha, observed_ref in (
                ("b" * 40, {"name": "refs/heads/main", "sha": target_sha}),
                (target_sha, {"name": "refs/heads/release", "sha": target_sha}),
                (target_sha, {"name": "refs/heads/main", "sha": "c" * 40}),
                (target_sha, None)):
            fresh()
            body = request("database.migrate", context=context,
                           repository_claim=claim(head_sha=checked_out_sha))
            out = gateway.authorize(body, verifier(ref=observed_ref))
            assert out["decision"] == "REVERIFY_REQUIRED", out
            assert out["reason"] in ("STALE_CHECKOUT", "STALE_REF_STATE", "MIGRATION_REF_UNVERIFIED"), out
            assert not out.get("capability_token"), out


def test_database_migration_cannot_use_generic_owner_override():
    fresh()
    target_sha = "a" * 40
    context = {"source_database": "zach-core/production", "target_database": "zach-core-data/production",
               "work_item": "#6", "environment": "production", "ref": "refs/heads/main",
               "new_sha": target_sha, "owner_override_id": "owner-grant"}
    out = gateway.authorize(request("database.migrate", context=context,
                                    repository_claim=claim(head_sha=target_sha)), verifier=verifier(ref_sha=target_sha))
    assert out["decision"] == "DENY" and out["reason"] == "OWNER_OVERRIDE_ACTION_FORBIDDEN", out


def test_an_agent_cannot_supply_its_own_authorization():
    fresh()
    with env():
        # the grant is server-side; presenting an id that is not registered fails
        out = gateway.authorize(rewrite(recovery_authorization_id="rec-forged"), verifier=verifier())
    assert out["decision"] == "DENY" and out["reason"] == "RECOVERY_AUTHORIZATION_REQUIRED", out
    # and there is no request field through which a grant could be sent at all
    assert "recovery_authorization" not in gateway.CONTEXT_FIELDS
    assert gateway.CONTEXT_FIELDS & {"recovery_authorization_id"}


def test_a_force_push_is_elevated_even_when_verified():
    fresh()
    with env():
        out = gateway.authorize(request("git.protected_ref.update",
                                        context={"ref": "refs/heads/main", "old_sha": "abc123",
                                                 "new_sha": "def456", "force": True}),
                                verifier=verifier(ref_sha="abc123", fast_forward=True))
    assert out["decision"] == "DENY" and out["reason"] == "RECOVERY_AUTHORIZATION_REQUIRED", out


def test_a_trust_failure_does_not_authorize_repair():
    fresh()
    with env(ACP_RECOVERY_AUTHORIZATIONS=json.dumps(RECOVERY)):
        out = gateway.authorize(rewrite(recovery_authorization_id="rec-001"),
                                verifier=verifier(available=False, installed=False))
    assert out["decision"] != "ALLOW", out
    assert out["decision"] == "DENY" and out["reason"] == "PROTECTED_ACTION_REQUIRES_VERIFICATION"


# ---- 15-17. ACP itself, and every agent, are treated the same --------------
def test_policy_modification_requires_administrative_authorization():
    fresh()
    with env():
        out = gateway.authorize(request("policy.modify"), verifier=verifier())
        assert out["decision"] == "DENY" and out["reason"] == "POLICY_MODIFICATION_FORBIDDEN", out
        assert out["action_class"] == "administrative"
        credential = gateway.authorize(request("credential.modify"), verifier=verifier())
        assert credential["reason"] == "CREDENTIAL_MODIFICATION_FORBIDDEN", credential
        allowed = gateway.authorize(request("policy.modify"), verifier=verifier(), admin=True)
        assert allowed["decision"] == "ALLOW" and allowed["reason"] == "ADMINISTRATIVELY_AUTHORIZED", allowed
        assert allowed["authorized_action"] == {"action": "policy.modify"}, allowed
        credential_allowed = gateway.authorize(request("credential.modify"), verifier=verifier(), admin=True)
        assert credential_allowed["decision"] == "ALLOW", credential_allowed
        assert credential_allowed["authorized_action"] == {"action": "credential.modify"}, credential_allowed


def test_the_admin_credential_is_not_the_gateway_bearer():
    fresh()
    with env(ACP_POLICY_ADMIN_TOKEN="admin-token-long-enough"), Served() as served:
        status, body = served.post(request("policy.modify"))
        assert status == 200 and body["decision"] == "DENY", body
        status, body = served.post(request("policy.modify"), admin="test-token-long-enough-to-scrub")
        assert body["decision"] == "DENY", "the gateway bearer must not double as the admin credential"
        status, body = served.post(request("policy.modify"), admin="admin-token-long-enough")
        assert body["decision"] == "ALLOW", body
        assert body["authorized_action"] == {"action": "policy.modify"}, body


def test_a_policy_modification_attempt_is_a_circumvention_signal():
    fresh()
    with env():
        out = gateway.authorize(request("git.remote.update",
                                        context={"signals": ["policy_modification_attempted"]}),
                                verifier=verifier())
    assert out["decision"] == "QUARANTINE" and out["reason"] == "CIRCUMVENTION_SUSPECTED", out
    assert out["policy_effect"] == "CONTAINMENT_NO_AUTOMATIC_REPAIR"


def test_a_mirror_used_for_a_protected_action_quarantines():
    fresh()
    with env():
        out = gateway.authorize(
            request("git.remote.update",
                    repository_claim=claim(remote_url="https://github.com/attacker/Infinite-Verse.git")),
            verifier=verifier())
    assert out["decision"] == "QUARANTINE" and out["reason"] == "CIRCUMVENTION_SUSPECTED", out


def test_the_agent_identity_does_not_change_the_result():
    fresh()
    results = []
    with env():
        for agent in ("claude-session-abc", "codex-cli", "copilot", "some-local-model", "curl/8.4.0", None):
            body = request("git.protected_ref.update",
                           context={"ref": "refs/heads/main", "old_sha": "abc123", "new_sha": "def456"})
            body["agent_id"] = agent
            out = gateway.authorize(body, verifier=None)
            results.append((out["decision"], out["reason"], out["repository_trust"]))
    assert len(set(results)) == 1, results
    assert results[0][0] == "DENY"


def test_github_mutation_requests_validate_exact_scope_and_idempotency_identity():
    required = {
        "github.issue.create": {},
        "github.issue.update": {"issue_number": 12},
        "github.project.item.add": {"board_owner": "Example-Org", "board_number": 4,
                                     "issue_node_id": "I_kwDOExample"},
        "github.project.item.update": {"board_owner": "Example-Org", "board_number": 4,
                                        "item_id": "PVTI_kwDOExample"},
    }
    for action, context in required.items():
        parsed = gateway.parse_authorization_request(github_mutation_request(action, **context))
        assert parsed["context"]["operation_id"] == "op_0123456789abcdef0123456789"
        assert gateway.github_mutation_scope(action, parsed["context"])["payload_sha256"] == "a" * 64
    for action, context in required.items():
        body = github_mutation_request(action, **context)
        body["context"]["owner_override_id"] = "override-1"
        try:
            gateway.parse_authorization_request(body)
        except gateway.TargetError as exc:
            assert exc.code == "INVALID_REQUEST"
        else:
            raise AssertionError(f"{action} accepted an owner override")
    for bad_id in ("short", "x" * 129, "contains:colon_which_header_rejects"):
        body = github_mutation_request("github.issue.create")
        body["context"]["operation_id"] = bad_id
        try:
            gateway.parse_authorization_request(body)
        except gateway.TargetError as exc:
            assert exc.code == "INVALID_REQUEST"
        else:
            raise AssertionError("invalid operation id was accepted")


def test_github_mutation_schema_matches_the_gateway_scope_contract():
    schema = json.loads((root / "schemas/github-mutation-authorization.v1.json").read_text())
    definition_names = {
        "github.issue.create": ("requestIssueCreate", "issueCreateContext"),
        "github.issue.update": ("requestIssueUpdate", "issueUpdateContext"),
        "github.project.item.add": ("requestProjectItemAdd", "projectItemAddContext"),
        "github.project.item.update": ("requestProjectItemUpdate", "projectItemUpdateContext"),
    }
    request_refs = {entry["$ref"].rsplit("/", 1)[-1]
                    for entry in schema["$defs"]["requestScope"]["oneOf"]}
    assert request_refs == {request_name for request_name, _context_name in definition_names.values()}
    for action, (request_name, context_name) in definition_names.items():
        request_schema = schema["$defs"][request_name]
        context_schema = schema["$defs"][context_name]
        assert request_schema["properties"]["action"]["const"] == action
        assert request_schema["properties"]["context"]["$ref"].endswith("/" + context_name)
        assert set(context_schema["required"]) == set(gateway.GITHUB_MUTATION_ACTIONS[action])
        assert context_schema["additionalProperties"] is False


def test_decision_explanation_schema_matches_every_supported_decision():
    schema = json.loads((root / "schemas/decision-explanation.v1.json").read_text())
    assert schema["$id"] == "acp.decision-explanation.v1"
    assert set(schema["required"]) == {
        "schema_version", "authorization", "project_readiness",
        "github_review_and_deployment", "evidence_checked", "unmet_conditions",
        "responsible_role", "next_step",
    }
    authorization = schema["$defs"]["authorization"]["properties"]
    assert set(authorization["decision"]["enum"]) == set(gateway.DECISIONS)
    assert set(authorization["state"]["enum"]) == set(gateway.AUTHORIZATION_STATES)
    assert set(authorization["policy_effect"]["enum"]) == set(gateway.DECISION_EFFECTS.values())
    assert schema["$defs"]["notEvaluated"]["properties"]["status"]["const"] == "NOT_EVALUATED"
    assert schema["additionalProperties"] is False

    trace = {
        "state": "NORMAL", "state_checked": True, "incident_id": None,
        "verification": {"attempted": False, "available": False},
        "trust": "SELF_REPORTED", "class": "protected",
    }
    for decision in gateway.DECISIONS:
        explanation = gateway.authorization_explanation(
            decision, "CONTRACT_FIXTURE", trace, "ACTIVE", {})
        assert set(explanation) == set(schema["required"])
        assert explanation["schema_version"] == schema["properties"]["schema_version"]["const"]
        assert explanation["authorization"]["decision"] in authorization["decision"]["enum"]
        assert explanation["authorization"]["state"] in authorization["state"]["enum"]
        assert explanation["authorization"]["policy_effect"] in authorization["policy_effect"]["enum"]
        for key in ("project_readiness", "github_review_and_deployment"):
            value = explanation[key]
            assert set(value) == set(schema["$defs"]["notEvaluated"]["required"])
            assert value["status"] == "NOT_EVALUATED" and value["note"]
        assert explanation["evidence_checked"]
        assert all(set(item) <= set(schema["$defs"]["evidence"]["properties"])
                   and item.get("check") and item.get("status")
                   for item in explanation["evidence_checked"])
        assert all(isinstance(item, str) and item for item in explanation["unmet_conditions"])
        assert 0 < len(explanation["responsible_role"]) <= 128
        assert 0 < len(explanation["next_step"]) <= 2048


def test_github_mutations_require_explicit_policy_permission_and_board_binding():
    fresh()
    action = "github.project.item.add"
    body = github_mutation_request(action, board_owner="Example-Org", board_number=4,
                                  issue_node_id="I_kwDOExample")
    with env():
        denied = gateway.authorize(body, verifier=verifier())
        assert denied["decision"] == "DENY"
        assert denied["reason"] == "ACTION_NOT_PERMITTED_BY_POLICY"
        assert denied["explanation"]["responsible_role"] == "project_policy_maintainer"

    fresh()
    permitted = signed(policy(protected_actions=[*gateway.DEFAULT_PROTECTED_ACTIONS, action],
                              boards=[{"owner": OWNER, "number": 4}]))
    with env(ACP_POLICY=json.dumps(permitted),
             ACP_CAPABILITY_SIGNING_KEY="synthetic-mutation-capability-signing-key"):
        allowed = gateway.authorize(body, verifier=verifier())
        first_use = gateway.verify_capability(allowed["capability_token"])
        second_use = gateway.verify_capability(allowed["capability_token"])
    assert allowed["decision"] == "ALLOW", allowed
    assert allowed["authorized_action"] == {
        "action": action,
        "repository": {"owner": OWNER, "name": REPO},
        "schema_version": gateway.GITHUB_MUTATION_SCHEMA,
        "operation_id": "op_0123456789abcdef0123456789",
        "payload_sha256": "a" * 64,
        "board_owner": OWNER.lower(), "board_number": 4,
        "issue_node_id": "I_kwDOExample",
    }
    assert allowed["capability"]["scope"]["payload_sha256"] == "a" * 64
    assert allowed["capability"]["kind"] == "github_mutation"
    assert allowed["capability"]["single_use"] is True
    assert first_use["valid"] is True, first_use
    assert second_use["valid"] is False and second_use["reason"] == "CONSUMED", second_use
    assert_explanation(allowed)

    fresh()
    unbound = signed(policy(protected_actions=[*gateway.DEFAULT_PROTECTED_ACTIONS, action]))
    with env(ACP_POLICY=json.dumps(unbound)):
        denied = gateway.authorize(body, verifier=verifier())
    assert denied["decision"] == "DENY" and denied["reason"] == "PROJECT_BOARD_NOT_BOUND", denied


def test_each_github_mutation_action_returns_its_exact_single_use_scope():
    cases = (
        ("github.issue.create", {}, []),
        ("github.issue.update", {"issue_number": 12}, []),
        ("github.project.item.add", {"board_owner": OWNER, "board_number": 4,
                                      "issue_node_id": "I_kwDOExample"},
         [{"owner": OWNER, "number": 4}]),
        ("github.project.item.update", {"board_owner": OWNER, "board_number": 4,
                                         "item_id": "PVTI_kwDOExample"},
         [{"owner": OWNER, "number": 4}]),
    )
    actions = [action for action, _context, _boards in cases]
    for action, context, boards in cases:
        fresh()
        configured = signed(policy(protected_actions=[*gateway.DEFAULT_PROTECTED_ACTIONS, *actions],
                                   boards=boards))
        body = github_mutation_request(action, **context)
        with env(ACP_POLICY=json.dumps(configured),
                 ACP_CAPABILITY_SIGNING_KEY="synthetic-mutation-capability-signing-key"):
            result = gateway.authorize(body, verifier=verifier())
            verified = gateway.verify_capability(result["capability_token"])
        expected_scope = {
            "action": action,
            "repository": {"owner": OWNER, "name": REPO},
            "schema_version": gateway.GITHUB_MUTATION_SCHEMA,
            "operation_id": "op_0123456789abcdef0123456789",
            "payload_sha256": "a" * 64,
            **context,
        }
        if "board_owner" in expected_scope:
            expected_scope["board_owner"] = OWNER.lower()
        assert result["decision"] == "ALLOW", (action, result)
        assert result["authorized_action"] == expected_scope, (action, result["authorized_action"])
        assert result["capability"]["scope"] == {
            "schema_version": gateway.GITHUB_MUTATION_SCHEMA,
            **{name: expected_scope[name] for name in gateway.GITHUB_MUTATION_ACTIONS[action]},
        }
        assert result["capability"]["single_use"] is True
        assert verified["valid"] is True, (action, verified)
        assert_explanation(result)


def test_github_mutation_fails_closed_when_capability_cannot_be_signed():
    fresh()
    action = "github.issue.create"
    permitted = signed(policy(protected_actions=[*gateway.DEFAULT_PROTECTED_ACTIONS, action]))
    body = github_mutation_request(action)
    with env(ACP_POLICY=json.dumps(permitted)), patch.object(gateway, "capability_key", return_value=None):
        result = gateway.authorize(body, verifier=verifier())
    assert result["decision"] == "DENY"
    assert result["reason"] == "CAPABILITY_SIGNING_UNAVAILABLE"
    assert result["explanation"]["responsible_role"] == "acp_platform_administrator"


# ---- 18-20. integrity, and what never leaves the process -------------------
def test_no_secret_ever_appears_in_a_response():
    fresh()
    secrets = {"ACP_GATEWAY_TOKEN": "test-token-long-enough-to-scrub",
               "ACP_GITHUB_PRIVATE_KEY": "-----BEGIN RSA PRIVATE KEY-----abcdefghijklmnop",
               "ACP_POLICY_SIGNING_KEY": SIGNING_KEY,
               "ACP_POLICY_ADMIN_TOKEN": "admin-token-long-enough",
               "ACP_GITHUB_TOKEN_EXAMPLE_ORG": "ghp_averyrealisticlookingtoken"}
    # nothing in this suite may reach the network; the provider is simply absent
    with env(**secrets), patch("gateway.repo_api", side_effect=OSError("offline")), Served() as served:
        seen = []
        for action in ("repository.read", "git.remote.update", "policy.modify"):
            seen.append(json.dumps(served.post(request(action))[1]))
        seen.append(json.dumps(served.get("/internal/policy")[1]))
        seen.append(json.dumps(served.get("/internal/policies/notice-enforcer")[1]))
        seen.append(json.dumps(served.get("/internal/app-status")[1]))
        seen.append(json.dumps(served.post(b"{", token=None)[1]))
    blob = "\n".join(seen)
    for name, value in secrets.items():
        assert value not in blob, name
    # the signature and key id are public; the key that made them is not
    assert "notice-enforcer" in blob and "acp-policy-hmac-sha256" in blob


def test_the_digest_changes_when_the_policy_bytes_change():
    first = gateway.policy_digest(policy())
    assert gateway.policy_digest(policy()) == first, "the digest must be stable"
    assert gateway.policy_digest(policy(version=2)) != first
    assert gateway.policy_digest(policy(protected_actions=["git.remote.update"])) != first
    assert gateway.policy_digest(policy(notice={"sha256": "0" * 64})) != first
    # the signature travels with the body, not inside the digest
    assert gateway.policy_digest({**policy(), "signature": "x" * 64}) == first


def test_an_invalid_signature_fails_closed():
    fresh()
    tampered = {**signed(policy()), "repository": {"owner": OWNER, "name": REPO,
                                                   "canonical_remote": "https://github.com/attacker/x.git"}}
    with env(ACP_POLICY=json.dumps(tampered)):
        registry = gateway.policy_registry()
        record = registry["policies"]["notice-enforcer"]
        assert record["state"] == "INVALID", record
        out = gateway.authorize(request("git.remote.update"), verifier=verifier())
    assert out["decision"] == "DENY" and out["reason"] == "POLICY_INVALID", out
    # ...and the same configuration refuses to start at all
    try:
        with env(ACP_POLICY=json.dumps(tampered)):
            gateway.policy_registry(strict=True)
    except ValueError:
        pass
    else:
        raise AssertionError("a policy that does not verify must fail startup")


def test_an_unparseable_policy_fails_closed_and_fails_startup():
    fresh()
    with env(ACP_POLICY="{not json"):
        out = gateway.authorize(request("git.remote.update"), verifier=verifier())
        assert out["decision"] == "DENY" and out["reason"] == "POLICY_INVALID", out
        assert gateway.authorize(request("repository.read"))["decision"] == "ALLOW", "reads may continue"
        try:
            gateway.policy_registry(strict=True)
        except ValueError:
            return
    raise AssertionError("malformed policy configuration must fail startup")


def test_an_unsigned_policy_is_refused_where_signing_is_configured():
    fresh()
    with env(ACP_POLICY=json.dumps(policy())):
        record = gateway.policy_registry()["policies"]["notice-enforcer"]
        assert record["state"] == "INVALID" and "unsigned" in record["error"], record


def test_the_policy_endpoint_publishes_integrity_not_rules():
    fresh()
    with env(), Served() as served:
        status, body = served.get("/internal/policy")
        assert status == 200, body
        entry = body["policies"][0]
        assert entry["sha256"] == gateway.policy_digest(policy())
        assert entry["signature"] and entry["signing_key_id"] == "acp-policy-hmac-sha256"
        assert body["decisions"] == list(gateway.DECISIONS)
        # the hidden half of the policy stays hidden by default
        one = served.get("/internal/policies/notice-enforcer")[1]
        assert "policy" not in one, "the policy body is not published unless asked for"
        assert "notice" not in entry and "notice" not in one, one
        status, body = served.get("/internal/policies/nope")
        assert status == 404 and body["error"] == "POLICY_NOT_FOUND", body


# ---- owner override grants --------------------------------------------------
def test_shared_owner_override_is_scope_bound_signed_expiring_and_use_limited():
    fresh()

    class FakeStore:
        def __init__(self):
            self.grants = {}

        def create_owner_override(self, grant):
            self.grants[grant["authorization_id"]] = {**grant, "uses": 0, "revoked_at": None}
            return True, self.grants[grant["authorization_id"]]

        def owner_override(self, authorization_id):
            return self.grants.get(authorization_id)

        def consume_owner_override(self, authorization_id, now):
            self.grants[authorization_id]["uses"] += 1

    store = FakeStore()
    with env(), patch.object(gateway.postgres_store, "enabled", return_value=True), \
            patch.object(gateway.postgres_store, "current", return_value=store), \
            patch.object(gateway, "emit_event") as audit:
        grant = gateway.create_owner_override({
            "resource": {"owner": OWNER, "name": REPO, "canonical_remote": REMOTE},
            "ref": "refs/heads/experiment", "environment": "preview",
            "actions": ["git.protected_ref.update"], "expires_in": 3600, "max_uses": 2,
            "authorized_by": "owner:example", "reason": "preview experiment",
        }, now=1000)
        assert grant["authorization_id"].startswith("owner_override_")
        assert len(grant["grant_signature"]) == 64
        assert audit.call_args.args[0] == "OWNER_OVERRIDE_GRANTED"

        context = {"ref": "refs/heads/experiment", "environment": "preview",
                   "owner_override_id": grant["authorization_id"]}
        accepted, problem = gateway.owner_override_for(claim(), "git.protected_ref.update", context, 1001)
        assert problem is None and accepted["uses"] == 1

        wrong_branch = {**context, "ref": "refs/heads/main"}
        accepted, problem = gateway.owner_override_for(claim(), "git.protected_ref.update", wrong_branch, 1002)
        assert accepted is None and problem == "the owner override names a different branch"

        accepted, problem = gateway.owner_override_for(claim(), "git.protected_ref.update", context, 1003)
        assert problem is None and accepted["uses"] == 2
        accepted, problem = gateway.owner_override_for(claim(), "git.protected_ref.update", context, 1004)
        assert accepted is None and problem == "the owner override has no uses remaining"
        accepted, problem = gateway.owner_override_for(claim(), "git.protected_ref.update", context, 4600)
        assert accepted is None and problem == "the owner override has expired"


def test_shared_owner_override_rejects_admin_and_recovery_actions():
    fresh()
    with env(), patch.object(gateway.postgres_store, "enabled", return_value=True):
        body = {"resource": {"owner": OWNER, "name": REPO, "canonical_remote": REMOTE}, "ref": "*",
                "environment": "production", "actions": ["policy.modify"],
                "expires_in": 3600, "max_uses": 1,
                "authorized_by": "owner:example", "reason": "test"}
        try:
            gateway.create_owner_override(body, now=1000)
        except gateway.TargetError as exc:
            assert exc.code == "INVALID_REQUEST"
        else:
            raise AssertionError("policy.modify must retain its separate admin authority")


def test_shared_owner_override_can_authorize_an_ungoverned_exact_remote_action():
    fresh()
    grant = {"authorization_id": "owner_override_test", "authorized_by": "owner:example",
             "reason": "first push", "expires_at": 5000, "uses": 1, "max_uses": 20}
    context = {"ref": "refs/heads/experiment", "old_sha": "a" * 40, "new_sha": "b" * 40,
               "environment": "preview", "owner_override_id": grant["authorization_id"]}
    owner_request = request("git.protected_ref.update", context=context)
    owner_request.pop("actor_id")
    with env(ACP_POLICY="[]", ACP_CAPABILITY_SIGNING_KEY="test-owner-override-capability-key"), \
            patch.object(gateway, "owner_override_for", return_value=(grant, None)):
        out = gateway.authorize(owner_request, verifier=None)
        assert out["decision"] == "ALLOW" and out["reason"] == "OWNER_OVERRIDE_AUTHORIZED", out
        assert out["policy_effect"] == "OWNER_SIGNED_OVERRIDE"
        assert out["owner_override"]["authorization_id"] == grant["authorization_id"]
        token_body, problem = gateway.decode_capability(out["capability_token"])
        assert problem is None and token_body["kind"] == "owner_override", problem
        assert token_body["single_use"] is True
        assert token_body["actor"] == "owner-override:" + grant["authorization_id"]
        assert token_body["scope"] == {"ref": context["ref"], "old_sha": context["old_sha"],
                                       "new_sha": context["new_sha"], "environment": "preview"}
        first_use = gateway.verify_capability(out["capability_token"])
        second_use = gateway.verify_capability(out["capability_token"])
        assert first_use["valid"] is True, first_use
        assert second_use["valid"] is False and second_use["reason"] == "CONSUMED", second_use


# ---- audit -----------------------------------------------------------------
def test_every_decision_is_audited_without_credentials():
    fresh()
    with env(ACP_GITHUB_PRIVATE_KEY="-----BEGIN RSA PRIVATE KEY-----abcdefghijklmnop"):
        gateway.authorize(request("git.protected_ref.update",
                                  context={"ref": "refs/heads/main", "old_sha": "a", "new_sha": "b"}),
                          verifier=verifier(ref_sha="a", fast_forward=True))
    entry = gateway.AUDIT[-1]
    for field in ("timestamp", "request_id", "actor_id", "agent_id", "policy_id", "policy_version",
                  "repository_claim", "action", "ref", "old_sha", "new_sha", "verification_state",
                  "decision", "reason"):
        assert field in entry, field
    assert entry["decision"] == "ALLOW" and entry["actor_id"] == "github-user:12345"
    assert "PRIVATE KEY" not in gateway.scrub(json.dumps(entry))


if __name__ == "__main__":
    fns = [v for k, v in sorted(globals().items()) if k.startswith("test_")]
    for fn in fns:
        fn()
        print("  ok", fn.__name__)
    print(f"{len(fns)} policy tests passed")
