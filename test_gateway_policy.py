"""Tests for the policy channel: ACP decides, and keeps deciding without GitHub.

Every test that needs provider evidence injects a fake verifier. Nothing here
touches the network, GitHub, or a real credential -- which is itself part of the
point: the policy must be evaluable when GitHub is not there at all.
"""
import ast, contextlib, hashlib, hmac, http.client, json, os, re, sys, threading
from http.server import ThreadingHTTPServer
from pathlib import Path
from unittest.mock import patch

root = Path(__file__).parent
sys.path.insert(0, str(root))
os.environ.setdefault("ACP_GATEWAY_TOKEN", "test-token")
import gateway  # noqa: E402
import metering  # noqa: E402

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
    gateway._ANONYMOUS.update(buckets={}, ready={}, notice={})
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


def verifier(available=True, installed=True, notice=NOTICE, ref_sha=None, fast_forward=None, reason=None, **extra):
    """A stand-in for GitHub. Absent one, ACP has no independent evidence."""
    def verify(claimed, context=None, policy_body=None):
        return {"available": available, "installed": installed,
                "repository": {"owner": OWNER, "name": REPO, "default_branch": "main"} if available else None,
                "notice_sha256": notice, "reason": reason,
                "ref": {"name": (context or {}).get("ref"), "sha": ref_sha} if ref_sha else None,
                "fast_forward": fast_forward, **extra}
    return verify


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
        assert status == 200 and body["status"] == "ok" and body["release"] == gateway.VERSION, body


def test_ready_reports_the_shared_state_id_clients_match_against():
    fresh()
    with env(), Served() as served:
        status, body = served.get("/ready", token=None)
        assert status == 200 and "state_authority_id" not in body and body["release"] == gateway.VERSION, body
    with env(ACP_SHARED_STATE_ID="acp-neon-wispy-scene-19011576"), Served() as served:
        status, body = served.get("/ready", token=None)
        assert status == 200 and body["state_authority_id"] == "acp-neon-wispy-scene-19011576", body
    with env(ACP_SHARED_STATE_ID="Not Valid!"), Served() as served:
        status, body = served.get("/ready", token=None)
        assert status == 503 and body["status"] == "not_ready", "a malformed id is never reported"


# ---- 5-7. verification is what protected actions turn on -------------------
def test_local_work_needs_no_github_verification():
    fresh()
    with env():
        for action in sorted(gateway.LOCAL_ACTIONS):
            out = gateway.authorize(request(action), verifier=None)
            assert out["decision"] == "ALLOW" and out["reason"] == "NOT_PROTECTED_ACTION", out
            assert out["action_class"] == "local"
            assert out["repository_trust"] == "SELF_REPORTED", out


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


def test_a_moved_ref_is_reverified_not_allowed():
    fresh()
    with env():
        out = gateway.authorize(request("git.protected_ref.update",
                                        context={"ref": "refs/heads/main", "old_sha": "abc123",
                                                 "new_sha": "def456"}),
                                verifier=verifier(ref_sha="999999", fast_forward=True))
    assert out["decision"] == "REVERIFY_REQUIRED" and out["reason"] == "STALE_REF_STATE", out
    assert out["observed_revision"] == "999999" and out["expected_revision"] == "abc123", out
    assert "Requesting agent" in out["remedy"] and "re-read" in out["remedy"], out
    assert "capability_token" not in out and "authorized_action" not in out, out
    event = gateway.AUDIT[-1]
    assert event["request_id"] == out["request_id"] and event["remedy"] == out["remedy"], event
    assert event["observed_revision"] == "999999" and event["expected_revision"] == "abc123", event


def test_an_unpublished_new_sha_is_reverified_not_treated_as_a_rewrite():
    fresh()
    with env():
        out = gateway.authorize(request("git.protected_ref.update",
                                        context={"ref": "refs/heads/main", "old_sha": "abc123",
                                                 "new_sha": "def456"}),
                                verifier=verifier(ref_sha="abc123", fast_forward=None,
                                                  fast_forward_unknown="REVISION_NOT_PUBLISHED"))
    assert out["decision"] == "REVERIFY_REQUIRED" and out["reason"] == "REVISION_NOT_PUBLISHED", out
    assert "Push new_sha" in out["detail"]


def test_an_uncomparable_update_is_reverified():
    fresh()
    with env():
        out = gateway.authorize(request("git.protected_ref.update",
                                        context={"ref": "refs/heads/main", "old_sha": "abc123",
                                                 "new_sha": "def456"}),
                                verifier=verifier(ref_sha="abc123", fast_forward=None))
    assert out["decision"] == "REVERIFY_REQUIRED" and out["reason"] == "FAST_FORWARD_UNVERIFIED", out
    assert "once after those checks" in out["remedy"] and "ACP operator" in out["remedy"], out
    assert "Local E0/E1 work may continue" in out["remedy"], out
    assert "capability_token" not in out and "authorized_action" not in out, out


def test_a_diverged_update_still_requires_recovery():
    fresh()
    with env():
        out = gateway.authorize(request("git.protected_ref.update",
                                        context={"ref": "refs/heads/main", "old_sha": "abc123",
                                                 "new_sha": "def456"}),
                                verifier=verifier(ref_sha="abc123", fast_forward=False))
    assert out["decision"] == "DENY" and out["reason"] == "RECOVERY_AUTHORIZATION_REQUIRED", out
    assert out["remedy"].startswith("Owner: if this transition is intended, run "), out
    assert "capability_token" not in out and "authorized_action" not in out, out


def test_github_comparison_404_does_not_claim_the_target_is_unpublished():
    from urllib.error import HTTPError

    def api(owner, path):
        if "/compare/" in path:
            raise HTTPError(path, 404, "Not Found", {}, None)
        if "/git/ref/" in path:
            return {"object": {"sha": "abc123"}}
        return {"owner": {"login": OWNER}, "name": REPO, "default_branch": "main"}

    with env(**{gateway.owner_env_name(OWNER): "token"}), patch.object(gateway, "repo_api", api):
        found = gateway.github_evidence({"owner": OWNER, "name": REPO},
                                        {"ref": "refs/heads/main", "old_sha": "abc123", "new_sha": "def456"})
    assert found["fast_forward"] is None and "fast_forward_unknown" not in found, found
    assert "HTTP 404" in found["error"] and "publication is unverified" in found["error"], found


def creation_api(ref_exists=False, status="behind", compare_code=None):
    """GitHub for a new ref: the ref lookup and the default-branch comparison."""
    from urllib.error import HTTPError
    calls = []

    def api(owner, path):
        calls.append(path)
        if "/git/ref/" in path:
            if ref_exists:
                return {"object": {"sha": "abc123"}}
            raise HTTPError(path, 404, "Not Found", {}, None)
        if "/compare/" in path:
            if compare_code:
                raise HTTPError(path, compare_code, "error", {}, None)
            return {"status": status}
        if "/git/tags/" in path:
            raise HTTPError(path, 404, "Not Found", {}, None)
        return {"owner": {"login": OWNER}, "name": REPO, "default_branch": "main"}
    return api, calls


def creation_evidence(api):
    with env(**{gateway.owner_env_name(OWNER): "token"}), patch.object(gateway, "repo_api", api):
        return gateway.github_evidence({"owner": OWNER, "name": REPO},
                                       {"ref": "refs/tags/v1.0.0", "old_sha": gateway.NEW_REF_SHA,
                                        "new_sha": "def456"})


def test_a_new_ref_on_the_default_branch_counts_as_a_fast_forward():
    api, calls = creation_api(status="behind")
    found = creation_evidence(api)
    assert found["fast_forward"] is True and found["ref_created"] is True, found
    assert any(path.endswith("/compare/main...def456" + gateway.providers.COMPARE_STATUS_ONLY)
               for path in calls), calls
    api, _ = creation_api(status="identical")
    assert creation_evidence(api)["fast_forward"] is True


def test_a_new_ref_off_the_default_branch_is_not_a_fast_forward():
    for status in ("ahead", "diverged"):
        api, _ = creation_api(status=status)
        assert creation_evidence(api)["fast_forward"] is False, status


def test_a_new_ref_that_already_exists_or_cannot_be_read_is_not_assumed_new():
    api, calls = creation_api(ref_exists=True)
    found = creation_evidence(api)
    assert found["ref"]["sha"] == "abc123" and found["fast_forward"] is None, found
    assert not any("/compare/" in path for path in calls), calls
    from urllib.error import HTTPError

    def unreadable(owner, path):
        if "/git/ref/" in path:
            raise HTTPError(path, 500, "error", {}, None)
        return {"owner": {"login": OWNER}, "name": REPO, "default_branch": "main"}
    assert creation_evidence(unreadable)["fast_forward"] is None


def test_a_new_ref_with_a_failed_comparison_does_not_claim_the_target_is_unpublished():
    api, _ = creation_api(compare_code=404)
    found = creation_evidence(api)
    assert found["fast_forward"] is None and "fast_forward_unknown" not in found, found
    assert "default-branch comparison" in found["error"], found


def first_push_evidence(branches=(), commit=200, ref_codes=(404, 404), ref="refs/heads/main", branch_code=None):
    """Evidence for creating `ref` on a repository whose default branch is main. `ref_codes` answer successive reads."""
    from urllib.error import HTTPError
    codes, calls = list(ref_codes), []

    def api(owner, path):
        calls.append(path)
        if "/git/ref/" in path:
            code = codes.pop(0)
            if code == 200:
                return {"object": {"sha": "fff999"}}
            raise HTTPError(path, code, "error", {}, None)
        if "/git/commits/" in path:
            if commit != 200:
                raise HTTPError(path, commit, "error", {}, None)
            return {"sha": "def456", "parents": [{"sha": "aaa111"}]}
        if "/branches" in path:
            if branch_code:
                raise HTTPError(path, branch_code, "error", {}, None)
            return [{"name": name} for name in branches]
        if "/compare/" in path:
            raise HTTPError(path, 404, "Not Found", {}, None)
        return {"owner": {"login": OWNER}, "name": REPO, "default_branch": "main"}
    with env(**{gateway.owner_env_name(OWNER): "token"}), patch.object(gateway, "repo_api", api):
        return gateway.github_evidence({"owner": OWNER, "name": REPO},
                                       {"ref": ref, "old_sha": gateway.NEW_REF_SHA, "new_sha": "def456"}), calls


def test_the_first_push_of_the_default_branch_counts_as_a_fast_forward():
    found, calls = first_push_evidence()
    assert found["fast_forward"] is True and found["ref_created"] is True and not found["error"], found
    assert "/git/ref/heads/main" in calls[-1], "the ref is read again last"
    assert not any("/compare/" in path for path in calls), calls


def test_a_first_push_is_refused_unless_github_confirms_every_condition():
    for case in ({"branches": ("old",)}, {"commit": 404}, {"commit": 409}, {"branch_code": 500},
                 {"ref_codes": (404, 200)}, {"ref_codes": (404, 500)}, {"ref_codes": (409, 404)},
                 {"ref": "refs/heads/feature"}):
        found, _ = first_push_evidence(**case)
        assert found["fast_forward"] is None and not found.get("ref_created"), (case, found)


def test_a_first_push_decision_allows_the_exact_ref_and_never_a_forced_one():
    context = {"ref": "refs/heads/main", "old_sha": gateway.NEW_REF_SHA, "new_sha": "def456"}

    def decide(evidence, **more):
        fresh()
        with env():
            return gateway.authorize(request("git.protected_ref.update", context={**context, **more}),
                                     verifier=verifier(**evidence))
    out = decide({"fast_forward": True, "ref_created": True, "first_branch": True})
    assert out["decision"] == "ALLOW" and out["authorized_action"] == {"action": "git.protected_ref.update", **context}, out
    out = decide({"fast_forward": True, "ref_created": True, "first_branch": True}, force=True)
    assert out["decision"] == "DENY" and "capability_token" not in out, out
    out = decide({"first_branch": True, "error": "the repository has other branches"})
    assert out["reason"] == "FAST_FORWARD_UNVERIFIED" and "other branches" in out["detail"], out
    assert "refs/acp/<new_sha>" in out["remedy"] and "capability_token" not in out, out


def test_an_annotated_tag_is_verified_by_the_commit_github_says_it_names():
    from urllib.error import HTTPError
    tag, commit = "a" * 40, "c" * 40
    context = {"ref": "refs/tags/v1.0.0", "old_sha": gateway.NEW_REF_SHA, "new_sha": tag}
    good = {"sha": tag, "tag": "v1.0.0", "object": {"type": "commit", "sha": commit}}

    def evidence(tag_object, status="behind", ref=context["ref"]):
        def api(owner, path):
            if f"/compare/main...{commit}" in path:
                return {"status": status}
            if path.endswith(f"/git/tags/{tag}") and tag_object is not None:
                return tag_object
            if any(part in path for part in ("/git/ref/", "/compare/", "/git/tags/")):
                raise HTTPError(path, 404, "Not Found", {}, None)
            return {"owner": {"login": OWNER}, "name": REPO, "default_branch": "main"}
        with env(**{gateway.owner_env_name(OWNER): "token"}), patch.object(gateway, "repo_api", api):
            return {**gateway.github_evidence({"owner": OWNER, "name": REPO}, dict(context, ref=ref)),
                    "notice_sha256": NOTICE}

    def decide(found):
        fresh()
        with env():
            return gateway.authorize(request("git.protected_ref.update", context=dict(context)),
                                     verifier=lambda *_: found)

    out = decide(evidence(good))
    assert out["decision"] == "ALLOW", out
    assert out["authorized_action"] == {"action": "git.protected_ref.update", **context}, "bound to the tag object"

    for status in ("ahead", "diverged"):
        out = decide(evidence(good, status=status))
        assert (out["decision"], out["reason"]) == ("DENY", "RECOVERY_AUTHORIZATION_REQUIRED"), (status, out)

    for bad in (None, {**good, "tag": "v2.0.0"}, {**good, "sha": "b" * 40},
                {**good, "object": {"type": "tag", "sha": commit}}, {**good, "object": {"type": "tree", "sha": commit}},
                {**good, "object": {"type": "commit", "sha": "main"}}, {"sha": tag, "tag": "v1.0.0"}):
        found = evidence(bad)
        assert found["fast_forward"] is None and found["error"], (bad, found)
        out = decide(found)
        assert (out["decision"], out["reason"]) == ("REVERIFY_REQUIRED", "FAST_FORWARD_UNVERIFIED"), (bad, out)
        assert "refs/acp/" in out["remedy"] and "capability_token" not in out, out

    assert evidence(good, ref="refs/heads/v1.0.0")["fast_forward"] is None, "only a tag ref may name a tag object"


def test_missing_ref_context_names_fields_and_preserves_the_creation_path():
    fresh()
    with env():
        out = gateway.authorize(request("git.protected_ref.update", context={
            "ref": "refs/tags/v1.0.0", "new_sha": "def456"}), verifier=verifier())
    assert out["decision"] == "DENY" and out["reason"] == "MISSING_REF_CONTEXT", out
    assert out["missing"] == ["old_sha"], out
    assert "40 zeroes" in out["remedy"] and "same action" in out["remedy"], out
    assert "capability_token" not in out and "authorized_action" not in out, out


def test_failed_tag_creation_comparison_gives_checks_and_a_bounded_handoff():
    api, _ = creation_api(compare_code=404)
    fresh()
    with env():
        out = gateway.authorize(request("git.protected_ref.update", context={
            "ref": "refs/tags/v1.0.0", "old_sha": gateway.NEW_REF_SHA,
            "new_sha": "def456"}),
            verifier=lambda *_: {**creation_evidence(api), "notice_sha256": NOTICE})
    assert out["decision"] == "REVERIFY_REQUIRED" and out["reason"] == "FAST_FORWARD_UNVERIFIED", out
    assert out["authorization_state"] == "NORMAL", out
    assert "does not establish" in out["detail"], out
    assert "confirm absence" in out["remedy"] and "once after those checks" in out["remedy"], out
    assert "ACP operator" in out["remedy"] and "request_id" in out["remedy"], out
    assert "capability_token" not in out and "authorized_action" not in out, out


def test_creating_a_tag_on_the_default_branch_is_allowed_and_others_need_recovery():
    zero = gateway.NEW_REF_SHA
    context = {"ref": "refs/tags/v1.0.0", "old_sha": zero, "new_sha": "def456"}
    fresh()
    with env():
        out = gateway.authorize(request("git.protected_ref.update", context=dict(context)),
                                verifier=verifier(fast_forward=True, ref_created=True))
    assert out["decision"] == "ALLOW" and out["reason"] == "VERIFIED_AND_PERMITTED", out
    assert out["authorized_action"] == {"action": "git.protected_ref.update", **context}
    fresh()
    with env():
        out = gateway.authorize(request("git.protected_ref.update", context=dict(context)),
                                verifier=verifier(fast_forward=False))
    assert out["decision"] == "DENY" and out["reason"] == "RECOVERY_AUTHORIZATION_REQUIRED", out
    fresh()
    with env():
        out = gateway.authorize(request("git.protected_ref.update", context=dict(context)),
                                verifier=verifier(ref_sha="abc123", fast_forward=None))
    assert out["decision"] == "REVERIFY_REQUIRED" and out["reason"] == "STALE_REF_STATE", out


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


def test_a_failed_installation_lookup_is_not_reported_as_a_removal():
    claim = request("git.remote.update")
    slug = {"owner": OWNER, "name": REPO}
    seen = {"installed": True, "verified_at": 1.0}
    listed = [{"login": "someone-else"}]
    for answer, reason, installed in (({"side_effect": TimeoutError()}, "SOURCE_UNVERIFIED", None),
                                      ({"return_value": listed}, "GITHUB_INSTALLATION_REMOVED", False)):
        with patch.object(gateway, "configured", return_value=True), patch.object(gateway, "installations", **answer):
            found = gateway.github_evidence(slug, known=seen)
        assert (found["reason"], found["installed"], found["available"]) == (reason, installed, False), found
        for verified_before in (True, False):
            fresh()
            with env():
                if verified_before:
                    gateway.authorize(claim, verifier=verifier())
                out = gateway.authorize(claim, verifier=lambda *a, **k: found)
            assert (out["decision"], out["reason"]) == ("REVERIFY_REQUIRED", reason), out
            assert ("reinstall" in out["remedy"]) is (reason == "GITHUB_INSTALLATION_REMOVED"), out["remedy"]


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


def test_a_supported_action_missing_from_the_policy_is_not_called_unknown():
    fresh()
    context = {"source_database": "source.example/neondb", "target_database": "target.example/neondb",
               "work_item": "7", "environment": "production", "ref": "refs/heads/main", "new_sha": "a" * 40}
    with env(ACP_GRANT_COMMAND_PREFIX="python3 /opt/acp/scripts/policy-admin.py"):
        out = gateway.authorize(request("database.migrate", context=context,
                                        repository_claim=claim(head_sha="a" * 40)), verifier=verifier())
        unknown = gateway.authorize(request("git.something.new"), verifier=verifier())
    command = f"python3 /opt/acp/scripts/policy-admin.py protect {OWNER}/{REPO} database.migrate --apply"
    assert out["decision"] == "DENY" and out["reason"] == "ACTION_NOT_IN_POLICY", out
    assert out["owner_command"] == command and command in out["remedy"] and "owner" in out["remedy"], out
    assert out["retryable"] is False, out
    assert unknown["reason"] == "ACTION_NOT_RECOGNIZED" and "retryable" not in unknown, unknown
    # A Latchkey prefix supplies the gateway token, not the signing key a policy write needs: its reference goes first.
    prefix = "latchkey run --env-file /srv/acp/.env.local -- python3 /srv/acp/scripts/policy-admin.py"
    with env(ACP_GRANT_COMMAND_PREFIX=prefix):
        fresh()
        through = gateway.authorize(request("database.migrate", context=context,
                                            repository_claim=claim(head_sha="a" * 40)), verifier=verifier())
    assert through["owner_command"] == (f"ACP_POLICY_SIGNING_KEY=latchkey://ACP_POLICY_SIGNING_KEY {prefix} "
                                        f"protect {OWNER}/{REPO} database.migrate --apply"), through
    # The same CLI under its other names needs the reference too, in the runner's own scheme.
    for runner, scheme in (("lk run", "latchkey://"), ("pistachio run", "pistachio://"), ("pst run", "pistachio://")):
        renamed = prefix.replace("latchkey run", runner, 1)
        with env(ACP_GRANT_COMMAND_PREFIX=renamed):
            fresh()
            other = gateway.authorize(request("database.migrate", context=context,
                                              repository_claim=claim(head_sha="a" * 40)), verifier=verifier())
        assert other["owner_command"].startswith(f"ACP_POLICY_SIGNING_KEY={scheme}ACP_POLICY_SIGNING_KEY {runner}"), other


def test_owner_only_refusals_are_not_retryable():
    fresh()
    with env():
        out = gateway.authorize(request("production.deploy",
                                        repository_claim={"owner": OWNER, "name": "Unregistered"}),
                                verifier=verifier())
    assert out["reason"] == "POLICY_NOT_FOUND" and out["retryable"] is False, out
    assert "ACTION_NOT_IN_POLICY" in gateway.REMEDIES and gateway.REMEDIES["ACTION_NOT_IN_POLICY"]


# ---- who can clear a refusal (#11) -----------------------------------------
def refusal_reasons():
    """{reason: [has a remedy at the call]} for every refusal the gateway and metering can return, from their source."""
    refusing = set(gateway.DECISION_CODES) - {"ALLOW", "RECOVERY_AUTHORIZED"}
    found = {}

    def strings(node):
        if isinstance(node, ast.IfExp):
            return strings(node.body) | strings(node.orelse)
        return {node.value} if isinstance(node, ast.Constant) and isinstance(node.value, str) else set()

    def add(reasons, remedy=True):
        for reason in reasons:
            found.setdefault(reason, []).append(remedy)

    for module in (gateway, metering):
        with open(module.__file__) as source:
            tree = ast.parse(source.read())
        for node in ast.walk(tree):
            if isinstance(node, ast.Call) and len(node.args) >= 2:
                name = getattr(node.func, "id", getattr(node.func, "attr", ""))
                if name in ("finish", "Outcome") and strings(node.args[0]) & refusing:
                    add(strings(node.args[1]), name == "Outcome" or any(k.arg == "remedy" for k in node.keywords))
            elif isinstance(node, ast.Dict):
                keys = {k.value: v for k, v in zip(node.keys, node.values) if isinstance(k, ast.Constant)}
                if "reason" in keys and strings(keys.get("decision")) & refusing:
                    add(strings(keys["reason"]), "remedy" in keys)
                elif module is metering and "reason" in keys and "build" in keys:            # pacing
                    add(strings(keys["reason"]), "remedy" in keys)
            elif isinstance(node, ast.Tuple) and len(node.elts) == 4 and strings(node.elts[0]) & refusing:
                add(strings(node.elts[1]))                                                   # the client minimum
            elif module is metering and isinstance(node, ast.Assign) and \
                    getattr(node.targets[0], "id", "") == "reason":
                add({r for r in strings(node.value) if r.isupper()})
    return found


def test_every_reason_has_a_role_a_remedy_and_a_docs_entry():
    found = refusal_reasons()
    contained = {"RECOVERY_VERIFICATION_UNAVAILABLE", "RECOVERY_VERIFICATION_FAILED", "RECOVERY_VERIFICATION_PENDING",
                 "RECOVERY_EXECUTION_FAILED", "AUTHORIZATION_REPLAYED"}         # their decision names the role
    allowed = {"WITHIN_BUDGET", "GRANT_APPLIED"}
    groups = (gateway.OWNER_REASONS, gateway.AGENT_REASONS, gateway.COORDINATOR_REASONS, gateway.SECURITY_REASONS)
    listed = [reason for group in groups for reason in group]
    assert len(listed) == len(set(listed)), sorted(r for r in listed if listed.count(r) > 1)
    assert set(found) - contained - allowed == set(listed), sorted((set(found) - contained - allowed) ^ set(listed))
    bare = [r for r, remedies in found.items() if not all(remedies) and r not in gateway.REMEDIES
            and r != "RECOVERY_VERIFICATION_FAILED"]                            # LOCKED: the containment remedy
    assert not bare, bare
    with open(os.path.join(os.path.dirname(os.path.abspath(gateway.__file__)), "docs", "AUTHORIZATION.md")) as doc:
        section = doc.read().split("## Who can clear a refusal")[1].split("\n## ")[0]
    rows = {role: set(re.findall(r"`([A-Z_]+)`", row)) for role, row in re.findall(r"^\| `([a-z_]+)` \|(.*)$", section, re.M)
            if role != "responsible_role"}
    assert rows == {"owner": set(gateway.OWNER_REASONS), "requesting_agent": set(gateway.AGENT_REASONS),
                    "coordinator": set(gateway.COORDINATOR_REASONS),
                    "security_administrator": set(gateway.SECURITY_REASONS)}, rows


def test_the_role_follows_what_actually_clears_the_refusal():
    def role(decision, reason, **extra):
        return gateway.explained({"decision": decision, "reason": reason, **extra})["responsible_role"]

    assert role("REVERIFY_REQUIRED", "STALE_REF_STATE") == "requesting_agent"
    assert role("DENY", "POLICY_NOT_FOUND") == "owner"
    assert role("AUTH_REQUIRED", "OWNER_REQUIRED", grant_request={"command": "x"}) == "coordinator"
    # A hosted budget needs the owner's grant; the local one is cleared by using the register.
    assert role("AUTH_REQUIRED", "BUDGET_EXCEEDED", grant_request={"command": "x"}) == "owner"
    assert role("DENY", "BUDGET_EXCEEDED") == "requesting_agent"
    # A wait with something behind it belongs to whoever clears that.
    assert role("REVERIFY_REQUIRED", "BUILD_PACED") == "requesting_agent"
    assert role("REVERIFY_REQUIRED", "BUILD_PACED", after_wait="OWNER_REQUIRED") == "coordinator"
    assert role("REVERIFY_REQUIRED", "CI_PENDING", after_wait="BUDGET_EXCEEDED") == "owner"
    assert role("REVERIFY_REQUIRED", "PROVIDER_EVIDENCE_UNAVAILABLE", provider_error={"kind": "TIMEOUT"}) \
        == "requesting_agent"
    assert role("REVERIFY_REQUIRED", "PROVIDER_EVIDENCE_UNAVAILABLE",
                provider_error={"missing_setting": "ACP_VERCEL_TOKEN"}) == "owner"
    # Containment names the administrator whatever its reason says.
    assert role("QUARANTINE", "NOTICE_MISMATCH") == role("LOCKED", None) == "security_administrator"
    fresh()
    with env():
        allowed = gateway.authorize(request("repository.read"), verifier=verifier())
        refused = gateway.authorize(request("made.up"), verifier=verifier())
    assert allowed["decision"] == "ALLOW" and "responsible_role" not in allowed, allowed
    assert refused["responsible_role"] == "requesting_agent" and refused["remedy"], refused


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


def test_a_single_use_recovery_authorization_is_spent_once_whoever_presents_it():
    fresh()
    once = [{**RECOVERY[0], "single_use": True}]
    with env(ACP_RECOVERY_AUTHORIZATIONS=json.dumps(once)):
        first = gateway.authorize(rewrite(recovery_authorization_id="rec-001"), verifier=verifier())
        again = gateway.authorize(rewrite(recovery_authorization_id="rec-001"), verifier=verifier())
        other = request("git.history.rewrite", actor_id="github-user:99999",
                        context={"ref": "refs/heads/main", "old_sha": "bad0001", "new_sha": "good002",
                                 "recovery_authorization_id": "rec-001"})
        elsewhere = gateway.authorize(other, verifier=verifier())
    assert first["decision"] == "ALLOW" and first["reason"] == "RECOVERY_AUTHORIZED", first
    for out in (again, elsewhere):
        assert out["decision"] == "DENY" and "already been used" in out["detail"], out


def test_a_recovery_refusal_hands_the_owner_the_command_that_grants_it():
    fresh()
    transfer = request("repository.transfer", context={"ref": "refs/heads/main", "old_sha": "a" * 40,
                                                        "new_sha": "a" * 40})
    with env(ACP_GRANT_COMMAND_PREFIX="runner policy-admin"):
        out = gateway.authorize(transfer, verifier=verifier())
        rewritten = gateway.authorize(rewrite(), verifier=verifier())
    assert out["reason"] == "RECOVERY_AUTHORIZATION_REQUIRED", out
    assert (f"runner policy-admin recover {OWNER}/{REPO} repository.transfer --ref refs/heads/main --apply"
            in out["remedy"]), out["remedy"]
    assert (f"recover {OWNER}/{REPO} git.history.rewrite --ref refs/heads/main --target good002 --apply"
            in rewritten["remedy"]), rewritten["remedy"]


def test_a_recovery_grant_stored_in_the_signed_policy_is_honoured_once():
    fresh()
    grant = {"recovery_id": "rec-transfer", "policy_id": "notice-enforcer",
             "repository": {"owner": OWNER, "name": REPO}, "ref": "refs/heads/main",
             "observed_sha": "a" * 40, "target_sha": "a" * 40, "principal": "github-user:12345",
             "expires_at": "2100-01-01T00:00:00Z", "actions": ["repository.transfer"], "single_use": True}
    transfer = request("repository.transfer", context={"ref": "refs/heads/main", "old_sha": "a" * 40,
                                                        "new_sha": "a" * 40,
                                                        "recovery_authorization_id": "rec-transfer"})
    with env(ACP_POLICY=json.dumps(signed(policy(recovery_authorizations=[grant])))):
        first = gateway.authorize(transfer, verifier=verifier())
        again = gateway.authorize(transfer, verifier=verifier())
    assert first["decision"] == "ALLOW" and first["reason"] == "RECOVERY_AUTHORIZED", first
    assert again["decision"] == "DENY" and "already been used" in again["detail"], again


class _DocumentStore:
    """The shared document table, in memory: append-only versions per name."""

    def __init__(self):
        self.rows = {}

    def latest(self, name):
        versions = self.rows.get(name) or []
        return versions[-1] if versions else None

    def document_insert(self, name, expected, digest, text, written_by):
        versions = self.rows.setdefault(name, [])
        if len(versions) != expected:
            return None
        versions.append({"version": expected + 1, "document": text, "digest": digest, "written_by": written_by})
        return versions[-1]

    def after_commit(self, callback):
        callback()


def test_an_older_signed_document_cannot_replace_a_newer_one():
    fresh()
    store = _DocumentStore()
    admin = type("H", (), {"headers": {"X-ACP-Admin-Authorization": "Bearer admin-token-long-enough"}})()

    def put(name, expected, document):
        return gateway.store_document({"name": name, "expected_version": expected, "document": document}, admin)

    def callers(version, digest):
        return signed({"callers_id": "acp-callers", "version": version,
                       "callers": [{"caller_id": "lane-a", "kind": "lane", "repos": [f"{OWNER}/{REPO}"],
                                    "token_sha256": digest * 64}]})
    v1, v2 = signed(policy()), signed(policy(version=2, protected_actions=["production.deploy"]))
    with env(ACP_POLICY_ADMIN_TOKEN="admin-token-long-enough", ACP_POLICY="", ACP_CALLERS=""), \
            patch.object(gateway.postgres_store, "enabled", return_value=True), \
            patch.object(gateway.postgres_store, "current", return_value=store), \
            patch.object(gateway.postgres_store, "latest_document", side_effect=store.latest), \
            patch.object(gateway, "emit_event"):
        assert put("callers", 0, callers(1, "a"))["version"] == 1
        assert put("callers", 1, callers(2, "b"))["version"] == 2
        assert put("policy", 0, [v1])["version"] == 1
        assert put("policy", 1, [v2])["version"] == 2
        for name, expected, document in (("callers", 2, callers(1, "a")),          # revoked token returns
                                         ("callers", 2, callers(2, "c")),          # same version, new content
                                         ("policy", 2, [v1])):                     # weaker policy returns
            try:
                put(name, expected, document)
                raise AssertionError(f"an older {name} document replaced a newer one")
            except gateway.TargetError as exc:
                assert exc.status == 409 and exc.code == "DOCUMENT_ROLLBACK", exc
        assert put("callers", 2, callers(3, "a"))["version"] == 3, "a newer version is still accepted"


NEW_REPO = "New-Site"


def enrolling(store, repo=None, installed=True, projects=(), **environ):
    """A Postgres-backed deployment whose GitHub App sees NEW_REPO, which does not carry the ACP client."""
    repo = {"owner": {"login": OWNER}, "name": NEW_REPO, "full_name": f"{OWNER}/{NEW_REPO}",
            "default_branch": "trunk", "archived": False, "fork": False, **(repo or {})}

    def github(owner, path):
        if path == f"/repos/{OWNER}/{NEW_REPO}":
            return repo
        raise gateway.HTTPError(path, 404, "Not Found", {}, None)

    gateway._ENROLL_SKIPPED.clear()
    store.events = []
    # The database is patched in only while auto_enroll runs: the rest of authorize keeps its in-memory state.
    database = [patch.object(gateway.postgres_store, "enabled", return_value=True),
                patch.object(gateway.postgres_store, "active", return_value=True),
                patch.object(gateway.postgres_store, "current", return_value=store),
                patch.object(gateway.postgres_store, "latest_document", side_effect=store.latest),
                patch.object(gateway, "emit_event", side_effect=lambda event, **fields: store.events.append(event))]
    real = gateway.auto_enroll

    def with_database(*args, **kwargs):
        with contextlib.ExitStack() as inner:
            for cm in database:
                inner.enter_context(cm)
            return real(*args, **kwargs)

    stack = contextlib.ExitStack()
    for cm in (env(**environ), patch.object(gateway, "auto_enroll", side_effect=with_database),
               patch.object(gateway, "owner_installation", return_value={"login": OWNER} if installed else None),
               patch.object(gateway, "repo_api", side_effect=github),
               patch.object(gateway.providers, "vercel_teams", return_value=[{"id": "team_A", "slug": "a"}]),
               patch.object(gateway.providers, "vercel_team_projects",
                            return_value=[{"id": pid, "name": pid, "linked_repository": f"{OWNER}/{NEW_REPO}"}
                                          for pid in projects])):
        stack.enter_context(cm)
    return stack


def deploy_new_repo(**kwargs):
    return gateway.authorize(request("production.deploy", repository_claim={"owner": OWNER, "name": NEW_REPO}),
                             verifier=verifier(), **kwargs)


def test_a_repository_is_enrolled_on_its_first_request():
    fresh()
    store = _DocumentStore()
    with enrolling(store, projects=["prj_2", "prj_1"]):
        out = deploy_new_repo()
        again = deploy_new_repo()
        stored = store.latest("policy")
        loaded = gateway.load_policies(stored["document"], "test")["policies"]
    assert out["reason"] != "POLICY_NOT_FOUND" and out["policy_id"] == "example-org-new-site", out
    assert out["policy_version"] == 1, out
    assert again["policy_id"] == "example-org-new-site", again
    assert len(store.rows["policy"]) == 1 and stored["written_by"] == "acp-auto-enroll", store.rows
    record = loaded["example-org-new-site"]
    assert record["state"] == "ACTIVE", record
    enrolled = record["policy"]
    assert enrolled["repository"]["canonical_remote"] == f"https://github.com/{OWNER}/{NEW_REPO}.git"
    assert set(enrolled["protected_actions"]) == {*gateway.DEFAULT_PROTECTED_ACTIONS, *gateway.ENROLL_METERED_ACTIONS}
    assert enrolled["metered"] == {"production_branches": ["trunk"],
                                   "providers": {"vercel": {"project_ids": ["prj_1", "prj_2"], "team_id": "team_A"}}}
    assert "notice-enforcer" in loaded, "the policies already in force are kept"
    assert store.events.count("POLICY_AUTO_ENROLLED") == 1, store.events


def test_a_repository_that_does_not_qualify_stays_ungoverned_and_says_why():
    cases = ((dict(installed=False), "App is not installed"),
             (dict(repo={"archived": True}), "is archived"),
             (dict(repo={"fork": True}), "is a fork"),
             (dict(repo={"name": "Other"}), "did not name that repository"),
             (dict(ACP_AUTO_ENROLL="0"), "ACP_AUTO_ENROLL is off"))
    for options, why in cases:
        fresh()
        store = _DocumentStore()
        with enrolling(store, **options):
            out = deploy_new_repo()
        assert out["decision"] == "DENY" and out["reason"] == "POLICY_NOT_FOUND", (options, out)
        assert why in out["detail"], (options, out["detail"])
        assert store.rows == {}, (options, store.rows)


def test_a_read_enrolls_a_repository_or_says_why_not():
    def read():
        return gateway.authorize(request("repository.read", repository_claim={"owner": OWNER, "name": NEW_REPO}),
                                 verifier=verifier())
    fresh()
    with enrolling(_DocumentStore()):
        out = read()
    assert out["decision"] == "ALLOW" and out["policy_id"] == "example-org-new-site", out
    fresh()
    with enrolling(_DocumentStore(), repo={"fork": True}):
        out = read()
    assert out["decision"] == "ALLOW" and out["policy_id"] is None and "is a fork" in out["detail"], out


def test_the_owners_never_and_not_now_hold_until_they_ask_again():
    now = 1_800_000_000
    slug = f"{OWNER}/{NEW_REPO}"
    ledger = gateway.metering.MemoryLedger()
    ledger.enrollment_seen(slug, "trunk", now)
    for fields, why in (({"decision": "never", "snoozed_until": None}, "exempted this repository"),
                        ({"decision": "later", "snoozed_until": now + 60}, "the owner chose Not now")):
        fresh()
        store = _DocumentStore()
        ledger.enrollment_update(slug, fields, now)
        with enrolling(store):
            out = deploy_new_repo(ledger=ledger, now=now)
        assert out["reason"] == "POLICY_NOT_FOUND" and why in out["detail"], out
        assert store.rows == {}, (fields, store.rows)
    for fields, at in (({"decision": "later", "snoozed_until": now + 60}, now + 61),        # the snooze ran out
                       ({"decision": "none", "snoozed_until": None}, now)):                 # Ask again
        fresh()
        store = _DocumentStore()
        ledger.enrollment_update(slug, fields, now)
        with enrolling(store):
            out = deploy_new_repo(ledger=ledger, now=at)
        assert out["policy_id"] == "example-org-new-site", (fields, out)


def exempted(slug=f"{OWNER}/{NEW_REPO}"):
    ledger = gateway.metering.MemoryLedger()
    ledger.enrollment_seen(slug, "trunk", 1_800_000_000)
    ledger.enrollment_update(slug, {"decision": "never", "snoozed_until": None}, 1_800_000_000)
    return ledger


def ask_exempt(action, ledger, name=NEW_REPO, **claim):
    asked = request(action, repository_claim={"owner": OWNER, "name": name, **claim})
    asked["context"] = {**(asked.get("context") or {}), "reason": "exercise the owner's exemption",
                        "ref": "refs/heads/trunk", "new_sha": "a" * 40, "workflow": ".github/workflows/ci.yml",
                        "trigger": {"hosted_build": "push", "production_merge": "merge",
                                    "manual_ci": "workflow_dispatch"}.get(action, "push")}
    return gateway.authorize(asked, verifier=verifier(), ledger=ledger, now=1_800_000_000)


def test_an_exempt_repository_gets_its_git_work_and_no_authority_for_anything_else():
    fresh()
    store = _DocumentStore()
    with enrolling(store):
        ledger = exempted()
        for action in ("git.remote.update", "git.protected_ref.update"):
            out = ask_exempt(action, ledger)
            assert (out["decision"], out["reason"]) == ("ALLOW", "REPOSITORY_EXEMPT"), (action, out)
            assert out["policy_effect"] == "NOT_GOVERNED" and out["exempt"] is True, out
            assert "capability" not in out and "authorized_action" not in out, "not an authorization to reuse"
        for action in ("production.deploy", "hosted_build", "production_merge", "manual_ci"):
            out = ask_exempt(action, ledger)
            assert (out["decision"], out["reason"]) == ("DENY", "POLICY_NOT_FOUND"), (action, out)
            assert out["exempt"] is True and "--undo --apply" in out["remedy"], (action, out)
        out = ask_exempt("policy.modify", ledger)
        assert out["decision"] == "DENY" and "exempt" not in out, out
    assert store.rows == {}, "an exempt repository is not enrolled"


def test_an_exemption_covers_only_its_repository_and_yields_to_a_policy():
    fresh()
    with enrolling(_DocumentStore(), repo={"fork": True}):
        out = ask_exempt("git.remote.update", exempted(f"{OWNER}/another"))
    assert out["reason"] == "POLICY_NOT_FOUND" and "exempt" not in out, out
    # A stored policy wins, by name or by the remote it governs.
    fresh()
    with enrolling(_DocumentStore()):
        out = ask_exempt("git.remote.update", exempted(f"{OWNER}/{REPO}"), name=REPO)
        assert out["policy_id"] == "notice-enforcer" and out["reason"] != "REPOSITORY_EXEMPT", out
        out = ask_exempt("git.remote.update", exempted(), remote_url=REMOTE)
        assert out["reason"] == "REPOSITORY_MISMATCH", out


def test_a_contained_repository_stays_contained_when_exempt():
    fresh()
    with enrolling(_DocumentStore()):
        keys = gateway.security_keys({"owner": OWNER, "name": NEW_REPO}, None)
        gateway.force_lock(keys, 1_800_000_000, "REPEATED_CONTROL_BYPASS")
        out = ask_exempt("git.remote.update", exempted())
    assert out["decision"] == "LOCKED", out


def test_auto_enrollment_never_replaces_a_stored_policy():
    fresh()
    store = _DocumentStore()
    taken = signed(policy(policy_id="example-org-new-site"))          # the id, for another repository
    store.document_insert("policy", 0, "d", json.dumps([taken]), "owner")
    with enrolling(store):
        out = deploy_new_repo()
    assert out["reason"] == "POLICY_NOT_FOUND" and "already taken by another repository" in out["detail"], out
    assert len(store.rows["policy"]) == 1
    fresh()
    governing = signed(policy(policy_id="owner-made", repository={"owner": OWNER, "name": NEW_REPO,
                                                                  "canonical_remote": REMOTE}))
    store = _DocumentStore()
    store.document_insert("policy", 0, "d", json.dumps([governing]), "owner")
    with enrolling(store):
        out = deploy_new_repo()                                       # this host's cache has not seen it yet
    assert out["policy_id"] == "owner-made", out
    assert len(store.rows["policy"]) == 1, "the stored policy is used, not replaced"


def test_a_repository_whose_vercel_projects_cannot_be_read_is_not_enrolled_half_metered():
    fresh()
    store = _DocumentStore()
    with enrolling(store), patch.object(gateway.providers, "vercel_teams",
                                        side_effect=gateway.providers.ProviderError("vercel", "unavailable", "timeout")):
        out = deploy_new_repo()
    assert out["reason"] == "POLICY_NOT_FOUND" and "Vercel projects could not be read" in out["detail"], out
    assert store.rows == {}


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


def test_database_migration_capability_binds_exact_source_target_and_work_item():
    fresh()
    actions = sorted(set(gateway.DEFAULT_PROTECTED_ACTIONS) | {"database.migrate"})
    migration_policy = signed(policy(protected_actions=actions))
    revision = "a" * 40
    context = {
        "source_database": "source.example/neondb",
        "target_database": "target.example/neondb",
        "work_item": "7",
        "environment": "production",
        "ref": "refs/heads/main",
        "new_sha": revision,
    }
    with env(ACP_POLICY=json.dumps(migration_policy),
             ACP_CAPABILITY_SIGNING_KEY="test-capability-signing-key"):
        out = gateway.authorize(request("database.migrate", context=context,
                                        repository_claim=claim(head_sha=revision)),
                                verifier=verifier(ref_sha=revision))
        assert out["decision"] == "ALLOW", out
        assert out["authorized_action"] == {"action": "database.migrate", **context}, out
        checked = gateway.verify_capability(out["capability_token"])
        assert checked["valid"] is True, checked
        assert checked["capability"]["scope"] == context
        assert gateway.AUDIT[-1]["action_context"] == context


def test_database_migration_rejects_missing_or_secret_scope():
    revision = "a" * 40
    base = {"source_database": "source.example/neondb", "target_database": "target.example/neondb",
            "work_item": "7", "environment": "production", "ref": "refs/heads/main",
            "new_sha": revision}
    invalid = (
        {"source_database": "source.example/neondb", "target_database": "target.example/neondb"},
        {**base, "source_database": "postgresql://user:secret@source/db"},
        {**base, "target_database": "https://example.test/target"},
        {**base, "source_database": "same.example/neondb", "target_database": "same.example/neondb"},
        {**base, "source_database": "s" * 257},
        {**base, "work_item": "w" * 129},
        {**base, "environment": "remote"},
        {**base, "ref": "main"},
        {**base, "ref": "refs/heads/release..candidate"},
        {**base, "ref": "refs/heads/.hidden"},
        {**base, "ref": "refs/heads/release\nbranch"},
        {**base, "new_sha": "abc123"},
    )
    for context in invalid:
        try:
            gateway.parse_authorization_request(request("database.migrate", context=context))
        except gateway.TargetError as error:
            assert error.code == "INVALID_REQUEST", error
        else:
            raise AssertionError("database.migrate accepted an invalid scope")


def test_database_migration_requires_the_exact_checked_out_and_remote_revision():
    fresh()
    revision, moved = "a" * 40, "b" * 40
    actions = sorted(set(gateway.DEFAULT_PROTECTED_ACTIONS) | {"database.migrate"})
    migration_policy = signed(policy(protected_actions=actions))
    context = {"source_database": "source.example/neondb", "target_database": "target.example/neondb",
               "work_item": "7", "environment": "production", "ref": "refs/heads/main",
               "new_sha": revision}
    with env(ACP_POLICY=json.dumps(migration_policy)):
        wrong_checkout = gateway.authorize(request("database.migrate", context=context,
                                                   repository_claim=claim(head_sha=moved)),
                                           verifier=verifier(ref_sha=revision))
        moved_ref = gateway.authorize(request("database.migrate", context=context,
                                              repository_claim=claim(head_sha=revision)),
                                      verifier=verifier(ref_sha=moved))
        wrong_ref = gateway.authorize(request("database.migrate", context=context,
                                              repository_claim=claim(head_sha=revision)),
                                      verifier(ref_sha=revision,
                                               ref={"name": "refs/heads/release", "sha": revision}))
    assert wrong_checkout["decision"] == "REVERIFY_REQUIRED", wrong_checkout
    assert wrong_checkout["reason"] == "STALE_REVISION", wrong_checkout
    assert moved_ref["decision"] == "REVERIFY_REQUIRED", moved_ref
    assert moved_ref["reason"] == "STALE_REF_STATE", moved_ref
    assert wrong_ref["decision"] == "REVERIFY_REQUIRED", wrong_ref
    assert wrong_ref["reason"] == "STALE_REF_STATE", wrong_ref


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


def test_admin_credential_change_returns_the_exact_request_scope():
    fresh()
    scope = {"ref": "refs/heads/verify/preview", "old_sha": "a" * 40, "new_sha": "b" * 40}
    with env(ACP_CAPABILITY_TTL="60"):
        for requested in (scope, {k: v for k, v in scope.items() if k != "old_sha"}):
            out = gateway.authorize(request("credential.modify", context=requested), admin=True, now=1000)
            assert out["decision"] == "ALLOW", out
            assert out["authorized_action"] == {"action": "credential.modify", **requested}, out
            token = out["capability_token"]
            checked = gateway.verify_capability(token, now=1059)
            assert checked["valid"] is True, checked
            capability = checked["capability"]
            assert capability["kind"] == "operation"
            assert capability["operation"] == "credential.modify"
            assert capability["resource"] == f"{OWNER}/{REPO}".lower()
            assert capability["scope"] == requested
            assert gateway.verify_capability(token, now=1060)["reason"] == "EXPIRED"
        for required in ("ref", "new_sha"):
            incomplete = {k: v for k, v in scope.items() if k != required}
            out = gateway.authorize(request("credential.modify", context=incomplete), admin=True)
            assert out["decision"] == "DENY" and out["reason"] == "MISSING_REF_CONTEXT", out
            assert "authorized_action" not in out, out
        for overrides in ({"repository_claim": claim(name=None)},
                          {"context": {**scope, "ref": "main"}},
                          {"context": {**scope, "new_sha": "deadbeef"}}):
            out = gateway.authorize(request("credential.modify", context=scope) | overrides, admin=True)
            assert out["decision"] == "DENY" and out["reason"] == "INVALID_REQUEST", out
            assert "capability_token" not in out, out


def test_admin_credential_change_requires_signing_and_normal_security_state():
    fresh()
    req = request("credential.modify", context={"ref": "refs/heads/main", "new_sha": "b" * 40})
    with env(), patch.object(gateway, "capability_key", return_value=""):
        out = gateway.authorize(req, admin=True)
        assert out["decision"] == "DENY" and out["reason"] == "CAPABILITY_SIGNING_UNCONFIGURED", out
        assert "authorized_action" not in out and "capability_token" not in out, out
    with env():
        keys = gateway.security_keys(req["repository_claim"], req["actor_id"])
        gateway.write_security(keys, 1000, authorization_state="LOCKED")
        out = gateway.authorize(req, admin=True, now=1001)
        assert out["decision"] == "DENY" and out["authorization_state"] == "LOCKED", out
        assert "authorized_action" not in out and "capability_token" not in out, out


def test_admin_credential_capability_over_http():
    fresh()
    scope = {"ref": "refs/heads/main", "new_sha": "b" * 40}
    req = request("credential.modify", context=scope)
    with env(ACP_POLICY_ADMIN_TOKEN="admin-token-long-enough"), Served() as served:
        for admin in (None, "test-token-long-enough-to-scrub"):
            status, out = served.post(req, admin=admin)
            assert status == 200 and out["decision"] == "DENY", out
            assert "capability_token" not in out, out
        status, out = served.post(req, admin="admin-token-long-enough")
        assert status == 200 and out["decision"] == "ALLOW", out
        status, checked = served.post({"capability_token": out["capability_token"]},
                                      path="/internal/verify-capability")
        assert status == 200 and checked["valid"] is True, checked
        assert checked["capability"]["scope"] == scope, checked
        status, checked = served.post({"capability_token": "invalid"}, path="/internal/verify-capability")
        assert status == 200 and checked["valid"] is False, checked


def test_the_admin_credential_is_not_the_gateway_bearer():
    fresh()
    with env(ACP_POLICY_ADMIN_TOKEN="admin-token-long-enough"), Served() as served:
        status, body = served.post(request("policy.modify"))
        assert status == 200 and body["decision"] == "DENY", body
        status, body = served.post(request("policy.modify"), admin="test-token-long-enough-to-scrub")
        assert body["decision"] == "DENY", "the gateway bearer must not double as the admin credential"
        status, body = served.post(request("policy.modify"), admin="admin-token-long-enough")
        assert body["decision"] == "ALLOW", body


def test_a_policy_modification_attempt_is_a_circumvention_signal():
    fresh()
    with env():
        out = gateway.authorize(request("git.remote.update",
                                        context={"signals": ["policy_modification_attempted"]}),
                                verifier=verifier(), caller={"kind": "lane", "id": "lane-test", "repos": None})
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



def test_names_shas_and_refs_bound_for_github_paths_are_validated():
    fresh()
    with env():
        for body in (request("repository.read", repository_claim=claim(name="widget?ref=x")),
                     request("repository.read", repository_claim=claim(owner="../evil")),
                     request("git.protected_ref.update", context={"ref": "refs/heads/main#x", "new_sha": "a" * 40}),
                     request("git.protected_ref.update", context={"ref": "refs/heads/main", "new_sha": "../x"})):
            try:
                gateway.authorize(body, verifier=None)
            except gateway.TargetError as exc:
                assert exc.status == 400 and exc.payload()["error"] == "INVALID_REQUEST", exc.payload()
            else:
                raise AssertionError(body)


def test_an_unexpected_failure_shows_only_its_type():
    fresh()
    with env(), Served() as served, \
            patch.object(gateway, "authorize", side_effect=RuntimeError("upstream said secret-thing at /x")):
        status, body = served.post(request("repository.read"))
    assert status == 502 and body["detail"] == "RuntimeError", body

if __name__ == "__main__":
    fns = [v for k, v in sorted(globals().items()) if k.startswith("test_")]
    for fn in fns:
        fn()
        print("  ok", fn.__name__)
    print(f"{len(fns)} policy tests passed")
