"""POST /internal/deploy: ACP creates a Vercel deployment of one commit as a metered hosted build.

Vercel, GitHub verification and provider evidence are faked; the ledger is the in-process MemoryLedger.
Nothing here touches the network or a real credential.
"""
import sys
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).parent))
import gateway  # noqa: E402
import metering  # noqa: E402
import providers  # noqa: E402
from test_gateway_metering import (COORDINATOR, LANE, NOW, OWNER, REPO, SHA, env, evidence, fresh,  # noqa: E402
                                   request, verifier)

PROJECT = {"id": "prj_widget", "name": "widget",
           "repository": {"owner": OWNER, "name": REPO, "production_branch": "main", "repo_id": "123"}}
MADE = {"deployment_id": "dpl_new", "url": "https://widget-abc.vercel.app", "state": "QUEUED",
        "inspector_url": None}


def body(**overrides):
    out = {"repository": {"owner": OWNER, "name": REPO}, "sha": SHA, "target": "preview",
           "ref": "refs/heads/feature", "reason": "preview the feature branch for review"}
    out.update(overrides)
    return {k: v for k, v in out.items() if v is not None}


class Vercel:
    """Records creates; `live` is what Vercel already has for the commit."""

    def __init__(self, live=None, fail=None):
        self.live, self.fail, self.created = live, fail, []

    def find(self, project_id, sha, target, team_id=None):
        return self.live

    def create(self, project, sha, branch, target, team_id=None):
        if self.fail:
            raise self.fail
        self.created.append({"project": project["id"], "sha": sha, "branch": branch, "target": target})
        return dict(MADE)


def deploy(payload, caller, vercel, provide=None, ledger=None):
    ledger = ledger if ledger is not None else metering.MemoryLedger()
    with patch.object(providers, "vercel_project", lambda pid, now=None, team_id=None, fresh=False: dict(PROJECT)), \
            patch.object(providers, "vercel_find_deployment", vercel.find), \
            patch.object(providers, "vercel_create_deployment", vercel.create), \
            patch.object(gateway, "github_evidence", verifier()), \
            patch.object(gateway, "provider_evidence", provide or evidence()):
        return gateway.request_deploy(payload, caller, now=NOW, ledger=ledger), ledger


def refused(fn, status, code):
    try:
        fn()
    except gateway.GatewayError as exc:
        assert exc.status == status and exc.code == code, (exc.status, exc.code, exc.detail)
        return exc
    raise AssertionError(f"expected {status} {code}")


def test_a_lane_gets_a_preview_built_and_counted():
    with env():
        fresh()
        vercel = Vercel()
        out, ledger = deploy(body(), LANE, vercel)
    assert out["decision"] == "ALLOW", out
    assert vercel.created == [{"project": "prj_widget", "sha": SHA, "branch": "feature", "target": "preview"}]
    assert out["deployments"][0]["url"] == MADE["url"] and out["deployments"][0]["existing"] is False
    assert ledger.ledger_count(metering.budget_day(NOW), ["hosted_build"]) == 1


def test_a_live_deployment_of_the_commit_is_returned_not_built_again():
    live = {"deployment_id": "dpl_old", "url": "https://widget-old.vercel.app", "state": "READY",
            "inspector_url": None}
    with env():
        fresh()
        vercel = Vercel(live=live)
        out, ledger = deploy(body(), LANE, vercel)
    assert out["reason"] == "ALREADY_DEPLOYED" and out["deployments"][0]["deployment_id"] == "dpl_old", out
    assert vercel.created == [] and ledger.ledger_count(metering.budget_day(NOW), ["hosted_build"]) == 0


def test_rebuild_builds_a_deployed_commit_again_and_counts_it():
    live = {"deployment_id": "dpl_old", "url": "https://widget-old.vercel.app", "state": "READY", "inspector_url": None}
    with env():
        fresh()
        vercel = Vercel(live=live)
        out, ledger = deploy(body(rebuild=True), LANE, vercel)
        refused(lambda: deploy(body(rebuild="yes"), LANE, Vercel()), 400, "INVALID_REQUEST")
    assert out["decision"] == "ALLOW" and len(vercel.created) == 1, out
    assert out["deployments"][0]["existing"] is False
    assert ledger.ledger_count(metering.budget_day(NOW), ["hosted_build"]) == 1


def test_production_needs_a_coordinator():
    with env():
        fresh()
        vercel = Vercel()
        out, _ = deploy(body(target="production", ref=None), LANE, vercel)
    assert out["decision"] == "AUTH_REQUIRED" and out["reason"] == "OWNER_REQUIRED", out
    assert vercel.created == []


def test_production_ships_only_a_merged_commit():
    unmerged = {"sha": SHA, "branch": "main", "merged": False, "checks": {"failed": [], "pending": []},
                "production": []}

    def provide(action, policy_body, claim, context):
        out = evidence()(action, policy_body, claim, context)
        return {**out, "release": unmerged}
    with env():
        fresh()
        vercel = Vercel()
        out, _ = deploy(body(target="production", ref=None), COORDINATOR, vercel, provide=provide)
    assert out["decision"] == "DENY" and out["reason"] == "NOT_ON_PRODUCTION_BRANCH", out
    assert vercel.created == []


def test_a_coordinator_gets_production_built_from_the_production_branch():
    with env():
        fresh()
        vercel = Vercel()
        out, _ = deploy(body(target="production", ref=None), COORDINATOR, vercel)
        refused(lambda: deploy(body(target="production", ref="refs/heads/feature"), COORDINATOR, Vercel()),
                400, "INVALID_REQUEST")
    assert out["decision"] == "ALLOW", out
    assert vercel.created[0]["branch"] == "main" and vercel.created[0]["target"] == "production"


def test_scope_governance_and_shape_are_checked_first():
    with env():
        fresh()
        other = {"kind": "lane", "id": "lane-b", "repos": [f"{OWNER}/Other"]}
        refused(lambda: deploy(body(), other, Vercel()), 403, "CALLER_OUT_OF_SCOPE")
        refused(lambda: deploy(body(), {"kind": "runner", "id": "mac-1", "repos": [f"{OWNER}/*"]}, Vercel()),
                403, "CALLER_OUT_OF_SCOPE")
        refused(lambda: deploy(body(repository={"owner": OWNER, "name": "Ungoverned"}),
                               {"kind": "coordinator", "id": "c", "repos": [f"{OWNER}/*"]}, Vercel()),
                404, "REPOSITORY_NOT_GOVERNED")
        refused(lambda: deploy(body(ref=None), LANE, Vercel()), 400, "INVALID_REQUEST")
        refused(lambda: deploy(body(sha="abc"), LANE, Vercel()), 400, "INVALID_REQUEST")
        refused(lambda: deploy(body(target="staging"), LANE, Vercel()), 400, "INVALID_REQUEST")
        refused(lambda: deploy({**body(), "extra": 1}, LANE, Vercel()), 400, "INVALID_REQUEST")


def test_a_failed_create_says_the_build_was_counted():
    with env():
        fresh()
        vercel = Vercel(fail=providers.ProviderError("vercel", "UNAVAILABLE", "HTTP 400"))
        exc = refused(lambda: deploy(body(), LANE, vercel), 502, "DEPLOY_NOT_CREATED")
    assert "counted" in exc.detail and "reuses" in exc.remedy


def test_a_conflict_with_a_concurrent_request_is_asked_again():
    import contextlib
    import postgres_store
    opened = []

    @contextlib.contextmanager
    def transaction():
        opened.append(1)
        if len(opened) == 2:        # the decision's first attempt conflicts (rolled back, nothing recorded)
            raise postgres_store.StorageError("database transaction failed SQLSTATE 40001", sqlstate="40001")
        yield
    with env():
        fresh()
        vercel = Vercel()
        with patch.object(providers, "vercel_project", lambda pid, now=None, team_id=None, fresh=False: dict(PROJECT)), \
                patch.object(providers, "vercel_find_deployment", vercel.find), \
                patch.object(providers, "vercel_create_deployment", vercel.create), \
                patch.object(gateway, "github_evidence", verifier()), \
                patch.object(gateway, "provider_evidence", evidence()):
            out = gateway.request_deploy(body(), LANE, now=NOW, transaction=transaction,
                                         ledger=metering.MemoryLedger())
    assert out["decision"] == "ALLOW" and len(opened) == 3 and len(vercel.created) == 1, (out, opened)


def test_a_project_linked_elsewhere_is_refused_as_not_connected():
    def provide(action, policy_body, claim, context):
        return evidence(builds=[{"provider": "vercel", "project": "widget", "would_build": False,
                                 "why": "the Vercel project is not connected to this repository"}])(
            action, policy_body, claim, context)
    with env():
        fresh()
        vercel = Vercel()
        out, _ = deploy(body(), LANE, vercel, provide=provide)
    assert out["decision"] == "DENY" and out["reason"] == "PROVIDER_NOT_CONNECTED", out
    assert "Link widget" in out["remedy"] and vercel.created == []


def test_acp_deploy_reads_the_project_link_past_the_cache():
    raw = {"id": "prj_widget", "name": "widget",
           "link": {"type": "github", "org": OWNER, "repo": "Old", "repoId": 1, "productionBranch": "main"}}
    with patch.dict("os.environ", {"ACP_VERCEL_TOKEN": "v-token"}):
        providers._CACHE.clear()
        providers.vercel_project("prj_widget", NOW, fetch=lambda *a, **k: raw)
        raw["link"] = {**raw["link"], "repo": REPO, "repoId": 2}       # relinked since
        cached = providers.vercel_project("prj_widget", NOW + 1, fetch=lambda *a, **k: raw)
        fresh_read = providers.vercel_project("prj_widget", NOW + 2, fetch=lambda *a, **k: raw, fresh=True)
    assert cached["repository"]["name"] == "Old" and fresh_read["repository"]["name"] == REPO


def test_authorize_refuses_acp_deploy_from_outside():
    with env():
        fresh()
        refused(lambda: gateway.authorize(request(trigger="acp_deploy"), verifier=verifier(), now=NOW,
                                          caller=COORDINATOR, provider_evidence=evidence(),
                                          ledger=metering.MemoryLedger()), 400, "INVALID_REQUEST")


# ---- providers --------------------------------------------------------------
def test_acp_deploy_builds_even_with_git_builds_off_but_only_from_the_connected_repository():
    off = {"git": {"deploymentEnabled": False}}
    claim = {"owner": OWNER, "name": REPO}
    assert providers.vercel_would_build(PROJECT, off, claim, "main", "acp_deploy")[0] is True
    assert providers.vercel_would_build(PROJECT, off, claim, "main", "push")[0] is False
    elsewhere = {**PROJECT, "repository": {"owner": OWNER, "name": "Other", "repo_id": "9"}}
    assert providers.vercel_would_build(elsewhere, off, claim, "main", "acp_deploy")[0] is False


def test_create_deployment_names_the_git_source_and_target():
    asked = []

    def fetch(provider, url, token, body=None):
        asked.append((url, body))
        return {"id": "dpl_9", "url": "widget-9.vercel.app", "readyState": "QUEUED",
                "inspectorUrl": "https://vercel.com/i/9"}
    with patch.dict("os.environ", {"ACP_VERCEL_TOKEN": "v-token"}):
        made = providers.vercel_create_deployment(PROJECT, SHA, "main", "production", "team_1", fetch=fetch)
        preview = providers.vercel_create_deployment(PROJECT, SHA, "feature", "preview", None, fetch=fetch)
    url, sent = asked[0]
    assert url.startswith("https://api.vercel.com/v13/deployments?") and "teamId=team_1" in url, url
    assert sent == {"name": "widget", "project": "prj_widget", "target": "production",
                    "gitSource": {"type": "github", "repoId": "123", "ref": "main", "sha": SHA}}, sent
    assert "target" not in asked[1][1] and preview["state"] == "QUEUED"
    assert made == {"deployment_id": "dpl_9", "url": "https://widget-9.vercel.app", "state": "QUEUED",
                    "inspector_url": "https://vercel.com/i/9"}
    try:
        providers.vercel_create_deployment({**PROJECT, "repository": {"owner": OWNER, "name": REPO}}, SHA, "main",
                                           "preview", fetch=fetch)
        raise AssertionError("created a deployment without a repository id")
    except providers.ProviderError as exc:
        assert exc.kind == "DIVERGED"


def test_find_deployment_checks_the_commit_and_skips_dead_ones():
    rows = [{"uid": "dpl_a", "url": "a.vercel.app", "state": "ERROR", "meta": {"githubCommitSha": SHA}},
            {"uid": "dpl_b", "url": "b.vercel.app", "state": "READY", "meta": {"githubCommitSha": "f" * 40}},
            {"uid": "dpl_c", "url": "c.vercel.app", "state": "BUILDING", "meta": {"githubCommitSha": SHA}}]

    def fetch(provider, url, token, body=None):
        assert "projectId=prj_widget" in url and "target=preview" in url and f"sha={SHA}" in url, url
        return {"deployments": rows}
    with patch.dict("os.environ", {"ACP_VERCEL_TOKEN": "v-token"}):
        found = providers.vercel_find_deployment("prj_widget", SHA, "preview", fetch=fetch)
        none = providers.vercel_find_deployment("prj_widget", SHA, "preview", fetch=lambda *a, **k: {"deployments": rows[:2]})
    assert found["deployment_id"] == "dpl_c" and found["state"] == "BUILDING", found
    assert none is None


def test_the_project_reports_its_repository_id():
    raw = {"id": "prj_widget", "name": "widget",
           "link": {"type": "github", "org": OWNER, "repo": REPO, "repoId": 123, "productionBranch": "main"}}
    with patch.dict("os.environ", {"ACP_VERCEL_TOKEN": "v-token"}):
        providers._CACHE.clear()
        project = providers.vercel_project("prj_widget", NOW, fetch=lambda *a, **k: raw)
    assert project["repository"]["repo_id"] == "123"


if __name__ == "__main__":
    fns = [v for k, v in sorted(globals().items()) if k.startswith("test_")]
    for fn in fns:
        fn()
        print("  ok", fn.__name__)
    print(f"{len(fns)} deploy tests passed")
