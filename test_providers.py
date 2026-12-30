"""Provider evidence and the posture report, against recorded response fixtures.

Each fixture has the documented shape of the provider's response (Vercel REST v9/v7,
Railway GraphQL v2, GitHub REST). A fake fetch serves them; nothing touches the network.
"""
import base64, json, os, sys
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).parent))
import posture  # noqa: E402
import providers  # noqa: E402

SHA = "c" * 40
NOW = 1_800_000_000.0                       # 2027-01-15T08:00:00Z
DAY = "2027-01-15"
CLAIM = {"owner": "Example-Org", "name": "Widget"}

VERCEL_PROJECT = {
    "id": "prj_widget", "name": "widget", "framework": None, "rootDirectory": None,
    "commandForIgnoringBuildStep": None,
    "link": {"type": "github", "org": "Example-Org", "repo": "Widget", "repoId": 123, "productionBranch": "main"},
    "gitProviderOptions": {"createDeployments": "enabled"},
    "resourceConfig": {"buildMachineType": "standard", "buildMachineSelection": "elastic",
                       "elasticConcurrencyEnabled": True},
}
VERCEL_DEPLOYMENTS = {"deployments": [
    {"uid": "dpl_1", "created": int(NOW * 1000) - 1000, "target": "production", "source": "git"},
    {"uid": "dpl_2", "created": int(NOW * 1000) - 2000, "target": None, "source": "git"},
    {"uid": "dpl_3", "created": int((NOW - 86400) * 1000), "target": None, "source": "cli"},
], "pagination": {"count": 3, "next": None, "prev": None}}

VERCEL_DEPLOYMENT_DETAIL = {"uid": "dpl_1", "resourceConfig": {"buildMachine": {
    "cores": 4, "memory": 8192, "purchaseType": "standard", "machineSelectionType": "elastic",
    "selectionSource": "elastic-algorithm", "defaultPurchaseType": "standard"}}}

RAILWAY_PROJECT = {"data": {"project": {
    "id": "a3dbbfc5-3fe7-4365-a754-9a7856766f05", "name": "agent-control-plane",
    "workspaceId": "75016e16-34ac-462d-b2e3-22312c398829",
    "services": {"edges": [{"node": {"id": "b2f28e52-a113-41c5-b29f-6dcb6a54d3aa", "name": "acp-gateway",
                                     "serviceInstances": {"edges": [{"node": {
                                         "environmentId": "dac18c6b-a1ce-485b-b3a4-a8949dc5ad6e",
                                         "source": {"repo": None, "image": None}}}]}}}]},
    "deploymentTriggers": {"edges": [{"node": {"id": "t1", "branch": "main", "repository": "Example-Org/Widget",
                                               "provider": "github",
                                               "serviceId": "b2f28e52-a113-41c5-b29f-6dcb6a54d3aa",
                                               "environmentId": "dac18c6b-a1ce-485b-b3a4-a8949dc5ad6e"}}]},
    "deployments": {"edges": [{"node": {"id": "d1", "status": "CRASHED", "createdAt": "2027-01-15T07:00:00.000Z",
                                        "serviceId": "b2f28e52-a113-41c5-b29f-6dcb6a54d3aa"}}]},
}}}
RAILWAY_LIMIT = {"data": {"workspace": {"id": "w", "customer": {"usageLimit": {
    "hardLimit": None, "softLimit": 20, "isOverLimit": False}}}}}

CI_UNBOUNDED = """
name: ci
on: push
jobs:
  test:
    runs-on: ubuntu-latest
    steps: [{run: make test}]
"""
CI_BOUNDED = """
name: ci
on:
  pull_request:
  push:
    branches: [main]
    paths-ignore: ['docs/**']
concurrency:
  group: ${{ github.workflow }}-${{ github.ref }}
  cancel-in-progress: true
jobs:
  test:
    runs-on: ubuntu-latest
    timeout-minutes: 15
    strategy: {matrix: {py: ['3.12', '3.13']}}
    steps: [{run: make test}]
  release:
    uses: ./.github/workflows/release.yml
"""


def content(text):
    return {"type": "file", "encoding": "base64", "content": base64.b64encode(text.encode()).decode()}


class Fake:
    """Serves fixtures by URL; records what was asked; refuses anything unexpected."""

    def __init__(self, routes):
        self.routes, self.calls = routes, []

    def __call__(self, provider, url, token, body=None, method=None):
        assert token, "a provider call was made without a credential"
        self.calls.append((provider, url, body["query"].split("(")[0].split()[-1] if body else None))
        for needle, response in self.routes.items():
            if needle in url or (body and needle in body["query"]):
                if isinstance(response, Exception):
                    raise response
                return response
        raise providers.ProviderError(provider, "UNAVAILABLE", "HTTP 404")


def creds():
    return patch.dict(os.environ, {"ACP_VERCEL_TOKEN": "v-token", "ACP_RAILWAY_TOKEN": "r-token"})


def fresh():
    providers._CACHE.clear()


def github_routes(workflow=CI_BOUNDED, vercel_json=None, open_pulls=()):
    routes = {"/contents/.github/workflows?ref=": [{"type": "file", "path": ".github/workflows/ci.yml"},
                                                   {"type": "file", "path": ".github/workflows/README.md"}],
              "/contents/.github/workflows/ci.yml?ref=": content(workflow),
              "/pulls?state=open": [{"number": n, "base": {"ref": base}} for n, base in enumerate(open_pulls, 1)]}
    if vercel_json is not None:
        routes["/contents/vercel.json?ref="] = content(json.dumps(vercel_json))
    return routes


POLICY = {"repository": {"owner": "Example-Org", "name": "Widget"},
          "metered": {"production_branches": ["main"],
                      "providers": {"vercel": {"project_ids": ["prj_widget"]},
                                    "railway": {"project_id": "a3dbbfc5-3fe7-4365-a754-9a7856766f05",
                                                "service_ids": ["b2f28e52-a113-41c5-b29f-6dcb6a54d3aa"]}}}}


# ---- transport -------------------------------------------------------------
def test_hosts_are_allowlisted_and_credentials_required():
    for url in ("https://evil.example/x", "http://api.vercel.com/x"):
        try:
            providers._fetch("vercel", url, "t")
        except providers.ProviderError as exc:
            assert exc.kind == "UNAVAILABLE" and "allowlisted" in exc.detail
        else:
            raise AssertionError(url)
    try:
        providers._fetch("vercel", "https://api.vercel.com/v9/projects/x", "")
    except providers.ProviderError as exc:
        assert "credential" in exc.detail
    else:
        raise AssertionError("no token should not call")


def test_railway_queries_are_allowlisted():
    try:
        providers._railway("query { me { email } }", {}, Fake({}))
    except providers.ProviderError as exc:
        assert "allowlisted" in exc.detail
    else:
        raise AssertionError("a free-form query must not be sent")


# ---- Vercel ------------------------------------------------------------------
def test_vercel_project_is_normalised():
    with creds():
        fresh()
        project = providers.vercel_project("prj_widget", NOW, Fake({"/v9/projects/prj_widget": VERCEL_PROJECT}))
        assert project["repository"] == {"owner": "Example-Org", "name": "Widget", "production_branch": "main",
                                         "repo_id": "123"}
        assert project["build_machine_selection"] == "elastic" and project["elastic_concurrency"] is True


def test_each_policy_reads_vercel_in_its_own_team():
    with creds(), patch.dict(os.environ, {"ACP_VERCEL_TEAM_ID": "team_default"}):
        fresh()
        fake = Fake({**github_routes(), "/v9/projects/": VERCEL_PROJECT, "/v7/deployments": VERCEL_DEPLOYMENTS})
        policy = {"repository": POLICY["repository"],
                  "metered": {"providers": {"vercel": {"project_ids": ["prj_widget"], "team_id": "team_other"}}}}
        providers.build_evidence("hosted_build", policy, CLAIM,
                                 {"trigger": "push", "ref": "refs/heads/feature", "new_sha": SHA}, token_for, NOW, fake)
        providers.posture_snapshot(policy, token_for, NOW, fake)
        vercel_urls = [url for provider, url, _ in fake.calls if provider == "vercel"]
        assert vercel_urls and all("teamId=team_other" in url for url in vercel_urls), vercel_urls
        fresh()
        fake = Fake({"/v9/projects/": VERCEL_PROJECT})
        providers.vercel_project("prj_widget", NOW, fake)
        assert "teamId=team_default" in fake.calls[0][1]


def test_vercel_divergence_is_reported_not_guessed():
    with creds():
        for broken in ({**VERCEL_PROJECT, "gitProviderOptions": {"createDeployments": "sometimes"}},
                       {k: v for k, v in VERCEL_PROJECT.items() if k != "id"},
                       {**VERCEL_PROJECT, "resourceConfig": {"buildMachineType": "quantum"}}):
            fresh()
            try:
                providers.vercel_project("prj_widget", NOW, Fake({"/v9/projects/": broken}))
            except providers.ProviderError as exc:
                assert exc.kind == "DIVERGED", exc.detail
            else:
                raise AssertionError(broken)


def test_an_elastic_build_machine_is_read_not_refused():
    # Vercel reports buildMachineType "elastic" (with elasticBuildMachine) for projects on elastic selection.
    elastic = {**VERCEL_PROJECT, "resourceConfig": {"buildMachineSelection": "elastic", "buildMachineType": "elastic",
                                                    "elasticBuildMachine": {"cores": 4, "memory": 8192,
                                                                            "label": "standard"}}}
    with creds():
        fresh()
        project = providers.vercel_project("prj_widget", NOW, Fake({"/v9/projects/": elastic}))
    assert project["build_machine_type"] == "elastic" and project["build_machine_selection"] == "elastic"


def test_vercel_would_build_rules():
    with creds():
        fresh()
        project = providers.vercel_project("prj_widget", NOW, Fake({"/v9/projects/": VERCEL_PROJECT}))
    assert providers.vercel_would_build(project, None, CLAIM, "feature", "push")[0] is True
    assert providers.vercel_would_build(project, {"git": {"deploymentEnabled": {"feature*": False}}},
                                        CLAIM, "feature-x", "push")[0] is False
    assert providers.vercel_would_build(project, {"git": {"deploymentEnabled": False}}, CLAIM, "main", "push")[0] is False
    # GitHub Deployment records off does not stop builds
    assert providers.vercel_would_build({**project, "create_deployments": "disabled"}, None, CLAIM, "x", "push")[0] is True
    assert providers.vercel_would_build(project, None, {"owner": "Other", "name": "Repo"}, "x", "push")[0] is False
    assert providers.vercel_would_build({**project, "create_deployments": "disabled"}, None, CLAIM, "x", "cli_deploy")[0]


def test_vercel_deployments_are_counted_per_day():
    with creds():
        counts = providers.vercel_deployments_per_day("prj_widget", now=NOW,
                                                      fetch=Fake({"/v7/deployments": VERCEL_DEPLOYMENTS}))
        assert counts[DAY] == 2 and counts["2027-01-14"] == 1


# ---- Railway -----------------------------------------------------------------
def test_railway_project_triggers_and_limits():
    with creds():
        fresh()
        fake = Fake({"AcpProject": RAILWAY_PROJECT, "AcpLimit": RAILWAY_LIMIT})
        project = providers.railway_project("a3dbbfc5-3fe7-4365-a754-9a7856766f05", NOW, fake)
        assert project["triggers"][0]["branch"] == "main" and project["deployments_per_day"][DAY] == 1
        assert providers.railway_would_build(project, set(), CLAIM, "main", "push")[0] is True
        assert providers.railway_would_build(project, set(), CLAIM, "feature", "push")[0] is False
        assert providers.railway_would_build(project, set(), CLAIM, "feature", "railway_up")[0] is True
        assert providers.railway_usage_limit("w", NOW, fake)["hard_limit"] is None
        assert all("variables" not in (call[2] or "") for call in fake.calls)


def test_railway_unknown_status_diverges():
    broken = json.loads(json.dumps(RAILWAY_PROJECT))
    broken["data"]["project"]["deployments"]["edges"][0]["node"]["status"] = "EXPLODED"
    with creds():
        fresh()
        try:
            providers.railway_project("p", NOW, Fake({"AcpProject": broken}))
        except providers.ProviderError as exc:
            assert exc.kind == "DIVERGED"
        else:
            raise AssertionError("unknown status must diverge")


def test_railway_graphql_errors_are_unavailable():
    with creds():
        fresh()
        try:
            providers.railway_project("p", NOW, Fake({"AcpProject": {"errors": [{"message": "Not Authorized"}]}}))
        except providers.ProviderError as exc:
            assert exc.kind == "UNAVAILABLE"
        else:
            raise AssertionError("GraphQL errors must not pass as evidence")


# ---- GitHub Actions -----------------------------------------------------------
def test_workflow_analysis():
    unbounded = providers.analyse_workflow("ci.yml", CI_UNBOUNDED)
    assert unbounded["jobs_without_timeout"] == ["test"] and not unbounded["has_concurrency"]
    assert providers.workflow_runs_on(unbounded, "push", "anything")[0] is True
    bounded = providers.analyse_workflow("ci.yml", CI_BOUNDED)
    assert bounded["jobs_without_timeout"] == [] and bounded["has_concurrency"] and bounded["matrix_jobs"] == ["test"]
    assert providers.workflow_runs_on(bounded, "push", "feature")[0] is False
    runs, why = providers.workflow_runs_on(bounded, "push", "main")
    assert runs and "path filter" in why
    assert providers.workflow_runs_on(bounded, "workflow_dispatch", "main")[0] is False
    assert providers.analyse_workflow("bad.yml", "on: [push\n")["parse_error"]


def test_branch_patterns_follow_github():
    assert providers._branch_matches(["release/*"], "release/1")
    assert not providers._branch_matches(["release/*"], "release/1/hotfix")
    assert providers._branch_matches(["release/**"], "release/1/hotfix")
    assert not providers._branch_matches(["**", "!main"], "main")


def test_branch_pattern_grammar_and_fail_closed():
    m = providers._branch_matches
    assert m(["feature/[0-9]*"], "feature/1x") and not m(["feature/[0-9]*"], "feature/x1")
    assert m(["feature/[a-c]"], "feature/b") and not m(["feature/[a-c]"], "feature/d")
    assert m(["rel?"], "re") and m(["rel?"], "rel") and not m(["rel?"], "rell") and not m(["rel?"], "rele")
    assert m(["v1+"], "v111") and not m(["v1+"], "v") and not m(["v1+"], "v12")
    assert m(["a\\*b"], "a*b") and not m(["a\\*b"], "axb")
    assert m(["*"], "main") and not m(["*"], "a/b")
    for bad in ("[abc", "[!a]", "?x", "a\\", "[]", "[z-a]"):
        try:
            m([bad], "x")
        except providers._UnsupportedPattern:
            continue
        raise AssertionError(f"{bad!r} must be unsupported")
    doc = lambda key, pat: providers.analyse_workflow("w.yml", f"on:\n  push:\n    {key}: ['{pat}']\njobs: {{}}\n")
    assert providers.workflow_runs_on(doc("branches", "[oops"), "push", "main")[0] is True
    assert providers.workflow_runs_on(doc("branches-ignore", "[oops"), "push", "main")[0] is True
    assert providers.workflow_runs_on(doc("branches", "feature/[0-9]*"), "push", "feature/1x")[0] is True


def test_branch_pattern_matching_is_linear():
    import time as _t
    start = _t.monotonic()
    assert not providers._branch_matches(["a*a*a*a*a*a*a*a*b"], "a" * 500)
    assert not providers._branch_matches(["a+a+a+a+a+a+a+a+b"], "a" * 500)
    assert _t.monotonic() - start < 1.0


def test_workflow_yaml_aliases_are_refused():
    doc = "a0: &a0 [x, y]\n" + "".join(f"a{i}: &a{i} [*a{i-1}, *a{i-1}]\n" for i in range(1, 41))
    bomb = providers.analyse_workflow("w.yml", doc + "on: [*a40]\njobs: {}\n")
    assert bomb["parse_error"]
    assert providers.workflow_runs_on(bomb, "push", "main")[0] is True
    assert providers.analyse_workflow("w.yml", "base: &b {x: 1}\non: push\nj: *b\n")["parse_error"]


def test_workflow_triggers_and_patterns_must_be_scalars():
    assert providers.analyse_workflow("w.yml", "on: [push, [nested]]\njobs: {}\n")["parse_error"]
    nested = providers.analyse_workflow("w.yml", "on:\n  push:\n    branches: [[a]]\njobs: {}\n")
    assert providers.workflow_runs_on(nested, "push", "main")[0] is True


# ---- composition ---------------------------------------------------------------
def token_for(owner):
    return "gh-token"


def test_build_evidence_for_a_feature_push():
    with creds():
        fresh()
        fake = Fake({**github_routes(), "/v9/projects/": VERCEL_PROJECT, "AcpProject": RAILWAY_PROJECT})
        seen = providers.build_evidence("hosted_build", POLICY, CLAIM,
                                        {"trigger": "push", "ref": "refs/heads/feature", "new_sha": SHA},
                                        token_for, NOW, fake)
        assert seen["available"]
        by = {b["provider"]: b["would_build"] for b in seen["builds"]}
        assert by == {"vercel": True, "railway": False, "github_actions": False}, seen["builds"]
        assert len(seen["digest"]) == 64


PR_ONLY = """
on:
  pull_request:
    branches: [main]
concurrency: {group: ci, cancel-in-progress: true}
jobs:
  test: {runs-on: ubuntu-latest, timeout-minutes: 10, steps: [{run: make test}]}
"""


def actions_build(workflow, open_pulls=(), ref="refs/heads/feature"):
    with creds():
        fresh()
        fake = Fake(github_routes(workflow, open_pulls=open_pulls))
        policy = {"repository": POLICY["repository"], "metered": {"production_branches": ["main"], "providers": {}}}
        seen = providers.build_evidence("hosted_build", policy, CLAIM, {"trigger": "push", "ref": ref, "new_sha": SHA},
                                        token_for, NOW, fake)
        assert seen["available"], seen
        return next(b for b in seen["builds"] if b["provider"] == "github_actions"), fake


def test_a_push_to_a_branch_with_an_open_pull_request_counts_its_pull_request_runs():
    build, fake = actions_build(PR_ONLY, open_pulls=["main"])
    assert build["would_build"] and "pull_request for the open pull request into main" in build["why"], build
    asked = [url for _, url, _ in fake.calls if "/pulls?" in url]
    assert asked and "head=Example-Org:feature" in asked[0], asked
    quiet, _ = actions_build(PR_ONLY)
    assert not quiet["would_build"], "no open pull request, so the push starts no pull_request run"


def test_pull_request_filters_and_types_decide_whether_a_push_runs_it():
    other_base, _ = actions_build(PR_ONLY, open_pulls=["release/1"])
    assert not other_base["would_build"], "the branches filter applies to the pull request's base"
    opened_only = PR_ONLY.replace("    branches: [main]", "    types: [opened]")
    no_sync, _ = actions_build(opened_only, open_pulls=["main"])
    assert not no_sync["would_build"], "a push to an open pull request is a synchronize event"
    target = PR_ONLY.replace("pull_request:", "pull_request_target:")
    on_target, _ = actions_build(target, open_pulls=["main"])
    assert on_target["would_build"] and "pull_request_target" in on_target["why"], on_target


def test_open_pull_requests_are_read_only_when_a_workflow_could_run_on_one():
    push_only = PR_ONLY.replace("pull_request:\n    branches: [main]", "push:\n    branches: [main]")
    _, fake = actions_build(push_only, open_pulls=["main"])
    assert not [url for _, url, _ in fake.calls if "/pulls?" in url], "no pull_request trigger, no extra call"


def pull_request_build(workflow, base="refs/heads/main", event="opened"):
    with creds():
        fresh()
        fake = Fake(github_routes(workflow))
        policy = {"repository": POLICY["repository"], "metered": {"production_branches": ["main"], "providers": {}}}
        seen = providers.build_evidence("hosted_build", policy, CLAIM,
                                        {"trigger": "pull_request", "ref": "refs/heads/feature", "new_sha": SHA,
                                         "base_ref": base, "pr_event": event}, token_for, NOW, fake)
        assert seen["available"], seen
        builds = [b for b in seen["builds"] if b["provider"] != "github_actions"]
        assert not builds, "opening a pull request builds no Vercel or Railway deployment"
        return next(b for b in seen["builds"] if b["provider"] == "github_actions"), fake


def test_opening_a_pull_request_counts_the_pull_request_runs_it_starts():
    build, fake = pull_request_build(PR_ONLY)
    assert build["would_build"] and "pull_request (opened) for a pull request into main" in build["why"], build
    assert not [url for _, url, _ in fake.calls if "/pulls?" in url], "the base is in the request, not read"
    reopened, _ = pull_request_build(PR_ONLY, event="reopened")
    assert reopened["would_build"], reopened
    other_base, _ = pull_request_build(PR_ONLY, base="refs/heads/release/1")
    assert not other_base["would_build"] and "release/1" in other_base["why"], other_base


def test_marking_a_draft_ready_runs_only_workflows_that_list_ready_for_review():
    default, _ = pull_request_build(PR_ONLY, event="ready_for_review")
    assert not default["would_build"], "ready_for_review is not among GitHub's default pull_request types"
    listed = PR_ONLY.replace("    branches: [main]", "    branches: [main]\n    types: [opened, ready_for_review]")
    ready, _ = pull_request_build(listed, event="ready_for_review")
    assert ready["would_build"], ready
    no_open, _ = pull_request_build(listed.replace("opened, ", ""))
    assert not no_open["would_build"], "types without opened: opening the pull request runs nothing"


def test_jobs_on_self_hosted_runners_use_no_hosted_minutes():
    self_hosted = PR_ONLY.replace("runs-on: ubuntu-latest", "runs-on: [self-hosted, linux, titan]")
    build, _ = pull_request_build(self_hosted)
    assert not build["would_build"] and "self-hosted" in build["why"], build
    pushed, _ = actions_build(self_hosted.replace("pull_request:", "push:"), ref="refs/heads/main")
    assert not pushed["would_build"], pushed
    labels = PR_ONLY.replace("runs-on: ubuntu-latest", "runs-on: {labels: [self-hosted, linux]}")
    assert not pull_request_build(labels)[0]["would_build"]
    for hosted in ("runs-on: titan", "runs-on: {group: titan-runners}", "runs-on: ${{ matrix.os }}",
                   "runs-on: [ubuntu-latest]"):
        build, _ = pull_request_build(PR_ONLY.replace("runs-on: ubuntu-latest", hosted))
        assert build["would_build"], f"{hosted} may be a GitHub-hosted or larger runner, so it counts"
    mixed = PR_ONLY.replace("jobs:\n", "jobs:\n  lint: {runs-on: [self-hosted], timeout-minutes: 5, steps: [{run: l}]}\n")
    assert pull_request_build(mixed)[0]["would_build"], "one hosted job is enough to bill"


def test_runs_in_a_public_repository_on_standard_runners_are_free_and_not_counted():
    def build(workflow, private):
        with creds():
            fresh()
            routes = {**github_routes(workflow), "/repos/Example-Org/Widget": {"private": private}}
            policy = {"repository": POLICY["repository"], "metered": {"production_branches": ["main"], "providers": {}}}
            seen = providers.build_evidence("hosted_build", policy, CLAIM,
                                            {"trigger": "pull_request", "ref": "refs/heads/feature", "new_sha": SHA,
                                             "base_ref": "refs/heads/main", "pr_event": "opened"}, token_for, NOW,
                                            Fake(routes))
            return next(b for b in seen["builds"] if b["provider"] == "github_actions")
    public = build(PR_ONLY, private=False)
    assert not public["would_build"] and "public repository" in public["why"], public
    assert build(PR_ONLY, private=True)["would_build"], "a private repository's run is billed"
    for billed in ("runs-on: macos-latest-xlarge", "runs-on: {group: big}", "runs-on: ${{ matrix.os }}"):
        larger = build(PR_ONLY.replace("runs-on: ubuntu-latest", billed), private=False)
        assert larger["would_build"], f"{billed} may be billed even on a public repository"
    assert build(PR_ONLY.replace("runs-on: ubuntu-latest", "runs-on: macos-15"), private=False)["would_build"] is False


def test_build_evidence_fails_closed_on_any_provider():
    with creds():
        fresh()
        fake = Fake({**github_routes(), "/v9/projects/": providers.ProviderError("vercel", "UNAVAILABLE", "HTTP 503")})
        seen = providers.build_evidence("hosted_build", POLICY, CLAIM,
                                        {"trigger": "push", "ref": "refs/heads/feature", "new_sha": SHA},
                                        token_for, NOW, fake)
        assert seen == {"available": False, "kind": "UNAVAILABLE", "provider": "vercel", "detail": "HTTP 503"}


def test_a_policy_project_vercel_no_longer_has_is_named():
    with creds():
        fresh()
        fake = Fake({**github_routes(), "/v9/projects/": providers.ProviderError("vercel", "UNAVAILABLE", "HTTP 404")})
        seen = providers.build_evidence("hosted_build", POLICY, CLAIM,
                                        {"trigger": "push", "ref": "refs/heads/feature", "new_sha": SHA},
                                        token_for, NOW, fake)
        assert seen["available"] is False and seen["kind"] == "UNAVAILABLE", seen
        assert seen["detail"].startswith("HTTP 404: project prj_") and "deleted or moved" in seen["detail"], seen


def test_vercel_json_branch_rule_is_read_at_the_commit():
    with creds():
        fresh()
        fake = Fake({**github_routes(vercel_json={"git": {"deploymentEnabled": {"main": True, "**": False}}}),
                     "/v9/projects/": VERCEL_PROJECT, "AcpProject": RAILWAY_PROJECT})
        seen = providers.build_evidence("hosted_build", POLICY, CLAIM,
                                        {"trigger": "push", "ref": "refs/heads/feature", "new_sha": SHA},
                                        token_for, NOW, fake)
        assert [b for b in seen["builds"] if b["provider"] == "vercel"][0]["would_build"] is False


# ---- posture ------------------------------------------------------------------
def test_posture_ranks_findings_and_gives_exact_fixes():
    with creds():
        fresh()
        fake = Fake({**github_routes(CI_UNBOUNDED), "/v9/projects/": VERCEL_PROJECT,
                     "/v7/deployments": VERCEL_DEPLOYMENTS, "/v13/deployments/": VERCEL_DEPLOYMENT_DETAIL,
                     "AcpProject": RAILWAY_PROJECT,
                     "AcpLimit": RAILWAY_LIMIT, "/actions/runs": {"total_count": 4, "workflow_runs": []},
                     "/check-runs": {"total_count": 2, "check_runs": [
                         {"name": "ci", "status": "completed", "conclusion": "success", "app": {"slug": "github-actions"}},
                         {"name": "Vercel", "status": "completed", "conclusion": "success", "app": {"slug": "vercel"}}]},
                     "settings/billing/usage": providers.ProviderError("github_actions", "UNAVAILABLE", "HTTP 403")})
        snapshot = providers.posture_snapshot(POLICY, token_for, NOW, fake)
    assert snapshot["errors"] == [], snapshot["errors"]
    assert snapshot["github_actions"]["check_runs"]["by_app"] == {"github-actions": 1, "vercel": 1}
    found = posture.findings(snapshot, ledger_rows=[], day=DAY)
    codes = [f["code"] for f in found]
    for code in ("VERCEL_DEPLOYS_EVERY_PUSH", "VERCEL_LARGE_OR_ELASTIC_MACHINE", "VERCEL_ELASTIC_CONCURRENCY",
                 "UNRECORDED_BUILDS", "RAILWAY_NO_HARD_LIMIT", "RAILWAY_DEPLOYS_ON_PUSH", "GHA_PUSH_ANY_BRANCH",
                 "GHA_NO_TIMEOUT", "GHA_NO_CONCURRENCY", "GHA_SPEND_UNREADABLE", "VERCEL_SPEND_CAP_UNVERIFIED",
                 "VERCEL_BUILD_UNBOUNDED"):
        assert code in codes, (code, codes)
    assert [f["severity"] for f in found] == sorted((f["severity"] for f in found),
                                                    key=posture.SEVERITY_ORDER.__getitem__)
    assert all(f["fix"] for f in found)
    machine = next(f for f in found if f["code"] == "VERCEL_LARGE_OR_ELASTIC_MACHINE")
    assert machine["who"] == "owner"
    ignore = next(f for f in found if f["code"] == "VERCEL_DEPLOYS_EVERY_PUSH")
    assert providers_ignore_semantics(ignore["fix"])
    page = posture.render_html(posture.report([snapshot], [], DAY, {"budget_policy_id": "acp-budgets", "version": 1}))
    assert "<script" not in page and "ACP build posture" in page


def test_posture_flags_a_build_no_timeout_bounds_until_vercel_json_wraps_it():
    project = {"name": "widget", "install_command": "timeout 5m npm ci", "build_command": "next build",
               "vercel_json": {}}
    snapshot = {"repository": "Example-Org/Widget", "vercel": [project], "railway": None,
                "github_actions": {"spend": {"readable": True}}}
    [found] = [f for f in posture.findings(snapshot, [], DAY) if f["code"] == "VERCEL_BUILD_UNBOUNDED"]
    assert "buildCommand has no timeout" in found["problem"] and found["who"] == "agent"
    project["vercel_json"] = {"buildCommand": "timeout 15m next build"}
    assert not [f for f in posture.findings(snapshot, [], DAY) if f["code"] == "VERCEL_BUILD_UNBOUNDED"]


def test_billing_is_read_in_whole_minutes_and_none_until_reported():
    detail = {"id": "dpl_1", "url": "w.vercel.app", "readyState": "READY",
              "duration": {"timeForBilling": 1140000, "cpuTimeForBilling": 2280001},
              "resourceConfig": {"buildMachine": {"cores": 2}}}
    with creds():
        bill = providers.vercel_deployment_billing("dpl_1", fetch=lambda *a, **k: detail)
        running = providers.vercel_deployment_billing("dpl_1", fetch=lambda *a, **k: {
            "id": "dpl_1", "url": "w.vercel.app", "readyState": "BUILDING"})
        try:
            providers.vercel_deployment_billing("dpl_1", fetch=lambda *a, **k: {
                **detail, "duration": {"cpuTimeForBilling": -1}})
        except providers.ProviderError as exc:
            assert exc.kind == "DIVERGED"
        else:
            raise AssertionError("a negative duration is not billing evidence")
    assert bill == {"deployment_id": "dpl_1", "state": "READY", "billable_minutes": 19, "cpu_minutes": 39, "cores": 2}
    assert running["cpu_minutes"] is None and running["billable_minutes"] is None


def test_a_reservation_looks_for_its_deployment_only_since_it_was_made():
    urls = []

    def fetch(provider, url, token, body=None):
        urls.append(url)
        return {"deployments": []}
    with creds():
        providers.vercel_find_deployment("prj_widget", SHA, "preview", fetch=fetch, since=NOW)
        providers.vercel_find_deployment("prj_widget", SHA, "preview", fetch=fetch)
    assert f"since={int(NOW * 1000)}" in urls[0] and "since=" not in urls[1]


def providers_ignore_semantics(fix):
    # Vercel skips a build when the Ignored Build Step exits 0: production must exit 1 (build).
    return '"$VERCEL_ENV" = "production" ]; then exit 1; else exit 0' in fix


def test_railway_triggers_on_one_branch_are_one_finding():
    snapshot = {"repository": "Example-Org/Widget", "vercel": [], "github_actions": {"spend": {"readable": True}},
                "railway": {"name": "widget", "triggers": [
                    {"repository": "Example-Org/Widget", "branch": "main", "service_id": "a", "environment_id": "e"},
                    {"repository": "Example-Org/Widget", "branch": "main", "service_id": "b", "environment_id": "e"}],
                    "usage_limit": {"hard_limit": 50}}}
    found = [f for f in posture.findings(snapshot, [], DAY) if f["code"] == "RAILWAY_DEPLOYS_ON_PUSH"]
    assert len(found) == 1 and "2 service environments" in found[0]["problem"]


def test_last_build_machine_overrides_a_reassuring_setting():
    fixed = {**VERCEL_PROJECT, "resourceConfig": {"buildMachineType": "basic", "buildMachineSelection": "fixed"}}
    with creds():
        fresh()
        fake = Fake({**github_routes(), "/v9/projects/": fixed, "/v7/deployments": VERCEL_DEPLOYMENTS,
                     "/v13/deployments/": VERCEL_DEPLOYMENT_DETAIL})
        snapshot = providers.posture_snapshot({"repository": POLICY["repository"],
                                               "metered": {"providers": {"vercel": {"project_ids": ["prj_widget"]}}}},
                                              token_for, NOW, fake)
    machine = snapshot["vercel"][0]["last_build_machine"]
    assert machine["selection"] == "elastic" and machine["cores"] == 4 and machine["deployment"] == "dpl_1"
    found = [f for f in posture.findings(snapshot, [], DAY) if f["code"] == "VERCEL_LARGE_OR_ELASTIC_MACHINE"]
    assert found and "last build (2027-01-15) ran on 4 cores, elastic" in found[0]["problem"]
    calm = {**VERCEL_DEPLOYMENT_DETAIL, "resourceConfig": {"buildMachine": {
        "cores": 2, "machineSelectionType": "fixed", "purchaseType": "basic", "selectionSource": "project-setting"}}}
    with creds():
        fresh()
        fake = Fake({**github_routes(), "/v9/projects/": fixed, "/v7/deployments": VERCEL_DEPLOYMENTS,
                     "/v13/deployments/": calm})
        snapshot = providers.posture_snapshot({"repository": POLICY["repository"],
                                               "metered": {"providers": {"vercel": {"project_ids": ["prj_widget"]}}}},
                                              token_for, NOW, fake)
    assert "VERCEL_LARGE_OR_ELASTIC_MACHINE" not in [f["code"] for f in posture.findings(snapshot, [], DAY)]
    unknown = {**VERCEL_DEPLOYMENT_DETAIL, "resourceConfig": {"buildMachine": {"machineSelectionType": "quantum"}}}
    with creds():
        fresh()
        try:
            providers.vercel_last_build_machine("prj_widget", NOW, Fake({"/v7/deployments": VERCEL_DEPLOYMENTS,
                                                                         "/v13/deployments/": unknown}))
        except providers.ProviderError as exc:
            assert exc.kind == "DIVERGED"
        else:
            raise AssertionError("unknown selection must diverge")


def test_policy_drift_between_hosts_is_a_finding():
    same = {"policies": [{"policy_id": "a", "version": 2, "signature": "s2", "state": "ACTIVE"}]}
    assert posture.policy_drift(same, same) == []
    behind = {"policies": [{"policy_id": "a", "version": 1, "signature": "s1", "state": "ACTIVE"}]}
    missing = {"policies": []}
    for peer, text in ((behind, "railway: v1 ACTIVE"), (missing, "railway: absent")):
        found = posture.policy_drift(same, peer)
        assert len(found) == 1 and found[0]["code"] == "POLICY_DRIFT" and text in found[0]["problem"]
        assert found[0]["severity"] == "high" and found[0]["fix"]
        assert "ACP_DATABASE_URL" in found[0]["fix"] and "railway variable" not in found[0]["fix"]


def test_recorded_builds_clear_the_unrecorded_finding():
    with creds():
        fresh()
        fake = Fake({**github_routes(), "/v9/projects/": VERCEL_PROJECT, "/v7/deployments": VERCEL_DEPLOYMENTS})
        snapshot = providers.posture_snapshot({"repository": POLICY["repository"],
                                               "metered": {"providers": {"vercel": {"project_ids": ["prj_widget"]}}}},
                                              token_for, NOW, fake)
    rows = [{"counted": True, "provider": "vercel", "resource_owner": "example-org", "resource_name": "widget"}] * 2
    assert "UNRECORDED_BUILDS" not in [f["code"] for f in posture.findings(snapshot, rows, DAY)]


def test_posture_reports_each_provider_error_without_hiding_the_rest():
    with creds():
        fresh()
        fake = Fake({**github_routes(), "/v9/projects/": providers.ProviderError("vercel", "DIVERGED", "x"),
                     "AcpProject": RAILWAY_PROJECT, "AcpLimit": RAILWAY_LIMIT})
        snapshot = providers.posture_snapshot(POLICY, token_for, NOW, fake)
    assert snapshot["railway"] is not None and snapshot["vercel"] == []
    assert any(f["code"] == "PROVIDER_DIVERGED" and f["severity"] == "high"
               for f in posture.findings(snapshot, [], DAY))


# ---- live capacity and the coverage audit -----------------------------------
TEAM_ACTIVITY = {"deployments": [
    {"uid": "d1", "created": int(NOW * 1000) - 1000, "state": "BUILDING", "projectId": "prj_widget", "name": "widget"},
    {"uid": "d2", "created": int(NOW * 1000) - 2000, "state": "READY", "projectId": "prj_other", "name": "other"},
    {"uid": "d3", "created": int(NOW * 1000) - 3000, "readyState": "QUEUED", "name": "other"},
], "pagination": {"next": None}}
TEAM_PROJECTS = {"projects": [
    {"id": "prj_widget", "name": "widget", "link": {"type": "github", "org": "Example-Org", "repo": "Widget"}},
    {"id": "prj_cli", "name": "cli-site"},
], "pagination": {"next": None}}


def test_team_activity_counts_today_and_builds_in_flight_per_project():
    with creds():
        fresh()
        fake = Fake({"/v6/deployments": TEAM_ACTIVITY})
        seen = providers.vercel_team_activity("team_abc", NOW, fake)
    assert seen == {"deployments_today": 3, "in_flight": 2, "truncated": False,
                    "projects_in_flight": {"prj_widget": 1, "widget": 1, "other": 1}}, seen
    assert "teamId=team_abc" in fake.calls[0][1] and "since=" in fake.calls[0][1]


def test_team_activity_refuses_an_unknown_state():
    with creds():
        fresh()
        bad = {"deployments": [{"uid": "d1", "created": 1, "state": "EXPLODED"}]}
        try:
            providers.vercel_team_activity("team_abc", NOW, Fake({"/v6/deployments": bad}))
            raise AssertionError("an unknown state was counted")
        except providers.ProviderError as exc:
            assert exc.kind == "DIVERGED"


def test_service_capacity_reads_each_service_and_never_raises():
    builds = [{"provider": "vercel"}, {"provider": "railway"}, {"provider": "github_actions"}]
    with creds():
        fresh()
        fake = Fake({"/v6/deployments": TEAM_ACTIVITY, "AcpProject": RAILWAY_PROJECT, "AcpLimit": RAILWAY_LIMIT})
        seen = {c["provider"]: c for c in providers.service_capacity(POLICY, builds, NOW, fake)}
        assert seen["vercel"]["source"] == "live" and seen["vercel"]["in_flight"] == 2
        assert seen["railway"] == {"provider": "railway", "source": "live", "deployments_today": 1,
                                   "over_limit": False, "soft_limit": 20, "hard_limit": None}
        assert seen["github_actions"] == {"provider": "github_actions", "source": "ledger"}
        fresh()
        down = providers.service_capacity(POLICY, builds[:1], NOW, Fake({}))
        assert down[0]["source"] == "unavailable" and down[0]["kind"] == "UNAVAILABLE"


def test_build_evidence_names_each_provider_project():
    with creds():
        fresh()
        fake = Fake({**github_routes(), "/v9/projects/": VERCEL_PROJECT, "AcpProject": RAILWAY_PROJECT})
        seen = providers.build_evidence("hosted_build", POLICY, CLAIM,
                                        {"trigger": "push", "ref": "refs/heads/main", "new_sha": SHA},
                                        token_for, NOW, fake)
    ids = {b["provider"]: b["project_id"] for b in seen["builds"]}
    assert ids == {"vercel": "prj_widget", "railway": "a3dbbfc5-3fe7-4365-a754-9a7856766f05",
                   "github_actions": ".github/workflows/ci.yml"}, ids


def test_team_projects_are_read_in_small_pages():
    first = {"projects": [{"id": "prj_a", "name": "a"}], "pagination": {"next": 111}}
    second = {"projects": [{"id": "prj_b", "name": "b"}], "pagination": {"next": None}}

    def fetch(provider, url, token, body=None):
        assert "limit=20" in url
        return second if "from=111" in url else first
    with creds():
        fresh()
        seen = providers.vercel_team_projects("team_abc", NOW, fetch)
    assert [p["id"] for p in seen] == ["prj_a", "prj_b"]


def test_teams_are_listed_across_pages_without_a_team_scope():
    first = {"teams": [{"id": "team_a", "slug": "a"}], "pagination": {"next": 111}}
    second = {"teams": [{"id": "team_b", "slug": "b"}], "pagination": {"next": None}}

    def fetch(provider, url, token, body=None):
        assert url.startswith("https://api.vercel.com/v2/teams?") and "teamId" not in url
        return second if "until=111" in url else first
    with creds(), patch.dict(os.environ, {"ACP_VERCEL_TEAM_ID": "team_default"}):
        fresh()
        seen = providers.vercel_teams(NOW, fetch)
    assert seen == [{"id": "team_a", "slug": "a"}, {"id": "team_b", "slug": "b"}]


def test_a_team_list_that_diverges_is_refused():
    for bad in ({}, {"teams": {}}, {"teams": [{"id": "team_a"}]}, {"teams": [{"id": 1, "slug": "a"}]}):
        with creds():
            fresh()
            try:
                providers.vercel_teams(NOW, lambda *a, **k: bad)
            except providers.ProviderError as exc:
                assert exc.kind == "DIVERGED"
            else:
                raise AssertionError(bad)
    endless = {"teams": [{"id": "team_a", "slug": "a"}], "pagination": {"next": 1}}
    with creds():
        fresh()
        try:
            providers.vercel_teams(NOW, lambda *a, **k: endless)
        except providers.ProviderError as exc:
            assert exc.kind == "DIVERGED"
        else:
            raise AssertionError("endless")


def test_team_projects_carry_their_git_link():
    with creds():
        fresh()
        seen = providers.vercel_team_projects("team_abc", NOW, Fake({"/v9/projects?": TEAM_PROJECTS}))
    assert seen == [{"id": "prj_cli", "name": "cli-site", "linked_repository": None},
                    {"id": "prj_widget", "name": "widget", "linked_repository": "Example-Org/Widget"}]


def test_workflows_of_an_unpushed_commit_are_read_at_its_branch_and_never_cached():
    fresh()
    sha = "c" * 40
    token = lambda owner: "gh-token"
    head = "f" * 40
    fake = Fake({"/commits?sha=main&": [{"sha": head}],
                 f"/contents/.github/workflows?ref={head}": [{"type": "file", "path": ".github/workflows/ci.yml"}],
                 f"/contents/.github/workflows/ci.yml?ref={head}": content(CI_BOUNDED)})
    found = providers.github_workflows("Example-Org", "Widget", sha, token, fake, fallback_ref="main")
    assert [w["path"] for w in found] == [".github/workflows/ci.yml"] and found[0]["read_at"] == "main", found
    assert ("workflows", "example-org", "widget", sha) not in providers._CACHE, "a branch's answer moves"
    assert ("workflows", "example-org", "widget", head) in providers._CACHE, "the branch head's analysis is reused"
    calls = len(fake.calls)
    providers.github_workflows("Example-Org", "Widget", sha, token, fake, fallback_ref="main")
    assert len(fake.calls) - calls == 3, "a repeat reads only the listing, the commit check and the branch head"


def test_no_workflows_is_believed_only_for_a_commit_github_has():
    fresh()
    sha = "d" * 40
    token = lambda owner: "gh-token"
    assert providers.github_workflows("Example-Org", "Widget", sha, token,
                                      Fake({f"/commits?sha={sha}&": [{"sha": sha}]})) == []
    fresh()
    try:
        providers.github_workflows("Example-Org", "Widget", sha, token, Fake({"/repos/Example-Org/Widget?": {}}),
                                   fallback_ref="feature")
    except providers.ProviderError as exc:
        assert exc.kind in ("UNAVAILABLE", "DIVERGED"), exc
    else:
        raise AssertionError("neither the commit nor a branch was readable, so the answer is unknown")


def test_an_empty_repository_is_told_to_publish_the_commit_first():
    def empty(path, *args, **kwargs):
        raise providers.ProviderError("github_actions", "UNAVAILABLE", "HTTP 409" if "/commits" in path else "HTTP 404")
    with patch.object(providers, "_github", empty), patch.object(providers, "_github_default_branch", lambda *a: "main"):
        fresh()
        assert providers.github_commit_tree("o", "r", "d" * 40, lambda owner: "t") is None
        try:
            providers.github_workflows("o", "r", "d" * 40, lambda owner: "t", fallback_ref="main")
        except providers.ProviderError as exc:
            assert "refs/acp/<sha>" in exc.detail and "409" not in exc.detail, exc.detail
        else:
            raise AssertionError("an unpublished commit's workflows are unknown, never none")


def test_branch_rules_follow_vercels_glob_and_any_true_semantics():
    rules = lambda d: {"git": {"deploymentEnabled": d}}
    assert providers.vercel_branch_enabled(rules({"*": False, "main": True}), "fix/review") is True, \
        "`*` stops at a slash, so a nested branch is not covered and deploys"
    assert providers.vercel_branch_enabled(rules({"**": False, "main": True}), "fix/review") is False
    assert providers.vercel_branch_enabled(rules({"**": False, "main": True}), "main") is True, "any true rule wins"
    assert providers.vercel_branch_enabled(rules({"experiment-*": False, "*-dev": True}), "experiment-x-dev") is True
    assert providers.vercel_branch_enabled(rules({"dev": False}), "main") is True, "an unnamed branch deploys"


def test_vercel_json_of_an_unpushed_commit_is_read_at_its_branch():
    fresh()
    sha = "e" * 40
    token = lambda owner: "gh-token"
    fake = Fake({"/contents/vercel.json?ref=fix/x": content(json.dumps(
        {"git": {"deploymentEnabled": {"**": False, "main": True}}}))})
    config = providers.github_json_file("Example-Org", "Widget", "vercel.json", sha, token, fake, fallback_ref="fix/x")
    assert config == {"git": {"deploymentEnabled": {"**": False, "main": True}}}, config
    assert providers.vercel_branch_enabled(config, "fix/x") is False, "so ACP no longer counts a preview Vercel skips"
    fresh()
    assert providers.github_json_file("Example-Org", "Widget", "vercel.json", sha, token,
                                      Fake({f"/commits?sha={sha}&": [{"sha": sha}]}), fallback_ref="fix/x") is None, \
        "a pushed commit with no vercel.json has none"

def test_a_commit_is_looked_up_without_its_file_patches():
    fresh()
    sha = "a" * 40
    fake = Fake({f"/commits?sha={sha}&per_page=1": [{"sha": sha}]})
    assert providers._github_commit_exists("Example-Org", "Widget", sha, token_for, fake)
    assert not [c for c in fake.calls if f"/commits/{sha}" in c[1]], "GET /commits/{sha} carries every patch"
    assert providers._github_ref_sha("Example-Org", "Widget", "main", token_for, Fake({"/commits?sha=main&": []})) \
        is None, "an empty list is no such ref"


# ---- production CLI deploys: merged and green ---------------------------------
PRODUCTION_SHA = "9" * 40


def release_routes(status="behind", runs=(), workflow=CI_BOUNDED, order="ahead", production_sha=PRODUCTION_SHA):
    return {**github_routes(workflow), "/compare/main...": {"status": status},
            f"/compare/{production_sha}...": {"status": order},
            "/v6/deployments?": {"deployments": [{"uid": "dpl_prod", "meta": {"githubCommitSha": production_sha}}]
                                 if production_sha else []},
            "/check-runs": {"total_count": len(runs), "check_runs": list(runs)},
            "/v9/projects/": VERCEL_PROJECT, "AcpProject": RAILWAY_PROJECT}


def railway_up(fake, sha=SHA):
    return providers.build_evidence("hosted_build", POLICY, CLAIM, {"trigger": "railway_up", "new_sha": sha},
                                    token_for, NOW, fake)


def test_railway_up_reads_whether_the_commit_is_merged_and_green():
    with creds():
        fresh()
        green = [{"name": "test", "status": "completed", "conclusion": "success"},
                 {"name": "lint", "status": "completed", "conclusion": "skipped"}]
        seen = railway_up(Fake(release_routes("identical", green)))
        assert seen["release"] == {"sha": SHA, "branch": "main", "merged": True, "ci_expected": False,
                                   "checks": {"total": 2, "pending": [], "failed": []}}


def test_release_readiness_names_pending_and_failed_checks():
    with creds():
        fresh()
        runs = [{"name": "test", "status": "in_progress", "conclusion": None},
                {"name": "build", "status": "completed", "conclusion": "failure"},
                {"name": "docs", "status": "completed", "conclusion": "neutral"}]
        checks = railway_up(Fake(release_routes("behind", runs)))["release"]["checks"]
        assert checks == {"total": 3, "pending": ["test"], "failed": ["build (failure)"]}


def test_an_unmerged_commit_is_not_merged_and_its_checks_are_not_read():
    with creds():
        for status in ("ahead", "diverged"):
            fresh()
            fake = Fake(release_routes(status))
            assert railway_up(fake)["release"]["merged"] is False
            assert not [c for c in fake.calls if "/check-runs" in c[1]]


def test_every_comparison_asks_for_status_only_so_a_long_history_fits_the_cap():
    # The first compare page carries every changed file's patch: 40 commits of Peel ran to 1 MB.
    with creds():
        fresh()
        fake = Fake(release_routes("behind", [{"name": "t", "status": "completed", "conclusion": "success"}]))
        providers.build_evidence("hosted_build", POLICY, CLAIM,
                                 {"trigger": "cli_deploy", "ref": "refs/heads/main", "new_sha": SHA}, token_for, NOW, fake)
        compares = [c[1] for c in fake.calls if "/compare/" in c[1]]
        assert len(compares) == 2, compares
        assert all(c.endswith(providers.COMPARE_STATUS_ONLY) for c in compares), compares


def test_a_commit_github_does_not_have_is_not_merged():
    with creds():
        fresh()
        routes = release_routes()
        del routes["/compare/main..."]
        assert railway_up(Fake(routes))["release"]["merged"] is False


def test_no_check_runs_yet_is_expected_ci_when_a_workflow_runs_on_push():
    with creds():
        fresh()
        assert railway_up(Fake(release_routes("identical", [])))["release"]["ci_expected"] is True
        fresh()
        no_push_ci = "on: pull_request\njobs: {t: {runs-on: x, timeout-minutes: 5, steps: [{run: t}]}}\n"
        assert railway_up(Fake(release_routes("identical", [], no_push_ci)))["release"]["ci_expected"] is False


PARENT = "b" * 40


def skipped_push(files, parent_runs=None, parents=(PARENT,), workflow=CI_BOUNDED):
    """A merged commit with no check runs, its changed files and its parent's checks."""
    parent_runs = GREEN if parent_runs is None else parent_runs
    routes = release_routes("identical", [], workflow)
    commit = {"parents": [{"sha": p} for p in parents], "files": [{"filename": f} for f in files]}
    return {f"/commits/{SHA}?per_page=100&page=1": commit,
            f"/commits/{PARENT}/check-runs": {"total_count": len(parent_runs), "check_runs": list(parent_runs)},
            **routes}


def test_a_commit_its_path_filter_skips_expects_no_ci_once_its_parent_is_green():
    with creds():
        fresh()
        assert railway_up(Fake(skipped_push(["docs/a.md", "docs/b/c.md"])))["release"]["ci_expected"] is False, \
            "paths-ignore covers every file, so no run will start and the deploy must not wait for one"
        fresh()
        assert railway_up(Fake(skipped_push(["docs/a.md", "src/x.py"])))["release"]["ci_expected"] is True
        only = CI_BOUNDED.replace("paths-ignore: ['docs/**']", "paths: ['src/**', '!src/gen/**']")
        fresh()
        assert railway_up(Fake(skipped_push(["README.md", "src/gen/x.py"], workflow=only)))["release"][
            "ci_expected"] is False, "a later !pattern excludes the file again"
        fresh()
        assert railway_up(Fake(skipped_push(["src/x.py"], workflow=only)))["release"]["ci_expected"] is True


def test_a_skipped_commit_still_waits_when_acp_cannot_tell_its_tree_was_tested():
    with creds():
        docs = ["docs/a.md"]
        pending = [{"name": "t", "status": "in_progress", "conclusion": None}]
        failed = [{"name": "t", "status": "completed", "conclusion": "failure"}]
        for routes, why in ((skipped_push(docs, parent_runs=()), "the parent has no checks"),
                            (skipped_push(docs, parent_runs=pending), "the parent's CI is running"),
                            (skipped_push(docs, parent_runs=failed), "the parent's CI failed"),
                            (skipped_push(docs, parents=(PARENT, "d" * 40)), "a merge commit"),
                            (release_routes("identical", []), "the commit cannot be read")):
            fresh()
            assert railway_up(Fake(routes))["release"]["ci_expected"] is True, why
        fresh()
        routes = skipped_push(docs)
        routes[f"/commits/{SHA}?per_page=100&page=1"] = providers.ProviderError(
            "github_actions", "DIVERGED", "response exceeds the size cap")
        assert railway_up(Fake(routes))["release"]["ci_expected"] is True, "a commit too large to read"
        fresh()
        full = {"parents": [{"sha": PARENT}], "files": [{"filename": f"docs/{i}.md"} for i in range(100)]}
        routes = {f"/commits/{SHA}?per_page=100&page=": full, **skipped_push(docs)}
        assert railway_up(Fake(routes))["release"]["ci_expected"] is True, "past 300 files GitHub runs it anyway"


def test_a_rename_out_of_an_ignored_path_counts_both_names():
    with creds():
        fresh()
        routes = skipped_push([])
        routes[f"/commits/{SHA}?per_page=100&page=1"] = {
            "parents": [{"sha": PARENT}], "files": [{"filename": "docs/x.py", "previous_filename": "src/x.py"}]}
        assert railway_up(Fake(routes))["release"]["ci_expected"] is True


def test_an_unreadable_path_filter_is_assumed_to_run():
    both = CI_BOUNDED.replace("paths-ignore: ['docs/**']", "paths: ['src/**']\n    paths-ignore: ['docs/**']")
    negated = CI_BOUNDED.replace("paths-ignore: ['docs/**']", "paths-ignore: ['docs/**', '!docs/keep.md']")
    with creds():
        for workflow in (both, negated):
            fresh()
            assert railway_up(Fake(skipped_push(["docs/a.md"], workflow=workflow)))["release"]["ci_expected"] is True

GREEN = [{"name": "t", "status": "completed", "conclusion": "success"}]


def production_deploy(routes, **context):
    return providers.build_evidence("hosted_build", POLICY, CLAIM,
                                    {"trigger": "cli_deploy", "ref": "refs/heads/main", "new_sha": SHA, **context},
                                    token_for, NOW, Fake(routes))


def test_a_production_cli_deploy_reads_where_its_commit_stands_against_production():
    with creds():
        for order in ("ahead", "identical", "behind", "diverged"):
            fresh()
            seen = production_deploy(release_routes("identical", GREEN, order=order))
            assert seen["release"]["production"] == [{"project_id": "prj_widget", "sha": PRODUCTION_SHA,
                                                      "order": order}], seen["release"]


def test_a_deployment_vercel_holds_back_is_not_what_production_runs():
    rows = [{"uid": "dpl_held", "readySubstate": "STAGED", "meta": {"githubCommitSha": "9" * 40}},
            {"uid": "dpl_live", "readySubstate": "PROMOTED", "meta": {"githubCommitSha": PRODUCTION_SHA}}]
    with creds():
        assert providers.vercel_production_sha("prj_widget", None, Fake({"/v6/": {"deployments": rows}})) == PRODUCTION_SHA
        assert providers.vercel_production_sha("prj_widget", None, Fake({"/v6/": {"deployments": rows[:1]}})) == \
            providers.NEVER_IN_PRODUCTION
        assert providers.vercel_production_sha("prj_widget", None, Fake({"/v6/": {"deployments": rows[:1] * 20}})) is None, \
            "a full page of held deployments may hide the live one"


# ---- the ACP check on a production deployment (#252) -----------------------
CHECK = {"id": "chk_1", "name": "ACP authorization", "sourceKind": "webhook", "blocks": "deployment-alias",
         "targets": ["production"]}


def test_the_projects_acp_check_is_found_and_one_that_would_not_protect_it_is_named():
    def read(*checks):
        return providers.vercel_deploy_check("prj_widget", "team_a", Fake({"/v2/projects/prj_widget/checks": {
            "checks": list(checks), "availableNativeChecks": []}}))
    with creds():
        assert read(CHECK) == {"id": "chk_1", "problem": None}
        assert read({**CHECK, "targets": ["all"]})["problem"] is None
        assert read() is None and read({**CHECK, "name": "lint"}) is None and read({**CHECK, "deletedAt": 5}) is None
        for change, word in (({"sourceKind": "git-provider"}, "GitHub"), ({"blocks": "none"}, "blocks none"),
                             ({"targets": ["preview"]}, "production")):
            assert word in read({**CHECK, **change})["problem"], change
        assert "2 checks" in read(CHECK, {**CHECK, "id": "chk_2"})["problem"]


class Runs:
    """Vercel's check runs of one deployment: GET lists, POST creates, PATCH completes."""

    def __init__(self, runs=(), patched=None):
        self.runs, self.patched, self.sent = list(runs), patched or {}, []

    def __call__(self, provider, url, token, body=None, method=None):
        path = url.split("?")[0].removeprefix("https://api.vercel.com/v2/deployments/dpl_1/check-runs")
        self.sent.append((method or ("POST" if body is not None else "GET"), path, body))
        if method == "PATCH":
            return {"id": path.lstrip("/"), **{k: body[k] for k in ("status", "conclusion")}, **self.patched}
        return {"id": "run_new", "checkId": body["checkId"]} if body else {"runs": self.runs}


def test_passing_the_check_completes_this_deployments_run_and_creates_a_missing_one():
    waiting = {"id": "run_1", "checkId": "chk_1", "createdAt": 1, "status": "queued"}
    other = {"id": "run_x", "checkId": "chk_other", "createdAt": 9, "status": "completed", "conclusion": "succeeded"}
    done = {**waiting, "status": "completed", "conclusion": "succeeded"}
    with creds():
        seen = Runs([waiting, other])
        assert providers.vercel_pass_check("dpl_1", "chk_1", "jti", None, seen) == "run_1"
        assert [c[:2] for c in seen.sent] == [("GET", ""), ("PATCH", "/run_1")] and \
            seen.sent[1][2]["conclusion"] == "succeeded" and seen.sent[1][2]["externalId"] == "jti", seen.sent
        seen = Runs([other])
        assert providers.vercel_pass_check("dpl_1", "chk_1", "jti", None, seen) == "run_new"
        assert [c[0] for c in seen.sent] == ["GET", "POST", "PATCH"], seen.sent
        seen = Runs([done])
        assert providers.vercel_pass_check("dpl_1", "chk_1", "jti", None, seen) == "run_1" and len(seen.sent) == 1
        assert providers.vercel_check_run("dpl_1", "chk_1", None, Runs([done, {**waiting, "id": "run_2",
               "createdAt": 2}])) == {"id": "run_2", "passed": False}, "a newer run replaces an older pass"


def test_a_check_run_vercel_does_not_confirm_is_not_reported_as_passed():
    with creds():
        try:
            providers.vercel_pass_check("dpl_1", "chk_1", "jti", None, Runs(patched={"conclusion": "timeout"}))
        except providers.ProviderError as exc:
            assert exc.kind == "DIVERGED", exc.kind
        else:
            raise AssertionError("an unconfirmed check was reported as passed")


def test_a_redeploy_ships_the_named_deployments_commit_not_the_checkout():
    old = "1" * 40
    with creds():
        fresh()
        routes = {"/v13/deployments/": {"id": "dpl_old", "meta": {"githubCommitSha": old}},
                  **release_routes("identical", GREEN, order="behind")}
        seen = production_deploy(routes, deployment="https://widget-abc123.vercel.app")
        assert seen["release"]["sha"] == old and seen["release"]["production"][0]["order"] == "behind", seen
        fresh()
        upload = {"/v13/deployments/": {"id": "dpl_upload", "meta": {}}, **release_routes("identical", GREEN)}
        assert production_deploy(upload, deployment="widget-up.vercel.app")["release"] == \
            {"sha": None, "branch": "main"}, "a folder upload has no commit ACP can check"


def test_a_production_deployment_with_no_commit_is_unknown_and_not_compared():
    with creds():
        fresh()
        routes = {**release_routes("identical", GREEN), "/v6/deployments?": {"deployments": [{"uid": "dpl_up", "meta": {}}]}}
        fake = Fake(routes)
        seen = providers.build_evidence("hosted_build", POLICY, CLAIM,
                                        {"trigger": "cli_deploy", "ref": "refs/heads/main", "new_sha": SHA},
                                        token_for, NOW, fake)
        assert seen["release"]["production"] == [{"project_id": "prj_widget", "sha": None, "order": "unknown"}]


def test_a_projects_first_production_deployment_has_nothing_to_be_older_than():
    held = {"deployments": [{"uid": "dpl_held", "readySubstate": "STAGED", "meta": {"githubCommitSha": SHA}}]}
    with creds():
        for listing in ({"deployments": []}, held):
            fresh()
            seen = production_deploy({**release_routes("identical", GREEN), "/v6/deployments?": listing})
            assert seen["release"]["production"] == [{"project_id": "prj_widget", "sha": None, "order": "first"}], seen
            assert seen["release"]["merged"] is True


def test_a_deploy_without_a_commit_records_none_and_a_preview_is_not_checked():
    with creds():
        fresh()
        assert railway_up(Fake(release_routes()), sha="")["release"] == {"sha": None, "branch": "main"}
        fresh()
        preview = providers.build_evidence("hosted_build", POLICY, CLAIM,
                                           {"trigger": "cli_deploy", "ref": "refs/heads/feature", "new_sha": SHA},
                                           token_for, NOW, Fake(release_routes()))
        assert "release" not in preview
        fresh()
        prod = providers.build_evidence("hosted_build", POLICY, CLAIM,
                                        {"trigger": "cli_deploy", "ref": "refs/heads/main", "new_sha": SHA},
                                        token_for, NOW, Fake(release_routes("identical", [
                                            {"name": "t", "status": "completed", "conclusion": "success"}])))
        assert prod["release"]["merged"] is True


def test_an_unrecognised_compare_status_diverges():
    with creds():
        fresh()
        seen = railway_up(Fake(release_routes("sideways")))
        assert seen["available"] is False and seen["kind"] == "DIVERGED"


def test_an_account_with_its_own_credential_reads_only_with_it():
    seen = []

    def fetch(provider, url, token, body=None):
        seen.append(token)
        return {"id": "prj_c", "name": "c", "link": None}

    providers.set_account_credentials({"vercel:team_Client1": "ACP_VERCEL_TOKEN_CLIENT"})
    try:
        with patch.dict(os.environ, {"ACP_VERCEL_TOKEN": "owner-token-0000", "ACP_VERCEL_TOKEN_CLIENT": ""}):
            providers._CACHE.clear()
            try:
                providers.vercel_project("prj_c", 0, fetch, "team_Client1")
            except providers.ProviderError as exc:
                assert exc.missing_setting == "ACP_VERCEL_TOKEN_CLIENT", exc
            else:
                raise AssertionError("an unset account credential never falls back to the owner's")
            assert seen == []
            os.environ["ACP_VERCEL_TOKEN_CLIENT"] = "client-token-0000"
            providers._CACHE.clear()
            providers.vercel_project("prj_c", 0, fetch, "team_Client1")
            providers.vercel_project("prj_o", 0, fetch, "team_Owner1")
            assert seen == ["client-token-0000", "owner-token-0000"], seen
    finally:
        providers.set_account_credentials({})
        providers._CACHE.clear()


def test_account_keys_are_plain_identifiers():
    assert providers.vercel_account("team_Client1") == "vercel:team_Client1"
    try:
        providers.vercel_account("team/../x")
    except providers.ProviderError as exc:
        assert exc.kind == "DIVERGED"
    else:
        raise AssertionError("an id ACP cannot key a ledger row by is refused")


# ---- estimated Actions minutes (#149) ---------------------------------------------------
def job(minutes, labels=("ubuntu-latest",), conclusion="success"):
    return {"started_at": "2026-12-01T00:00:00Z", "conclusion": conclusion, "labels": list(labels),
            "completed_at": f"2026-12-01T{minutes // 60:02d}:{minutes % 60:02d}:30Z"}


def estimated(runs, workflow=PR_ONLY, extra=None):
    """The Actions build of an opened pull request with its estimate. `runs` is [(conclusion, [jobs])]."""
    routes = {f"/actions/runs/{n}/jobs": {"jobs": jobs} for n, (_, jobs) in enumerate(runs, 1)}
    if runs:
        routes["/actions/workflows/ci.yml/runs"] = {
            "workflow_runs": [{"id": n, "conclusion": c} for n, (c, _) in enumerate(runs, 1)]}
    routes.update(extra or {})
    with creds():
        fresh()
        fake = Fake({**routes, **github_routes(workflow)})
        policy = {"repository": POLICY["repository"], "metered": {"production_branches": ["main"], "providers": {}}}
        context = {"trigger": "pull_request", "ref": "refs/heads/feature", "new_sha": SHA,
                   "base_ref": "refs/heads/main", "pr_event": "opened"}
        seen = providers.build_evidence("hosted_build", policy, CLAIM, context, token_for, NOW, fake)
        out = providers.estimate_actions(seen, "Example-Org", "Widget", "github_actions:example-org", token_for, NOW, fake)
        return out, out["builds"][0], fake


def test_a_run_is_estimated_at_the_median_of_its_recent_runs_in_linux_minutes():
    out, build, _ = estimated([("success", [job(23)]), ("cancelled", [job(1)]), ("failure", [job(9)]),
                               ("success", [job(29)])])
    assert (build["estimated_minutes"], build["estimate_source"]) == (24, "history"), build
    assert build["account"] == "github_actions:example-org" and len(out["digest"]) == 64
    _, mixed, _ = estimated([("success", [job(2), job(2, ["macos-15"]), job(2, ["windows-latest"]),
                                          job(50, ["self-hosted", "linux"]), job(9, conclusion="skipped")])])
    assert mixed["estimated_minutes"] == 3 + 30 + 6, "macOS counts ten times, Windows twice, our own runners nothing"


def test_a_workflow_without_history_is_estimated_at_its_timeouts_never_at_nothing():
    _, first, _ = estimated([])
    assert (first["estimated_minutes"], first["estimate_source"]) == (10, "timeouts"), first
    assert not [k for k in providers._CACHE if k[0] == "workflow-minutes"], "its first finished run is used at once"
    _, broken, _ = estimated([("success", [job(1)])], extra={
        "/actions/runs/1/jobs": providers.ProviderError("github_actions", "UNAVAILABLE", "HTTP 503")})
    assert broken["estimate_source"] == "timeouts", "an unreadable run does not make the estimate cheaper"
    wide = PR_ONLY.replace("timeout-minutes: 10", "timeout-minutes: 10, strategy: {matrix: {os: [a, b], py: [1, 2, 3]}}")
    assert estimated([], wide)[1]["estimated_minutes"] == 60, "every job of a literal matrix counts"


def test_runs_that_cost_no_hosted_minutes_are_not_estimated():
    for workflow in (PR_ONLY.replace("ubuntu-latest", "[self-hosted, linux]"),
                     PR_ONLY.replace("pull_request:", "push:")):
        out, build, fake = estimated([("success", [job(23)])], workflow)
        assert not build["would_build"] and "estimated_minutes" not in build, build
        assert "actions_spend" not in out and not [u for _, u, _ in fake.calls if "/actions/" in u], "nothing extra read"


def test_the_months_bill_is_read_beside_the_estimate():
    out, _, _ = estimated([], extra={"/organizations/Example-Org/settings/billing/usage": {"usageItems": [
        {"product": "Actions", "netAmount": 12.5}, {"product": "Packages", "netAmount": 3}]}})
    assert out["actions_spend"]["actions_net_amount"] == 12.5, out["actions_spend"]
    assert estimated([])[0]["actions_spend"] == {"readable": False}


# ---- merges are checked as they will land (#115) ------------------------------
BASE, FORK = "b" * 40, "f" * 40
CI = ".github/workflows/ci.yml"


class Repo:
    """GitHub for one repository whose files differ by commit: main is at BASE, the pull request's head is SHA."""

    def __init__(self, base, head, fork, merge_base=FORK, compare=None):
        self.commits = {BASE: base, SHA: head, FORK: fork}
        self.merge_base, self.compare, self.read = merge_base, compare, []

    def __call__(self, provider, url, token, body=None, method=None):
        if provider == "vercel":
            return VERCEL_PROJECT
        path = url.split("/repos/Example-Org/Widget", 1)[1]
        if path == "":
            return {"private": True}
        if path.startswith("/commits?sha="):
            ref = path.split("sha=")[1].split("&")[0]
            return [{"sha": BASE if ref == "main" else ref}]
        if path.startswith(f"/compare/{BASE}...{SHA}"):
            if self.compare:
                raise self.compare
            return {"status": "diverged", "merge_base_commit": {"sha": self.merge_base}}
        name, ref = path.removeprefix("/contents/").split("?ref=")
        files = self.commits[ref]
        self.read.append((name, ref))
        if name == ".github/workflows":
            return [{"type": "file", "path": p} for p in files if p.startswith(name)]
        if name in files:
            return content(files[name])
        raise providers.ProviderError(provider, "UNAVAILABLE", "HTTP 404")


def merge_evidence(repo, connected=None, trigger="merge"):
    with creds():
        fresh()
        policy = {"repository": POLICY["repository"],
                  "metered": {"production_branches": ["main"], "providers": connected or {}}}
        return providers.build_evidence("production_merge", policy, CLAIM,
                                        {"trigger": trigger, "ref": "refs/heads/main", "new_sha": SHA}, token_for, NOW,
                                        repo)


def test_a_stale_branch_is_checked_with_the_limits_main_already_has():
    seen = merge_evidence(Repo(base={CI: CI_BOUNDED}, head={CI: CI_UNBOUNDED}, fork={CI: CI_UNBOUNDED}))
    [ci] = seen["workflows"]
    assert ci["has_concurrency"] and not ci["jobs_without_timeout"] and ci["merged_from"] == "base", ci
    assert seen["merge"] == {"base": BASE, "head": SHA, "merge_base": FORK}, seen


def test_a_merge_that_leaves_an_unbounded_workflow_is_still_seen():
    loosened = merge_evidence(Repo(base={CI: CI_BOUNDED}, head={CI: CI_UNBOUNDED}, fork={CI: CI_BOUNDED}))
    assert loosened["workflows"][0]["jobs_without_timeout"] == ["test"], "the branch removed the limits"
    assert loosened["workflows"][0]["merged_from"] == "head"
    new = ".github/workflows/new.yml"
    added = merge_evidence(Repo(base={CI: CI_BOUNDED, new: CI_UNBOUNDED}, head={CI: CI_BOUNDED}, fork={CI: CI_BOUNDED}))
    assert [(w["path"], w["merged_from"]) for w in added["workflows"]] == [(CI, "head"), (new, "base")], added
    both = merge_evidence(Repo(base={CI: CI_BOUNDED}, head={CI: CI_UNBOUNDED}, fork={CI: PR_ONLY}))
    assert both["workflows"][0]["jobs_without_timeout"] == ["test"] and both["workflows"][0]["merged_from"] == "both"


def test_a_workflow_one_side_deleted_does_not_land():
    for base, head in (({}, {CI: CI_UNBOUNDED}), ({CI: CI_UNBOUNDED}, {})):
        assert merge_evidence(Repo(base, head, fork={CI: CI_UNBOUNDED}))["workflows"] == []


def test_the_head_is_checked_when_there_is_no_separate_result():
    stale = {"base": {CI: CI_BOUNDED}, "head": {CI: CI_UNBOUNDED}, "fork": {CI: CI_UNBOUNDED}}
    missing = providers.ProviderError("github_actions", "UNAVAILABLE", "HTTP 404")
    for repo, trigger in ((Repo(**stale, merge_base=BASE), "merge"), (Repo(**stale, merge_base=SHA), "merge"),
                          (Repo(**stale, compare=missing), "merge"), (Repo(**stale), "promote")):
        seen = merge_evidence(repo, trigger=trigger)
        assert "merge" not in seen and seen["workflows"][0]["jobs_without_timeout"] == ["test"], seen
        assert {ref for _, ref in repo.read} == {SHA}, "nothing else is read"


def test_an_unreadable_comparison_is_unavailable_never_a_guess():
    files = {CI: CI_BOUNDED}
    down = Repo(files, files, files, compare=providers.ProviderError("github_actions", "UNAVAILABLE", "HTTP 503"))
    assert merge_evidence(down)["kind"] == "UNAVAILABLE"
    assert merge_evidence(Repo(files, files, files, merge_base="main"))["kind"] == "DIVERGED"


def test_vercel_json_is_read_from_the_side_that_changed_it():
    off, on = json.dumps({"git": {"deploymentEnabled": False}}), json.dumps({"git": {"deploymentEnabled": True}})

    def builds(base, head, fork):
        repo = Repo({"vercel.json": base}, {"vercel.json": head}, {"vercel.json": fork})
        seen = merge_evidence(repo, connected={"vercel": {"project_ids": ["prj_widget"]}})
        return seen["builds"][0]["would_build"]
    assert builds(base=off, head=on, fork=on) is False, "main turned Git builds off after the branch started"
    assert builds(base=off, head=on, fork=off) is True, "the branch turns them on"


if __name__ == "__main__":
    fns = [v for k, v in sorted(globals().items()) if k.startswith("test_")]
    for fn in fns:
        fn()
        print("  ok", fn.__name__)
    print(f"{len(fns)} provider tests passed")
