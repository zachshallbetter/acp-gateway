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
                                   policy, request, verifier)

PROJECT = {"id": "prj_widget", "name": "widget", "has_deployment": True,
           "repository": {"owner": OWNER, "name": REPO, "production_branch": "main", "repo_id": "123"}}
REHEARSAL = {"id": "prj_rehearsal", "name": "widget-rehearsal", "has_deployment": False, "repository": None}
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

    def create(self, project, sha, branch, target, team_id=None, source=None):
        if self.fail:
            raise self.fail
        self.created.append({"project": project["id"], "sha": sha, "branch": branch, "target": target,
                             **({"source": source} if project.get("repository") is None else {})})
        return dict(MADE)


class Gate:
    """The project's ACP check on Vercel: `check` is the definition, `passed` the deployments already approved."""

    def __init__(self, check=None, passed=(), fail=None):
        self.check, self.passed, self.fail, self.sent = check, set(passed), fail, []

    def definition(self, project_id, team_id=None):
        if isinstance(self.check, Exception):
            raise self.check
        return self.check

    def run(self, deployment_id, check_id, team_id=None):
        return {"id": "run_1", "passed": deployment_id in self.passed}

    def approve(self, deployment_id, check_id, external_id, team_id=None):
        if self.fail:
            raise self.fail
        self.sent.append((deployment_id, check_id))
        return "run_1"


def deploy(payload, caller, vercel, provide=None, ledger=None, projects=None, environments=(), config=None, gate=None):
    gate = gate or Gate()
    ledger = ledger if ledger is not None else metering.MemoryLedger()
    projects = projects or {"prj_widget": PROJECT}
    with patch.object(providers, "github_json_file", lambda *a, **k: config), \
            patch.object(providers, "vercel_project",
                      lambda pid, now=None, team_id=None, fresh=False: dict(projects[pid])), \
            patch.object(providers, "vercel_custom_environments", lambda pid, team_id=None: list(environments)), \
            patch.object(providers, "vercel_find_deployment", vercel.find), \
            patch.object(providers, "vercel_create_deployment", vercel.create), \
            patch.object(providers, "vercel_deploy_check", gate.definition), \
            patch.object(providers, "vercel_check_run", gate.run), \
            patch.object(providers, "vercel_pass_check", gate.approve), \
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
                patch.object(providers, "github_json_file", lambda *a, **k: None), \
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
                "inspectorUrl": "https://vercel.com/i/9", "projectId": body["project"],
                "target": body.get("target")}
    with patch.dict("os.environ", {"ACP_VERCEL_TOKEN": "v-token"}):
        made = providers.vercel_create_deployment(PROJECT, SHA, "main", "production", "team_1", fetch=fetch)
        preview = providers.vercel_create_deployment(PROJECT, SHA, "feature", "preview", None, fetch=fetch)
    url, sent = asked[0]
    assert url.startswith("https://api.vercel.com/v13/deployments?") and "teamId=team_1" in url, url
    assert sent == {"name": "widget", "project": "prj_widget", "target": "production",
                    "gitSource": {"type": "github", "repoId": "123", "ref": "main", "sha": SHA}}, sent
    assert "target" not in asked[1][1] and preview["state"] == "QUEUED"
    assert made == {"deployment_id": "dpl_9", "url": "https://widget-9.vercel.app", "state": "QUEUED",
                    "inspector_url": "https://vercel.com/i/9", "environment": "production", "project_id": "prj_widget"}
    assert preview["environment"] == "preview"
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


# ---- a preview-only project (#228) and the environment Vercel returns (#226) ------------------------------
def rehearsal_bound():
    return env(policy_body=policy(metered={"production_branches": ["main"], "providers": {"vercel": {
        "project_ids": ["prj_widget"], "preview_project_ids": ["prj_rehearsal"]}}}))


BOTH = {"prj_widget": PROJECT, "prj_rehearsal": {**REHEARSAL, "has_deployment": True}}


def test_a_preview_naming_the_preview_only_project_builds_exactly_that_one():
    with rehearsal_bound():
        fresh()
        vercel = Vercel()
        out, ledger = deploy(body(project="prj_rehearsal"), LANE, vercel, projects=BOTH)
    assert out["decision"] == "ALLOW", out
    assert vercel.created == [{"project": "prj_rehearsal", "sha": SHA, "branch": "feature", "target": "preview",
                               "source": {"owner": OWNER, "name": REPO}}], vercel.created
    assert [d["project_id"] for d in out["deployments"]] == ["prj_rehearsal"]
    assert ledger.ledger_count(metering.budget_day(NOW), ["hosted_build"]) == 1


def test_with_a_preview_binding_present_an_unnamed_deploy_builds_only_the_deploy_projects():
    with rehearsal_bound():
        fresh()
        preview, production = Vercel(), Vercel()
        deploy(body(), LANE, preview, projects=BOTH)
        deploy(body(target="production", ref=None), COORDINATOR, production, projects=BOTH)
    assert [c["project"] for c in preview.created] == ["prj_widget"]
    assert [(c["project"], c["target"]) for c in production.created] == [("prj_widget", "production")]


def test_production_on_a_preview_only_project_and_unbound_projects_are_refused():
    with rehearsal_bound():
        fresh()
        vercel = Vercel()
        refused(lambda: deploy(body(target="production", ref=None, project="prj_rehearsal"), COORDINATOR, vercel,
                               projects=BOTH), 403, "PREVIEW_ONLY_PROJECT")
        exc = refused(lambda: deploy(body(project="prj_unknown"), LANE, vercel, projects=BOTH), 403,
                      "PROJECT_NOT_BOUND")
        assert "--vercel prj_widget --vercel-preview prj_rehearsal --vercel-preview prj_unknown --apply" in \
            exc.remedy, exc.remedy
        refused(lambda: deploy(body(project="prj/../x"), LANE, vercel, projects=BOTH), 400, "INVALID_REQUEST")
    with env():
        fresh()
        refused(lambda: deploy(body(project="prj_rehearsal"), LANE, vercel, projects=BOTH), 403, "PROJECT_NOT_BOUND")
    assert vercel.created == []


def test_the_first_preview_of_an_undeployed_project_goes_to_its_custom_environment():
    with rehearsal_bound():
        fresh()
        vercel = Vercel()
        out, _ = deploy(body(project="prj_rehearsal"), LANE, vercel,
                        projects={"prj_widget": PROJECT, "prj_rehearsal": REHEARSAL},
                        environments=[{"id": "env_rehearsal", "slug": "rehearsal"}])
    assert out["decision"] == "ALLOW", out
    assert [(c["project"], c["target"]) for c in vercel.created] == [("prj_rehearsal", "custom:env_rehearsal")]


def test_an_undeployed_project_without_exactly_one_custom_environment_is_refused_before_counting():
    for environments in ([], [{"id": "env_a", "slug": "a"}, {"id": "env_b", "slug": "b"}]):
        with rehearsal_bound():
            fresh()
            vercel, ledger = Vercel(), metering.MemoryLedger()
            exc = refused(lambda: deploy(body(project="prj_rehearsal"), LANE, vercel, ledger=ledger,
                                         projects={"prj_widget": PROJECT, "prj_rehearsal": REHEARSAL},
                                         environments=environments),
                          409, "PREVIEW_WOULD_BE_PRODUCTION")
        assert vercel.created == [] and ledger.ledger_count(metering.budget_day(NOW), ["hosted_build"]) == 0
        assert "custom environment" in exc.detail


def test_a_project_linked_to_another_repository_is_not_built():
    elsewhere = {**PROJECT, "repository": {**PROJECT["repository"], "name": "Other"}}
    with env():
        fresh()
        vercel = Vercel()
        refused(lambda: deploy(body(), LANE, vercel, projects={"prj_widget": elsewhere}), 409,
                "PROJECT_LINK_MISMATCH")
    assert vercel.created == []


def test_a_production_answer_to_a_preview_is_not_accepted():
    unapproved = {**MADE, "deployment_id": "dpl_prod", "environment": "production", "project_id": "prj_widget"}
    with env():
        fresh()
        vercel = Vercel(fail=providers.DeploymentOutOfScope(unapproved, "Vercel made a production deployment, "
                                                                        "not preview"))
        exc = refused(lambda: deploy(body(), LANE, vercel), 502, "DEPLOY_OUT_OF_SCOPE")
    assert exc.context["unapproved_deployment"]["deployment_id"] == "dpl_prod" and exc.context["deployments"] == []


def test_the_provider_checks_the_returned_project_and_environment():
    def answer(**fields):
        return lambda provider, url, token, body=None: {"id": "dpl_1", "url": "w.vercel.app", "readyState": "QUEUED",
                                                        **fields}
    unlinked = {**PROJECT, "repository": None}
    sent = []
    with patch.dict("os.environ", {"ACP_VERCEL_TOKEN": "v-token"}):
        for fetch, target in ((answer(projectId="prj_widget", target="production"), "preview"),
                              (answer(projectId="prj_widget", target=None), "production"),
                              (answer(projectId="prj_other", target=None), "preview"),
                              (answer(target=None), "preview")):
            try:
                providers.vercel_create_deployment(PROJECT, SHA, "feature", target, fetch=fetch)
            except providers.DeploymentOutOfScope as exc:
                assert exc.made["deployment_id"] == "dpl_1" and exc.kind == "DIVERGED"
            else:
                raise AssertionError(f"accepted an out-of-scope answer to a {target} request")

        def record(provider, url, token, body=None):
            sent.append(body)
            return {"id": "dpl_2", "url": "w.vercel.app", "readyState": "QUEUED", "projectId": "prj_widget",
                    "target": None}
        made = providers.vercel_create_deployment(unlinked, SHA, "feature", "preview", fetch=record,
                                                  source={"owner": OWNER, "name": REPO})
    assert made["environment"] == "preview" and made["project_id"] == "prj_widget"
    assert sent[0]["gitSource"] == {"type": "github", "org": OWNER, "repo": REPO, "ref": "feature", "sha": SHA}
    assert "target" not in sent[0]


def test_finding_a_deployment_skips_one_in_the_wrong_environment():
    rows = [{"uid": "dpl_p", "url": "p.vercel.app", "state": "READY", "target": "production",
             "meta": {"githubCommitSha": SHA}}]
    with patch.dict("os.environ", {"ACP_VERCEL_TOKEN": "v-token"}):
        assert providers.vercel_find_deployment("prj_widget", SHA, "preview",
                                                fetch=lambda *a, **k: {"deployments": rows}) is None
        found = providers.vercel_find_deployment("prj_widget", SHA, "production",
                                                 fetch=lambda *a, **k: {"deployments": rows})
    assert found["deployment_id"] == "dpl_p"


def test_the_project_reports_whether_it_has_any_deployment():
    raw = {"id": "prj_widget", "name": "widget"}
    with patch.dict("os.environ", {"ACP_VERCEL_TOKEN": "v-token"}):
        providers._CACHE.clear()
        empty = providers.vercel_project("prj_widget", NOW, fetch=lambda *a, **k: raw, fresh=True)
        live = providers.vercel_project("prj_widget", NOW, fetch=lambda *a, **k: {
            **raw, "targets": {"production": {"id": "dpl_1"}}}, fresh=True)
        custom = providers.vercel_project("prj_widget", NOW, fetch=lambda *a, **k: {
            **raw, "targets": {"env_rehearsal": {"id": "dpl_2"}}}, fresh=True)
    assert empty["has_deployment"] is False and live["has_deployment"] is True and custom["has_deployment"] is True


def test_a_custom_environment_deployment_is_named_by_its_environment_not_its_target():
    sent = []

    def fetch(provider, url, token, body=None):
        sent.append(body)
        # Observed 2026-12-12: a first deployment into a custom environment reports target "production".
        return {"id": "dpl_c", "url": "w.vercel.app", "readyState": "QUEUED", "projectId": "prj_widget",
                "target": "production", "customEnvironment": {"id": "env_rehearsal", "slug": "rehearsal"}}
    with patch.dict("os.environ", {"ACP_VERCEL_TOKEN": "v-token"}):
        made = providers.vercel_create_deployment(PROJECT, SHA, "feature", "custom:env_rehearsal", fetch=fetch)
        try:
            providers.vercel_create_deployment(PROJECT, SHA, "feature", "preview", fetch=fetch)
        except providers.DeploymentOutOfScope:
            pass
        else:
            raise AssertionError("accepted a custom-environment deployment as a preview")
        try:
            providers.vercel_create_deployment(PROJECT, SHA, "main", "production", fetch=fetch)
        except providers.DeploymentOutOfScope:
            pass
        else:
            raise AssertionError("accepted a custom-environment deployment as production")
    assert made["environment"] == "custom:env_rehearsal"
    assert sent[0]["customEnvironmentSlugOrId"] == "env_rehearsal" and "target" not in sent[0]


def test_the_custom_environments_are_read_by_id_and_slug():
    with patch.dict("os.environ", {"ACP_VERCEL_TOKEN": "v-token"}):
        envs = providers.vercel_custom_environments("prj_widget", fetch=lambda *a, **k: {
            "accountLimit": {"total": 1}, "environments": [{"id": "env_1", "slug": "rehearsal", "type": "preview"}]})
        try:
            providers.vercel_custom_environments("prj_widget", fetch=lambda *a, **k: {"environments": [{"id": 1}]})
        except providers.ProviderError as exc:
            assert exc.kind == "DIVERGED"
        else:
            raise AssertionError("accepted an environment without a string id")
    assert envs == [{"id": "env_1", "slug": "rehearsal"}]


def test_the_policy_binds_preview_only_projects_apart_from_deploy_projects():
    ok = metering.validated_metered({"providers": {"vercel": {"project_ids": ["prj_a"],
                                                              "preview_project_ids": ["prj_b"]}}}, "p")
    assert ok["providers"]["vercel"]["preview_project_ids"] == ["prj_b"]
    for bad in ({"project_ids": ["prj_a"], "preview_project_ids": ["prj_a"]},
                {"project_ids": ["prj_a"], "preview_project_ids": "prj_b"},
                {"project_ids": ["prj_a"], "preview_project_ids": ["prj_b", "prj_b"]},
                {"project_ids": ["prj_a"], "preview_project_ids": [f"prj_{i}" for i in range(6)]}):
        try:
            metering.validated_metered({"providers": {"vercel": bad}}, "p")
        except ValueError:
            continue
        raise AssertionError(f"accepted {bad}")



def test_an_ignored_build_step_that_always_skips_is_refused_before_counting():
    for config, project in (({"ignoreCommand": "exit 0", "git": {"deploymentEnabled": False}}, PROJECT),
                            ({"ignoreCommand": " true; "}, PROJECT),
                            (None, {**PROJECT, "ignore_command": ":"})):
        with env():
            fresh()
            vercel, ledger = Vercel(), metering.MemoryLedger()
            exc = refused(lambda: deploy(body(), LANE, vercel, ledger=ledger, config=config,
                                         projects={"prj_widget": project}), 409, "BUILD_ALWAYS_IGNORED")
            assert "deploymentEnabled false" in exc.remedy and vercel.created == [], exc.remedy
    with env():
        fresh()
        vercel = Vercel()
        guarded = {"ignoreCommand": '[ "$VERCEL_GIT_COMMIT_REF" != "main" ]'}
        out, _ = deploy(body(), LANE, vercel, config=guarded)
        assert out["decision"] == "ALLOW" and len(vercel.created) == 1, "a conditional step is the project's call"
        fresh()
        out, _ = deploy(body(), LANE, Vercel(live=dict(MADE, state="READY")), config={"ignoreCommand": "exit 0"})
        assert out["reason"] == "ALREADY_DEPLOYED", "a live deployment is returned without building"


def test_not_metered_names_the_linked_project_and_the_signing_key():
    unmetered = policy(metered={"production_branches": ["main"], "providers": {}})
    linked = [{"id": "prj_widget", "name": "widget", "linked_repository": f"{OWNER}/{REPO}"},
              {"id": "prj_other", "name": "other", "linked_repository": f"{OWNER}/Other"}]
    with env(unmetered):
        fresh()
        with patch.object(providers, "vercel_team_projects", lambda team, now=None: linked):
            exc = refused(lambda: deploy(body(), LANE, Vercel()), 409, "PROVIDER_NOT_METERED")
        assert f"meter {OWNER}/{REPO} --vercel prj_widget --apply" in exc.remedy, exc.remedy
        assert "prj_other" not in exc.remedy and "ACP_POLICY_SIGNING_KEY must be set" in exc.remedy, exc.remedy
        assert exc.remedy.count(".venv/bin/python scripts/policy-admin.py") == 1, exc.remedy
        fresh()
        failing = providers.ProviderError("vercel", "UNAVAILABLE", "HTTP 500")
        with patch.object(providers, "vercel_team_projects", lambda team, now=None: (_ for _ in ()).throw(failing)):
            exc = refused(lambda: deploy(body(), LANE, Vercel()), 409, "PROVIDER_NOT_METERED")
        assert "--vercel PRJ" in exc.remedy, exc.remedy
    with env(unmetered, ACP_GRANT_COMMAND_PREFIX="pistachio run --env-file /x/.env.local -- /x/.venv/bin/python "
                                                "/x/scripts/policy-admin.py"):
        fresh()
        with patch.object(providers, "vercel_team_projects", lambda team, now=None: []):
            exc = refused(lambda: deploy(body(), LANE, Vercel()), 409, "PROVIDER_NOT_METERED")
        assert exc.remedy.count("ACP_POLICY_SIGNING_KEY=pistachio://ACP_POLICY_SIGNING_KEY pistachio run") == 1 \
            and "must be set" not in exc.remedy, "a command that supplies the key says nothing more"


# ---- production held until ACP approves it (#252) ---------------------------
CHECK = {"id": "chk_1", "problem": None}
PRODUCTION = body(target="production", ref=None)
HELD = {"deployment_id": "dpl_held", "url": "https://widget-held.vercel.app", "state": "READY", "inspector_url": None}


def unmerged(action, policy_body, claim, context):
    return {**evidence()(action, policy_body, claim, context),
            "release": {"sha": SHA, "branch": "main", "merged": False, "checks": {"failed": [], "pending": []},
                        "production": []}}


def test_an_allowed_production_deploy_passes_the_check_on_that_deployment():
    with env():
        fresh()
        gate = Gate(CHECK)
        out, _ = deploy(PRODUCTION, COORDINATOR, Vercel(), gate=gate)
    assert gate.sent == [("dpl_new", "chk_1")], gate.sent
    assert out["deployments"][0]["authorization"] == {"state": "approved", "check_run_id": "run_1"}, out


def test_a_held_deployment_acp_did_not_make_is_released_only_by_a_full_decision_and_not_rebuilt():
    with env():
        fresh()
        gate, vercel = Gate(CHECK), Vercel(live=HELD)
        refusal, _ = deploy(PRODUCTION, COORDINATOR, vercel, provide=unmerged, gate=gate)
        lane, _ = deploy(PRODUCTION, LANE, vercel, gate=gate)
        assert gate.sent == [], "a refused deploy passed the check"
        out, _ = deploy(PRODUCTION, COORDINATOR, vercel, gate=gate)
    assert refusal["reason"] == "NOT_ON_PRODUCTION_BRANCH" and lane["reason"] == "OWNER_REQUIRED", (refusal, lane)
    assert refusal["deployments"][0]["authorization"]["state"] == "held", refusal
    assert out["decision"] == "ALLOW" and gate.sent == [("dpl_held", "chk_1")] and vercel.created == [], out
    assert out["deployments"][0]["authorization"]["state"] == "approved", out


def test_an_approved_deployment_is_returned_without_deciding_again():
    with env():
        fresh()
        gate = Gate(CHECK, passed=["dpl_held"])
        out, ledger = deploy(PRODUCTION, COORDINATOR, Vercel(live=HELD), gate=gate)
    assert out["reason"] == "ALREADY_DEPLOYED" and gate.sent == [], out
    assert out["deployments"][0]["authorization"]["state"] == "approved", out
    assert ledger.ledger_count(metering.budget_day(NOW), ["hosted_build"]) == 0


def test_a_capability_that_no_longer_verifies_leaves_the_deployment_held():
    for reason in ("REVOKED", "CAPABILITY_SIGNING_UNCONFIGURED"):
        with env(), patch.object(gateway, "verify_capability", lambda *a: {"valid": False, "reason": reason}):
            fresh()
            gate = Gate(CHECK)
            out, _ = deploy(PRODUCTION, COORDINATOR, Vercel(), gate=gate)
        assert gate.sent == [] and out["deployments"][0]["authorization"]["state"] == "held", out
        assert reason in out["deployments"][0]["authorization"]["detail"], out
    other = {"operation": "hosted_build", "resource": f"{OWNER}/{REPO}".lower(), "jti": "j",
             "scope": {"trigger": "acp_deploy", "ref": "refs/heads/main", "new_sha": "e" * 40}}
    with env(), patch.object(gateway, "verify_capability", lambda *a: {"valid": True, "capability": other}):
        fresh()
        gate = Gate(CHECK)
        out, _ = deploy(PRODUCTION, COORDINATOR, Vercel(), gate=gate)
    assert gate.sent == [] and "AUTHORIZED_ACTION_MISMATCH" in out["deployments"][0]["authorization"]["detail"], out


def test_a_check_vercel_did_not_record_is_reported_held_not_approved():
    with env():
        fresh()
        gate = Gate(CHECK, fail=providers.ProviderError("vercel", "UNAVAILABLE", "HTTP 500"))
        out, _ = deploy(PRODUCTION, COORDINATOR, Vercel(), gate=gate)
    held = out["deployments"][0]["authorization"]
    assert out["decision"] == "ALLOW" and held["state"] == "held" and "HTTP 500" in held["detail"] and held["remedy"], out


def test_an_unusable_or_unreadable_check_is_never_passed_and_never_stops_the_build():
    for check in ({"id": "chk_1", "problem": "its source is GitHub, which Vercel matches by name only"},
                  providers.ProviderError("vercel", "UNAVAILABLE", "HTTP 403")):
        with env():
            fresh()
            gate, vercel = Gate(check), Vercel()
            out, _ = deploy(PRODUCTION, COORDINATOR, vercel, gate=gate)
        assert len(vercel.created) == 1 and gate.sent == [], out
        assert out["deployments"][0]["authorization"]["state"] == "unknown", out


def test_a_preview_or_a_project_without_the_check_is_unchanged():
    with env():
        fresh()
        gate = Gate(CHECK)
        preview, _ = deploy(body(), LANE, Vercel(), gate=gate)
        fresh()
        plain, _ = deploy(PRODUCTION, COORDINATOR, Vercel(), gate=Gate())
    assert gate.sent == [] and "authorization" not in preview["deployments"][0], preview
    assert "authorization" not in plain["deployments"][0], plain


if __name__ == "__main__":
    fns = [v for k, v in sorted(globals().items()) if k.startswith("test_")]
    for fn in fns:
        fn()
        print("  ok", fn.__name__)
    print(f"{len(fns)} deploy tests passed")
