"""The dollar cap on Vercel builds ACP starts (#215), against synthetic records only.

Vercel, GitHub and provider evidence are faked and the ledger is the in-process MemoryLedger. Nothing here
touches the network, a real credential or a paid build. The PostgreSQL race (two requests at the cap, one
commits) is in test_postgres_store.py.
"""
import sys
from contextlib import contextmanager
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).parent))
import gateway  # noqa: E402
import metering  # noqa: E402
import providers  # noqa: E402
from test_gateway_metering import COORDINATOR, LANE, NOW, OWNER, REPO, SHA, SHA2, env, evidence, fresh, \
    policy, verifier  # noqa: E402

TEAM = "team_abc"
ACCOUNT = f"vercel:{TEAM}"
# 5 min install + 10 min build + 3 min post-build = 18 min on 4 vCPU = 72 CPU minutes at $0.0035: 25.2 cents.
CAP = {"label": "Owner", "payer": "owner", "usd_cents_per_day": 50, "cpu_minute_micro_usd": 3500,
       "post_build_minutes": 3}
BOUND_MICRO = 18 * 4 * 3500
DAY = metering.budget_day(NOW)


def project(pid="prj_widget", **overrides):
    out = {"id": pid, "name": pid.removeprefix("prj_"), "root_directory": None,
           "repository": {"owner": OWNER, "name": REPO, "production_branch": "main", "repo_id": "123"},
           "build_machine_selection": "fixed", "build_machine_type": "standard",
           "install_command": "timeout 5m npm ci", "build_command": "timeout 10m next build",
           "has_deployment": True}
    out.update(overrides)
    return out


def governed(*pids):
    return policy(metered={"production_branches": ["main"],
                           "providers": {"vercel": {"project_ids": list(pids or ["prj_widget"]), "team_id": TEAM}}})


def body(sha=SHA, **overrides):
    out = {"repository": {"owner": OWNER, "name": REPO}, "sha": sha, "target": "preview",
           "ref": "refs/heads/feature", "reason": "preview the feature branch for review"}
    out.update(overrides)
    return out


class Vercel:
    """Records every create. `live` is what a find returns; `fail` is raised by the next create."""

    def __init__(self, live=None, fail=None, bill=None):
        self.live, self.fail, self.bill, self.created, self.finds, self.made = live, fail, bill, [], [], {}

    def find(self, project_id, sha, target, team_id=None, since=None):
        self.finds.append(since)
        return self.live

    def create(self, project_, sha, branch, target, team_id=None, source=None):
        if self.fail:
            fail, self.fail = self.fail, None
            raise fail
        self.created.append(project_["id"])
        made = {"deployment_id": f"dpl_{len(self.created)}", "url": "https://widget-x.vercel.app",
                "state": "QUEUED", "inspector_url": None}
        self.made[made["deployment_id"]] = {**made, "environment": target, "project_id": project_["id"]}
        return made

    def get(self, deployment_id, team_id=None):
        return dict(self.made[deployment_id])

    def billing(self, deployment_id, team_id=None):
        # A build still running unless a test says Vercel finished and billed it.
        return {"deployment_id": deployment_id, "state": "BUILDING", "billable_minutes": None, "cpu_minutes": None,
                "cores": 4, **(self.bill or {})}


def deploy(payload, vercel, ledger, caller=LANE, projects=None, config=None, machine=None, now=NOW,
           transaction=None):
    projects = projects or {"prj_widget": project()}
    machine = machine if machine is not None else {"cores": 4, "selection": "fixed"}
    with patch.object(providers, "vercel_project", lambda pid, now=None, team_id=None, fresh=False: dict(projects[pid])), \
            patch.object(providers, "vercel_find_deployment", vercel.find), \
            patch.object(providers, "vercel_create_deployment", vercel.create), \
            patch.object(providers, "vercel_deployment", vercel.get), \
            patch.object(providers, "vercel_custom_environments",
                         lambda pid, team_id=None: [{"id": "env_rehearsal", "slug": "rehearsal"}]), \
            patch.object(providers, "vercel_deployment_billing", vercel.billing), \
            patch.object(providers, "github_json_file", lambda *a, **k: config), \
            patch.object(providers, "vercel_last_build_machine", lambda *a, **k: machine), \
            patch.object(gateway, "github_evidence", verifier()), \
            patch.object(gateway, "provider_evidence", evidence()):
        return gateway.request_deploy(payload, caller, now=now, ledger=ledger, transaction=transaction)


def reconcile(vercel, ledger, now):
    with patch.object(providers, "vercel_deployment_billing", vercel.billing):
        return gateway.reconcile_spend(ACCOUNT, TEAM, now, gateway.contextlib.nullcontext, ledger)


def capped(*pids, cap=None):
    return env(policy_body=governed(*pids), accounts={ACCOUNT: cap or CAP})


# ------------------------------------------------------------------ the bound

def test_only_a_timeout_wrapper_bounds_a_command():
    assert metering.command_minutes("timeout 15m next build") == 15
    assert metering.command_minutes("timeout 90 next build") == 2          # no unit is seconds, rounded up
    assert metering.command_minutes("timeout 1h next build") == 60
    assert metering.command_minutes("  timeout 30s npm ci  ") == 1
    assert metering.command_minutes("") == 0                               # an empty command runs nothing
    for unbounded in (None, "next build", "timeout 10m next build && npm run e2e", "timeout 10m a | b",
                      "timeout 10m a; b", "timeout 10m $(cat cmd)", "timeout 10m `x`", "timeout 0m a",
                      "timeout 10d a", "timeout -k 5 10m a", "timeout 10m a\nb"):
        assert metering.command_minutes(unbounded) is None, unbounded


def test_the_bound_is_minutes_times_cores_times_the_rate():
    out = metering.spend_bound(project(), None, {"cores": 4, "selection": "fixed"}, CAP)
    assert out == {"bound": {"minutes": 18, "vcpus": 4, "cpu_minutes": 72, "rate_micro_usd": 3500,
                             "micro_usd": BOUND_MICRO}}
    assert metering.cents(BOUND_MICRO) == 26                               # 25.2 cents shown rounded up


def test_the_commits_vercel_json_overrides_the_project_commands():
    wrapped = metering.spend_bound(project(build_command="next build"), {"buildCommand": "timeout 20m next build"},
                                   {"cores": 4, "selection": "fixed"}, CAP)
    assert wrapped["bound"]["minutes"] == 5 + 20 + 3
    unwrapped = metering.spend_bound(project(), {"buildCommand": "next build"}, {"cores": 4, "selection": "fixed"}, CAP)
    assert "vercel.json" in unwrapped["refused"][0]
    default = metering.spend_bound(project(), {"installCommand": None}, {"cores": 4, "selection": "fixed"}, CAP)
    assert "install command" in default["refused"][0]


def test_an_elastic_or_unverified_machine_has_no_bound():
    fixed = {"cores": 4, "selection": "fixed"}
    for proj, machine in ((project(build_machine_selection="elastic"), fixed),
                          (project(build_machine_selection=None), fixed),
                          (project(), {"cores": 30, "selection": "elastic"}),
                          (project(), {"cores": None, "selection": "fixed"}),
                          (project(), None)):
        assert "refused" in metering.spend_bound(proj, None, machine, CAP), (proj, machine)


def test_the_cap_needs_a_rate_and_an_allowance_and_covers_vercel_only():
    ok = {"label": "Owner", "payer": "owner"}
    assert metering.validated_accounts({ACCOUNT: {**ok, **{k: v for k, v in CAP.items()
                                                          if k not in ok}}})[ACCOUNT]["usd_cents_per_day"] == 50
    for accounts, needle in (({ACCOUNT: {**ok, "usd_cents_per_day": 50}}, "needs cpu_minute_micro_usd"),
                             ({"railway:ws1": {**ok, "cpu_minute_micro_usd": 1}}, "only a vercel account"),
                             ({ACCOUNT: {**ok, "post_build_minutes": 121}}, "0..120"),
                             ({ACCOUNT: {**ok, "usd_cents_per_day": True}}, "integer")):
        try:
            metering.validated_accounts(accounts)
        except ValueError as exc:
            assert needle in str(exc), (needle, str(exc))
        else:
            raise AssertionError(accounts)


# ------------------------------------------------------------------ reserving against the cap

def test_a_deploy_within_the_cap_reserves_its_bound_then_submits():
    with capped():
        fresh()
        ledger, vercel = metering.MemoryLedger(), Vercel()
        out = deploy(body(), vercel, ledger)
    assert out["decision"] == "ALLOW" and vercel.created == ["prj_widget"], out
    assert out["deployments"][0]["spend_reserved_usd_cents"] == 26
    [row] = ledger.spend_day(DAY)
    assert row["state"] == "submitted" and row["deployment_id"] == "dpl_1" and row["bound_micro_usd"] == BOUND_MICRO
    assert ledger.spend_reserved_micro_usd(ACCOUNT, DAY) == BOUND_MICRO


def test_without_a_cap_nothing_is_reserved():
    with env(policy_body=governed()):
        fresh()
        ledger, vercel = metering.MemoryLedger(), Vercel()
        out = deploy(body(), vercel, ledger, machine={})
    assert out["decision"] == "ALLOW" and vercel.created == ["prj_widget"]
    assert ledger.spend_day(DAY) == []


def test_a_deploy_past_the_cap_is_refused_before_vercel_and_priced_from_its_bound():
    with capped():
        fresh()
        ledger, vercel = metering.MemoryLedger(), Vercel()
        deploy(body(), vercel, ledger)
        out = deploy(body(sha=SHA2), vercel, ledger, now=NOW + 600)
    assert out["decision"] == "AUTH_REQUIRED" and out["reason"] == "SPEND_CAP_REACHED", out
    assert out["responsible_role"] == "owner", out
    assert "spend-grant --account vercel:team_abc" in out["remedy"] and f"--sha {SHA2}" in out["remedy"]
    assert out["spend"]["used_usd_cents"] == 26 and out["spend"]["cap_usd_cents"] == 50
    assert vercel.created == ["prj_widget"]                                 # the second build never reached Vercel
    assert ledger.spend_reserved_micro_usd(ACCOUNT, DAY) == BOUND_MICRO
    [refusal] = ledger.refusal_day(DAY)
    assert refusal["reason_code"] == "SPEND_CAP_REACHED" and refusal["builds"][0]["price_cents"] == 26


def test_the_shared_store_is_looked_up_in_each_transaction():
    # #259: the default ledger is a marker for the store, which exists only while a transaction is open.
    open_, ledger = [], metering.MemoryLedger()

    @contextmanager
    def transaction():
        assert not open_, "nested"
        open_.append(1)
        try:
            yield
        finally:
            open_.pop()

    def shared():
        assert open_, "the store was used outside a transaction"
        return ledger
    lost = providers.ProviderError("vercel", "UNAVAILABLE", "TimeoutError")
    with capped(), patch.object(gateway, "store_ledger", shared):
        fresh()
        vercel = Vercel()

        def ask(sha, now):
            return deploy(body(sha=sha), vercel, gateway.DEFAULT_LEDGER, now=now, transaction=transaction)
        assert ask(SHA, NOW)["decision"] == "ALLOW"
        assert ask(SHA2, NOW + 600)["reason"] == "SPEND_CAP_REACHED"
        vercel.bill = {"state": "READY", "billable_minutes": 5, "cpu_minutes": 20}   # settling frees room
        vercel.fail = lost
        try:
            ask(SHA2, NOW + 1200)
        except gateway.UpstreamError as exc:
            assert exc.code == "DEPLOY_NOT_CREATED", exc.code
        else:
            raise AssertionError("expected DEPLOY_NOT_CREATED")
        vercel.live = {"deployment_id": "dpl_lost", "url": None, "state": "BUILDING", "inspector_url": None}
        assert ask(SHA2, NOW + 1800)["reason"] == "ALREADY_DEPLOYED"
        assert [r["state"] for r in ledger.spend_day(DAY)] == ["settled", "submitted"]
        with patch.object(gateway, "store_ledger", lambda: None):
            assert ask("c" * 40, NOW + 2400)["reason"] == "BUDGET_LEDGER_UNAVAILABLE"


def test_fan_out_is_bounded_whole_and_refused_before_any_build():
    projects = {"prj_widget": project(), "prj_docs": project("prj_docs")}
    with capped("prj_widget", "prj_docs", cap={**CAP, "usd_cents_per_day": 40}):
        fresh()
        ledger, vercel = metering.MemoryLedger(), Vercel()
        out = deploy(body(), vercel, ledger, projects=projects)
    assert out["reason"] == "SPEND_CAP_REACHED", out
    assert vercel.created == [] and ledger.spend_day(DAY) == []           # neither build is reserved


def test_an_unbounded_build_is_refused_before_the_decision_and_vercel():
    with capped():
        fresh()
        ledger, vercel = metering.MemoryLedger(), Vercel()
        elastic = deploy(body(), vercel, ledger, projects={"prj_widget": project(build_machine_selection="elastic")})
        bare = deploy(body(), vercel, ledger, projects={"prj_widget": project(build_command="next build")})
    assert elastic["reason"] == bare["reason"] == "SPEND_UNBOUNDED", (elastic, bare)
    # The build machine is the owner's to change; a timeout in vercel.json is the agent's.
    assert (elastic["responsible_role"], bare["responsible_role"]) == ("owner", "requesting_agent"), (elastic, bare)
    assert "timeout <N>m" in bare["remedy"]
    assert vercel.created == [] and ledger.ledger_count(DAY, ["hosted_build"]) == 0 and ledger.spend_day(DAY) == []


# ------------------------------------------------------------------ retries and lost answers

def test_a_lost_create_stays_held_and_is_never_sent_twice():
    with capped():
        fresh()
        ledger = metering.MemoryLedger()
        vercel = Vercel(fail=providers.ProviderError("vercel", "UNAVAILABLE", "TimeoutError"))
        try:
            deploy(body(), vercel, ledger)
        except gateway.UpstreamError as exc:
            assert exc.code == "DEPLOY_NOT_CREATED" and "stays reserved" in exc.detail
        else:
            raise AssertionError("expected DEPLOY_NOT_CREATED")
        [row] = ledger.spend_day(DAY)
        assert row["state"] == "submitted" and row["deployment_id"] is None
        held = deploy(body(), vercel, ledger)                               # Vercel lists nothing yet
        assert held["reason"] == "DEPLOY_UNRECONCILED" and vercel.created == [], held
        vercel.live = {"deployment_id": "dpl_lost", "url": "https://widget-l.vercel.app", "state": "BUILDING",
                       "inspector_url": None}
        found = deploy(body(), vercel, ledger)
    assert found["reason"] == "ALREADY_DEPLOYED" and found["deployments"][0]["deployment_id"] == "dpl_lost", found
    assert vercel.created == [] and ledger.spend_day(DAY)[0]["deployment_id"] == "dpl_lost"
    assert ledger.spend_reserved_micro_usd(ACCOUNT, DAY) == BOUND_MICRO     # one build, held once


def test_a_build_in_the_wrong_environment_stays_held_and_blocks_a_retry():
    unapproved = {"deployment_id": "dpl_prod", "url": "https://widget-p.vercel.app", "state": "QUEUED",
                  "inspector_url": None, "environment": "production", "project_id": "prj_widget"}
    with capped():
        fresh()
        ledger = metering.MemoryLedger()
        vercel = Vercel(fail=providers.DeploymentOutOfScope(unapproved, "Vercel made a production deployment, "
                                                                        "not preview"))
        vercel.made["dpl_prod"] = unapproved
        try:
            deploy(body(), vercel, ledger)
        except gateway.UpstreamError as exc:
            assert exc.code == "DEPLOY_OUT_OF_SCOPE" and exc.context["deployments"] == []
        else:
            raise AssertionError("expected DEPLOY_OUT_OF_SCOPE")
        [row] = ledger.spend_day(DAY)
        assert row["state"] == "submitted" and row["deployment_id"] == "dpl_prod"
        again = deploy(body(), vercel, ledger)
    assert again["decision"] == "DENY" and again["reason"] == "DEPLOY_OUT_OF_SCOPE", again
    assert vercel.created == [] and ledger.spend_reserved_micro_usd(ACCOUNT, DAY) == BOUND_MICRO


def test_asking_again_after_a_first_build_in_the_custom_environment_reuses_it():
    with capped():
        fresh()
        ledger, vercel = metering.MemoryLedger(), Vercel()
        first = deploy(body(), vercel, ledger, projects={"prj_widget": project(has_deployment=False)})
        again = deploy(body(), vercel, ledger, projects={"prj_widget": project()})    # now it has one
    assert first["decision"] == "ALLOW" and vercel.made["dpl_1"]["environment"] == "custom:env_rehearsal", first
    assert again["reason"] == "ALREADY_SUBMITTED" and vercel.created == ["prj_widget"], again


def test_a_rebuild_retry_reuses_its_submitted_reservation():
    with capped():
        fresh()
        ledger, vercel = metering.MemoryLedger(), Vercel()
        deploy(body(rebuild=True), vercel, ledger)
        again = deploy(body(rebuild=True), vercel, ledger)
    assert again["reason"] == "ALREADY_SUBMITTED" and vercel.created == ["prj_widget"], again
    assert len(ledger.spend_day(DAY)) == 1


def test_a_create_vercel_refused_releases_its_reservation():
    with capped():
        fresh()
        ledger = metering.MemoryLedger()
        vercel = Vercel(fail=providers.ProviderError("vercel", "UNAVAILABLE", "HTTP 400"))
        try:
            deploy(body(), vercel, ledger)
        except gateway.UpstreamError as exc:
            assert exc.code == "DEPLOY_NOT_CREATED" and "stays reserved" not in exc.detail
        assert ledger.spend_day(DAY)[0]["state"] == "released"
        assert ledger.spend_reserved_micro_usd(ACCOUNT, DAY) == 0
        out = deploy(body(), vercel, ledger, now=NOW + 600)                 # a new attempt, a new reservation
    assert out["decision"] == "ALLOW" and vercel.created == ["prj_widget"], out
    assert [r["state"] for r in ledger.spend_day(DAY)] == ["released", "submitted"]


# ------------------------------------------------------------------ settlement

def test_a_finished_build_settles_at_what_vercel_billed():
    with capped():
        fresh()
        ledger, vercel = metering.MemoryLedger(), Vercel(bill={"state": "READY", "billable_minutes": 19, "cpu_minutes": 38})
        deploy(body(), vercel, ledger)
        assert reconcile(vercel, ledger, NOW + 900) == 1
    [row] = ledger.spend_day(DAY)
    assert row["state"] == "settled" and row["settled_micro_usd"] == 38 * 3500
    assert ledger.spend_reserved_micro_usd(ACCOUNT, DAY) == 38 * 3500


def test_a_build_still_running_or_unreported_holds_its_bound():
    with capped():
        fresh()
        ledger, vercel = metering.MemoryLedger(), Vercel(bill={"state": "BUILDING", "cpu_minutes": None})
        deploy(body(), vercel, ledger)
        assert reconcile(vercel, ledger, NOW + 60) == 0
        vercel.bill = {"state": "ERROR", "cpu_minutes": None, "billable_minutes": None}
        assert reconcile(vercel, ledger, NOW + 900) == 1
    key = ledger.spend_day(DAY)[0]["reservation_key"]
    assert ledger.spend_settlements(key)[0]["source"] == "bound"
    assert ledger.spend_reserved_micro_usd(ACCOUNT, DAY) == BOUND_MICRO


def test_a_provider_correction_adds_a_settlement_and_keeps_the_receipt():
    with capped():
        fresh()
        ledger, vercel = metering.MemoryLedger(), Vercel(bill={"state": "READY", "billable_minutes": 19, "cpu_minutes": 38})
        deploy(body(), vercel, ledger)
        reconcile(vercel, ledger, NOW + 900)
    key = ledger.spend_day(DAY)[0]["reservation_key"]
    ledger.spend_settle(key, {"source": "vercel", "billable_minutes": 20, "cpu_minutes": 40,
                              "micro_usd": 40 * 3500, "recorded_at": NOW + 7200})
    receipts = ledger.spend_settlements(key)
    assert [r["cpu_minutes"] for r in receipts] == [38, 40]                 # the original is kept
    assert ledger.spend_reserved_micro_usd(ACCOUNT, DAY) == 40 * 3500        # the newest counts
    assert ledger.spend_day(DAY)[0]["settlements"] == 2


def test_settled_spend_frees_room_under_the_cap():
    with capped():
        fresh()
        ledger, vercel = metering.MemoryLedger(), Vercel(bill={"state": "READY", "billable_minutes": 3, "cpu_minutes": 10})
        deploy(body(), vercel, ledger)
        out = deploy(body(sha=SHA2), vercel, ledger, now=NOW + 900)        # settles the first (3.5 cents) first
    assert out["decision"] == "ALLOW" and vercel.created == ["prj_widget", "prj_widget"], out


# ------------------------------------------------------------------ owner grants

def grant(ledger, sha=SHA2, target="preview", account=ACCOUNT, project_id="prj_widget", cents=26, expires=NOW + 3600):
    return ledger.spend_grant_issue({
        "grant_id": "sg-" + metering.record_key(account, project_id, sha, target)[:16], "account": account,
        "project_id": project_id, "resource_owner": OWNER.lower(), "resource_name": REPO.lower(), "sha": sha,
        "target": target, "max_micro_usd": cents * metering.MICRO_USD_PER_CENT, "issued_at": NOW,
        "expires_at": expires, "issued_by": "owner", "reason": "ship the hotfix past today's cap"})


def test_a_grant_lets_exactly_its_build_past_the_cap_once():
    with capped():
        fresh()
        ledger, vercel = metering.MemoryLedger(), Vercel()
        deploy(body(), vercel, ledger)
        grant(ledger, sha=SHA2)
        allowed = deploy(body(sha=SHA2), vercel, ledger, now=NOW + 600)
        assert allowed["decision"] == "ALLOW", allowed
        rows = ledger.spend_day(DAY)
        assert rows[1]["grant_id"] is not None and rows[1]["sha"] == SHA2
        third = "c" * 40
        refused = deploy(body(sha=third), vercel, ledger, now=NOW + 1200)                   # the grant is spent and named SHA2
    assert refused["reason"] == "SPEND_CAP_REACHED" and vercel.created == ["prj_widget", "prj_widget"]


def test_a_grant_never_crosses_commits_targets_amounts_or_expiry():
    with capped():
        fresh()
        ledger, vercel = metering.MemoryLedger(), Vercel()
        deploy(body(), vercel, ledger)
        grant(ledger, sha="c" * 40)                                         # another commit
        grant(ledger, sha=SHA2, target="production")                        # another target
        grant(ledger, sha=SHA2, cents=25)                                   # less than the bound
        grant(ledger, sha=SHA2, project_id="prj_docs")                      # another project
        grant(ledger, sha=SHA2, expires=NOW + 300)                          # expired by then
        out = deploy(body(sha=SHA2), vercel, ledger, now=NOW + 600)
    assert out["reason"] == "SPEND_CAP_REACHED" and vercel.created == ["prj_widget"], out


def test_an_issued_grant_never_crosses_accounts():
    with capped():
        fresh()
        ledger = metering.MemoryLedger()
        fields = {"account": "vercel:team_other", "owner": OWNER, "name": REPO, "project_id": "prj_widget",
                  "sha": SHA2, "target": "preview", "max_usd_cents": 26, "expires_minutes": 60,
                  "reason": "ship the hotfix past today's cap", "request_id": "grant-req-1"}
        with patch.object(gateway, "store_ledger", lambda: ledger):
            try:
                gateway.issue_spend_grant(fields, now=NOW)
            except gateway.TargetError as exc:
                assert exc.code == "ACCOUNT_MISMATCH"
            else:
                raise AssertionError("expected ACCOUNT_MISMATCH")
            issued = gateway.issue_spend_grant({**fields, "account": ACCOUNT}, now=NOW)
            again = gateway.issue_spend_grant({**fields, "account": ACCOUNT}, now=NOW)
    assert issued["grant_id"].startswith("sg-") and issued["max_usd_cents"] == 26 and not issued["existing"]
    assert again["existing"] and again["grant_id"] == issued["grant_id"]


def test_the_budget_view_shows_spend_per_account():
    with capped():
        fresh()
        ledger, vercel = metering.MemoryLedger(), Vercel()
        deploy(body(), vercel, ledger, caller=COORDINATOR)
        with patch.object(gateway, "store_ledger", lambda: ledger):
            view = gateway.budget_view(now=NOW)
    entry = view["spend"][ACCOUNT]
    assert entry["cap_usd_cents"] == 50 and entry["used_usd_cents"] == 26 and entry["open"] == 1, entry


if __name__ == "__main__":
    fns = [v for k, v in sorted(globals().items()) if k.startswith("test_")]
    for fn in fns:
        fn()
        print("  ok", fn.__name__)
    print(f"{len(fns)} spend cap tests passed")
