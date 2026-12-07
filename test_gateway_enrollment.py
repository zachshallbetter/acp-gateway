"""Enrollment offers: ACP lists the repositories its GitHub App can see, takes the owner's Add / Not now / Never,
and opens a pull request with the files an internal runner's bootstrap install produced.

GitHub is faked and the ledger is the in-process MemoryLedger. Nothing here touches the network or a real credential.
"""
import base64
import json
import os
import sys
from pathlib import Path
from unittest.mock import patch
from urllib.error import HTTPError

sys.path.insert(0, str(Path(__file__).parent))
import gateway  # noqa: E402
import metering  # noqa: E402
from test_gateway_policy import OWNER, REPO, env, fresh, policy, signed  # noqa: E402

NOW = 1_800_000_000
ADMIN_TOKEN = "admin-token-long-enough"
ADMIN = type("H", (), {"headers": {"X-ACP-Admin-Authorization": f"Bearer {ADMIN_TOKEN}"}})()
NOT_ADMIN = type("H", (), {"headers": {}})()
RUNNER = {"kind": "runner", "id": "runner-1", "repos": [f"{OWNER}/*"], "labels": ["linux"]}
BASE = "b" * 40


def repo(name, branch="main", **extra):
    return {"full_name": f"{OWNER}/{name}", "default_branch": branch, "archived": False, "fork": False, **extra}


class GitHub:
    """The App's view of one account: its repositories, which carry the ACP client, and the writes ACP makes."""

    def __init__(self, repos, carrying=(), write_error=None, branch_exists=False):
        self.repos, self.carrying, self.write_error, self.branch_exists = repos, set(carrying), write_error, branch_exists
        self.writes, self.open_prs = [], []

    def read(self, owner, path):
        if path.startswith("/installation/repositories"):
            return {"repositories": self.repos}
        if "/contents/.agents/acp/VERSION" in path:
            name = path.split("/")[3]
            if name in self.carrying:
                return {"type": "file"}
            raise HTTPError(path, 404, "Not Found", {}, None)
        if "/commits/" in path and "/git/" not in path:
            return {"sha": BASE}
        if "/git/commits/" in path:
            return {"tree": {"sha": "t" * 40}}
        if "/pulls?" in path:
            return list(self.open_prs)
        raise AssertionError(f"unexpected read {path}")

    def write(self, owner, path, body, method="POST"):
        if self.write_error:
            raise HTTPError(path, self.write_error, "refused", {}, None)
        self.writes.append((method, path, body))
        if path.endswith("/git/trees"):
            return {"sha": "n" * 40}
        if path.endswith("/git/commits"):
            return {"sha": "c" * 40}
        if path.endswith("/git/refs"):
            if self.branch_exists:
                raise HTTPError(path, 422, "Reference already exists", {}, None)
            return {}
        if "/git/refs/heads/" in path:
            return {}
        if path.endswith("/git/blobs"):
            return {"sha": "d" * 40}
        if path.endswith("/pulls"):
            return {"number": 7, "html_url": f"https://github.com/{OWNER}/x/pull/7"}
        raise AssertionError(f"unexpected write {path}")


def deployment(github, ledger, events):
    """The App installed on OWNER, one signed policy for OWNER/REPO, and the owner's admin credential."""
    gateway._ENROLLMENT_VIEW.update(at=None, value=None)
    gateway._MARKERS.clear()
    gateway._ENROLL_SKIPPED.clear()
    stack = [env(ACP_POLICY_ADMIN_TOKEN=ADMIN_TOKEN),
             patch.object(gateway, "installations", return_value=[{"login": OWNER}]),
             patch.object(gateway, "repo_api", side_effect=github.read),
             patch.object(gateway, "repo_write", side_effect=github.write),
             patch.object(gateway, "release_versions", return_value=["0.8.10", "0.8.11"]),
             patch.object(gateway, "emit_event", side_effect=lambda event, **fields: events.append((event, fields)))]
    import contextlib
    ctx = contextlib.ExitStack()
    for cm in stack:
        ctx.enter_context(cm)
    return ctx


def states(view):
    return {r["repository"].split("/")[1]: r["state"] for r in view["repositories"]}


def test_the_list_names_every_visible_repository_and_announces_only_new_ones():
    fresh()
    github = GitHub([repo(REPO), repo("plain"), repo("carrier"), repo("old", archived=True), repo("copy", fork=True)],
                    carrying={"carrier"})
    ledger, events = metering.MemoryLedger(), []
    with deployment(github, ledger, events):
        first = gateway.enrollment_view(ledger, now=NOW)
        github.repos.append(repo("brand-new"))
        second = gateway.enrollment_view(ledger, now=NOW + 1, refresh=True)
    assert states(first) == {REPO: "GOVERNED", "plain": "NOT_SET_UP", "carrier": "CARRIES_CLIENT"}, first
    assert [r["state"] for r in first["repositories"]] == ["NOT_SET_UP", "CARRIES_CLIENT", "GOVERNED"], "decisions first"
    assert first["repositories"][-1]["policy_id"] == "notice-enforcer"
    assert first["summary"]["GOVERNED"] == 1 and first["errors"] == []
    assert states(second)["brand-new"] == "NOT_SET_UP"
    discovered = [fields["repository"] for event, fields in events if event == "REPOSITORY_DISCOVERED"]
    assert discovered == [f"{OWNER}/brand-new"], "the first listing records what exists without announcing it"


def test_a_listing_is_reused_for_a_minute_unless_refreshed():
    fresh()
    github, ledger, events = GitHub([repo("plain")]), metering.MemoryLedger(), []
    with deployment(github, ledger, events):
        gateway.enrollment_view(ledger, now=NOW)
        github.repos.append(repo("later"))
        assert "later" not in states(gateway.enrollment_view(ledger, now=NOW + 30))
        assert "later" in states(gateway.enrollment_view(ledger, now=NOW + 61))


def test_the_owner_decides_not_now_never_ask_again_and_add():
    fresh()
    github, ledger, events = GitHub([repo(REPO), repo("plain")]), metering.MemoryLedger(), []
    target = f"{OWNER}/plain"
    with deployment(github, ledger, events):
        gateway.enrollment_view(ledger, now=NOW)
        decide = lambda decision, handler=ADMIN: gateway.enrollment_decide(
            {"repository": target, "decision": decision}, handler, ledger, now=NOW)
        snoozed = decide("later")
        assert snoozed["state"] == "SNOOZED" and snoozed["snoozed_until"] == gateway.iso(NOW + 7 * 86400), snoozed
        assert decide("never")["state"] == "DECLINED"
        assert decide("ask")["state"] == "NOT_SET_UP"
        assert decide("add")["state"] == "ADOPTING"
        assert decide("add")["state"] == "ADOPTING", "a second Add leaves the queued adoption as it is"
        for body, handler, code in (({"repository": target, "decision": "add"}, NOT_ADMIN, "ADMIN_REQUIRED"),
                                    ({"repository": f"{OWNER}/{REPO}", "decision": "add"}, ADMIN, "ALREADY_GOVERNED"),
                                    ({"repository": f"{OWNER}/unseen", "decision": "add"}, ADMIN,
                                     "REPOSITORY_NOT_LISTED"),
                                    ({"repository": target, "decision": "maybe"}, ADMIN, "INVALID_REQUEST"),
                                    ({"repository": f"{OWNER}/*", "decision": "add"}, ADMIN, "INVALID_REQUEST")):
            try:
                gateway.enrollment_decide(body, handler, ledger, now=NOW)
                raise AssertionError(body)
            except gateway.TargetError as exc:
                assert exc.code == code, (body, exc.code)


def test_add_enrolls_a_repository_that_already_carries_the_client():
    fresh()
    github, ledger, events = GitHub([repo("carrier")], carrying={"carrier"}), metering.MemoryLedger(), []
    with deployment(github, ledger, events), \
            patch.object(gateway, "auto_enroll", return_value=(json.dumps([signed(policy(
                policy_id="example-org-carrier",
                repository={"owner": OWNER, "name": "carrier",
                            "canonical_remote": f"https://github.com/{OWNER}/carrier.git"}))]), None)) as enroll:
        gateway.enrollment_view(ledger, now=NOW)
        out = gateway.enrollment_decide({"repository": f"{OWNER}/carrier", "decision": "add"}, ADMIN, ledger, now=NOW)
    enroll.assert_called_once_with(OWNER, "carrier", NOW)
    assert out["state"] == "GOVERNED" and out["policy_id"] == "example-org-carrier", out


def queued(github, ledger, events, name="plain"):
    gateway.enrollment_view(ledger, now=NOW)
    gateway.enrollment_decide({"repository": f"{OWNER}/{name}", "decision": "add"}, ADMIN, ledger, now=NOW)


def test_a_runner_claims_an_adoption_with_everything_the_installer_needs():
    fresh()
    github, ledger, events = GitHub([repo("plain", branch="trunk")]), metering.MemoryLedger(), []
    with deployment(github, ledger, events):
        queued(github, ledger, events)
        claim = gateway.claim_adoption({}, RUNNER, NOW, ledger)
        assert gateway.claim_adoption({}, RUNNER, NOW, ledger) == {"adoption": None}, "one runner per adoption"
        try:
            gateway.claim_adoption({}, {"kind": "lane", "id": "lane", "repos": None}, NOW, ledger)
            raise AssertionError("a lane claimed an adoption")
        except gateway.TargetError as exc:
            assert exc.code == "RUNNER_REQUIRED"
        assert gateway.enrollment_view(ledger, now=NOW, refresh=True)["repositories"][0]["state"] == "ADOPTING"
    assert claim["adoption"] == {"repository": f"{OWNER}/plain", "default_branch": "trunk", "base_sha": BASE,
                                 "bootstrap_version": "0.8.11",
                                 "init_args": ["--mode", "existing", "--name", "plain", "--id", "plain",
                                               "--acp-repository", f"{OWNER}/plain"]}, claim
    assert claim["lease_until"] == gateway.iso(NOW + gateway.ADOPT_LEASE_SECONDS)


def test_a_runner_outside_the_repository_does_not_get_it_and_a_lost_lease_requeues():
    fresh()
    github, ledger, events = GitHub([repo("plain")]), metering.MemoryLedger(), []
    with deployment(github, ledger, events):
        queued(github, ledger, events)
        assert gateway.claim_adoption({}, {**RUNNER, "repos": ["other/*"]}, NOW, ledger) == {"adoption": None}
        assert gateway.claim_adoption({}, RUNNER, NOW, ledger)["adoption"]
        later = NOW + gateway.ADOPT_LEASE_SECONDS + 1
        assert gateway.claim_adoption({}, {**RUNNER, "id": "runner-2"}, later, ledger)["adoption"], "requeued"


def files(*paths):
    return [{"path": p, "mode": "100644", "content_base64": base64.b64encode(f"{p}\n".encode()).decode()} for p in paths]


def result(ledger, runner=RUNNER, **body):
    out = {"repository": f"{OWNER}/plain", "base_sha": BASE, "bootstrap_version": "0.8.11",
           "files": files("AGENTS.md", ".agents/acp/VERSION")}
    out.update(body)
    return gateway.adoption_result({k: v for k, v in out.items() if v is not None}, runner, NOW, ledger)


def test_the_installers_files_become_one_commit_and_a_pull_request():
    fresh()
    github, ledger, events = GitHub([repo("plain")]), metering.MemoryLedger(), []
    with deployment(github, ledger, events):
        queued(github, ledger, events)
        gateway.claim_adoption({}, RUNNER, NOW, ledger)
        out = result(ledger)
    assert out["state"] == "PR_OPEN" and out["pull_request"] == {
        "number": 7, "url": f"https://github.com/{OWNER}/x/pull/7"}, out
    paths = [path.split("/plain")[1] for _, path, _ in github.writes]
    assert paths == ["/git/trees", "/git/commits", "/git/refs", "/pulls"], paths
    tree = github.writes[0][2]
    assert tree["base_tree"] == "t" * 40 and [e["path"] for e in tree["tree"]] == ["AGENTS.md", ".agents/acp/VERSION"]
    assert github.writes[1][2]["parents"] == [BASE]
    assert github.writes[2][2] == {"ref": "refs/heads/acp/bootstrap", "sha": "c" * 40}
    assert github.writes[3][2]["head"] == "acp/bootstrap" and github.writes[3][2]["base"] == "main"
    assert ("ADOPTION_PR_OPENED", {"now": NOW, "repository": f"{OWNER}/plain",
                                   "pull_request": {"number": 7,
                                                    "url": f"https://github.com/{OWNER}/x/pull/7"}}) in events


def test_an_earlier_attempts_branch_is_moved_and_its_open_pull_request_reused():
    fresh()
    github, ledger, events = GitHub([repo("plain")], branch_exists=True), metering.MemoryLedger(), []
    github.open_prs = [{"number": 3, "html_url": f"https://github.com/{OWNER}/plain/pull/3"}]
    with deployment(github, ledger, events):
        queued(github, ledger, events)
        gateway.claim_adoption({}, RUNNER, NOW, ledger)
        out = result(ledger)
    assert out["pull_request"]["number"] == 3, out
    assert ("PATCH", f"/repos/{OWNER}/plain/git/refs/heads/acp/bootstrap", {"sha": "c" * 40, "force": True}) \
        in github.writes
    assert not any(path.endswith("/pulls") for _, path, _ in github.writes)


def test_a_binary_file_is_sent_as_a_blob():
    fresh()
    github, ledger, events = GitHub([repo("plain")]), metering.MemoryLedger(), []
    binary = [{"path": "logo.png", "mode": "100644", "content_base64": base64.b64encode(b"\x89PNG\xff\x00").decode()}]
    with deployment(github, ledger, events):
        queued(github, ledger, events)
        gateway.claim_adoption({}, RUNNER, NOW, ledger)
        result(ledger, files=binary)
    assert github.writes[0][1].endswith("/git/blobs")
    assert github.writes[1][2]["tree"] == [{"path": "logo.png", "mode": "100644", "type": "blob", "sha": "d" * 40}]


def test_a_result_is_refused_unless_this_runner_holds_the_adoption_and_its_paths_stay_in_the_repository():
    fresh()
    github, ledger, events = GitHub([repo("plain")]), metering.MemoryLedger(), []
    with deployment(github, ledger, events):
        queued(github, ledger, events)
        for body, code in ((dict(), "ADOPTION_NOT_CLAIMED"),):
            try:
                result(ledger, **body)
                raise AssertionError(body)
            except gateway.TargetError as exc:
                assert exc.code == code, exc.code
        gateway.claim_adoption({}, RUNNER, NOW, ledger)
        try:
            result(ledger, runner={**RUNNER, "id": "runner-2"})
            raise AssertionError("another runner reported it")
        except gateway.TargetError as exc:
            assert exc.code == "ADOPTION_NOT_CLAIMED"
        for bad in ("../escape", "/etc/passwd", ".git/config", "a/.git/hooks/x", "a/../b", "a\\b", "./a"):
            try:
                result(ledger, files=files(bad))
                raise AssertionError(bad)
            except gateway.TargetError as exc:
                assert exc.code == "INVALID_REQUEST", (bad, exc.code)
        for body in (dict(base_sha="short"), dict(bootstrap_version="9.9.9"), dict(files=[]),
                     dict(files=files("a", "a"))):
            try:
                result(ledger, **body)
                raise AssertionError(body)
            except gateway.TargetError as exc:
                assert exc.code == "INVALID_REQUEST", (body, exc.code)
        assert github.writes == [], "nothing is written for a refused result"


def test_a_failure_or_a_refused_write_is_shown_with_what_to_do_and_add_retries():
    fresh()
    github, ledger, events = GitHub([repo("plain")], write_error=403), metering.MemoryLedger(), []
    with deployment(github, ledger, events):
        queued(github, ledger, events)
        gateway.claim_adoption({}, RUNNER, NOW, ledger)
        refused = result(ledger)
        assert refused["state"] == "ADOPT_FAILED" and "accept the ACP App's contents and pull-request write" \
            in refused["detail"], refused
        again = gateway.enrollment_decide({"repository": f"{OWNER}/plain", "decision": "add"}, ADMIN, ledger, now=NOW)
        assert again["state"] == "ADOPTING"
        gateway.claim_adoption({}, RUNNER, NOW, ledger)
        failed = result(ledger, base_sha=None, bootstrap_version=None, files=None,
                        failed="init-project.py exited 2: token=ghp_abcdefghijklmnopqrstuvwxyz0123456789")
    assert failed["state"] == "ADOPT_FAILED" and "init-project.py exited 2" in failed["detail"], failed
    assert "ghp_abcdefghijklmnopqrstuvwxyz0123456789" not in failed["detail"], "a runner's message is redacted"


def test_a_merged_pull_request_shows_the_repository_carrying_the_client():
    fresh()
    github, ledger, events = GitHub([repo("plain")]), metering.MemoryLedger(), []
    with deployment(github, ledger, events):
        queued(github, ledger, events)
        gateway.claim_adoption({}, RUNNER, NOW, ledger)
        assert result(ledger)["state"] == "PR_OPEN"
        github.carrying.add("plain")
        gateway._MARKERS.clear()
        assert states(gateway.enrollment_view(ledger, now=NOW, refresh=True))["plain"] == "CARRIES_CLIENT"


def test_the_routes_need_the_right_credential():
    fresh()
    with env(ACP_POLICY_ADMIN_TOKEN=ADMIN_TOKEN):
        for route in ("/internal/enrollment/claim", "/internal/enrollment/result"):
            assert route in gateway.RUNNER_ROUTES
        assert "/internal/enrollment" not in gateway.RUNNER_ROUTES, "a runner cannot list or decide"
    assert gateway.init_project_id("My_Cool.Site") == "my-cool-site"


if __name__ == "__main__":
    fns = [v for k, v in sorted(globals().items()) if k.startswith("test_")]
    for fn in fns:
        fn()
        print("  ok", fn.__name__)
    print(f"{len(fns)} enrollment tests passed")
