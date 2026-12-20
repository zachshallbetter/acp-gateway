"""Local gate reports (#150): validation, caller scope, the exact branch head, append-only records and the
check run. GitHub is injected; the store is the in-process MemoryLedger. Nothing touches the network."""
import contextlib, io, json, os, sys
from pathlib import Path
from unittest.mock import patch
from urllib.error import HTTPError

root = Path(__file__).parent
sys.path.insert(0, str(root))
os.environ.setdefault("ACP_GATEWAY_TOKEN", "test-token")
import gateway  # noqa: E402
import metering  # noqa: E402
from test_gateway_metering import COORDINATOR, LANE, NOW, OWNER, REPO, SHA, SHA2, env, fresh  # noqa: E402

CHECKS = {"ACP_GITHUB_APP_ID": "12345", "ACP_GITHUB_PRIVATE_KEY": "not-a-real-key"}


def body(sha=SHA, **gate):
    return {"repository": {"owner": OWNER, "name": REPO}, "ref": "refs/heads/feature", "sha": sha,
            "gate": {"command": "cargo test --workspace", "exit_code": 0, "duration_seconds": 412.5,
                     "log_sha256": "c" * 64, "machine_id": "mac-1", "receipt_id": "r-77", **gate}}


class Posts:
    """Stands in for post_ci_check: records each call and answers with an id, or raises."""

    def __init__(self, answer=101):
        self.answer, self.rows = answer, []

    def __call__(self, row):
        self.rows.append(dict(row))
        if isinstance(self.answer, Exception):
            raise self.answer
        return self.answer


TREE = "f" * 40


def claim_job(*args, **kwargs):
    """A claim where GitHub lists no pull request for any commit."""
    return gateway.claim_ci_job(*args, **{"pull_states": lambda *a: [], **kwargs})


def report(payload, caller=LANE, ledger=None, head=SHA, post=None, tree=TREE):
    return gateway.report_ci(payload, caller, NOW, metering.MemoryLedger() if ledger is None else ledger,
                             lambda owner, name, ref: head, post or Posts(), lambda owner, name, sha: tree)


def refused(code, *args, **kwargs):
    try:
        out = report(*args, **kwargs)
    except gateway.TargetError as exc:
        assert exc.code == code, (exc.code, exc.detail)
        assert exc.remedy, f"{code} must say what to do"
        return exc
    raise AssertionError(f"expected {code}, got {out}")


def test_a_passing_report_is_recorded_and_posted_as_a_check():
    with env(**CHECKS):
        fresh()
        ledger, post = metering.MemoryLedger(), Posts()
        out = report(body(), ledger=ledger, post=post)
        assert out["recorded"] and not out["replayed"] and out["conclusion"] == "success", out
        assert out["check"] == {"posted": True, "check_run_id": 101}, out["check"]
        assert out["reported_by"] == {"kind": "lane", "id": "lane-a"}, out
        row = ledger.ci_report_get(out["record_key"])
        assert row["check_run_id"] == 101 and row["sha"] == SHA and row["caller_id"] == "lane-a", row
        assert post.rows[0]["exit_code"] == 0 and post.rows[0]["command"] == "cargo test --workspace"


def test_the_result_key_is_the_tree_the_gate_and_the_toolchain():
    key = metering.record_key("ci_result", OWNER.lower(), REPO.lower(), TREE, "cargo test --workspace", "")
    with env(**CHECKS):
        fresh()
        assert report(body())["record_key"] == key, "without a gate name, the command names the gate"
        assert report(body(duration_seconds=1, log_sha256="d" * 64, machine_id="mac-2"))["record_key"] == key
        named = metering.record_key("ci_result", OWNER.lower(), REPO.lower(), TREE, "full", "a" * 64)
        assert report(body(name="full", toolchain_sha256="a" * 64))["record_key"] == named


def test_a_squash_merge_with_the_same_tree_reuses_the_pass_and_a_toolchain_change_does_not():
    with env(**CHECKS):
        fresh()
        ledger = metering.MemoryLedger()
        first = report(body(name="full", toolchain_sha256="a" * 64), ledger=ledger)
        squashed = report(body(name="full", toolchain_sha256="a" * 64, sha=SHA2), ledger=ledger, head=SHA2)
        assert squashed["replayed"] and squashed["record_key"] == first["record_key"], squashed
        changed = report(body(name="full", toolchain_sha256="b" * 64, sha=SHA2), ledger=ledger, head=SHA2)
        assert not changed["replayed"], "a different toolchain is a different result"
        other_tree = report(body(name="full", toolchain_sha256="a" * 64), ledger=ledger, tree="e" * 40)
        assert not other_tree["replayed"]


def test_the_lookup_answers_whether_a_tree_already_passed():
    with env(**CHECKS):
        fresh()
        ledger = metering.MemoryLedger()
        query = {"owner": OWNER, "name": REPO, "tree": TREE, "gate": "full", "toolchain": "a" * 64}
        assert gateway.ci_result_view(query, LANE, ledger)["passed"] is False
        report(body(name="full", toolchain_sha256="a" * 64, exit_code=1), ledger=ledger)
        assert gateway.ci_result_view(query, LANE, ledger)["passed"] is False, "a failure is not a pass"
        report(body(name="full", toolchain_sha256="a" * 64, sha=SHA2), ledger=ledger, head=SHA2, tree="e" * 40)
        later = dict(query, tree="e" * 40)
        seen = gateway.ci_result_view(later, LANE, ledger)
        assert seen["passed"] and seen["result"]["sha"] == SHA2 and seen["result"]["source"] == "reported", seen
        for bad in ({"tree": "abc"}, {"gate": "Full"}, {"toolchain": "zz"}, {"owner": ""}):
            try:
                gateway.ci_result_view(dict(query, **bad), LANE, ledger)
            except gateway.TargetError as exc:
                assert exc.status == 400, (bad, exc)
            else:
                raise AssertionError(f"expected 400 for {bad}")
        outsider = {"kind": "lane", "id": "x", "repos": [f"{OWNER}/other"]}
        try:
            gateway.ci_result_view(query, outsider, ledger)
        except gateway.TargetError as exc:
            assert exc.code == "CALLER_OUT_OF_SCOPE"
        else:
            raise AssertionError("an out-of-scope caller cannot read results")


def test_the_same_report_again_is_answered_from_the_record_and_never_posted_twice():
    with env(**CHECKS):
        fresh()
        ledger, post = metering.MemoryLedger(), Posts()
        first = report(body(), ledger=ledger, post=post)
        again = report(body(log_sha256="d" * 64), caller=COORDINATOR, ledger=ledger, post=post)
        assert again["replayed"] and again["check"] == first["check"], again
        assert again["reported_by"] == {"kind": "lane", "id": "lane-a"}, "the first reporter is kept"
        assert len(post.rows) == 1, "a posted check is not posted again"


def test_a_different_result_for_the_same_commit_and_command_is_refused():
    with env(**CHECKS):
        fresh()
        ledger = metering.MemoryLedger()
        report(body(), ledger=ledger)
        refused("CI_REPORT_CONFLICT", body(exit_code=1), ledger=ledger)
        assert ledger.ci_report_get(report(body(), ledger=ledger)["record_key"])["exit_code"] == 0


def test_a_failing_report_posts_a_failing_check():
    with env(**CHECKS):
        fresh()
        out = report(body(exit_code=101))
        assert out["conclusion"] == "failure" and out["check"]["posted"], out


def test_only_the_branch_head_can_be_reported():
    with env(**CHECKS):
        fresh()
        ledger = metering.MemoryLedger()
        exc = refused("REVISION_MISMATCH", body(), ledger=ledger, head=SHA2)
        assert exc.context["observed_revision"] == SHA2
        refused("REVISION_MISMATCH", body(), ledger=ledger, head=None)
        assert not ledger.ci_reports, "a refused report leaves no record"


def test_the_shared_bearer_and_out_of_scope_callers_cannot_report():
    with env(**CHECKS):
        fresh()
        refused("CALLER_REQUIRED", body(), caller={"kind": "shared", "id": "shared", "repos": None})
        refused("CALLER_REQUIRED", body(), caller=None)
        other = {"kind": "lane", "id": "lane-b", "repos": [f"{OWNER}/other"]}
        refused("CALLER_OUT_OF_SCOPE", body(), caller=other)
        assert report(body(), caller=COORDINATOR)["reported_by"]["kind"] == "coordinator"
        assert report(body(), caller={"kind": "owner", "id": "owner", "repos": None})["recorded"]


def test_an_ungoverned_repository_or_a_store_less_deployment_is_refused():
    with env(**CHECKS):
        fresh()
        payload = body()
        payload["repository"] = {"owner": OWNER, "name": "Ungoverned"}
        anyone = {"kind": "coordinator", "id": "coord", "repos": [f"{OWNER}/*"]}
        refused("REPOSITORY_NOT_GOVERNED", payload, caller=anyone)
        try:
            gateway.report_ci(body(), LANE, NOW, None, lambda *a: SHA, Posts(), lambda *a: TREE)
        except gateway.TargetError as exc:
            assert exc.code == "REPORT_STORE_UNAVAILABLE" and exc.status == 503
        else:
            raise AssertionError("a deployment with no shared store must not pretend to record")


def test_malformed_reports_name_the_field():
    with env(**CHECKS):
        fresh()
        cases = {"ref": dict(ref="feature"), "sha": dict(sha="abc"), "gate.exit_code": dict(exit_code=True),
                 "gate.log_sha256": dict(log_sha256="xyz"), "gate.command": dict(command=" "),
                 "gate.duration_seconds": dict(duration_seconds=-1), "gate.machine_id": dict(machine_id=""),
                 "gate.receipt_id": dict(receipt_id=7), "gate.name": dict(name="Full"),
                 "gate.toolchain_sha256": dict(toolchain_sha256="xyz")}
        for field, change in cases.items():
            payload = body()
            if field in ("ref", "sha"):
                payload.update(change)
            else:
                payload["gate"].update(change)
            exc = refused("INVALID_REQUEST", payload)
            assert exc.context.get("field") == field, (field, exc.context)
        extra = body()
        extra["gate"]["status"] = "passed"
        refused("INVALID_REQUEST", extra)
        extra = body()
        extra["conclusion"] = "success"
        refused("INVALID_REQUEST", extra)


def test_without_the_app_credentials_the_result_is_recorded_and_the_owner_named():
    with env():
        fresh()
        for name in gateway.CHECKS_SETTINGS:
            os.environ.pop(name, None)
        ledger, post = metering.MemoryLedger(), Posts()
        out = report(body(), ledger=ledger, post=post)
        assert out["recorded"] and not out["check"]["posted"] and not post.rows, out
        assert "ACP_GITHUB_APP_ID" in out["check"]["missing_setting"], out["check"]
        with patch.dict(os.environ, CHECKS):
            later = report(body(), ledger=ledger, post=post)
        assert later["replayed"] and later["check"]["posted"], "the same report posts once the App is set"


def test_a_github_failure_keeps_the_record_and_the_next_report_posts_it():
    with env(**CHECKS):
        fresh()
        ledger = metering.MemoryLedger()
        out = report(body(), ledger=ledger, post=Posts(OSError("timed out")))
        assert out["recorded"] and not out["check"]["posted"] and "OSError" in out["check"]["detail"], out
        assert report(body(), ledger=ledger, post=Posts(202))["check"] == {"posted": True, "check_run_id": 202}


def test_an_unexpected_failure_posting_the_check_is_not_swallowed():
    with env(**CHECKS):
        fresh()
        try:
            report(body(), post=Posts(RuntimeError("bug")))
        except RuntimeError:
            return
        raise AssertionError("only typed GitHub failures are reported as not posted")


def test_post_ci_check_sends_one_completed_check_run_for_the_exact_commit():
    sent = []

    def fake_urlopen(request, timeout):
        sent.append((request.get_method(), request.full_url, request.headers.get("Authorization"),
                     json.loads(request.data) if request.data else None))
        answers = {"/check-runs": {"id": 303}}
        answer = next(v for k, v in answers.items() if request.full_url.endswith(k))
        response = type("R", (), {"__enter__": lambda self: self, "__exit__": lambda *a: None,
                                  "read": lambda self, *a: json.dumps(answer).encode()})()
        return response

    row = {"record_key": "e" * 64, "resource_owner": "example-org", "resource_name": "widget",
           "ref": "refs/heads/feature", "sha": SHA, "command": "make test", "exit_code": 0,
           "duration_seconds": 12.0, "log_sha256": "c" * 64, "machine_id": "mac-1", "receipt_id": None,
           "caller_kind": "lane", "caller_id": "lane-a"}
    with patch.dict(os.environ, CHECKS), patch("gateway.urlopen", side_effect=fake_urlopen), \
            patch("gateway.installation_token", return_value={"token": "inst-token"}) as minted:
        assert gateway.post_ci_check(row) == 303
    minted.assert_called_once_with("example-org")
    method, url, auth, payload = sent[-1]
    assert (method, auth) == ("POST", "token inst-token") and url.endswith("/repos/example-org/widget/check-runs")
    assert payload["name"] == "ACP local gate" and payload["head_sha"] == SHA, payload
    assert payload["conclusion"] == "success" and payload["external_id"] == "e" * 64, payload
    assert "not run by ACP" in payload["output"]["summary"], payload["output"]
    assert len(sent) == 1, "one call: the check run, with the ACP App's installation token for the owner"


# ---- the job queue (#158) -------------------------------------------------------------------------------
from test_gateway_metering import signed  # noqa: E402

RUNNER = {"kind": "runner", "id": "titan-1", "repos": [f"{OWNER}/*"], "labels": ["linux"]}
MAC = {"kind": "runner", "id": "mac-1", "repos": [f"{OWNER}/*"], "labels": ["macos"]}
CI_DOC = {"formatVersion": 1, "toolchain": {"versions": {"rust": "1.88"}}, "gates": [
    {"name": "fast", "command": "cargo clippy", "when": ["pull_request"], "runner": "linux", "timeoutMinutes": 20},
    {"name": "full", "command": "cargo test", "when": ["pre_merge"], "runner": "linux", "timeoutMinutes": 45},
    {"name": "mac", "command": "swift test", "when": ["pull_request"], "runner": "macos", "timeoutMinutes": 30,
     "requires": ["xcode"]},
    {"name": "Broken", "command": "x", "when": ["pull_request"], "runner": "linux", "timeoutMinutes": 5}]}


def enqueue(ledger, sha=SHA, reason="pull_request", doc=CI_DOC, tree=TREE, now=NOW):
    return gateway.enqueue_ci_jobs(OWNER, REPO, "refs/heads/feature", sha, reason, ledger,
                                   lambda o, n, s: doc, lambda o, n, s: tree, now)


def test_opening_a_pull_request_queues_its_pull_request_gates_once():
    ledger = metering.MemoryLedger()
    out = enqueue(ledger)
    assert sorted(j["gate"] for j in out["queued"]) == ["fast", "mac"], out
    again = enqueue(ledger)
    assert again["queued"] == [] and {s["why"] for s in again["skipped"]} == {"already queued for this commit"}
    assert sorted(j["gate"] for j in enqueue(ledger, reason="pre_merge")["queued"]) == ["full"]
    assert enqueue(ledger, doc=None)["queued"] == [], "no ci.json, no jobs"
    try:
        enqueue(ledger, reason="nightly")
    except gateway.TargetError as exc:
        assert exc.code == "INVALID_REQUEST"
    else:
        raise AssertionError("an unknown reason is refused")


def test_a_gate_already_passed_on_the_tree_is_not_queued_and_a_newer_commit_supersedes():
    ledger = metering.MemoryLedger()
    with env(**CHECKS):
        fresh()
        toolchain = gateway.ci_toolchain_digest(CI_DOC)
        report(body(name="fast", toolchain_sha256=toolchain), ledger=ledger)
    out = enqueue(ledger)
    assert [j["gate"] for j in out["queued"]] == ["mac"] and out["skipped"][0]["gate"] == "fast", out
    newer = enqueue(ledger, sha=SHA2, tree="e" * 40)
    assert newer["cancelled_older"] == 1, "the older commit's queued mac job is cancelled"


def test_a_runner_claims_only_what_its_labels_tools_and_repositories_allow():
    ledger = metering.MemoryLedger()
    enqueue(ledger)
    assert claim_job({"labels": ["macos"], "tools": []}, MAC, NOW, ledger)["job"] is None, \
        "the mac gate requires xcode"
    mac = claim_job({"labels": ["macos"], "tools": ["xcode"]}, MAC, NOW, ledger)["job"]
    assert mac["gate_name"] == "mac" and mac["tree_sha"] == TREE
    linux = claim_job({}, RUNNER, NOW, ledger)
    assert linux["job"]["gate_name"] == "fast" and linux["lease_until"] == NOW + 20 * 60 + 300
    assert claim_job({}, RUNNER, NOW, ledger)["job"] is None, "nothing left for linux"
    for caller, body_, code in ((LANE, {}, "RUNNER_REQUIRED"), (RUNNER, {"labels": ["gpu"]}, "LABEL_NOT_PERMITTED")):
        try:
            claim_job(body_, caller, NOW, ledger)
        except gateway.TargetError as exc:
            assert exc.code == code, exc.code
        else:
            raise AssertionError(code)
    outsider = dict(RUNNER, id="other", repos=["Someone-Else/*"])
    enqueue(ledger, sha=SHA2, tree="e" * 40)
    assert claim_job({}, outsider, NOW, ledger)["job"] is None, "a runner sees only its repositories"


FAST_ONLY = {"formatVersion": 1, "gates": [CI_DOC["gates"][0]]}


def claim_with(ledger, states):
    """A linux claim where GitHub answers `states` for every commit's pull requests; returns (job, commits asked)."""
    asked = []

    def pull_states(owner, name, sha):
        asked.append(sha)
        if isinstance(states, Exception):
            raise states
        return states
    return gateway.claim_ci_job({}, RUNNER, NOW, ledger, pull_states=pull_states)["job"], asked


def outcomes(ledger):
    return [(j["state"], j["outcome"]) for j in ledger.ci_jobs.values()]


def test_a_gate_that_passed_after_it_was_queued_is_closed_not_run():
    ledger = metering.MemoryLedger()
    enqueue(ledger, doc=FAST_ONLY)
    with env(**CHECKS):
        fresh()
        report(body(name="fast"), ledger=ledger)
    assert claim_with(ledger, ["open"]) == (None, []), "GitHub is not asked about a gate that already passed"
    assert outcomes(ledger) == [("cancelled", "ALREADY_PASSED")]

    failed = metering.MemoryLedger()
    enqueue(failed, doc=FAST_ONLY)
    with env(**CHECKS):
        fresh()
        report(body(name="fast", exit_code=1), ledger=failed)
    assert claim_with(failed, ["open"])[0], "a failure is not a pass"


def test_a_commit_whose_pull_requests_are_all_closed_is_not_run():
    for states, runs in ((["closed"], False), (["closed", "closed"], False), (["closed", "open"], True),
                         (["open"], True), ([], True), (TimeoutError(), True), (ValueError("x"), True),
                         (gateway.UpstreamError(502, "X", "x"), True)):
        ledger = metering.MemoryLedger()
        enqueue(ledger, doc=FAST_ONLY)
        job, asked = claim_with(ledger, states)
        assert (job is not None) is runs and asked == [SHA], (states, job)
        assert outcomes(ledger) == ([("claimed", None)] if runs else [("cancelled", "PULL_REQUEST_CLOSED")]), states


def test_a_merge_or_release_job_always_runs_and_a_closed_job_can_be_queued_again():
    for reason in ("pre_merge", "release"):
        ledger = metering.MemoryLedger()
        enqueue(ledger, doc=FAST_ONLY)
        assert claim_with(ledger, ["closed"])[0] is None
        doc = {"formatVersion": 1, "gates": [dict(CI_DOC["gates"][0], when=[reason])]}
        out = gateway.enqueue_ci_jobs(OWNER, REPO, "refs/heads/feature", SHA, reason, ledger,
                                      lambda *a: doc, lambda *a: TREE, NOW + 1)
        assert [j["gate"] for j in out["queued"]] == ["fast"], out
        with env(**CHECKS):
            fresh()
            report(body(name="fast"), ledger=ledger)
        job, asked = claim_with(ledger, ["closed"])
        assert job and job["reason"] == reason and asked == [], (reason, job, asked)


def test_one_claim_asks_github_a_bounded_number_of_times():
    ledger = metering.MemoryLedger()
    for n in range(gateway.CI_LANDED_LOOKUPS + 2):
        gateway.enqueue_ci_jobs(OWNER, REPO, f"refs/heads/b{n}", f"{n:040x}", "pull_request", ledger,
                                lambda *a: FAST_ONLY, lambda *a, n=n: f"{n:040x}", NOW + n)
    job, asked = claim_with(ledger, ["closed"])
    assert job and len(asked) == gateway.CI_LANDED_LOOKUPS, (job, len(asked))


def test_an_expired_lease_requeues_the_job_and_a_third_loss_fails_it():
    ledger = metering.MemoryLedger()
    enqueue(ledger, doc={"formatVersion": 1, "gates": [CI_DOC["gates"][0]]})
    now = NOW
    for attempt in range(3):
        job = claim_job({}, RUNNER, now, ledger)["job"]
        assert job is not None, attempt
        now += 20 * 60 + 301
    assert claim_job({}, RUNNER, now, ledger)["job"] is None
    assert next(iter(ledger.ci_jobs.values()))["outcome"] == "RUNNER_LOST"


def test_a_runner_reports_its_claimed_job_and_the_result_is_marked_run():
    ledger = metering.MemoryLedger()
    enqueue(ledger)
    job = claim_job({}, RUNNER, NOW, ledger)["job"]
    payload = body(job_id=job["job_id"], exit_code=1)
    with env(**CHECKS):
        fresh()
        post = Posts()
        out = gateway.report_ci(payload, RUNNER, NOW, ledger, lambda *a: "0" * 40, post, lambda *a: None)
        assert out["conclusion"] == "failure" and out["gate"] == "fast" and out["tree"] == TREE, out
        assert post.rows[0]["source"] == "run" and post.rows[0]["job_id"] == job["job_id"]
        assert ledger.ci_job_get(job["job_id"])["state"] == "done"
        for bad_caller, bad_body, code in ((dict(RUNNER, id="titan-2"), body(job_id=job["job_id"]), "JOB_NOT_CLAIMED"),
                                           (RUNNER, body(job_id="0" * 64), "JOB_NOT_FOUND"),
                                           (LANE, body(job_id=job["job_id"]), "INVALID_REQUEST")):
            try:
                gateway.report_ci(bad_body, bad_caller, NOW, ledger, lambda *a: SHA, post, lambda *a: TREE)
            except gateway.TargetError as exc:
                assert exc.code == code, (code, exc.code)
            else:
                raise AssertionError(code)


def test_a_reported_result_for_the_branch_head_cancels_the_branch_s_older_queued_jobs():
    ledger = metering.MemoryLedger()
    enqueue(ledger)
    with env(**CHECKS):
        fresh()
        out = gateway.report_ci(body(sha=SHA2, name="fast"), LANE, NOW, ledger, lambda *a: SHA2, Posts(),
                                lambda *a: "e" * 40)
    assert out["cancelled_older"] == 2, out
    assert {j["state"] for j in ledger.ci_jobs.values()} == {"cancelled"}


def test_a_coordinator_cancels_stale_jobs_and_their_runner_is_refused_at_report():
    ledger = metering.MemoryLedger()
    enqueue(ledger)
    fast, mac = (next(j["job_id"] for j in ledger.ci_jobs.values() if j["gate_name"] == g) for g in ("fast", "mac"))
    held = claim_job({}, RUNNER, NOW, ledger)["job"]
    assert held["job_id"] == fast
    out = gateway.cancel_ci_jobs({"repository": {"owner": OWNER, "name": REPO}, "job_ids": [fast, mac, "0" * 64]},
                                 LANE, NOW, ledger)
    assert out["cancelled"] == sorted([fast, mac]) and out["unchanged"][0]["job_id"] == "0" * 64, out
    again = gateway.cancel_ci_jobs({"repository": {"owner": OWNER, "name": REPO}, "job_ids": [fast]}, LANE, NOW, ledger)
    assert again["unchanged"] == [{"job_id": fast, "why": "already cancelled"}], again
    assert claim_job({"labels": ["macos"], "tools": ["xcode"]}, MAC, NOW, ledger)["job"] is None
    with env(**CHECKS):
        fresh()
        try:
            gateway.report_ci(body(job_id=fast), RUNNER, NOW, ledger, lambda *a: SHA, Posts(), lambda *a: TREE)
        except gateway.TargetError as exc:
            assert exc.code == "JOB_NOT_CLAIMED", exc.code
        else:
            raise AssertionError("a cancelled job's report is refused")
    assert gateway.ci_job_state({"job_id": fast}, RUNNER, ledger) == \
        {"job_id": fast, "state": "cancelled", "outcome": "CANCELLED", "run": False}
    outsider = dict(LANE, repos=["Someone-Else/*"])
    for caller, payload, code in ((outsider, {"repository": {"owner": OWNER, "name": REPO}, "job_ids": [fast]},
                                   "CALLER_OUT_OF_SCOPE"),
                                  (RUNNER, {"repository": {"owner": OWNER, "name": REPO}, "job_ids": [fast]},
                                   "CALLER_OUT_OF_SCOPE"),
                                  (LANE, {"repository": {"owner": OWNER, "name": REPO}, "job_ids": []},
                                   "INVALID_REQUEST")):
        try:
            gateway.cancel_ci_jobs(payload, caller, NOW, ledger)
        except gateway.TargetError as exc:
            assert exc.code == code, (code, exc.code)
        else:
            raise AssertionError(code)


def test_a_runner_keeps_running_only_a_job_it_still_holds():
    ledger = metering.MemoryLedger()
    enqueue(ledger, doc={"formatVersion": 1, "gates": [CI_DOC["gates"][0]]})
    job = claim_job({}, RUNNER, NOW, ledger)["job"]
    assert gateway.ci_job_state({"job_id": job["job_id"]}, RUNNER, ledger)["run"] is True
    assert gateway.ci_job_state({"job_id": job["job_id"]}, dict(RUNNER, id="titan-2"), ledger)["run"] is False
    ledger.ci_job_requeue_expired(NOW + 20 * 60 + 301)
    assert gateway.ci_job_state({"job_id": job["job_id"]}, RUNNER, ledger)["run"] is False, "the lease ran out"
    for caller, payload, code in ((LANE, {"job_id": job["job_id"]}, "RUNNER_REQUIRED"),
                                  (RUNNER, {"job_id": "0" * 64}, "JOB_NOT_FOUND"),
                                  (dict(RUNNER, repos=["Someone-Else/*"]), {"job_id": job["job_id"]}, "JOB_NOT_FOUND"),
                                  (RUNNER, {}, "INVALID_REQUEST")):
        try:
            gateway.ci_job_state(payload, caller, ledger)
        except gateway.TargetError as exc:
            assert exc.code == code, (code, exc.code)
        else:
            raise AssertionError(code)


def test_a_runner_credential_reaches_only_its_routes():
    gateway.refuse_runner(RUNNER, "/internal/ci-jobs/claim")
    gateway.refuse_runner(RUNNER, "/internal/ci-report")
    gateway.refuse_runner(RUNNER, "/internal/ci-jobs/state")
    gateway.refuse_runner(LANE, "/internal/authorize")
    for route in ("/internal/authorize", "/internal/report", "/internal/ci-jobs/enqueue", "/internal/ci-jobs/cancel",
                  "/internal/budget"):
        try:
            gateway.refuse_runner(RUNNER, route)
        except gateway.TargetError as exc:
            assert exc.code == "RUNNER_NOT_PERMITTED"
        else:
            raise AssertionError(route)


def test_the_caller_registry_accepts_runners_only_with_labels():
    from test_gateway_metering import KEY
    base = {"callers_id": "acp-callers", "version": 1}
    ok = signed({**base, "callers": [{"caller_id": "titan-1", "kind": "runner", "repos": [f"{OWNER}/*"],
                                       "token_sha256": "a" * 64, "labels": ["linux", "gpu"]}]})
    with patch.dict(os.environ, {"ACP_POLICY_SIGNING_KEY": KEY}):
        assert gateway.load_callers(json.dumps(ok))["error"] is None
        for entry in ({"caller_id": "t", "kind": "runner", "repos": [f"{OWNER}/*"], "token_sha256": "a" * 64},
                      {"caller_id": "t", "kind": "lane", "repos": [f"{OWNER}/*"], "token_sha256": "a" * 64,
                       "labels": ["linux"]},
                      {"caller_id": "t", "kind": "runner", "repos": [f"{OWNER}/*"], "token_sha256": "a" * 64,
                       "labels": ["windows"]}):
            assert gateway.load_callers(json.dumps(signed({**base, "callers": [entry]})))["error"], entry


# ---- clone tokens for runners without GitHub access (#184) ----------------------------------------------
CLONER = dict(RUNNER, clone="acp")
CLONE_TOKEN = "ghs_synthetic-clone-token"


def github_mint(repository=f"{OWNER}/{REPO}", sent=None, **changes):
    def answer(path, method="GET", body=None):
        if sent is not None:
            sent.append((method, path, body))
        return {"token": CLONE_TOKEN, "expires_at": "2026-12-18T13:00:00Z",
                "permissions": {"contents": "read", "metadata": "read"},
                "repositories": [{"full_name": repository}], **changes}
    return answer


def refusal_from(call):
    try:
        call()
    except gateway.GatewayError as exc:
        return exc
    raise AssertionError("expected a refusal")


def test_a_claim_carries_a_read_only_token_for_its_one_repository_and_nothing_records_it():
    ledger, sent = metering.MemoryLedger(), []
    enqueue(ledger)
    gateway._INSTALLATION_TOKENS.clear()
    before, errors = len(gateway.AUDIT), io.StringIO()
    with patch("gateway.installation_for", return_value="77"), contextlib.redirect_stderr(errors), \
            patch("gateway.app_api", side_effect=github_mint(sent=sent)):
        out = claim_job({}, CLONER, NOW, ledger)
    assert sent == [("POST", "/app/installations/77/access_tokens",
                     {"repositories": [out["job"]["resource_name"]], "permissions": {"contents": "read"}})], sent
    assert out["clone"] == {"token": CLONE_TOKEN, "expires_at": "2026-12-18T13:00:00Z",
                            "repository": f"{OWNER}/{REPO}"}, out
    assert "clone" not in out["job"]
    events = gateway.AUDIT[before:]
    assert [e["event"] for e in events] == ["CI_CLONE_TOKEN_ISSUED"], events
    recorded = json.dumps(events) + errors.getvalue() + repr(vars(ledger)) + repr(gateway._INSTALLATION_TOKENS)
    assert CLONE_TOKEN not in recorded, "the token is in the reply and nowhere else"


def test_a_runner_that_does_not_ask_gets_no_token():
    ledger = metering.MemoryLedger()
    enqueue(ledger)
    with patch("gateway.app_api", side_effect=AssertionError("GitHub must not be asked")):
        out = claim_job({}, RUNNER, NOW, ledger)
    assert out["job"] and "clone" not in out, out


def test_a_job_without_source_stays_queued_and_does_not_block_the_next_one():
    def http(code):
        return HTTPError("https://api.github.com/x", code, "no", {}, io.BytesIO(b"{}"))
    ledger = metering.MemoryLedger()
    enqueue(ledger, doc={"formatVersion": 1, "gates": [CI_DOC["gates"][0]]})
    claim = lambda: claim_job({}, CLONER, NOW, ledger)  # noqa: E731
    state = lambda: [j["state"] for j in ledger.ci_jobs.values()]  # noqa: E731
    with patch("gateway.installation_for", return_value="77"), patch("gateway.install_url", return_value=None):
        for failure, code in ((http(422), "CLONE_NOT_COVERED"), (http(404), "CLONE_NOT_COVERED"),
                              (http(403), "CLONE_TOKEN_UNAVAILABLE"), (http(500), "CLONE_TOKEN_UNAVAILABLE"),
                              (TimeoutError(), "CLONE_TOKEN_UNAVAILABLE")):
            with patch("gateway.app_api", side_effect=failure):
                exc = refusal_from(claim)
            assert exc.code == code and f"{OWNER}/{REPO}".lower() in json.dumps(exc.payload()).lower(), exc.payload()
            assert state() == ["queued"], (code, state())
        with patch("gateway.installation_for", side_effect=gateway.TargetError(404, "OWNER_NOT_INSTALLED", "x")):
            assert refusal_from(claim).code == "CLONE_NOT_COVERED"

        gateway.enqueue_ci_jobs(OWNER, "second", "refs/heads/feature", SHA, "pull_request", ledger,
                                lambda o, n, s: {"formatVersion": 1, "gates": [CI_DOC["gates"][0]]},
                                lambda o, n, s: TREE, NOW + 1)

        def mint(owner, name):
            if name.lower() == REPO.lower():
                raise gateway.TargetError(409, "CLONE_NOT_COVERED", "x")
            return {"token": CLONE_TOKEN, "expires_at": "later", "repository": f"{owner}/{name}"}
        out = claim_job({}, CLONER, NOW + 2, ledger, mint=mint)
        assert out["job"]["resource_name"] == "second", out
    assert sorted(state()) == ["claimed", "queued"]


def test_a_token_that_reaches_further_than_asked_is_not_handed_out():
    for changes in ({"repository": f"Someone-Else/{REPO}"}, {"repositories": []}, {"repositories": None},
                    {"repositories": [{"full_name": f"{OWNER}/{REPO}"}, {"full_name": f"{OWNER}/other"}]},
                    {"permissions": {"contents": "write"}}, {"permissions": {"contents": "read", "issues": "read"}},
                    {"permissions": None}, {"token": None}, {"expires_at": None}):
        with patch("gateway.installation_for", return_value="77"), \
                patch("gateway.app_api", side_effect=github_mint(**changes)):
            exc = refusal_from(lambda: gateway.clone_token(OWNER, REPO))
        assert exc.code == "CLONE_TOKEN_UNAVAILABLE" and CLONE_TOKEN not in json.dumps(exc.payload()), changes


def test_only_a_runner_credential_names_clone():
    from test_gateway_metering import KEY
    entry = {"caller_id": "titan-1", "kind": "runner", "repos": [f"{OWNER}/{REPO}"], "token_sha256": "a" * 64,
             "labels": ["linux"], "clone": "acp"}
    load = lambda e: gateway.load_callers(json.dumps(signed(  # noqa: E731
        {"callers_id": "acp-callers", "version": 1, "callers": [e]})))
    with patch.dict(os.environ, {"ACP_POLICY_SIGNING_KEY": KEY}):
        assert load(entry)["error"] is None and load(entry)["callers"][0]["clone"] == "acp"
        lane = {k: v for k, v in entry.items() if k != "labels"}
        for bad in ({**entry, "clone": "github"}, {**entry, "clone": True}, {**lane, "kind": "lane"}):
            assert load(bad)["error"], bad


# ---- the merge gate (#159) ------------------------------------------------------------------------------
REQUIRED = {"required_ci": {"gates": ["fast", "full"], "sources": ["reported", "run"]}}


def merge_check(ledger, policy=REQUIRED, doc=CI_DOC, tree=TREE, sha=SHA):
    return gateway.merge_ci_refusal(policy, OWNER, REPO, "refs/heads/main", sha, ledger, lambda *a: doc,
                                    lambda *a: tree, NOW)


def passed(ledger, gate, exit_code=0, caller=LANE):
    with env(**CHECKS):
        fresh()
        report(body(name=gate, toolchain_sha256=gateway.ci_toolchain_digest(CI_DOC), exit_code=exit_code),
               ledger=ledger, caller=caller)


def test_a_merge_with_every_required_gate_passed_on_the_tree_goes_through():
    ledger = metering.MemoryLedger()
    passed(ledger, "fast")
    passed(ledger, "full")
    assert merge_check(ledger) is None
    assert merge_check(ledger, policy={}) is None, "no required_ci, no gate"


def test_missing_gates_are_queued_for_runners_and_the_merge_waits():
    ledger = metering.MemoryLedger()
    passed(ledger, "fast")
    out = merge_check(ledger)
    assert (out.decision, out.reason) == ("REVERIFY_REQUIRED", "CI_PENDING"), out.detail
    assert out.extra["ci"]["pending"] == ["full"] and out.extra["retry_after"] == 60
    job = next(iter(ledger.ci_jobs.values()))
    assert (job["gate_name"], job["reason"], job["ref"]) == ("full", "pre_merge", "refs/heads/main")
    again = merge_check(ledger)
    assert again.reason == "CI_PENDING" and len(ledger.ci_jobs) == 1, "a queued job is waited for, not re-queued"


def test_a_failed_required_gate_refuses_the_merge():
    ledger = metering.MemoryLedger()
    passed(ledger, "fast")
    passed(ledger, "full", exit_code=2)
    out = merge_check(ledger)
    assert (out.decision, out.reason) == ("DENY", "CI_FAILED") and out.extra["ci"]["failed"] == ["full"], out.detail


def test_a_required_gate_ci_json_does_not_have_is_named():
    ledger = metering.MemoryLedger()
    policy = {"required_ci": {"gates": ["e2e"], "sources": ["reported"]}}
    out = merge_check(ledger, policy=policy)
    assert (out.decision, out.reason) == ("DENY", "CI_REQUIRED") and "no gate named e2e" in out.detail, out.detail


def test_once_runners_are_required_an_agent_report_does_not_count():
    ledger = metering.MemoryLedger()
    passed(ledger, "fast")
    passed(ledger, "full")
    out = merge_check(ledger, policy={"required_ci": {"gates": ["fast", "full"], "sources": ["run"]}})
    assert out.reason == "CI_PENDING" and sorted(out.extra["ci"]["pending"]) == ["fast", "full"], out.detail


def test_an_unreadable_tree_asks_again_rather_than_guessing():
    out = merge_check(metering.MemoryLedger(), tree=None)
    assert (out.decision, out.reason) == ("REVERIFY_REQUIRED", "CI_EVIDENCE_UNAVAILABLE"), out.detail


def test_required_ci_is_validated_in_the_policy():
    from test_gateway_metering import policy as metering_policy
    good = metering_policy(required_ci={"gates": ["fast"], "sources": ["run"]})
    assert gateway.validated_policy(good)["required_ci"] == {"gates": ["fast"], "sources": ["run"]}
    for bad in ({"gates": [], "sources": ["run"]}, {"gates": ["Fast"], "sources": ["run"]},
                {"gates": ["fast"], "sources": ["ci"]}, {"gates": ["fast"]}, ["fast"]):
        try:
            gateway.validated_policy(metering_policy(required_ci=bad))
        except ValueError:
            continue
        raise AssertionError(f"accepted {bad}")


def test_a_production_merge_through_authorize_waits_for_required_ci_then_allows():
    from test_gateway_metering import COORDINATOR, decide, evidence, policy as metering_policy, request
    ledger = metering.MemoryLedger()
    merging = metering_policy(metered={"production_branches": ["main"], "providers": {}},
                              required_ci={"gates": ["fast"], "sources": ["reported"]})
    with env(policy_body=merging), patch.object(gateway, "read_ci_doc", lambda *a: CI_DOC), \
            patch.object(gateway, "commit_tree", lambda *a: TREE):
        fresh()
        merge = request("production_merge", ref="refs/heads/main", sha=SHA)
        out = decide(merge, ledger, caller=COORDINATOR, provide=evidence(builds=[]))
        assert (out["decision"], out["reason"]) == ("REVERIFY_REQUIRED", "CI_PENDING"), out
        with patch.dict(os.environ, CHECKS):
            report(body(name="fast", toolchain_sha256=gateway.ci_toolchain_digest(CI_DOC)), ledger=ledger)
        out = decide(merge, ledger, caller=COORDINATOR, provide=evidence(builds=[]))
        assert out["decision"] == "ALLOW", out


def run_job(ledger, sha=SHA, exit_code=0, now=NOW, post=None):
    """Queue, claim and report one `fast` job for a commit of TREE, as a runner does."""
    enqueue(ledger, sha=sha, now=now)
    job = claim_job({}, RUNNER, now, ledger)["job"]
    assert job and job["sha"] == sha and job["gate_name"] == "fast", job
    out = gateway.report_ci(body(sha=sha, job_id=job["job_id"], exit_code=exit_code), RUNNER, now, ledger,
                            lambda *a: None, post or Posts(), lambda *a: None)
    return job["job_id"], out


def set_aside(ledger, key, caller=COORDINATOR, reason="The runner's temp folder was not writable.", now=NOW + 1):
    return gateway.set_ci_result_aside({"record_key": key, "reason": reason}, caller, now, ledger)


def test_a_job_whose_result_is_refused_as_a_conflict_ends_and_is_never_run_again():
    ledger = metering.MemoryLedger()
    with env(**CHECKS):
        fresh()
        _, failed = run_job(ledger, exit_code=1)
        enqueue(ledger, sha=SHA2)                                        # a new commit with the same tree
        job = claim_job({}, RUNNER, NOW, ledger)["job"]
        try:
            gateway.report_ci(body(sha=SHA2, job_id=job["job_id"], exit_code=0), RUNNER, NOW, ledger,
                              lambda *a: None, Posts(), lambda *a: None)
        except gateway.TargetError as exc:
            assert exc.status == 409 and exc.code == "CI_REPORT_CONFLICT" and exc.context["flaky"], exc.detail
            assert exc.context["record_key"] == failed["record_key"], exc.context
        else:
            raise AssertionError("the first result stands")
        ended = ledger.ci_job_get(job["job_id"])
        assert (ended["state"], ended["outcome"], ended["lease_until"]) == ("done", "conflict", None), ended
        assert claim_job({}, RUNNER, NOW + 7 * 86400, ledger)["job"] is None, "it is never requeued"
        assert ledger.ci_job_get(job["job_id"])["state"] == "done"
        assert ledger.ci_report_get(failed["record_key"])["exit_code"] == 1, "the first result still stands"


def test_a_failure_set_aside_stays_in_the_history_and_the_gate_must_run_again_on_the_same_commit():
    ledger = metering.MemoryLedger()
    policy = {"required_ci": {"gates": ["fast"], "sources": ["run"]}}

    def merge(now):
        return gateway.merge_ci_refusal(policy, OWNER, REPO, "refs/heads/main", SHA, ledger, lambda *a: CI_DOC,
                                        lambda *a: TREE, now)
    with env(**CHECKS):
        fresh()
        job_id, failed = run_job(ledger, exit_code=1)
        assert merge(NOW).reason == "CI_FAILED"
        assert enqueue(ledger)["queued"] == [], "a finished job is not queued again by itself"
        events = []
        with patch.object(gateway, "emit_event", lambda kind, **f: events.append((kind, f))):
            out = set_aside(ledger, failed["record_key"], reason="  The temp folder\nwas not writable. ")
        assert out["set_aside"] and out["jobs_reopened"] == 1 and "not passed" in out["next"], out
        assert out["reason"] == "The temp folder was not writable." and out["by"]["kind"] == "coordinator", out
        assert events[0][0] == "CI_RESULT_SET_ASIDE" and events[0][1]["actor_id"] == COORDINATOR["id"], events
        assert ledger.ci_result_lookup(OWNER, REPO, TREE, "fast", None) is None, "nothing passed"
        refusal = merge(NOW + 2)
        assert refusal.reason == "CI_PENDING", refusal                    # the merge itself queued the gate again
        view = gateway.ci_runs_view({"owner": OWNER, "name": REPO}, LANE, ledger, NOW + 2)
        assert [r["set_aside"]["reason"] for r in view["runs"]] == [out["reason"]], view
        assert view["runs"][0]["conclusion"] == "failure" and view["runs"][0]["queued_seconds"] is None, view
        assert [(p["job_id"], p["state"]) for p in view["pending"] if p["gate"] == "fast"] == [(job_id, "queued")], "the rerun is visible"
        job = claim_job({}, RUNNER, NOW + 3, ledger)["job"]
        assert job["job_id"] == job_id, job
        post = Posts(202)
        again = gateway.report_ci(dict(body(job_id=job_id, exit_code=0), ref="refs/heads/main"), RUNNER, NOW + 4,
                                  ledger, lambda *a: None, post, lambda *a: None)
        assert again["conclusion"] == "success" and not again["replayed"], again
        assert again["record_key"] != failed["record_key"] and len(post.rows) == 1, "a new check is posted"
        assert merge(NOW + 5) is None
        assert ledger.ci_report_get(failed["record_key"])["exit_code"] == 1, "the failure is kept"
        runs = gateway.ci_runs_view({"owner": OWNER, "name": REPO}, LANE, ledger, NOW + 5)["runs"]
        assert [(r["conclusion"], bool(r["set_aside"])) for r in runs] == [("success", False), ("failure", True)], runs


def test_a_rerun_that_fails_blocks_again_and_can_be_set_aside_in_its_turn():
    ledger = metering.MemoryLedger()
    with env(**CHECKS):
        fresh()
        first = report(body(name="fast", exit_code=1), ledger=ledger)
        set_aside(ledger, first["record_key"])
        second = report(body(name="fast", exit_code=1), ledger=ledger)
        assert second["record_key"] != first["record_key"] and not second["replayed"], second
        refused("CI_REPORT_CONFLICT", body(name="fast", exit_code=0), ledger=ledger)
        set_aside(ledger, second["record_key"], now=NOW + 2)
        third = report(body(name="fast", exit_code=0), ledger=ledger)
        assert len({first["record_key"], second["record_key"], third["record_key"]}) == 3
        refused("CI_REPORT_CONFLICT", body(name="fast", exit_code=1), ledger=ledger)
        assert report(body(name="fast", exit_code=0), ledger=ledger)["replayed"]


def test_only_a_covering_coordinator_or_the_owner_sets_aside_a_failure_once_and_never_a_pass():
    ledger = metering.MemoryLedger()
    with env(**CHECKS):
        fresh()
        failed = report(body(name="fast", exit_code=1), ledger=ledger)["record_key"]
        passed = report(body(name="full", exit_code=0), ledger=ledger)["record_key"]
    elsewhere = dict(COORDINATOR, repos=["Someone-Else/*"])
    for kwargs, code in (({"caller": None}, "COORDINATOR_REQUIRED"), ({"caller": LANE}, "COORDINATOR_REQUIRED"),
                         ({"caller": RUNNER}, "COORDINATOR_REQUIRED"), ({"caller": elsewhere}, "RESULT_NOT_FOUND"),
                         ({"key": "0" * 64}, "RESULT_NOT_FOUND"), ({"key": "short"}, "INVALID_REQUEST"),
                         ({"key": passed}, "RESULT_PASSED"), ({"reason": "flaky"}, "INVALID_REQUEST"),
                         ({"reason": "x" * 501}, "INVALID_REQUEST"), ({"reason": None}, "INVALID_REQUEST")):
        try:
            set_aside(ledger, **{"key": failed, **kwargs})
        except gateway.TargetError as exc:
            assert exc.code == code and exc.remedy, (code, exc.code)
        else:
            raise AssertionError(code)
    assert ledger.ci_set_asides == {}, "a refusal records nothing"
    assert set_aside(ledger, failed, caller={"kind": "owner", "id": "owner", "repos": None})["by"]["kind"] == "owner"
    try:
        set_aside(ledger, failed)
    except gateway.TargetError as exc:
        assert exc.code == "ALREADY_SET_ASIDE"
    else:
        raise AssertionError("the first record stands")
    assert ledger.ci_set_aside_get(failed)["caller_kind"] == "owner"


def test_over_http_a_coordinator_sets_a_failure_aside_and_a_lane_cannot():
    from test_gateway_metering import Served, callers_doc
    token, route = "set-aside-token-0123456789abcdef", "/internal/ci-results/set-aside"
    ledger = metering.MemoryLedger()
    with env(**CHECKS):
        fresh()
        key = report(body(name="fast", exit_code=1), ledger=ledger)["record_key"]
    sent = {"record_key": key, "reason": "The runner's disk was full."}
    for kind, status, code in (("lane", 403, "COORDINATOR_REQUIRED"), ("coordinator", 200, None)):
        with env(ACP_CALLERS=callers_doc(token, kind=kind)), patch.object(gateway, "store_ledger", lambda: ledger):
            fresh()
            with Served() as served:
                got, answer = served.call(route, token, body=sent)
                assert (got, answer.get("error")) == (status, code), answer
                assert served.call(route, token)[0] == 405
    assert "POST " + route in gateway.ENDPOINTS and route not in gateway.RUNNER_ROUTES


if __name__ == "__main__":
    fns = [v for k, v in sorted(globals().items()) if k.startswith("test_")]
    for fn in fns:
        fn()
        print("  ok", fn.__name__)
    print(f"{len(fns)} ci-report tests passed")
