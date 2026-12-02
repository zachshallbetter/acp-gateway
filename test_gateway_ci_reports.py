"""Local gate reports (#150): validation, caller scope, the exact branch head, append-only records and the
check run. GitHub is injected; the store is the in-process MemoryLedger. Nothing touches the network."""
import json, os, sys
from pathlib import Path
from unittest.mock import patch

root = Path(__file__).parent
sys.path.insert(0, str(root))
os.environ.setdefault("ACP_GATEWAY_TOKEN", "test-token")
import gateway  # noqa: E402
import metering  # noqa: E402
from test_gateway_metering import COORDINATOR, LANE, NOW, OWNER, REPO, SHA, SHA2, env, fresh  # noqa: E402

CHECKS = {"ACP_CHECKS_APP_ID": "12345", "ACP_CHECKS_PRIVATE_KEY": "not-a-real-key"}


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


def test_without_the_checks_app_the_result_is_recorded_and_the_owner_named():
    with env():
        fresh()
        for name in gateway.CHECKS_SETTINGS:
            os.environ.pop(name, None)
        ledger, post = metering.MemoryLedger(), Posts()
        out = report(body(), ledger=ledger, post=post)
        assert out["recorded"] and not out["check"]["posted"] and not post.rows, out
        assert "ACP_CHECKS_APP_ID" in out["check"]["missing_setting"], out["check"]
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
        answers = {"/installation": {"id": 9}, "/access_tokens": {"token": "inst-token"},
                   "/check-runs": {"id": 303}}
        answer = next(v for k, v in answers.items() if request.full_url.endswith(k))
        response = type("R", (), {"__enter__": lambda self: self, "__exit__": lambda *a: None,
                                  "read": lambda self, *a: json.dumps(answer).encode()})()
        return response

    row = {"record_key": "e" * 64, "resource_owner": "example-org", "resource_name": "widget",
           "ref": "refs/heads/feature", "sha": SHA, "command": "make test", "exit_code": 0,
           "duration_seconds": 12.0, "log_sha256": "c" * 64, "machine_id": "mac-1", "receipt_id": None,
           "caller_kind": "lane", "caller_id": "lane-a"}
    with patch.dict(os.environ, CHECKS), patch("gateway.rs256_jwt", return_value="app-jwt"), \
            patch("gateway.urlopen", side_effect=fake_urlopen):
        assert gateway.post_ci_check(row) == 303
    method, url, auth, payload = sent[-1]
    assert (method, auth) == ("POST", "token inst-token") and url.endswith("/repos/example-org/widget/check-runs")
    assert payload["name"] == "ACP local gate" and payload["head_sha"] == SHA, payload
    assert payload["conclusion"] == "success" and payload["external_id"] == "e" * 64, payload
    assert "not run by ACP" in payload["output"]["summary"], payload["output"]
    assert sent[0][2] == "Bearer app-jwt", "the installation is found with the checks App's own JWT"


if __name__ == "__main__":
    fns = [v for k, v in sorted(globals().items()) if k.startswith("test_")]
    for fn in fns:
        fn()
        print("  ok", fn.__name__)
    print(f"{len(fns)} ci-report tests passed")
