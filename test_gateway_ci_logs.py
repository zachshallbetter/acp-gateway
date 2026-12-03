"""CI logs and history (#160): the upload is checked against the result's digest and redacted before it is stored,
reads show the redacted log with its digests, history joins results to jobs and logs, and posture shows CI health.
The Blob store is injected; the ledger is the in-process MemoryLedger. Nothing touches the network."""
import hashlib, os, sys
from pathlib import Path
from unittest.mock import patch

root = Path(__file__).parent
sys.path.insert(0, str(root))
os.environ.setdefault("ACP_GATEWAY_TOKEN", "test-token")
import gateway  # noqa: E402
import metering  # noqa: E402
from test_gateway_metering import COORDINATOR, LANE, NOW, OWNER, REPO, SHA, env, fresh  # noqa: E402
from test_gateway_ci_reports import CHECKS, TREE, body, report  # noqa: E402

BLOB_URL = "https://abc123.private.blob.vercel-storage.com/ci-logs/x.log"
OTHER = {"kind": "lane", "id": "lane-b", "repos": [f"{OWNER}/{REPO}"]}


class Store:
    """Stands in for the private Blob store: put keeps bytes by URL, get returns them (or None once deleted)."""

    def __init__(self):
        self.blobs, self.paths = {}, []

    def put(self, pathname, data):
        self.paths.append(pathname)
        self.blobs[BLOB_URL] = data
        return BLOB_URL

    def get(self, url, maximum):
        data = self.blobs.get(url)
        return None if data is None else data[:maximum + 1]


def recorded(log=b"compiling\nok\n", caller=LANE, exit_code=0, ledger=None):
    ledger = ledger or metering.MemoryLedger()
    with env(**CHECKS):
        out = report(body(name="fast", exit_code=exit_code, log_sha256=hashlib.sha256(log).hexdigest()),
                     caller=caller, ledger=ledger)
    return ledger, out["record_key"]


def refusal(code, fn, *args, **kwargs):
    try:
        out = fn(*args, **kwargs)
    except (gateway.TargetError, gateway.UpstreamError) as exc:
        assert exc.code == code, (exc.code, exc.detail)
        assert exc.remedy, f"{code} must say what to do"
        return exc
    raise AssertionError(f"expected {code}, got {out}")


def test_the_reporter_uploads_the_exact_log_and_it_is_stored_privately_for_30_days():
    fresh()
    log = b"running tests\n42 passed\n"
    ledger, key = recorded(log)
    store = Store()
    out = gateway.upload_ci_log(key, log, LANE, ledger, NOW, put=store.put)
    assert out["stored"] and not out["replayed"] and out["log_sha256_verified"], out
    assert out["expires_at"] == NOW + 30 * 86400 and out["redactions"] == 0, out
    assert store.paths == [f"ci-logs/{OWNER.lower()}/{REPO.lower()}/{key}.log"], store.paths
    row = ledger.ci_log_get(key)
    assert row["url"] == BLOB_URL and row["raw_bytes"] == len(log), row
    assert row["stored_sha256"] == hashlib.sha256(store.blobs[BLOB_URL]).hexdigest()
    again = gateway.upload_ci_log(key, log, LANE, ledger, NOW + 5, put=store.put)
    assert again["replayed"] and len(store.paths) == 1, "a second upload stores nothing"


def test_a_log_that_is_not_the_one_recorded_or_not_from_its_reporter_is_refused():
    fresh()
    ledger, key = recorded(b"real log\n")
    refusal("LOG_DIGEST_MISMATCH", gateway.upload_ci_log, key, b"another log\n", LANE, ledger, NOW, put=Store().put)
    refusal("NOT_THE_REPORTER", gateway.upload_ci_log, key, b"real log\n", OTHER, ledger, NOW, put=Store().put)
    refusal("NOT_THE_REPORTER", gateway.upload_ci_log, key, b"real log\n", None, ledger, NOW, put=Store().put)
    refusal("RESULT_NOT_FOUND", gateway.upload_ci_log, "0" * 64, b"x", LANE, ledger, NOW, put=Store().put)
    refusal("INVALID_REQUEST", gateway.upload_ci_log, "nope", b"x", LANE, ledger, NOW, put=Store().put)
    refusal("REPORT_STORE_UNAVAILABLE", gateway.upload_ci_log, key, b"real log\n", LANE, None, NOW, put=Store().put)
    assert ledger.ci_log_get(key) is None


# Known credential shapes. None of these is a real credential; each is only shaped like one.
SECRETS = {
    "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8": "github-token",
    "github_pat_" + "11ABCDEFG0123456789_abcdefghijklmnopqrstuvwxyz": "github-token",
    "AKIA" + "IOSFODNN7EXAMPLE": "aws-key",
    "xoxb-" + "123456789012-abcdefghijkl": "slack-token",
    "sk-ant-" + "api03-abcdefghijklmnopqrstuvwxyz012345": "api-key",
    "sk_live_" + "51HabcdefghijklmnopQRST": "api-key",
    "npm_" + "abcdefghijklmnopqrstuvwxyz0123456789": "api-key",
    "vercel_blob_rw_" + "abcdef0123456789_ABCDEFGHIJ": "api-key",
    "eyJhbGciOiJIUzI1NiJ9" + ".eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U": "jwt",
}


def test_every_known_secret_shape_is_redacted_before_it_is_stored_or_shown():
    lines = [f"step {i}: using {secret}" for i, secret in enumerate(SECRETS)] + [
        "DATABASE_URL=postgresql://acp_owner:hunter2hunter2@db.example.com/acp",
        "export DEPLOY_TOKEN='abcdef123456'",
        "API_KEY: s3cr3tvalue99",
        "curl -H 'Authorization: Bearer abcdefghijklmnop0123'",
        "-----BEGIN OPENSSH PRIVATE KEY-----", "b3BlbnNzaC1rZXktdjEAAAAA", "-----END OPENSSH PRIVATE KEY-----",
        "plain line with a commit 0123456789abcdef0123456789abcdef01234567",
    ]
    raw = ("\n".join(lines) + "\n").encode()
    with env(ACP_GITHUB_TOKEN_EXAMPLE="acp-own-secret-value-123456"):
        fresh()
        raw += b"echo acp-own-secret-value-123456\n"
        ledger, key = recorded(raw)
        store = Store()
        out = gateway.upload_ci_log(key, raw, LANE, ledger, NOW, put=store.put)
        stored = store.blobs[BLOB_URL].decode()
        shown = gateway.ci_log_view({"record_key": key}, LANE, ledger, NOW, get=store.get)["text"]
    for text in (stored, shown):
        for secret, kind in SECRETS.items():
            assert secret not in text and f"[redacted:{kind}]" in text, (secret, text)
        for leaked in ("hunter2hunter2", "abcdef123456", "s3cr3tvalue99", "abcdefghijklmnop0123",
                       "b3BlbnNzaC1rZXktdjEAAAAA", "acp-own-secret-value-123456"):
            assert leaked not in text, (leaked, text)
        assert "DEPLOY_TOKEN='[redacted]'" in text and "API_KEY: [redacted]" in text, text
        assert "0123456789abcdef0123456789abcdef01234567" in text, "a commit id is not a credential"
    assert out["redactions"] >= len(SECRETS) + 6, out


def test_a_read_shows_the_redacted_log_with_the_digests_that_tie_it_to_the_record():
    fresh()
    log = b"".join(b"line %d\n" % i for i in range(2000))
    ledger, key = recorded(log, exit_code=1)
    store = Store()
    gateway.upload_ci_log(key, log, LANE, ledger, NOW, put=store.put)
    seen = gateway.ci_log_view({"record_key": key}, COORDINATOR, ledger, NOW + 30, get=store.get)
    assert seen["available"] and seen["text"] == log.decode() and not seen["cut_from_start"], seen.keys()
    assert seen["log_sha256"] == hashlib.sha256(log).hexdigest() and seen["log_sha256_verified"], seen
    assert seen["exit_code"] == 1 and seen["gate"] == "fast", seen
    tail = gateway.ci_log_view({"record_key": key, "tail_bytes": "10"}, LANE, ledger, NOW, get=store.get)
    assert tail["text"] == log.decode()[-10:] and tail["cut_from_start"], tail
    refusal("INVALID_REQUEST", gateway.ci_log_view, {"record_key": key, "tail_bytes": "0"}, LANE, ledger, NOW)


def test_an_expired_missing_or_tampered_log_is_never_shown_as_if_it_were_the_record():
    fresh()
    ledger, key = recorded(b"log\n")
    none = gateway.ci_log_view({"record_key": key}, LANE, ledger, NOW, get=Store().get)
    assert none["available"] is False and "no log was uploaded" in none["why"], none
    store = Store()
    gateway.upload_ci_log(key, b"log\n", LANE, ledger, NOW, put=store.put)
    expired = gateway.ci_log_view({"record_key": key}, LANE, ledger, NOW + 31 * 86400, get=store.get)
    assert expired["available"] is False and expired["expired"] and "30 days" in expired["why"], expired
    gone = gateway.ci_log_view({"record_key": key}, LANE, ledger, NOW, get=lambda url, maximum: None)
    assert gone["available"] is False, gone
    store.blobs[BLOB_URL] = b"changed\n"
    refusal("LOG_STORE_DIVERGED", gateway.ci_log_view, {"record_key": key}, LANE, ledger, NOW, get=store.get)


def test_only_lanes_coordinators_and_the_owner_covering_the_repository_read_logs():
    fresh()
    ledger, key = recorded(b"log\n")
    runner = {"kind": "runner", "id": "mac-1", "labels": ["macos"], "repos": [f"{OWNER}/{REPO}"]}
    elsewhere = {"kind": "lane", "id": "lane-z", "repos": ["Someone/Else"]}
    refusal("CALLER_REQUIRED", gateway.ci_log_view, {"record_key": key}, runner, ledger, NOW)
    refusal("CALLER_REQUIRED", gateway.ci_log_view, {"record_key": key}, None, ledger, NOW)
    refusal("RESULT_NOT_FOUND", gateway.ci_log_view, {"record_key": key}, elsewhere, ledger, NOW)


def test_the_blob_client_asks_for_a_private_blob_kept_30_days_and_checks_the_answer():
    seen = {}

    class Answer:
        def __init__(self, data):
            self.data = data

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

        def read(self, limit):
            return self.data[:limit]

    def fake_urlopen(request, timeout):
        seen.update(url=request.full_url, method=request.get_method(), headers=dict(request.header_items()),
                    timeout=timeout)
        return Answer(b'{"url": "%s"}' % BLOB_URL.encode())

    with env(BLOB_READ_WRITE_TOKEN="vercel_blob_rw_test_0123456789abcdef"), patch.object(gateway, "urlopen", fake_urlopen):
        assert gateway.blob_put("ci-logs/o/n/k.log", b"x") == BLOB_URL
    assert seen["url"] == "https://vercel.com/api/blob/?pathname=ci-logs%2Fo%2Fn%2Fk.log" and seen["method"] == "PUT"
    headers = {k.lower(): v for k, v in seen["headers"].items()}
    assert headers["x-vercel-blob-access"] == "private" and headers["x-ttl-days"] == "30", headers
    assert headers["x-allow-overwrite"] == "0" and headers["x-api-version"] == "13", headers
    with env(BLOB_READ_WRITE_TOKEN="vercel_blob_rw_test_0123456789abcdef"), \
            patch.object(gateway, "urlopen", lambda request, timeout: Answer(b'{"url": "https://evil.example/x"}')):
        refusal("LOG_STORE_DIVERGED", gateway.blob_put, "p", b"x")
    with env(BLOB_READ_WRITE_TOKEN=""):
        exc = refusal("LOG_STORE_UNAVAILABLE", gateway.blob_put, "p", b"x")
        assert "acp-gateway.vercel.app" in exc.remedy
    refusal("LOG_LOCATION_INVALID", gateway.blob_get, "https://evil.example/x", 10)


def test_the_history_joins_each_result_to_its_job_and_log_and_lists_pending_jobs():
    fresh()
    ledger = metering.MemoryLedger()
    job_id = metering.record_key("ci_job", OWNER.lower(), REPO.lower(), SHA, "fast")
    ledger.ci_job_insert({"job_id": job_id, "resource_owner": OWNER.lower(), "resource_name": REPO.lower(),
                          "ref": "refs/heads/feature", "sha": SHA, "tree_sha": TREE, "gate_name": "fast",
                          "command": "make test", "runner": "macos", "requires": [], "timeout_minutes": 15,
                          "toolchain_digest": None, "reason": "pull_request", "state": "claimed", "attempts": 1,
                          "claimed_by": "mac-1", "lease_until": NOW + 900, "outcome": None,
                          "created_at": NOW - 1000, "updated_at": NOW - 600})
    runner = {"kind": "runner", "id": "mac-1", "labels": ["macos"], "repos": [f"{OWNER}/{REPO}"]}
    log = b"ok\n"
    with env(**CHECKS):
        out = gateway.report_ci(body(name="fast", job_id=job_id, duration_seconds=400.0,
                                     log_sha256=hashlib.sha256(log).hexdigest()),
                                runner, NOW, ledger, lambda *a: SHA, lambda row: 7, lambda *a: TREE)
    gateway.upload_ci_log(out["record_key"], log, runner, ledger, NOW, put=Store().put)
    queued = dict(ledger.ci_jobs[job_id], job_id="1" * 64, gate_name="full", state="queued", claimed_by=None)
    ledger.ci_job_insert(queued)
    runs = gateway.ci_runs_view({"owner": OWNER, "name": REPO}, LANE, ledger, NOW)
    [run] = runs["runs"]
    assert run["conclusion"] == "success" and run["source"] == "run" and run["reason"] == "pull_request", run
    assert run["queued_seconds"] == 600.0 and run["by"]["id"] == "mac-1", run
    assert run["log"]["read"].endswith(out["record_key"]) and run["check_run_id"] == 7, run
    assert [p["gate"] for p in runs["pending"]] == ["full"], runs["pending"]
    assert gateway.ci_runs_view({"owner": OWNER, "name": REPO, "sha": "b" * 40}, LANE, ledger, NOW)["runs"] == []
    refusal("CALLER_OUT_OF_SCOPE", gateway.ci_runs_view, {"owner": OWNER, "name": REPO}, runner, ledger, NOW)
    refusal("INVALID_REQUEST", gateway.ci_runs_view, {"owner": OWNER, "name": REPO, "sha": "x"}, LANE, ledger, NOW)


def test_ci_health_gives_pass_rate_queue_time_and_slowest_gates_per_repository():
    fresh()
    ledger = metering.MemoryLedger()
    with env(**CHECKS):
        for gate, code, took, tree in (("fast", 0, 100.0, "1" * 40), ("fast", 1, 300.0, "2" * 40),
                                       ("full", 0, 900.0, "3" * 40), ("lint", 0, 5.0, "4" * 40)):
            report(body(name=gate, exit_code=code, duration_seconds=took), ledger=ledger, tree=tree)
    health = gateway.ci_health(ledger, NOW + 60)[f"{OWNER.lower()}/{REPO.lower()}"]
    assert health["results"] == 4 and health["pass_rate"] == 0.75, health
    assert [g["gate"] for g in health["slowest_gates"]] == ["full", "fast", "lint"], health
    assert gateway.ci_health(ledger, NOW + 8 * 86400) == {}, "older than the window is left out"
    assert gateway.ci_health(None, NOW) == {}


def test_a_gate_that_fails_then_passes_on_the_same_tree_is_named_flaky_and_the_failure_stands():
    fresh()
    ledger = metering.MemoryLedger()
    with env(**CHECKS):
        report(body(name="fast", exit_code=1), ledger=ledger)
        try:
            report(body(name="fast", exit_code=0), ledger=ledger)
        except gateway.TargetError as exc:
            assert exc.code == "CI_REPORT_CONFLICT" and "flaky" in exc.detail, exc.detail
            assert exc.context["flaky"] is True, exc.context
        else:
            raise AssertionError("a pass never replaces a failure")
    assert ledger.ci_result_lookup(OWNER, REPO, TREE, "fast", None) is None, "no pass was recorded"


def test_over_http_the_reporter_uploads_the_raw_log_and_reads_it_redacted():
    from test_gateway_metering import Served, callers_doc  # noqa: E402
    import http.client, json
    token = "runner-token-0123456789abcdef"
    log = b"step 1\nAKIA" + b"IOSFODNN7EXAMPLE\ndone\n"
    with env(ACP_CALLERS=callers_doc(token, kind="lane", repos=[f"{OWNER}/{REPO}"])):
        fresh()
        caller = {"kind": "lane", "id": "coord-acp", "repos": [f"{OWNER}/{REPO}"]}
        ledger, key = recorded(log, caller=caller)
        store = Store()
        with patch.object(gateway, "store_ledger", lambda: ledger), patch.object(gateway, "blob_put", store.put), \
                patch.object(gateway, "blob_get", store.get), Served() as served:
            def send(raw, media="text/plain"):
                connection = http.client.HTTPConnection(*served.server.server_address, timeout=10)
                connection.request("POST", f"/internal/ci-logs?record_key={key}", body=raw, headers={
                    "Authorization": "Bearer " + token, "Content-Type": media, "Content-Length": str(len(raw))})
                response = connection.getresponse()
                return response.status, json.loads(response.read())
            status, answer = send(log, media="application/json")
            assert status == 415 and answer["remedy"], answer
            status, answer = send(log)
            assert status == 200 and answer["stored"] and answer["redactions"] == 1, answer
            status, seen = served.call(f"/internal/ci-logs?record_key={key}", token)
            assert status == 200 and seen["available"] and "[redacted:aws-key]" in seen["text"], seen
            assert "IOSFODNN7EXAMPLE" not in json.dumps(seen)
            status, runs = served.call(f"/internal/ci-runs?owner={OWNER}&name={REPO}", token)
            assert status == 200 and runs["runs"][0]["log"]["redactions"] == 1, runs


def test_a_runner_may_send_logs_and_the_routes_are_documented():
    assert "/internal/ci-logs" in gateway.RUNNER_ROUTES
    gateway.refuse_runner({"kind": "runner", "id": "mac-1"}, "/internal/ci-logs")
    for route in ("POST /internal/ci-logs?record_key=", "GET /internal/ci-logs?record_key=&tail_bytes=",
                  "GET /internal/ci-runs?owner=&name=&sha="):
        assert route in gateway.ENDPOINTS, route
    assert "BLOB_READ_WRITE_TOKEN" in gateway.SECRET_ENV


if __name__ == "__main__":
    fns = [v for k, v in sorted(globals().items()) if k.startswith("test_")]
    for fn in fns:
        fn()
        print("  ok", fn.__name__)
    print(f"{len(fns)} ci-log tests passed")
