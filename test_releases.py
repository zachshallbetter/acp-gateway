"""Published releases on Vercel (#258): the package check, the provider calls, and POST /internal/deploy/release and
/internal/deploy/promote. GitHub and Vercel are faked; nothing here touches the network or a real credential.
"""
import gzip
import hashlib
import io
import json
import sys
import tarfile
from contextlib import contextmanager
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).parent))
import gateway  # noqa: E402
import metering  # noqa: E402
import postgres_store  # noqa: E402
import providers  # noqa: E402
import releases  # noqa: E402
from test_gateway_metering import (COORDINATOR, LANE, NOW, OWNER, REPO, SHA, env, fresh, policy,  # noqa: E402
                                   verifier)

TAG, OTHER = "v1.2.3", "e" * 40
OUTPUT = {"output/config.json": b'{"version":3}', "output/static/app.js": b"run()",
          "output/functions/api.func/.vc-config.json": b'{"handler":"executable"}',
          "output/functions/api.func/executable": b"\x7fELF", "migrations/0001.sql": b"select 1;"}
PROJECT = {"id": "prj_widget", "name": "widget", "has_deployment": True, "root_directory": None,
           "repository": {"owner": OWNER, "name": REPO, "production_branch": "main", "repo_id": "123"}}


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def manifest(files=None, **overrides):
    body = {"format": 1, "version": "1.2.3", "commit": SHA, "schema": "0001",
            "files": {k: "sha256:" + sha256(v) for k, v in (files or OUTPUT).items()}}
    body.update(overrides)
    return json.dumps(body).encode()


def archive(files=None, raw=None, extra=()):
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode="w") as tar:
        root = tarfile.TarInfo("./output")
        root.type = tarfile.DIRTYPE
        tar.addfile(root)
        for name, data in [*(files or OUTPUT).items(), ("manifest.json", manifest(files) if raw is None else raw)]:
            info = tarfile.TarInfo("./" + name)
            info.size, info.mode = len(data), 0o755 if name.endswith("executable") else 0o644
            tar.addfile(info, io.BytesIO(data))
        for info, data in extra:
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
    return gzip.compress(out.getvalue())


def opened(packed=None, raw=None, tag=TAG, sha=SHA, named=None):
    raw = manifest() if raw is None else raw
    return releases.open_package(archive(raw=raw) if packed is None else packed, raw, tag, sha, named or sha256(raw))


def refuses(fn, text):
    try:
        fn()
    except releases.PackageError as exc:
        assert text in str(exc), str(exc)
        return
    raise AssertionError(f"accepted a package that should fail with: {text}")


# ---------------------------------------------------------------- the package

def test_a_whole_release_gives_only_its_build_output():
    files = opened()
    assert [f["path"] for f in files] == sorted(p for p in OUTPUT if p.startswith("output/")), files
    assert [f["path"] for f in files if f["executable"]] == ["output/functions/api.func/executable"], files
    assert all(f["data"] == OUTPUT[f["path"]] for f in files)
    assert opened(tag="1.2.3"), "a tag without the v is the same version"


def test_a_manifest_that_is_not_the_one_named_is_refused():
    refuses(lambda: opened(named="0" * 64), "manifest_sha256")
    refuses(lambda: opened(sha=OTHER), "another commit")
    refuses(lambda: opened(tag="v1.2.4"), "another version")
    for raw, text in ((manifest(format=2), "format 1"), (manifest(format=True), "format 1"), (b"[]", "format 1"),
                      (b"{", "not JSON"), (b'{"format":1,"format":1}', "key twice"),
                      (manifest(files={"output/config.json": b""}, ).replace(b"sha256:", b"sha1:"), "no sha256"),
                      (json.dumps({**json.loads(manifest()), "files": {}}).encode(), "1 to"),
                      (json.dumps({**json.loads(manifest()), "files": {"../x": "sha256:" + "0" * 64}}).encode(),
                       "plain relative")):
        refuses(lambda raw=raw: opened(raw=raw), text)


def test_any_difference_between_archive_and_manifest_is_refused():
    raw = manifest()
    changed = {**OUTPUT, "output/static/app.js": b"steal()"}
    refuses(lambda: opened(archive(changed, raw=raw), raw), "does not match its hash")
    missing = {k: v for k, v in OUTPUT.items() if k != "output/static/app.js"}
    refuses(lambda: opened(archive(missing, raw=raw), raw), "missing 'output/static/app.js'")
    refuses(lambda: opened(archive({**OUTPUT, "output/static/extra.js": b"x"}, raw=raw), raw), "does not name")
    refuses(lambda: opened(archive(raw=raw + b" "), raw), "own manifest")
    again = tarfile.TarInfo("output/config.json")
    refuses(lambda: opened(archive(raw=raw, extra=[(again, OUTPUT["output/config.json"])]), raw), "twice")


def test_links_odd_paths_and_broken_archives_are_refused():
    raw = manifest()
    for kind in (tarfile.SYMTYPE, tarfile.LNKTYPE, tarfile.FIFOTYPE, tarfile.CHRTYPE):
        link = tarfile.TarInfo("output/link")
        link.type, link.linkname = kind, "/etc/passwd"
        refuses(lambda link=link: opened(archive(raw=raw, extra=[(link, b"")]), raw), "not a regular file")
    for name in ("../evil", "/etc/passwd", "output//x", "output/../../x", "a\\b"):
        refuses(lambda name=name: opened(archive(raw=raw, extra=[(tarfile.TarInfo(name), b"x")]), raw),
                "plain relative")
    whole = archive(raw=raw)
    refuses(lambda: opened(b"not gzip", raw), "not gzip")
    refuses(lambda: opened(whole[:-20], raw), "cut short")
    refuses(lambda: opened(whole + b"more", raw), "after its end")
    refuses(lambda: opened(gzip.compress(b"\x01" * 2048), raw), "tar file")


def test_an_archive_that_unpacks_past_the_cap_is_refused():
    with patch.object(releases, "MAX_UNPACKED_BYTES", 4096):
        refuses(lambda: opened(gzip.compress(b"\0" * 1_000_000)), "unpacks to more")


def test_output_that_needs_files_from_elsewhere_is_refused():
    for change, text in (({"output/functions/api.func/.vc-config.json": b'{"filePathMap":{"a":"../b"}}'}, "--standalone"),
                         ({"output/functions/api.func/.vc-config.json": b"[]"}, "not a JSON object")):
        files = {**OUTPUT, **change}
        refuses(lambda files=files: opened(archive(files, raw=manifest(files)), manifest(files)), text)
    files = {"output/static/a.js": b"1"}
    refuses(lambda: opened(archive(files, raw=manifest(files)), manifest(files)), "config.json")


# ---------------------------------------------------------------- provider calls

def token(_owner=None):
    return "gh-token"


def asset(name, data, number, **overrides):
    return {"id": number, "name": name, "size": len(data), "digest": "sha256:" + sha256(data), "state": "uploaded",
            **overrides}


def github(tag_object=None, **release):
    body = {"draft": False, "prerelease": False,
            "assets": [asset("manifest.json", b"{}", 1), asset("w.tar.gz", b"zz", 2), asset("notes.txt", b"n", 3)],
            **release}

    def fetch(provider, url, _token, body_=None, method=None):
        if "/git/ref/tags/" in url:
            return {"object": tag_object or {"type": "commit", "sha": SHA}}
        if "/git/tags/" in url:
            return {"object": {"type": "commit", "sha": SHA}}
        assert url.endswith("/releases/tags/" + TAG), url
        return body
    return fetch


def provider_error(fn, text):
    try:
        fn()
    except providers.ProviderError as exc:
        assert text in exc.detail, exc.detail
        return exc
    raise AssertionError(f"expected a provider error with: {text}")


def test_a_release_is_read_with_its_commit_and_two_files():
    out = providers.github_release(OWNER, REPO, TAG, token, github())
    assert out["commit"] == SHA and out["manifest"]["id"] == 1 and out["archive"]["id"] == 2, out
    annotated = providers.github_release(OWNER, REPO, TAG, token, github({"type": "tag", "sha": OTHER}))
    assert annotated["commit"] == SHA, "an annotated tag is read to the commit it names"
    one = [asset("manifest.json", b"{}", 1)]
    for change, text in (({"draft": True}, "draft"), ({"prerelease": True}, "draft"), ({"assets": one}, "one manifest"),
                         ({"assets": one + [asset("a.tar.gz", b"a", 2), asset("b.tar.gz", b"b", 3)]}, "one manifest"),
                         ({"assets": one + [asset("a.tar.gz", b"a", 2, digest=None)]}, "sha256"),
                         ({"assets": one + [asset("a.tar.gz", b"a", 2, state="starter")]}, "sha256")):
        provider_error(lambda change=change: providers.github_release(OWNER, REPO, TAG, token, github(**change)), text)
    provider_error(lambda: providers.github_release(OWNER, REPO, TAG, token, github({"type": "tree", "sha": SHA})),
                   "does not name a commit")


def test_a_download_follows_one_redirect_without_the_token():
    sent = []

    def send(location):
        def go(provider, request, cap, opener=None):
            sent.append((request.full_url, request.get_header("Authorization")))
            if opener is not None:
                raise providers._Redirected(location)
            return b"zz"
        return go
    good = "https://release-assets.githubusercontent.com/x?sig=1"
    file = {"id": 2, "size": 2, "sha256": sha256(b"zz")}
    assert providers.github_release_file(OWNER, REPO, file, 10, token, send(good)) == b"zz"
    assert sent[0][1] == "Bearer gh-token" and sent[1] == (good, None), sent
    for bad in ("https://evil.example/x?sig=secret", "http://release-assets.githubusercontent.com/x",
                "https://release-assets.githubusercontent.com:8443/x", "https://release-assets.githubusercontent.com.evil.example/"):
        exc = provider_error(lambda bad=bad: providers.github_release_file(OWNER, REPO, file, 10, token, send(bad)),
                             "not allowlisted")
        assert "secret" not in str(exc)
    provider_error(lambda: providers.github_release_file(OWNER, REPO, {**file, "sha256": "0" * 64}, 10, token,
                                                         send(good)), "does not match")
    provider_error(lambda: providers.github_release_file(OWNER, REPO, {**file, "size": 11}, 10, token, send(good)),
                   "larger than")


def test_files_are_sent_once_each_by_their_sha1_and_listed_under_the_build_output():
    sent, failed = [], []

    def send(provider, request, cap, opener=None):
        if not failed:
            failed.append(1)
            raise providers.ProviderError("vercel", "UNAVAILABLE", "TimeoutError")
        sent.append((request.full_url, request.get_header("X-now-digest"), request.data))
        return b"{}"
    files = [{"path": "output/a", "data": b"same", "executable": False},
             {"path": "output/b", "data": b"same", "executable": True}]
    with patch.dict("os.environ", {"ACP_VERCEL_TOKEN": "v", "ACP_VERCEL_TEAM_ID": "team_a"}), \
            patch.object(providers.time, "sleep"):
        listed = providers.vercel_upload_files(files, None, send)
        digest = hashlib.sha1(b"same").hexdigest()
        assert sent == [("https://api.vercel.com/v2/files?teamId=team_a", digest, b"same")], sent
        assert listed == [{"file": ".vercel/output/a", "sha": digest, "size": 4, "mode": 0o100644},
                          {"file": ".vercel/output/b", "sha": digest, "size": 4, "mode": 0o100755}], listed

        calls = []

        def refuse(provider, request, cap, opener=None):
            calls.append(1)
            raise providers.ProviderError("vercel", "UNAVAILABLE", "HTTP 403")
        provider_error(lambda: providers.vercel_upload_files(files, None, refuse), "HTTP 403")
        assert len(calls) == 1, "a definite refusal is not retried"


def test_the_deployment_is_production_with_no_traffic():
    asked = []

    def fetch(provider, url, _token, body=None, method=None):
        asked.append((url, body))
        return {"id": "dpl_new", "readyState": "QUEUED", "url": "w.vercel.app", "projectId": "prj_widget",
                "target": "production"}
    with patch.dict("os.environ", {"ACP_VERCEL_TOKEN": "v"}):
        made = providers.vercel_create_release(PROJECT, SHA, "main", TAG, "0" * 64, [{"file": "x"}], "team_a", fetch,
                                               regions=["pdx1"])
    url, body = asked[0]
    assert "prebuilt=1" in url and body["target"] == "production" and body["autoAssignCustomDomains"] is False, body
    assert body["meta"]["githubCommitSha"] == SHA and body["meta"][providers.RELEASE_META] == TAG, body
    assert body["regions"] == ["pdx1"]
    assert "gitSource" not in body and made["deployment_id"] == "dpl_new", made


def test_an_uploaded_release_is_never_taken_for_a_build_of_its_commit():
    row = {"uid": "dpl_rel", "state": "READY", "url": "w.vercel.app", "projectId": "prj_widget", "target": "production",
           "meta": {"githubCommitSha": SHA, providers.RELEASE_META: TAG}}
    with patch.dict("os.environ", {"ACP_VERCEL_TOKEN": "v"}):
        find = lambda rows: providers.vercel_find_deployment(  # noqa: E731
            "prj_widget", SHA, "production", fetch=lambda *a, **k: {"deployments": rows})
        assert find([row]) is None
        assert find([row, {**row, "uid": "dpl_git", "meta": {"githubCommitSha": SHA}}])["deployment_id"] == "dpl_git"


def test_only_promoted_counts_as_having_served_production():
    base = {"id": "dpl_1", "readyState": "READY", "url": "w.vercel.app", "projectId": "prj_widget",
            "target": "production", "meta": {"githubCommitSha": SHA}}
    with patch.dict("os.environ", {"ACP_VERCEL_TOKEN": "v"}):
        for substate, served in (("PROMOTED", True), ("STAGED", False), ("ROLLING", False), (None, False)):
            out = providers.vercel_release_state("dpl_1", fetch=lambda *a, s=substate, **k: {**base, "readySubstate": s})
            assert out["served"] is served and out["sha"] == SHA, out
        for last, expected in (({}, "pending"), ({"toDeploymentId": "dpl_0", "jobStatus": "succeeded"}, "pending"),
                               ({"toDeploymentId": "dpl_1", "jobStatus": "in-progress"}, "pending"),
                               ({"toDeploymentId": "dpl_1", "jobStatus": "succeeded"}, "succeeded"),
                               ({"toDeploymentId": "dpl_1", "jobStatus": "skipped"}, "succeeded"),
                               ({"toDeploymentId": "dpl_1", "jobStatus": "failed"}, "failed")):
            got = providers.vercel_promotion("prj_widget", "dpl_1",
                                             fetch=lambda *a, x=last, **k: {"lastAliasRequest": x})
            assert got == expected, (last, got)
        # Vercel drops a finished move's lastAliasRequest; the production target then says where traffic went.
        for last, target, expected in (
                (None, {"id": "dpl_1", "readyState": "READY", "readySubstate": "PROMOTED"}, "succeeded"),
                (None, {"id": "dpl_1", "readyState": "READY"}, "succeeded"),
                (None, {"id": "dpl_1", "readyState": "READY", "readySubstate": "STAGED"}, "pending"),
                (None, {"id": "dpl_1", "readyState": "BUILDING"}, "pending"),
                (None, {"id": "dpl_0", "readyState": "READY", "readySubstate": "PROMOTED"}, "pending"),
                (None, None, "pending"),
                ({"toDeploymentId": "dpl_1", "jobStatus": "failed"},
                 {"id": "dpl_0", "readyState": "READY", "readySubstate": "PROMOTED"}, "failed")):
            got = providers.vercel_promotion(
                "prj_widget", "dpl_1",
                fetch=lambda *a, x=last, y=target, **k: {"lastAliasRequest": x, "targets": {"production": y}})
            assert got == expected, (last, target, got)


# ---------------------------------------------------------------- the two requests

def enabled(**vercel):
    body = policy()
    body["metered"]["providers"]["vercel"] = {"project_ids": ["prj_widget", "prj_other"],
                                              "release_project_ids": ["prj_widget"], **vercel}
    return body


def test_a_release_keeps_the_regions_its_commit_names():
    assert providers.vercel_json_regions(None) is None and providers.vercel_json_regions({}) is None
    assert providers.vercel_json_regions({"regions": ["pdx1", "iad1"]}) == ["pdx1", "iad1"]
    for bad in ("pdx1", [], ["PDX1"], [1], ["all"]):
        provider_error(lambda bad=bad: providers.vercel_json_regions({"regions": bad}), "regions")
    with world(config={"regions": ["pdx1"]}) as w:
        w.upload()
        assert w.regions == ["pdx1"]
    with world() as w:
        w.upload()
        assert w.regions is None


def test_a_commit_with_no_check_run_is_neither_uploaded_nor_promoted():
    none = {"total": 0, "pending": [], "failed": []}
    with world() as w:
        good = w.ready
        w.ready = {**good, "checks": none}
        out = w.upload()
        assert out["responsible_role"] == "requesting_agent", out
        assert out["reason"] == "CI_MISSING" and "acp gate" in out["remedy"] and sent(w) == [], out
        w.ready = good
        w.upload()
        w.ready = {**good, "checks": none}
        assert w.promote()["reason"] == "CI_MISSING" and "promote" not in w.calls
        w.live = live(served=True)
        assert w.promote(rollback=True)["decision"] == "ALLOW", "going back needs no CI result"


def live(**overrides):
    return {"deployment_id": "dpl_new", "url": "https://w.vercel.app", "state": "READY", "inspector_url": None,
            "environment": "production", "project_id": "prj_widget", "sha": SHA, "served": False, "regions": ["pdx1"], **overrides}


class World:
    """GitHub and Vercel as the requests see them, and what was sent to Vercel."""

    def __init__(self, **overrides):
        self.raw, self.calls = manifest(), []
        self.files = {"manifest": self.raw, "archive": archive(raw=self.raw)}
        self.ready = {"sha": SHA, "branch": "main", "merged": True, "ci_expected": False,
                      "checks": {"total": 1, "pending": [], "failed": []}}
        self.commit, self.live, self.order, self.production = SHA, live(), "ahead", OTHER
        self.gate, self.project, self.status, self.fail = None, PROJECT, ["succeeded"], {}
        self.config = self.regions = None
        self.ledger, self.made = metering.MemoryLedger(), "dpl_new"
        for key, value in overrides.items():
            setattr(self, key, value)

    def call(self, label, answer=None):
        def go(*args, **kwargs):
            self.calls.append(label)
            if label in self.fail:
                raise self.fail[label]
            return answer(*args, **kwargs) if answer else None
        return go

    def promotion(self, *args, **kwargs):
        return self.status.pop(0) if len(self.status) > 1 else self.status[0]

    def run(self, fn, payload, caller=COORDINATOR, now=NOW, **kwargs):
        fakes = {"vercel_project": lambda *a, **k: dict(self.project),
                 "github_release": lambda *a, **k: {"commit": self.commit, "manifest": {"sha256": sha256(self.raw)},
                                                    "archive": {"sha256": "a" * 64}, },
                 "github_release_readiness": lambda o, n, sha, *a, **k: {**self.ready, "sha": sha},
                 "github_release_file": lambda o, n, a, cap, *r, **k:
                     self.files["archive" if cap == releases.MAX_ARCHIVE_BYTES else "manifest"],
                 "vercel_upload_files": self.call("files", lambda files, team=None: [{"file": f["path"]} for f in files]),
                 "github_json_file": lambda *a, **k: self.config,
                 "vercel_create_release": self.call("create", lambda *a, **k: self.__setattr__("regions", k["regions"]) or {
                     k_: v for k_, v in live(state="QUEUED", deployment_id=self.made).items()
                     if k_ not in ("sha", "served", "regions")}),
                 "vercel_release_state": self.call("state", lambda *a, **k: dict(self.live)),
                 "vercel_production_sha": lambda *a, **k: self.production,
                 "github_commit_order": lambda *a, **k: self.order,
                 "vercel_deploy_check": lambda *a, **k: self.gate,
                 "vercel_pass_check": self.call("check"), "vercel_promote": self.call("promote"),
                 "vercel_promotion": self.promotion}
        with patch.multiple(providers, **fakes), patch.object(gateway, "github_evidence", verifier()):
            return fn(payload, caller, now=now, ledger=self.ledger, **kwargs)

    def upload(self, caller=COORDINATOR, now=NOW, **fields):
        body = {"repository": {"owner": OWNER, "name": REPO}, "tag": TAG, "sha": SHA,
                "manifest_sha256": sha256(self.raw), "reason": "stage the new release", **fields}
        return self.run(gateway.upload_release, body, caller, now)

    def promote(self, caller=COORDINATOR, **fields):
        body = {"repository": {"owner": OWNER, "name": REPO}, "deployment_id": "dpl_new",
                "reason": "ship the new release", **fields}
        return self.run(gateway.promote_release, body, caller, sleep=lambda s: None)


def refused(fn, status, code):
    try:
        fn()
    except gateway.GatewayError as exc:
        assert (exc.status, exc.code) == (status, code), (exc.status, exc.code, exc.detail)
        return exc
    raise AssertionError(f"expected {status} {code}")


@contextmanager
def world(policy_body=None, **overrides):
    with env(policy_body or enabled()):
        fresh()
        yield World(**overrides)


SENT = ("files", "create", "promote", "check")


def sent(w):
    return [c for c in w.calls if c in SENT]


def test_an_upload_is_decided_recorded_and_takes_no_traffic():
    with world() as w:
        out = w.upload()
        assert out["decision"] == "ALLOW" and out["deployment"]["deployment_id"] == "dpl_new", out
        assert sent(w) == ["files", "create"], w.calls
        assert out["authorized_action"]["action"] == "production.deploy", out
        row = w.ledger.release_deployment_get("dpl_new")
        assert (row["tag"], row["sha"], row["request_id"], row["caller_id"]) == (TAG, SHA, out["request_id"], "coord")
        assert [e["event_type"] for e in gateway.AUDIT][-1] == "RELEASE_UPLOADED", gateway.AUDIT
        again = w.upload()
        assert again["reason"] == "ALREADY_UPLOADED" and sent(w) == ["files", "create"], again


def test_asking_again_about_an_upload_reports_it_failed_or_not_and_never_uploads():
    """A client waiting for READY names the deployment it was given; a failure is reported, not uploaded again."""
    with world() as w:
        w.upload()
        w.live = live(state="ERROR", deployment_id="dpl_new")
        out = w.upload(deployment_id="dpl_new")
        assert (out["reason"], out["deployment"]["state"]) == ("ALREADY_UPLOADED", "ERROR"), out
        assert sent(w) == ["files", "create"], w.calls
        w.fail["state"] = providers.ProviderError("vercel", "UNAVAILABLE", "HTTP 404")
        gone = w.upload(deployment_id="dpl_new")
        assert (gone["reason"], gone["deployment"]["state"]) == ("ALREADY_UPLOADED", "DELETED"), gone
        other = w.upload(deployment_id="dpl_other")
        assert (other["decision"], other["reason"]) == ("DENY", "NOT_AN_ACP_RELEASE"), other
        assert sent(w) == ["files", "create"], "nothing is uploaded when a deployment is named"
        refused(lambda: w.upload(deployment_id="nope"), 400, "INVALID_REQUEST")
        del w.fail["state"]
        w.made = "dpl_second"
        assert w.upload()["deployment"]["deployment_id"] == "dpl_second", "without it, a failed upload is redone"


def test_promotion_is_a_separate_decision():
    with world() as w:
        first = w.upload()
        out = w.promote()
        assert out["decision"] == "ALLOW" and out["promotion"] == "succeeded" and not out["rollback"], out
        assert out["request_id"] != first["request_id"] and sent(w) == ["files", "create", "promote"], w.calls
        assert [e["event_type"] for e in gateway.AUDIT][-1] == "RELEASE_PROMOTION_REQUESTED", gateway.AUDIT


def test_only_a_coordinator_or_the_owner_may_ask():
    outside = {"kind": "coordinator", "id": "c2", "repos": ["someone/else"]}
    runner = {"kind": "runner", "id": "r", "repos": [f"{OWNER}/{REPO}"]}
    with world() as w:
        for caller in (LANE, outside, runner, None):
            refused(lambda caller=caller: w.upload(caller), 403, "COORDINATOR_REQUIRED")
            refused(lambda caller=caller: w.promote(caller), 403, "COORDINATOR_REQUIRED")
        assert w.upload({"kind": "owner", "id": "owner", "repos": None})["decision"] == "ALLOW"


def test_a_project_the_policy_does_not_list_is_refused():
    with world(policy()) as w:
        for ask in (w.upload, w.promote):
            exc = refused(ask, 403, "RELEASES_NOT_ENABLED")
            assert "--vercel prj_widget --vercel-release prj_widget" in exc.remedy, exc.remedy
            assert ("--protect production.deploy" in exc.remedy) == \
                ("production.deploy" not in policy()["protected_actions"]), exc.remedy
    with world() as w:
        refused(lambda: w.upload(project="prj_other"), 403, "PROJECT_NOT_BOUND")
        w.live = live(project_id="prj_other", served=True)
        refused(lambda: w.promote(rollback=True), 403, "PROJECT_NOT_BOUND")
        assert sent(w) == []


def test_a_release_that_does_not_agree_sends_nothing():
    with world() as w:
        w.commit = OTHER
        refused(w.upload, 409, "RELEASE_NOT_VERIFIED")
        w.commit = SHA
        refused(lambda: w.upload(manifest_sha256="0" * 64), 409, "RELEASE_NOT_VERIFIED")
        w.files["archive"] = archive({**OUTPUT, "output/static/app.js": b"steal()"}, raw=w.raw)
        refused(w.upload, 409, "RELEASE_NOT_VERIFIED")
        assert sent(w) == [] and w.ledger.release_deployments == {} and gateway.AUDIT == [], w.calls


def test_an_unmerged_or_failing_commit_is_neither_uploaded_nor_promoted():
    cases = (({"merged": False}, "NOT_ON_PRODUCTION_BRANCH"),
             ({"checks": {"total": 1, "pending": [], "failed": ["gate (failure)"]}}, "CI_FAILED"),
             ({"checks": {"total": 1, "pending": ["gate"], "failed": []}}, "CI_PENDING"))
    for change, reason in cases:
        with world() as w:
            good = dict(w.ready)
            w.ready = {**good, **change}
            assert w.upload()["reason"] == reason and sent(w) == []
            w.ready = good
            w.upload()
            w.ready = {**good, **change}
            out = w.promote()
            assert out["reason"] == reason and "promote" not in w.calls, out


def test_uploads_stop_at_the_daily_limit():
    with world() as w:
        w.upload()
        row = w.ledger.release_deployment_get("dpl_new")
        for n in range(gateway.RELEASE_UPLOADS_PER_DAY - 1):
            w.ledger.release_deployment_insert({**row, "deployment_id": f"dpl_{n}", "tag": "v0"})
        w.raw = manifest(schema="0002")
        w.files = {"manifest": w.raw, "archive": archive(raw=w.raw)}
        out = w.upload()
        assert out["reason"] == "RELEASE_UPLOAD_LIMIT" and sent(w) == ["files", "create"], out
        w.made = "dpl_tomorrow"
        assert w.upload(now=NOW + 86400)["reason"] == "VERIFIED_AND_PERMITTED"


def test_forward_only_to_a_release_acp_uploaded_and_never_backwards():
    with world() as w:
        w.live = live(served=True)
        assert w.promote()["reason"] == "NOT_AN_ACP_RELEASE" and sent(w) == []
        w.upload()
        w.live = live(sha=OTHER)
        assert w.promote()["reason"] == "NOT_AN_ACP_RELEASE", "the record names another commit"
        w.live = live()
        for order in ("behind", "diverged"):
            w.order = order
            out = w.promote()
            assert out["reason"] == "DEPLOY_OLDER_THAN_PRODUCTION" and "rollback: true" in out["remedy"], out
        w.production = None
        assert w.promote()["reason"] == "PRODUCTION_REVISION_UNREADABLE"
        w.production = providers.NEVER_IN_PRODUCTION
        assert w.promote()["decision"] == "ALLOW"


def test_a_rollback_goes_only_to_a_deployment_that_served_production():
    with world() as w:
        w.upload()
        assert w.promote(rollback=True)["reason"] == "NEVER_IN_PRODUCTION" and "promote" not in w.calls
    with world(order="behind", live=live(deployment_id="dpl_old", served=True, sha=OTHER)) as w:
        out = w.promote(deployment_id="dpl_old", rollback=True)      # built before releases existed: no record needed
        assert out["decision"] == "ALLOW" and out["rollback"] and sent(w) == ["promote"], out
        assert gateway.AUDIT[-1]["event_type"] == "RELEASE_ROLLBACK_REQUESTED"


def test_a_deployment_that_cannot_serve_is_refused():
    with world() as w:
        w.upload()
        for state, decision in (("BUILDING", "REVERIFY_REQUIRED"), ("ERROR", "DENY")):
            w.live = live(state=state)
            out = w.promote()
            assert (out["decision"], out["reason"]) == (decision, "DEPLOYMENT_NOT_READY"), out
        for environment in ("preview", "custom:env_1"):
            w.live = live(environment=environment, served=True)
            refused(lambda: w.promote(rollback=True), 409, "NOT_A_PRODUCTION_DEPLOYMENT")
        w.live = live(sha=None, served=True)
        refused(lambda: w.promote(rollback=True), 409, "DEPLOYMENT_COMMIT_UNKNOWN")
        assert "promote" not in w.calls


def test_a_contained_repository_can_do_neither():
    with world() as w:
        w.upload()
        before = sent(w)
        keys = gateway.security_keys({"owner": OWNER, "name": REPO}, None, include_actor=False)
        gateway.force_lock(keys, NOW, "REPEATED_CONTROL_BYPASS", event="RESOURCE_LOCKED", detail="test")
        w.live = live(served=True)
        for out in (w.promote(), w.promote(rollback=True), w.upload(tag="1.2.3")):
            assert out["decision"] == "LOCKED", out
        assert sent(w) == before, w.calls


def test_the_acp_check_is_passed_before_traffic_moves():
    with world(gate={"id": "chk", "problem": None}) as w:
        w.upload()
        w.promote()
        assert sent(w)[-2:] == ["check", "promote"], w.calls
        w.gate = {"id": "chk", "problem": "its source is GitHub"}
        refused(w.promote, 409, "DEPLOY_CHECK_UNUSABLE")
        assert w.calls.count("promote") == 1


def test_a_move_vercel_does_not_confirm_is_never_reported_as_done():
    down = providers.ProviderError("vercel", "UNAVAILABLE", "TimeoutError")
    with world() as w:
        w.upload()
        w.status = ["pending"]
        out = w.promote()
        assert out["promotion"] == "pending" and "Check production" in out["next"], out
        w.status = ["pending", "failed"]
        refused(w.promote, 502, "PROMOTION_FAILED")
        w.fail, w.status = {"promote": down}, ["pending"]
        refused(w.promote, 502, "PROMOTION_UNCONFIRMED")
        w.status = ["succeeded"]
        assert w.promote()["promotion"] == "succeeded", "the answer was lost but the move happened"


def test_a_create_vercel_does_not_confirm_leaves_nothing_to_promote():
    for error, code in ((providers.ProviderError("vercel", "UNAVAILABLE", "HTTP 500"), "DEPLOY_NOT_CREATED"),
                        (providers.DeploymentOutOfScope(live(environment="preview"), "preview"), "DEPLOY_OUT_OF_SCOPE")):
        with world(fail={"create": error}) as w:
            refused(w.upload, 502, code)
            assert w.ledger.release_deployments == {} and w.promote()["reason"] == "NOT_AN_ACP_RELEASE"


def test_a_project_acp_cannot_place_a_release_on_is_refused():
    with world(project={**PROJECT, "root_directory": "web"}) as w:
        refused(w.upload, 409, "RELEASE_UNSUPPORTED")
    with world(project={**PROJECT, "repository": {"owner": "someone", "name": "else"}}) as w:
        refused(w.upload, 409, "PROJECT_LINK_MISMATCH")
        refused(w.promote, 409, "PROJECT_LINK_MISMATCH")


def test_malformed_requests_are_400():
    with world() as w:
        for change in ({"tag": "../x"}, {"tag": "a/b"}, {"tag": "v1..2"}, {"sha": "abc"}, {"manifest_sha256": "A" * 64},
                       {"reason": "short"}, {"target": "preview"}, {"repository": {"owner": OWNER}}, {"agent_id": 3}):
            refused(lambda change=change: w.upload(**change), 400, "INVALID_REQUEST")
        for change in ({"deployment_id": "https://x"}, {"deployment_id": None}, {"rollback": "yes"}, {"sha": SHA}):
            refused(lambda change=change: w.promote(**change), 400, "INVALID_REQUEST")


def test_without_a_shared_store_neither_is_possible():
    with world() as w:
        w.ledger = None
        refused(w.upload, 503, "REPORT_STORE_UNAVAILABLE")
        refused(w.promote, 503, "REPORT_STORE_UNAVAILABLE")


def test_provider_calls_run_with_no_transaction_open_and_the_store_is_looked_up_in_each():
    depth, ledger = [], metering.MemoryLedger()

    @contextmanager
    def transaction():
        assert not depth, "nested"
        depth.append(1)
        try:
            yield
        finally:
            depth.pop()

    def shared():
        assert depth, "the store was used outside a transaction"
        return ledger
    with world() as w, patch.object(gateway, "store_ledger", shared):
        w.ledger = gateway.DEFAULT_LEDGER
        plain = w.call

        def outside(label, answer=None):
            go = plain(label, answer)

            def checked(*args, **kwargs):
                assert not depth, f"{label} ran inside a transaction"
                return go(*args, **kwargs)
            return checked
        w.call = outside
        body = {"repository": {"owner": OWNER, "name": REPO}, "reason": "stage the new release"}
        w.run(gateway.upload_release, {**body, "tag": TAG, "sha": SHA, "manifest_sha256": sha256(w.raw)},
              transaction=transaction)
        out = w.run(gateway.promote_release, {**body, "deployment_id": "dpl_new"}, transaction=transaction,
                    sleep=lambda s: None)
    assert out["promotion"] == "succeeded" and list(ledger.release_deployments) == ["dpl_new"], out


def test_the_policy_lists_release_projects_only_among_its_own():
    for bad in (["prj_stranger"], ["prj_widget", "prj_widget"], "prj_widget", [1]):
        with env(enabled(release_project_ids=bad)):
            fresh()
            refused(World().upload, 403, "RELEASES_NOT_ENABLED")


def test_over_http_both_routes_reach_their_own_request():
    from test_gateway_metering import Served, signed
    token_, repo = "release-token-0123456789abcdef", {"owner": OWNER, "name": REPO}
    sent_ = {"/internal/deploy/release": {"repository": repo, "tag": TAG, "sha": SHA, "manifest_sha256": "0" * 64,
                                          "reason": "stage the new release"},
             "/internal/deploy/promote": {"repository": repo, "deployment_id": "dpl_new",
                                          "reason": "ship the new release"}}
    for kind, code in (("lane", "COORDINATOR_REQUIRED"), ("coordinator", "RELEASES_NOT_ENABLED"),
                       ("runner", "RUNNER_NOT_PERMITTED")):
        entry = {"caller_id": "c1", "kind": kind, "repos": [f"{OWNER}/*"], "token_sha256": sha256(token_.encode()),
                 **({"labels": ["linux"]} if kind == "runner" else {})}
        callers = json.dumps(signed({"callers_id": "acp-callers", "version": 1, "callers": [entry]}))
        with env(ACP_CALLERS=callers), \
                patch.object(gateway, "store_ledger", metering.MemoryLedger):
            fresh()
            with Served() as served:
                for route, body in sent_.items():
                    status, answer = served.call(route, token_, body=body)
                    assert (status, answer["error"]) == (403, code), answer
                    assert served.call(route, token_)[0] == (403 if kind == "runner" else 405)
                    assert served.call(route, "wrong", body=body)[0] == 401
                    assert "POST " + route in gateway.ENDPOINTS and route not in gateway.RUNNER_ROUTES


if __name__ == "__main__":
    fns = [v for k, v in sorted(globals().items()) if k.startswith("test_")]
    for fn in fns:
        fn()
        print("  ok", fn.__name__)
    print(f"{len(fns)} release tests passed")
