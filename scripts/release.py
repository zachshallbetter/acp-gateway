#!/usr/bin/env python3
"""Release a reviewed revision of ACP to both production hosts, in the one safe order.

    scripts/release.py --work-item OWNER/NAME#N [--branch BRANCH] [--skip-railway]
                       [--token-account ACP_GATEWAY_TOKEN] [--timeout SECONDS] [--dry-run]

It acts on the checkout it lives in, which must be clean and on the pull request branch at the
commit to release, with ACP_DATABASE_READ_URL in the environment (never printed). A release with
pending migrations also needs ACP_DATABASE_MIGRATION_URL, the owner's credential. In order:

1. Plan: HEAD is published as BRANCH on GitHub and fast-forwards origin/main. Bootstrap releases
   missing from client_releases.json are named here; they do not stop the release.
2. Hold: the machine is not on hold (~/.claude/hooks/HOLD). The pushes and deploys below run in
   subprocesses the Bash guards cannot see, so the script checks the hold itself and asks ACP.
3. Migrate: if the production database lacks this release's migrations, ask ACP for an
   exact `database.migrate`, apply them, and check again. Only migrations marked additive
   are applied here: the running release keeps serving on them. Anything else stops.
4. Merge: fast-forward main under an exact `git.protected_ref.update` (scripts/ff-merge.py).
5. Railway's decision: ask ACP for the Railway build of that SHA, before either host is deployed.
6. Vercel: ask ACP for the production build of that SHA (POST /internal/deploy, with the coordinator
   credential: Git-triggered builds are off in vercel.json), wait for it to be READY and the alias to point at it.
7. Railway: confirm that decision, upload the same SHA's archive and verify the returned deployment ID.
8. Verify: /health and /ready on both hosts, and that both run this release.

Migrating before merging is the point: a build of a release whose migrations are pending
fails the production build guard. --dry-run runs steps 1 and the migration check, prints
the plan, and changes nothing. Exit 0 only when every step passed.
"""
from __future__ import annotations

import argparse
import importlib.util
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import time
import uuid

sys.path.insert(0, str(Path(__file__).resolve().parent))
import acp_ops
from acp_ops import ROOT, Stop, git

sys.path.insert(0, str(ROOT))
from db_migrations import is_additive, migration_files

# Unresolved secret references: Pistachio's schemes, and Latchkey's from before the rename (zachshallbetter/latchkey#122).
SECRET_SCHEMES = ("latchkey://", "pistachio://", "pist://")

_spec = importlib.util.spec_from_file_location("ff_merge", Path(__file__).resolve().parent / "ff-merge.py")
ff_merge = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(ff_merge)

_spec = importlib.util.spec_from_file_location("client_releases", Path(__file__).resolve().parent / "client-releases.py")
client_releases = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(client_releases)

# The deployment this script releases. Each value is non-secret; a self-hosted deployment sets its own
# with the ACP_RELEASE_* variables (the defaults are this repository's own hosts).
def _setting(name, default):
    return os.environ.get(f"ACP_RELEASE_{name}", default).strip()


VERCEL_PROJECT = _setting("VERCEL_PROJECT", "acp-gateway")
VERCEL_TEAM = _setting("VERCEL_TEAM", "team_8mC0mXDMIpioyO8cMRjLwb4H")
VERCEL_URL = _setting("VERCEL_URL", "https://acp-gateway.vercel.app")
RAILWAY_PROJECT = _setting("RAILWAY_PROJECT", "a3dbbfc5-3fe7-4365-a754-9a7856766f05")
RAILWAY_SERVICE = _setting("RAILWAY_SERVICE", "b2f28e52-a113-41c5-b29f-6dcb6a54d3aa")
RAILWAY_ENVIRONMENT = _setting("RAILWAY_ENVIRONMENT", "dac18c6b-a1ce-485b-b3a4-a8949dc5ad6e")
RAILWAY_URL = _setting("RAILWAY_URL", "https://acp-gateway-production.up.railway.app")
RAILWAY_IDS = ("-p", RAILWAY_PROJECT, "-s", RAILWAY_SERVICE, "-e", RAILWAY_ENVIRONMENT)
# The non-secret name ACP's database.migrate decisions use for the production database.
DATABASE_ID = _setting("DATABASE_ID", "neon-wispy-scene-19011576-production")
# The repository this checkout releases, as owner/name.
REPOSITORY = _setting("REPOSITORY", "zachshallbetter/acp-gateway")
POLL_SECONDS = 10
EVIDENCE_RETRY_SECONDS = 60          # ACP's own remedy for a provider it could not read: "Retry in a minute"
INVOCATION_REUSE_SECONDS = 540       # inside the ten minutes ACP answers a repeated invocation from its record
sleep = time.sleep


def report(step: str, **fields) -> None:
    print(json.dumps({"step": step, **fields}))


def migration_state() -> tuple[int, dict]:
    """migrate-db.py --check in its own process, so the connection string never enters this one's output."""
    name = next((name for name in ("ACP_DATABASE_READ_URL", "ACP_DATABASE_MIGRATION_URL")
                 if os.environ.get(name, "").strip()), None)
    if not name:
        raise Stop("ACP_DATABASE_READ_URL is not set. Run this under "
                   "pistachio run --env-file .env.local -- ...")
    if os.environ[name].strip().startswith(SECRET_SCHEMES):
        raise Stop(f"{name} is a Pistachio reference, not a value. Run this under "
                   "pistachio run --env-file .env.local -- ...")
    result = acp_ops.run(sys.executable, str(ROOT / "scripts/migrate-db.py"), "--check")
    try:
        state = json.loads(result.stdout.strip().splitlines()[-1]) if result.stdout.strip() else {}
    except ValueError:
        state = {}
    if result.returncode not in (0, 3) or not state:
        raise Stop(f"the migration check failed: {result.stderr.strip() or 'no report'}; nothing was changed")
    if result.returncode == 0 and state.get("status") != "current":
        raise Stop(f"the migration check reported {state.get('status')!r}; nothing was changed")
    return result.returncode, state


def report_client_releases() -> None:
    """Name bootstrap releases this ACP release would not know (#197). Reported, never a stop: a fix to ACP must
    not wait for it, and an unreadable tag list says nothing about this release."""
    try:
        missing = client_releases.unrecorded()
    except (subprocess.SubprocessError, OSError, ValueError, KeyError):
        report("client-releases", status="unchecked", detail="the bootstrap's release tags could not be read")
        return
    report("client-releases", status="behind" if missing else "current",
           **({"unrecorded": missing, "fix": "python3 scripts/client-releases.py --write, then release that commit"}
              if missing else {}))


def pending_plan(state: dict) -> dict | None:
    """What a migration would do, or None when the database is current. Refuses non-additive steps."""
    pending = sorted(int(version) for version in state.get("pending_versions") or [])
    if not pending:
        return None
    files = {version: sql for version, _name, _checksum, sql in migration_files()}
    blocking = [f"{version:04d}" for version in pending if not is_additive(files[version])]
    if blocking:
        raise Stop(f"pending migrations {', '.join(blocking)} are not marked additive, so the running release "
                   "would refuse the database between migrating and deploying. Split them into expand and "
                   "contract steps, or run that lockstep by hand under its own ACP decision")
    applied = sorted(int(version) for version in state.get("applied_versions") or [])
    return {"from": f"{applied[-1]:04d}" if applied else "0000", "to": f"{pending[-1]:04d}",
            "versions": [f"{version:04d}" for version in pending]}


def migrate(update: dict, branch: str, token: str, work_item: str, step: dict) -> None:
    context = {"source_database": f"{DATABASE_ID}-at-{step['from']}",
               "target_database": f"{DATABASE_ID}-at-{step['to']}",
               "work_item": work_item, "environment": "production",
               "ref": f"refs/heads/{branch}", "new_sha": update["new_sha"]}
    decision = acp_ops.authorize(token, update["owner"], update["name"], "database.migrate", update["new_sha"],
                                 context, f"migrate production to {step['to']} for {work_item}", ff_merge.AGENT_ID)
    report("authorize-migration", **decision)
    acp_ops.require_allow(decision, "database.migrate", **context)
    result = acp_ops.run(sys.executable, str(ROOT / "scripts/migrate-db.py"))
    if result.returncode != 0:
        raise Stop(f"the migration failed: {result.stderr.strip() or 'no detail'}. main and both hosts are "
                   "unchanged; fix the migration and run this again")
    code, state = migration_state()
    if code != 0:
        raise Stop(f"the database is still {state.get('status')} after migrating; main and both hosts are unchanged")
    report("migrated", versions=step["versions"])


def vercel_json(result) -> object:
    """The Vercel CLI's JSON answer. A CLI error (signed out, wrong scope) stops the release at once instead
    of reading as "no build yet"; output that isn't JSON reads as empty."""
    try:
        payload = json.loads(result.stdout)
    except ValueError:
        return {}
    if isinstance(payload, dict) and payload.get("status") == "error":
        raise Stop(f"the Vercel CLI refused the request ({payload.get('reason') or 'error'}: "
                   f"{payload.get('message') or 'no detail'}). Run `vercel whoami`; if it says logged out, "
                   "sign in (`vercel login`) and run the release again: it resumes, and Railway was not deployed")
    return payload


def request_build(update: dict, token: str, work_item: str, timeout: float) -> dict:
    """Ask ACP to build new_sha for production. ACP answers with an existing deployment of it when there is one,
    so a resumed release asks again safely. Waits while the commit's CI is still running."""
    deadline = time.monotonic() + timeout
    while True:
        answer = acp_ops.deploy(token, update["owner"], update["name"], update["new_sha"], "production",
                                f"release {update['new_sha'][:12]} for {work_item}")
        report("build", decision=answer.get("decision"), reason=answer.get("reason"),
               request_id=answer.get("request_id"),
               deployments=[d.get("url") for d in answer.get("deployments") or []])
        if answer.get("decision") == "ALLOW":
            return answer
        wait = answer.get("retry_after")
        if answer.get("reason") == "CI_PENDING" and type(wait) is int and time.monotonic() + wait < deadline:
            sleep(wait)
            continue
        raise Stop(f"ACP did not start the production build: {answer.get('decision')} {answer.get('reason')}. "
                   f"{answer.get('remedy') or answer.get('detail') or ''} main is at {update['new_sha'][:12]}; "
                   "Vercel and Railway were not deployed. Run this again once that is resolved: it resumes".rstrip())


def vercel_build(new_sha: str, timeout: float) -> dict:
    """Wait for the production build of new_sha that ACP started. Returns the deployment once READY."""
    deadline = time.monotonic() + timeout
    while True:
        result = acp_ops.run("vercel", "ls", VERCEL_PROJECT, "--environment", "production", "--json",
                             "--scope", VERCEL_TEAM)
        listing = vercel_json(result)
        deployments = (listing.get("deployments") if isinstance(listing, dict) else None) or []
        build = next((d for d in deployments if (d.get("meta") or {}).get("githubCommitSha") == new_sha), None)
        state = (build or {}).get("state") or (build or {}).get("readyState")
        if state == "READY":
            return build
        if state in ("ERROR", "CANCELED"):
            raise Stop(f"Vercel's production build of {new_sha[:12]} ended {state}: vercel inspect "
                       f"{build.get('url')} --logs. The alias stays on the previous deployment; main is at "
                       f"{new_sha[:12]} and Railway was not deployed. Fix forward with a new release")
        if time.monotonic() >= deadline:
            raise Stop(f"Vercel had no READY production build of {new_sha[:12]} after {int(timeout)}s "
                       f"(last state: {state or 'not started'}); Railway was not deployed. Check vercel ls")
        sleep(POLL_SECONDS)


def vercel_current() -> dict:
    """The deployment Vercel's production alias points at now."""
    result = acp_ops.run("vercel", "inspect", VERCEL_URL.removeprefix("https://"), "--json", "--scope", VERCEL_TEAM)
    current = vercel_json(result)
    return current if isinstance(current, dict) else {}


def vercel_alias(build: dict) -> None:
    current = vercel_current()
    if current.get("url") != build.get("url"):
        raise Stop(f"the production alias points at {current.get('url') or 'an unknown deployment'}, not "
                   f"{build.get('url')}; Railway was not deployed. Promote or roll back on Vercel first")


def railway_deployments(limit: int = 1) -> list[dict]:
    result = acp_ops.run("railway", "deployment", "list", "--json", "--limit", str(limit), *RAILWAY_IDS)
    try:
        listed = json.loads(result.stdout)
    except ValueError:
        listed = None
    if result.returncode != 0 or not isinstance(listed, list) or any(not isinstance(row, dict) for row in listed):
        raise Stop("Railway's deployment list could not be read; run `railway login` and check the service")
    return listed


def railway_invocation() -> dict:
    """One Railway upload's identity. ACP answers a repeat of it from its record for ten minutes, uncounted."""
    return {"id": f"release-{uuid.uuid4().hex}", "allowed_at": None}


def authorize_railway(update: dict, token: str, work_item: str, invocation: dict, timeout: float) -> None:
    """ACP's decision for one Railway build of new_sha. Asked before either host is deployed, so a refusal leaves
    both on the previous release, and again right before the upload, where the same invocation is not counted twice.
    Waits when ACP says when to ask again, or gives no answer; anything else that is not an ALLOW is a Stop."""
    new_sha = update["new_sha"]
    if invocation["allowed_at"] is not None and time.monotonic() - invocation["allowed_at"] > INVOCATION_REUSE_SECONDS:
        invocation.update(railway_invocation())        # past ACP's replay window this is a new request
    scope = {"trigger": "railway_up", "ref": update["ref"], "new_sha": new_sha}
    deadline = time.monotonic() + timeout
    while True:
        try:
            answer = acp_ops.authorize(token, update["owner"], update["name"], "hosted_build", new_sha,
                                       {**scope, "tool_use_id": invocation["id"],
                                        "reason": f"release {new_sha[:12]} to Railway for {work_item}"},
                                       f"build Railway production {new_sha[:12]} for {work_item}", ff_merge.AGENT_ID)
        except acp_ops.Unreachable:
            if time.monotonic() + POLL_SECONDS >= deadline:
                raise
            sleep(POLL_SECONDS)
            continue
        report("railway_build", decision=answer.get("decision"), reason=answer.get("reason"),
               request_id=answer.get("request_id"))
        wait = answer.get("retry_after")
        if (wait is None and answer.get("reason") == "PROVIDER_EVIDENCE_UNAVAILABLE"
                and not (answer.get("provider_error") or {}).get("missing_setting")):
            wait = EVIDENCE_RETRY_SECONDS
        if answer.get("decision") == "REVERIFY_REQUIRED" and type(wait) is int and time.monotonic() + wait < deadline:
            sleep(wait)
            continue
        break
    acp_ops.require_allow(answer, "hosted_build", **scope)
    evidence = answer.get("builds")
    if not isinstance(evidence, list) or any(not isinstance(row, dict) for row in evidence):
        raise Stop("ACP did not return Railway build evidence; nothing was uploaded to Railway")
    builds = [row for row in evidence if row.get("would_build") is True]
    if (len(builds) != 1 or builds[0].get("provider") != "railway"
            or builds[0].get("project_id") != RAILWAY_PROJECT):
        raise Stop("ACP did not authorize a build for the configured Railway project; nothing was uploaded to Railway")
    if invocation["allowed_at"] is None:
        invocation["allowed_at"] = time.monotonic()


def railway_deploy(checkout: Path, update: dict, token: str, work_item: str, invocation: dict, timeout: float) -> dict:
    """Upload new_sha's tree under ACP's decision and verify the deployment this upload created."""
    new_sha = update["new_sha"]
    with tempfile.TemporaryDirectory(prefix="acp-release-") as tree:
        archive = subprocess.run(["git", "archive", "--format=tar", new_sha], cwd=checkout, capture_output=True)
        if archive.returncode != 0:
            raise Stop(f"git archive {new_sha[:12]} failed; Railway was not deployed")
        unpacked = subprocess.run(["tar", "-x", "-C", tree], input=archive.stdout, capture_output=True)
        if unpacked.returncode != 0:
            raise Stop("the release tree could not be unpacked; Railway was not deployed")
        authorize_railway(update, token, work_item, invocation, timeout)
        up = acp_ops.run("railway", "up", tree, "--path-as-root", "--detach", "--json",
                         "--message", f"ACP release {new_sha}", *RAILWAY_IDS, cwd=tree)
        if up.returncode != 0:
            raise Stop(f"railway up failed ({(up.stderr.strip() or up.stdout.strip())[-300:] or 'no detail'}); "
                       "check Railway for this upload before retrying")
        try:
            uploaded = json.loads(up.stdout)
        except ValueError:
            uploaded = None
        deployment_id = uploaded.get("deploymentId") if isinstance(uploaded, dict) else None
        if not isinstance(deployment_id, str) or not deployment_id.strip():
            raise Stop("Railway returned no deployment ID; confirm the upload outcome before retrying")
        report("railway_upload", deployment=deployment_id, revision=new_sha)
    deadline = time.monotonic() + timeout
    while True:
        deployment = next((row for row in railway_deployments(limit=20) if row.get("id") == deployment_id), {})
        status = deployment.get("status")
        if status == "SUCCESS":
            return deployment
        if status in ("FAILED", "CRASHED", "REMOVED", "SKIPPED"):
            raise Stop(f"Railway deployment {deployment_id} ended {status}. Check its logs before retrying")
        if time.monotonic() >= deadline:
            raise Stop(f"Railway deployment {deployment_id} for {new_sha[:12]} did not succeed within "
                       f"{int(timeout)}s (last: {status or 'not observed'}). Check that deployment before retrying")
        sleep(POLL_SECONDS)


def release_version(checkout: Path) -> str:
    """The ACP version this checkout deploys (gateway.VERSION), read without importing the gateway."""
    found = re.search(r'^VERSION = "([^"]+)"$', (checkout / "gateway.py").read_text(encoding="utf-8"), re.M)
    if not found:
        raise Stop("gateway.py names no VERSION")
    return found.group(1)


def verify(hosts: list[str], version: str, attempts: int = 3) -> None:
    """Health, readiness and the running release on every host. A host that just switched may still be warming up, so a
    failing check is asked again a few times before the release is reported unhealthy."""
    for attempt in range(attempts):
        try:
            return _verify_once(hosts, version)
        except Stop:
            if attempt + 1 == attempts:
                raise
            sleep(POLL_SECONDS)


def _verify_once(hosts: list[str], version: str) -> None:
    failures, state_ids = [], {}
    for base in hosts:
        for path, expect in (("/health", "ok"), ("/ready", "ready")):
            status, body = acp_ops.get_json(base + path)
            if status != 200 or body.get("status") != expect:
                failures.append(f"{base}{path} answered {status} {body.get('status')}")
            elif path == "/ready":
                state_ids[base] = body.get("state_authority_id")
                if body.get("release") != version:
                    failures.append(f"{base} runs release {body.get('release') or 'unknown'}, not {version}")
    if len(set(state_ids.values())) > 1:
        failures.append("hosts report different state_authority_id values: "
                        + ", ".join(f"{base}={value}" for base, value in state_ids.items()))
    if failures:
        raise Stop("the release is deployed but not healthy: " + "; ".join(failures))
    report("verified", hosts=hosts, release=version)


def release(args, checkout: Path) -> None:
    branch = args.branch or git(checkout, "symbolic-ref", "--short", "HEAD")
    if git(checkout, "status", "--porcelain", "--untracked-files=no"):
        raise Stop("the checkout has uncommitted changes; release from a clean checkout of the branch")
    head = git(checkout, "rev-parse", "HEAD")
    git(checkout, "fetch", "--quiet", "origin", "+refs/heads/main:refs/remotes/origin/main")
    resuming = git(checkout, "rev-parse", "refs/remotes/origin/main") == head
    if resuming:
        # A release that stopped after the merge: main already holds this exact revision, so the
        # remaining steps (Vercel check, Railway, verify) run again and the merge is skipped.
        update = {"owner": REPOSITORY.split("/")[0], "name": REPOSITORY.split("/")[1], "ref": "refs/heads/main", "new_sha": head}
    else:
        update = ff_merge.plan(checkout, "origin", "refs/heads/main", "HEAD")
    if git(checkout, "ls-remote", "origin", f"refs/heads/{branch}").split()[:1] != [update["new_sha"]]:
        raise Stop(f"origin/{branch} is not at HEAD ({update['new_sha'][:12]}); push the branch and run this again")
    report("plan", branch=branch, resuming=resuming, **update)
    report_client_releases()
    _code, state = migration_state()
    step = pending_plan(state)
    report("migrations", status=state.get("status"), pending=step["versions"] if step else [])
    if resuming and step:
        raise Stop("main already holds this release but the database is missing its migrations; apply them under "
                   "their own database.migrate decision before deploying again")
    if step and not os.environ.get("ACP_DATABASE_MIGRATION_URL", "").strip():
        raise Stop(f"migrations {', '.join(step['versions'])} are pending and applying them needs the owner's "
                   "database credential, which agents do not hold. The owner runs this release: "
                   "ACP_DATABASE_MIGRATION_URL=pistachio://acp-gateway/development/ACP_DATABASE_MIGRATION_URL "
                   "pistachio run --env-file .env.local -- .venv/bin/python scripts/release.py "
                   f"--work-item {args.work_item} (Pistachio asks the owner); nothing was changed")
    if args.dry_run:
        return
    report("harness", allowed_by=acp_ops.harness_gate(update["name"]))
    # What each host runs before this release, so a stop after the merge says how to go back.
    previous = {"vercel": vercel_current().get("url"),
                "railway": None if args.skip_railway else (railway_deployments() or [{}])[0].get("id")}
    report("previous", **previous)
    progress = {"merged": False}
    try:
        deploy(args, checkout, update, step, branch, resuming, progress)
    except Stop as exc:
        # Before the merge nothing has moved, so there is nothing to return to.
        if resuming or not progress["merged"] or not previous["vercel"]:
            raise
        back = [f"vercel rollback {previous['vercel']} --scope {VERCEL_TEAM}"]
        if previous["railway"]:
            back.append(f"redeploy Railway deployment {previous['railway']} (railway.com: the service's "
                        "Deployments, that deployment, Redeploy)")
        raise Stop(f"{exc}. To return the hosts to the previous release instead of fixing forward: "
                   + "; ".join(back)) from exc


def deploy(args, checkout: Path, update: dict, step, branch: str, resuming: bool, progress: dict) -> None:
    version = release_version(checkout)
    if not resuming:
        token = acp_ops.bearer(args.token_account)
        if step:
            migrate(update, branch, token, args.work_item, step)
        ff_merge.merge(checkout, update, token, args.work_item)
        progress["merged"] = True
        report("merged", ref=update["ref"], new_sha=update["new_sha"])
    deploy_token = acp_ops.bearer(args.deploy_account)
    invocation = railway_invocation()
    if not args.skip_railway:
        try:
            authorize_railway(update, deploy_token, args.work_item, invocation, args.timeout)
        except Stop as exc:
            raise Stop(f"{exc} main is at {update['new_sha'][:12]}; Vercel and Railway were not deployed. "
                       "Run this again once that is resolved: it resumes") from exc
    request_build(update, deploy_token, args.work_item, args.timeout)
    build = vercel_build(update["new_sha"], args.timeout)
    vercel_alias(build)
    report("vercel", deployment=build.get("url"))
    hosts = [VERCEL_URL]
    if not args.skip_railway:
        deployment = railway_deploy(checkout, update, deploy_token, args.work_item, invocation, args.timeout)
        report("railway", deployment=deployment.get("id"))
        hosts.append(RAILWAY_URL)
    verify(hosts, version)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--work-item", required=True, help="the reviewed work item, e.g. owner/name#59")
    parser.add_argument("--branch", help="the published branch at HEAD (default: the checked-out branch)")
    parser.add_argument("--skip-railway", action="store_true", help="release to Vercel only")
    parser.add_argument("--token-account", default="ACP_GATEWAY_TOKEN")
    parser.add_argument("--deploy-account", default="ACP_GATEWAY_TOKEN_COORD",
                        help="credential that asks ACP for the production build (a coordinator's)")
    parser.add_argument("--timeout", type=float, default=600, help="seconds to wait for each host's deployment")
    parser.add_argument("--dry-run", action="store_true")
    args = parser.parse_args(argv)
    try:
        release(args, ROOT)
    except Stop as exc:
        print(f"release: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
