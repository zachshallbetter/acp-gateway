"""Provider evidence for metered actions (Vercel, Railway and GitHub Actions), and the Vercel deployments ACP makes.

ACP asks the providers two things. Would this push, deploy or merge start a paid
build? And which settings make builds risky (deploys on every push, elastic
machines, no spend cap, workflows without timeouts)? The only writes are to
Vercel, after an approval: creating a deployment, uploading a release, passing a
check and moving production traffic.

Every call goes to an allowlisted HTTPS host with a timeout, a response-size cap
and no redirects, except the one GitHub answers a release download with. Every response is checked against the fields this module
reads before it is used; a missing or mistyped field raises DIVERGED, and the
caller fails closed. Provider tokens come from ACP's own environment and are
never logged, returned or put in an error.
"""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
import base64
import hashlib
import json
import math
import os
import re
import statistics
import time
from datetime import datetime, timedelta, timezone
from urllib.error import HTTPError, URLError
from urllib.parse import quote, urlencode, urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener

import yaml

ALLOWED_HOSTS = frozenset({"api.github.com", "api.vercel.com", "backboard.railway.com"})
# Where GitHub redirects a release download. The signed address is the credential, so no token is sent there.
RELEASE_HOSTS = frozenset({"release-assets.githubusercontent.com", "objects.githubusercontent.com"})
TIMEOUT_SECONDS = 8
MAX_RESPONSE_BYTES = 1024 * 1024
MAX_WORKFLOW_FILES = 40
MAX_DEPLOYMENT_PAGES = 5
MAX_PROJECT_PAGES = 25       # 500 projects per team
SETTINGS_TTL = 600
CAPACITY_TTL = 30            # live build activity: fresh enough to pace by, without a read per request
RAILWAY_GRAPHQL = "https://backboard.railway.com/graphql/v2"
TRANSFER_TIMEOUT_SECONDS = 60           # one release download or file upload
UPLOAD_WORKERS = 8
SCHEMA_VERSION = 1


# The deployment setting that holds each provider's read-only token.
CREDENTIAL_SETTINGS = {"vercel": "ACP_VERCEL_TOKEN", "railway": "ACP_RAILWAY_TOKEN"}


class ProviderError(Exception):
    """Evidence could not be used. kind is UNAVAILABLE or DIVERGED. missing_setting names the
    deployment setting the owner must add when the provider has no credential at all."""

    def __init__(self, provider, kind, detail, missing_setting=None):
        super().__init__(f"{provider}: {detail}")
        self.provider, self.kind, self.detail = provider, kind, detail
        self.missing_setting = missing_setting


class _RefuseRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise ProviderError(urlsplit(req.full_url).hostname or "provider", "UNAVAILABLE",
                            f"refused a {code} redirect")


_OPENER = build_opener(_RefuseRedirect)


class _Redirected(Exception):
    def __init__(self, location):
        super().__init__("redirected")
        self.location = location


class _CatchRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise _Redirected(newurl)


_REDIRECT_OPENER = build_opener(_CatchRedirect)


def _transfer(provider, request, cap, opener=None):
    """The bytes one bounded call answers, for a release download or a file upload."""
    try:
        with (opener or _OPENER).open(request, timeout=TRANSFER_TIMEOUT_SECONDS) as response:
            raw = response.read(cap + 1)
    except (ProviderError, _Redirected):
        raise
    except HTTPError as exc:
        raise ProviderError(provider, "UNAVAILABLE", f"HTTP {exc.code}") from None
    except (URLError, TimeoutError, OSError) as exc:
        raise ProviderError(provider, "UNAVAILABLE", type(exc).__name__) from None
    if len(raw) > cap:
        raise ProviderError(provider, "DIVERGED", "response exceeds the size cap")
    return raw


def _fetch(provider, url, token, body=None, method=None):
    """One bounded HTTPS call to an allowlisted host. Returns parsed JSON. A call with a body is a POST unless
    `method` says otherwise."""
    parts = urlsplit(url)
    if parts.scheme != "https" or parts.hostname not in ALLOWED_HOSTS:
        raise ProviderError(provider, "UNAVAILABLE", "host is not allowlisted")
    if not token:
        raise ProviderError(provider, "UNAVAILABLE", "no credential is configured for this provider",
                            missing_setting=CREDENTIAL_SETTINGS.get(provider))
    headers = {"Authorization": "Bearer " + token, "Accept": "application/json",
               "User-Agent": "acp-gateway"}
    data = None
    if body is not None:
        data = json.dumps(body).encode()
        headers["Content-Type"] = "application/json"
    if parts.hostname == "api.github.com":
        headers["Accept"] = "application/vnd.github+json"
    request = Request(url, data=data, method=method or ("POST" if data is not None else "GET"), headers=headers)
    try:
        with _OPENER.open(request, timeout=TIMEOUT_SECONDS) as response:
            raw = response.read(MAX_RESPONSE_BYTES + 1)
    except ProviderError:
        raise
    except HTTPError as exc:
        raise ProviderError(provider, "UNAVAILABLE", f"HTTP {exc.code}") from None
    except (URLError, TimeoutError, OSError) as exc:
        raise ProviderError(provider, "UNAVAILABLE", type(exc).__name__) from None
    if len(raw) > MAX_RESPONSE_BYTES:
        raise ProviderError(provider, "DIVERGED", "response exceeds the size cap")
    try:
        return json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        raise ProviderError(provider, "DIVERGED", "response is not JSON") from None


def _need(provider, obj, key, types, where, optional=False):
    """The field this module reads, of the type it expects, or DIVERGED."""
    if not isinstance(obj, dict):
        raise ProviderError(provider, "DIVERGED", f"{where} is not an object")
    if key not in obj or obj[key] is None:
        if optional:
            return None
        raise ProviderError(provider, "DIVERGED", f"{where}.{key} is missing")
    value = obj[key]
    if isinstance(value, bool) and bool not in (types if isinstance(types, tuple) else (types,)):
        raise ProviderError(provider, "DIVERGED", f"{where}.{key} has an unexpected type")
    if not isinstance(value, types):
        raise ProviderError(provider, "DIVERGED", f"{where}.{key} has an unexpected type")
    return value


def _cached(cache, key, ttl, now, load):
    hit = cache.get(key)
    if hit and (ttl is None or now - hit[0] < ttl):
        return hit[1]
    value = load()
    cache[key] = (now, value)
    if len(cache) > 512:
        cache.pop(next(iter(cache)))
    return value


_CACHE: dict = {}


def digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def _day(epoch):
    return datetime.fromtimestamp(epoch, timezone.utc).strftime("%Y-%m-%d")


# ---------------------------------------------------------------- Vercel

MACHINE_TYPES = ("14cpu-28gb", "basic", "elastic", "enhanced", "standard", "turbo")


# {account key: deployment setting} for Vercel accounts that read with their own credential, set from the
# signed budget policy's accounts (metering.account_credentials). Every other team reads with
# ACP_VERCEL_TOKEN.
ACCOUNT_CREDENTIALS = {}


def set_account_credentials(mapping):
    ACCOUNT_CREDENTIALS.clear()
    ACCOUNT_CREDENTIALS.update(mapping or {})


ACCOUNT_ID_RE = re.compile(r"[A-Za-z0-9_-]{1,64}")


def _account(provider, account_id):
    """"<provider>:<id>", or DIVERGED: an id ACP cannot key a budget or a ledger row by is not guessed at."""
    if not ACCOUNT_ID_RE.fullmatch(account_id):
        raise ProviderError(provider, "DIVERGED", "the account id is not a plain identifier")
    return f"{provider}:{account_id}"


def vercel_account(team_id=None):
    """The billing account key of a Vercel team (the policy's, else ACP_VERCEL_TEAM_ID), or None."""
    team = team_id or os.getenv("ACP_VERCEL_TEAM_ID", "").strip()
    return _account("vercel", team) if team else None


def _vercel_token(team_id=None):
    """The read credential for one team. An account that names its own setting reads only with it: unset,
    the read fails and names the setting, never falling back to the owner's token."""
    setting = ACCOUNT_CREDENTIALS.get(vercel_account(team_id) or "")
    if setting is None:
        return os.getenv("ACP_VERCEL_TOKEN", "").strip()
    token = os.getenv(setting, "").strip()
    if not token:
        raise ProviderError("vercel", "UNAVAILABLE", f"no credential is configured for {vercel_account(team_id)}",
                            missing_setting=setting)
    return token


def _vercel_url(path, team_id=None, **query):
    # A project lives in one team; the policy names it. ACP_VERCEL_TEAM_ID is only the default.
    team = team_id or os.getenv("ACP_VERCEL_TEAM_ID", "").strip()
    if team:
        query["teamId"] = team
    return "https://api.vercel.com" + path + ("?" + urlencode(query) if query else "")


def vercel_project(project_id, now=None, fetch=_fetch, team_id=None, fresh=False):
    """The project's git link and build settings (GET /v9/projects/{idOrName}). `fresh` reads past the cache: a
    deployment ACP creates builds from the link as it is now, not as it was up to SETTINGS_TTL ago."""
    now = time.time() if now is None else now
    if fresh:
        _CACHE.pop(("vercel-project", team_id, project_id), None)

    def load():
        try:
            raw = fetch("vercel", _vercel_url("/v9/projects/" + quote(project_id, safe=""), team_id),
                        _vercel_token(team_id))
        except ProviderError as exc:
            if exc.detail == "HTTP 404":
                # Name what is missing: a project the policy still lists after it was deleted or moved.
                raise ProviderError("vercel", exc.kind, f"HTTP 404: project {project_id} is not on "
                                    f"{team_id or 'the default team'}; the policy may list a deleted or moved "
                                    "project") from exc
            raise
        _need("vercel", raw, "id", str, "project")
        _need("vercel", raw, "name", str, "project")
        link = _need("vercel", raw, "link", dict, "project", optional=True)
        repo = None
        if link is not None:
            if _need("vercel", link, "type", str, "project.link") == "github":
                repo_id = _need("vercel", link, "repoId", (int, str), "project.link", optional=True)
                repo = {"owner": _need("vercel", link, "org", str, "project.link"),
                        "name": _need("vercel", link, "repo", str, "project.link"),
                        "repo_id": str(repo_id) if repo_id is not None else None,
                        "production_branch": _need("vercel", link, "productionBranch", str, "project.link",
                                                   optional=True) or "main"}
            else:
                repo = {"owner": None, "name": None, "production_branch": None}
        # createDeployments says whether Vercel writes GitHub Deployment records, not whether it
        # builds: a project with it disabled still builds every push. It is reported, never used
        # to decide that a push would not build.
        git = _need("vercel", raw, "gitProviderOptions", dict, "project", optional=True) or {}
        create = _need("vercel", git, "createDeployments", str, "project.gitProviderOptions",
                       optional=True) or "enabled"
        if create not in ("enabled", "disabled"):
            raise ProviderError("vercel", "DIVERGED", "project.gitProviderOptions.createDeployments is unknown")
        resource = _need("vercel", raw, "resourceConfig", dict, "project", optional=True) or {}
        machine = _need("vercel", resource, "buildMachineType", str, "project.resourceConfig", optional=True)
        if machine is not None and machine not in MACHINE_TYPES:
            raise ProviderError("vercel", "DIVERGED", "project.resourceConfig.buildMachineType is unknown")
        selection = _need("vercel", resource, "buildMachineSelection", str, "project.resourceConfig",
                          optional=True)
        if selection is not None and selection not in ("elastic", "fixed"):
            raise ProviderError("vercel", "DIVERGED", "project.resourceConfig.buildMachineSelection is unknown")
        targets = _need("vercel", raw, "targets", dict, "project", optional=True) or {}
        return {"id": raw["id"], "name": raw["name"], "repository": repo,
                # Vercel makes a project's first deployment a production one unless it names a custom
                # environment (#226). Any current deployment, in any environment, means that first one is made.
                "has_deployment": any(targets.values()),
                "create_deployments": create,
                "ignore_command": _need("vercel", raw, "commandForIgnoringBuildStep", str, "project",
                                        optional=True),
                "root_directory": _need("vercel", raw, "rootDirectory", str, "project", optional=True),
                # The commands a build runs, as the project sets them; a vercel.json at the commit overrides
                # either. None is the framework's default, which no timeout bounds (#215).
                "build_command": _need("vercel", raw, "buildCommand", str, "project", optional=True),
                "install_command": _need("vercel", raw, "installCommand", str, "project", optional=True),
                "build_machine_type": machine, "build_machine_selection": selection,
                "elastic_concurrency": _need("vercel", resource, "elasticConcurrencyEnabled", bool,
                                             "project.resourceConfig", optional=True)}

    return _cached(_CACHE, ("vercel-project", team_id, project_id), SETTINGS_TTL, now, load)


def _deployment_sha(row, where):
    meta = _need("vercel", row, "meta", dict, where, optional=True) or {}
    sha = meta.get("githubCommitSha")
    return sha if isinstance(sha, str) and re.fullmatch(r"[0-9a-f]{40}|[0-9a-f]{64}", sha) else None


def vercel_deployment_sha(id_or_url, team_id=None, fetch=_fetch):
    """The commit a deployment was built from (GET /v13/deployments/{idOrUrl}), or None when it was not built
    from a git commit (a folder upload). Never cached: the caller names a deployment to ship it."""
    target = re.sub(r"^https?://", "", id_or_url or "").rstrip("/")
    raw = fetch("vercel", _vercel_url("/v13/deployments/" + quote(target, safe=""), team_id),
                _vercel_token(team_id))
    _need("vercel", raw, "id", str, "deployment")
    return _deployment_sha(raw, "deployment")


NEVER_IN_PRODUCTION = "none"
PRODUCTION_ROWS = 20


def vercel_production_sha(project_id, team_id=None, fetch=_fetch):
    """The commit the project's current production deployment was built from (GET /v6/deployments, newest READY
    production deployment). One Vercel holds back (STAGED: never served production, such as one a check blocks) is
    not what production runs. NEVER_IN_PRODUCTION when the whole listing holds none that served production, and
    None when the commit is unknown: a folder upload, or a full page of held ones that may hide it. Never cached."""
    raw = fetch("vercel", _vercel_url("/v6/deployments", team_id, projectId=project_id, target="production",
                                      state="READY", limit=PRODUCTION_ROWS), _vercel_token(team_id))
    listed = _need("vercel", raw, "deployments", list, "deployments")
    rows = [r for r in listed
            if _need("vercel", r, "readySubstate", str, "deployments[]", optional=True) != "STAGED"]
    if not rows:
        return NEVER_IN_PRODUCTION if len(listed) < PRODUCTION_ROWS else None
    return _deployment_sha(rows[0], "deployments[]")


# A deployment in one of these states is not one ACP reuses: it failed or was stopped, so asking again builds anew.
DEAD_DEPLOYMENT_STATES = frozenset({"ERROR", "CANCELED", "DELETED"})
DEPLOYMENT_STATES = frozenset({"BUILDING", "ERROR", "INITIALIZING", "QUEUED", "READY", "CANCELED", "DELETED"})


def _deployment_view(raw, where):
    state = _need("vercel", raw, "readyState", str, where, optional=True) or \
        _need("vercel", raw, "state", str, where, optional=True)
    if state not in DEPLOYMENT_STATES:
        raise ProviderError("vercel", "DIVERGED", f"{where} has an unknown state")
    url = _need("vercel", raw, "url", str, where)
    environment = raw.get("target")
    if environment not in (None, "production", "staging") and not isinstance(environment, str):
        raise ProviderError("vercel", "DIVERGED", f"{where}.target is not a string")
    custom = raw.get("customEnvironment")
    if custom is not None:
        # A deployment in a custom environment still reports target "production"; the environment it names is
        # where it went.
        environment = "custom:" + _need("vercel", custom, "id", str, where + ".customEnvironment")
    return {"deployment_id": _need("vercel", raw, "id", str, where, optional=True) or
            _need("vercel", raw, "uid", str, where),
            "url": url if url.startswith("https://") else "https://" + url,
            "state": state, "inspector_url": _need("vercel", raw, "inspectorUrl", str, where, optional=True),
            # Vercel's target: null is a Preview deployment, "production" a production one, and a named custom
            # environment is "custom:<env id>" (#226).
            "environment": "preview" if environment is None else environment,
            "project_id": _need("vercel", raw, "projectId", str, where, optional=True)}


class DeploymentOutOfScope(ProviderError):
    """Vercel created a deployment, but not the one ACP approved: another project or another environment.
    The build exists and may be billed; it is never reported as the approved deployment (#226)."""

    def __init__(self, made, detail):
        super().__init__("vercel", "DIVERGED", detail)
        self.made = made


def deployment_in_scope(made, project_id, target):
    """None when `made` is a deployment of `project_id` in `target` (preview|production), else why not. A
    response that does not name its project or environment is out of scope: ACP accepts only what it can read."""
    if made.get("project_id") != project_id:
        return f"Vercel answered with project {made.get('project_id') or '(none)'}, not {project_id}"
    if made.get("environment") != target:
        return f"Vercel made a {made.get('environment')} deployment, not {target}"
    return None


def vercel_custom_environments(project_id, team_id=None, fetch=_fetch):
    """The project's custom environments as [{"id", "slug"}] (GET /v9/projects/{id}/custom-environments)."""
    raw = fetch("vercel", _vercel_url(f"/v9/projects/{quote(project_id, safe='')}/custom-environments", team_id),
                _vercel_token(team_id))
    return [{"id": _need("vercel", env, "id", str, "environments[]"),
             "slug": _need("vercel", env, "slug", str, "environments[]")}
            for env in _need("vercel", raw, "environments", list, "custom-environments")]


def vercel_deployment(deployment_id, team_id=None, fetch=_fetch):
    """One deployment as ACP reports it, with its project and environment (GET /v13/deployments/{id})."""
    raw = fetch("vercel", _vercel_url("/v13/deployments/" + quote(deployment_id, safe=""), team_id),
                _vercel_token(team_id))
    return _deployment_view(raw, "deployment")


# The deployment metadata that marks an uploaded release. It is a label: only ACP's own record proves one.
RELEASE_META = "acpRelease"


def vercel_find_deployment(project_id, sha, target, team_id=None, fetch=_fetch, since=None):
    """The newest live deployment of `project_id` built from `sha` for `target` (production|preview|custom:<env
    id>), or None.

    It is how ACP stays idempotent per (project, commit, target) without a store of its own: Vercel is the
    record of what was deployed. `since` (epoch seconds) looks only at deployments created from then on: a
    spend reservation asks it whether its own create reached Vercel. Never cached."""
    query = {"projectId": project_id, "sha": sha, "limit": 20}
    if not target.startswith("custom:"):
        query["target"] = target
    if since is not None:
        query["since"] = int(since * 1000)
    raw = fetch("vercel", _vercel_url("/v6/deployments", team_id, **query), _vercel_token(team_id))
    for row in _need("vercel", raw, "deployments", list, "deployments"):
        if _deployment_sha(row, "deployments[]") != sha:
            continue            # the filter is Vercel's; the commit is checked here as well
        if (_need("vercel", row, "meta", dict, "deployments[]", optional=True) or {}).get(RELEASE_META):
            continue            # an uploaded release waits for its own promotion; it is not a build of this commit
        found = _deployment_view(row, "deployments[]")
        # The list rows may leave projectId out; the query named the project, so only the environment is checked.
        found["project_id"] = found["project_id"] or project_id
        if found["state"] not in DEAD_DEPLOYMENT_STATES and deployment_in_scope(found, project_id, target) is None:
            return found
    return None


def vercel_create_deployment(project, sha, branch, target, team_id=None, fetch=_fetch, source=None):
    """Create a deployment of `project` at `sha` on `branch` (POST /v13/deployments) and return it once Vercel's
    answer shows it is that project in `target` (production|preview|custom:<env id>).

    The source is the project's linked GitHub repository, or for a project with no link, `source`: the governed
    repository as {"owner", "name"}. A preview leaves `target` out, which the API documents as Preview; Vercel
    still makes a project's first deployment a production one, so the caller sends a project's first preview to
    its custom environment instead (#226), and the answer is checked here whatever was asked."""
    repo = project.get("repository")
    if repo:
        if not repo.get("repo_id"):
            raise ProviderError("vercel", "DIVERGED", "project.link.repoId is missing, so ACP cannot name the source")
        git_source = {"type": "github", "repoId": repo["repo_id"], "ref": branch, "sha": sha}
    elif source:
        git_source = {"type": "github", "org": source["owner"], "repo": source["name"], "ref": branch, "sha": sha}
    else:
        raise ProviderError("vercel", "DIVERGED", "the project has no git link and no source was named")
    body = {"name": project["name"], "project": project["id"], "gitSource": git_source}
    if target == "production":
        body["target"] = "production"
    elif target.startswith("custom:"):
        body["customEnvironmentSlugOrId"] = target[len("custom:"):]
    raw = fetch("vercel", _vercel_url("/v13/deployments", team_id, skipAutoDetectionConfirmation="1"),
                _vercel_token(team_id), body=body)
    made = _deployment_view(raw, "deployment")
    why = deployment_in_scope(made, project["id"], target)
    if why:
        raise DeploymentOutOfScope(made, why)
    return made


# The Vercel check that holds a production deployment until ACP approves it (#252).
DEPLOY_CHECK_NAME = "ACP authorization"


def vercel_deploy_check(project_id, team_id=None, fetch=_fetch):
    """The project's ACP check (GET /v2/projects/{id}/checks): {"id", "problem"}, or None when it has none.

    `problem` says why the check would not hold a deployment for ACP, or could be passed by someone else. Vercel
    matches a check sourced from GitHub by its name, so any token that can set a commit status could supply it.
    Never cached."""
    raw = fetch("vercel", _vercel_url(f"/v2/projects/{quote(project_id, safe='')}/checks", team_id),
                _vercel_token(team_id))
    named = [c for c in _need("vercel", raw, "checks", list, "checks")
             if _need("vercel", c, "name", str, "checks[]") == DEPLOY_CHECK_NAME
             and not _need("vercel", c, "deletedAt", (int, float), "checks[]", optional=True)]
    if not named:
        return None
    check, problem = named[0], None
    targets = _need("vercel", check, "targets", list, "checks[]")
    if len(named) > 1:
        problem = f"the project has {len(named)} checks with this name"
    elif _need("vercel", check, "sourceKind", str, "checks[]") == "git-provider":
        problem = "its source is GitHub, which Vercel matches by name only"
    elif _need("vercel", check, "blocks", str, "checks[]") != "deployment-alias":
        problem = f"it blocks {check['blocks']}, not deployment-alias"
    elif "production" not in targets and "all" not in targets:
        problem = "it does not apply to production"
    return {"id": _need("vercel", check, "id", str, "checks[]"), "problem": problem}


def vercel_check_run(deployment_id, check_id, team_id=None, fetch=_fetch):
    """This deployment's newest run of one check as {"id", "passed"}, or None (GET .../check-runs). Never cached."""
    raw = fetch("vercel", _vercel_url(f"/v2/deployments/{quote(deployment_id, safe='')}/check-runs", team_id),
                _vercel_token(team_id))
    runs = [r for r in _need("vercel", raw, "runs", list, "check-runs")
            if _need("vercel", r, "checkId", str, "runs[]", optional=True) == check_id]
    if not runs:
        return None
    run = max(runs, key=lambda r: _need("vercel", r, "createdAt", (int, float), "runs[]"))
    return {"id": _need("vercel", run, "id", str, "runs[]"),
            "passed": run.get("status") == "completed" and run.get("conclusion") == "succeeded"}


def vercel_pass_check(deployment_id, check_id, external_id, team_id=None, fetch=_fetch):
    """Complete this deployment's run of one check as succeeded, creating the run when Vercel has not. Returns its
    id only once Vercel's answer says it succeeded."""
    runs = f"/v2/deployments/{quote(deployment_id, safe='')}/check-runs"
    run = vercel_check_run(deployment_id, check_id, team_id, fetch)
    if run is None:
        made = fetch("vercel", _vercel_url(runs, team_id), _vercel_token(team_id), body={"checkId": check_id})
        run = {"id": _need("vercel", made, "id", str, "check-run"), "passed": False}
    if run["passed"]:
        return run["id"]
    done = fetch("vercel", _vercel_url(f"{runs}/{quote(run['id'], safe='')}", team_id), _vercel_token(team_id),
                 body={"status": "completed", "conclusion": "succeeded", "externalId": external_id,
                       "conclusionText": "Authorized by ACP"}, method="PATCH")
    if (done.get("id"), done.get("status"), done.get("conclusion")) != (run["id"], "completed", "succeeded"):
        raise ProviderError("vercel", "DIVERGED", "Vercel did not record the check run as succeeded")
    return run["id"]


def vercel_upload_files(files, team_id=None, send=_transfer):
    """Send each distinct file to Vercel (POST /v2/files) and return the list a deployment names them by. Vercel
    checks each body against its SHA-1, and sending a file again is harmless, so a failed send is tried once more."""
    token = _vercel_token(team_id)
    if not token:
        raise ProviderError("vercel", "UNAVAILABLE", "no credential is configured for this provider",
                            missing_setting=CREDENTIAL_SETTINGS["vercel"])
    digests = [hashlib.sha1(f["data"], usedforsecurity=False).hexdigest() for f in files]
    url = _vercel_url("/v2/files", team_id)

    def put(item):
        digest_, data = item
        request = Request(url, data=data, method="POST", headers={
            "Authorization": "Bearer " + token, "Accept": "application/json", "User-Agent": "acp-gateway",
            "Content-Type": "application/octet-stream", "x-now-digest": digest_, "x-now-size": str(len(data))})
        try:
            send("vercel", request, MAX_RESPONSE_BYTES)
        except ProviderError as exc:
            if re.fullmatch(r"HTTP 4(?!08|29)\d\d", exc.detail or ""):
                raise                   # a definite refusal
            time.sleep(0.5)
            send("vercel", request, MAX_RESPONSE_BYTES)

    with ThreadPoolExecutor(max_workers=UPLOAD_WORKERS) as pool:
        list(pool.map(put, dict(zip(digests, (f["data"] for f in files))).items()))
    return [{"file": ".vercel/" + f["path"], "sha": d, "size": len(f["data"]),
             "mode": 0o100755 if f["executable"] else 0o100644} for f, d in zip(files, digests)]


def vercel_create_release(project, sha, branch, tag, manifest_sha256, files, team_id=None, fetch=_fetch, regions=None):
    """Create a production deployment of uploaded build output that takes no traffic (POST /v13/deployments with
    prebuilt, as `vercel deploy --prebuilt --prod --skip-domain` does) and return it once Vercel's answer shows it
    is this project in production. githubCommitSha is how ACP reads back the commit production runs. `regions` are the
    commit's own (vercel.json), which the build output does not carry; a function that names its own keeps them."""
    raw = fetch("vercel", _vercel_url("/v13/deployments", team_id, prebuilt="1", skipAutoDetectionConfirmation="1"),
                _vercel_token(team_id),
                body={"name": project["name"], "project": project["id"], "target": "production", "version": 2,
                      "autoAssignCustomDomains": False, "files": files, **({"regions": regions} if regions else {}),
                      "meta": {"githubCommitSha": sha, "githubCommitRef": branch, RELEASE_META: tag,
                               "acpManifestSha256": manifest_sha256}})
    made = _deployment_view(raw, "deployment")
    why = deployment_in_scope(made, project["id"], "production")
    if why:
        raise DeploymentOutOfScope(made, why)
    return made


def vercel_json_regions(config):
    """The function regions a commit's vercel.json names, or None for the project's default."""
    regions = (config or {}).get("regions")
    if regions is None:
        return None
    if not isinstance(regions, list) or not 1 <= len(regions) <= 30 or \
            not all(isinstance(r, str) and re.fullmatch(r"[a-z]{3}[0-9]", r) for r in regions):
        raise ProviderError("vercel", "DIVERGED", "vercel.json regions is not a list of region names")
    return regions


def vercel_release_state(deployment_id, team_id=None, fetch=_fetch):
    """One deployment with its commit, its regions and whether it has served production (GET /v13/deployments/{id}).
    `served` is True only when Vercel says PROMOTED; a missing or other substate is not proof. Never cached."""
    raw = fetch("vercel", _vercel_url("/v13/deployments/" + quote(deployment_id, safe=""), team_id),
                _vercel_token(team_id))
    view = _deployment_view(raw, "deployment")
    return {**view, "sha": _deployment_sha(raw, "deployment"),
            "regions": _need("vercel", raw, "regions", list, "deployment", optional=True),
            "served": _need("vercel", raw, "readySubstate", str, "deployment", optional=True) == "PROMOTED"}


def vercel_promote(project_id, deployment_id, team_id=None, send=_transfer):
    """Ask Vercel to point production traffic at a deployment (POST /v10/projects/{id}/promote/{id}). Vercel does it
    after answering; vercel_promotion reads the result. Its answer has no body to check."""
    token = _vercel_token(team_id)
    if not token:
        raise ProviderError("vercel", "UNAVAILABLE", "no credential is configured for this provider",
                            missing_setting=CREDENTIAL_SETTINGS["vercel"])
    path = f"/v10/projects/{quote(project_id, safe='')}/promote/{quote(deployment_id, safe='')}"
    send("vercel", Request(_vercel_url(path, team_id), data=b"{}", method="POST", headers={
        "Authorization": "Bearer " + token, "Accept": "application/json", "User-Agent": "acp-gateway",
        "Content-Type": "application/json"}), MAX_RESPONSE_BYTES)


def vercel_promotion(project_id, deployment_id, team_id=None, fetch=_fetch):
    """Where the project's traffic move to this deployment stands: succeeded, failed or pending. The latest move
    decides while it names this deployment. Vercel stops reporting a finished move (lastAliasRequest: null), so a
    deployment the project's production target names, ready and not held back, has also succeeded."""
    raw = fetch("vercel", _vercel_url("/v9/projects/" + quote(project_id, safe=""), team_id), _vercel_token(team_id))
    last = _need("vercel", raw, "lastAliasRequest", dict, "project", optional=True) or {}
    if last.get("toDeploymentId") != deployment_id:
        targets = _need("vercel", raw, "targets", dict, "project", optional=True) or {}
        live = _need("vercel", targets, "production", dict, "project.targets", optional=True) or {}
        if live.get("id") == deployment_id and live.get("readyState") == "READY" and \
                live.get("readySubstate") != "STAGED":
            return "succeeded"
        return "pending"                # not visible yet, or an earlier move is still the latest
    status = _need("vercel", last, "jobStatus", str, "project.lastAliasRequest")
    if status in ("succeeded", "skipped"):      # skipped: production already points there
        return "succeeded"
    return "failed" if status == "failed" else "pending"


def vercel_deployments_per_day(project_id, days=7, now=None, fetch=_fetch, team_id=None):
    """Deployment counts per UTC day, newest first (GET /v7/deployments)."""
    now = time.time() if now is None else now
    since = int((now - days * 86400) * 1000)
    counts, until = {}, None
    for _ in range(MAX_DEPLOYMENT_PAGES):
        query = {"projectId": project_id, "since": since, "limit": 100}
        if until:
            query["until"] = until
        raw = fetch("vercel", _vercel_url("/v7/deployments", team_id, **query),
                    _vercel_token(team_id))
        rows = _need("vercel", raw, "deployments", list, "deployments")
        for row in rows:
            created = _need("vercel", row, "created", (int, float), "deployments[]")
            _need("vercel", row, "uid", str, "deployments[]")
            counts[_day(created / 1000)] = counts.get(_day(created / 1000), 0) + 1
        page = _need("vercel", raw, "pagination", dict, "deployments", optional=True) or {}
        until = page.get("next")
        if not until or not rows:
            break
    return dict(sorted(counts.items(), reverse=True))


def vercel_last_build_machine(project_id, now=None, fetch=_fetch, team_id=None):
    """The machine the project's latest build actually ran on (GET /v13/deployments/{id}), or None.

    The project setting says what the next build should use; this says what the last one used.
    """
    raw = fetch("vercel", _vercel_url("/v7/deployments", team_id, projectId=project_id, limit=1),
                _vercel_token(team_id))
    rows = _need("vercel", raw, "deployments", list, "deployments")
    if not rows:
        return None
    uid = _need("vercel", rows[0], "uid", str, "deployments[]")
    created = _need("vercel", rows[0], "created", (int, float), "deployments[]")
    detail = fetch("vercel", _vercel_url("/v13/deployments/" + quote(uid, safe=""), team_id),
                   _vercel_token(team_id))
    resource = _need("vercel", detail, "resourceConfig", dict, "deployment", optional=True) or {}
    machine = _need("vercel", resource, "buildMachine", dict, "deployment.resourceConfig", optional=True)
    if machine is None:
        return None
    selection = _need("vercel", machine, "machineSelectionType", str, "buildMachine", optional=True)
    if selection is not None and selection not in ("elastic", "fixed"):
        raise ProviderError("vercel", "DIVERGED", "buildMachine.machineSelectionType is unknown")
    return {"deployment": uid, "built_on": _day(created / 1000),
            "cores": _need("vercel", machine, "cores", int, "buildMachine", optional=True),
            "memory_mb": _need("vercel", machine, "memory", int, "buildMachine", optional=True),
            "purchase_type": _need("vercel", machine, "purchaseType", str, "buildMachine", optional=True),
            "selection": selection,
            "selection_source": _need("vercel", machine, "selectionSource", str, "buildMachine", optional=True)}


def vercel_deployment_billing(deployment_id, team_id=None, fetch=_fetch):
    """What Vercel bills for one deployment's build (GET /v13/deployments/{id}): its state, billable minutes and
    CPU minutes, each None until Vercel reports it, and the cores it built on. Never cached: it settles a spend
    reservation (#215). Vercel reports duration.timeForBilling and duration.cpuTimeForBilling in milliseconds."""
    raw = fetch("vercel", _vercel_url("/v13/deployments/" + quote(deployment_id, safe=""), team_id),
                _vercel_token(team_id))
    view = _deployment_view(raw, "deployment")
    duration = _need("vercel", raw, "duration", dict, "deployment", optional=True) or {}
    billing = _need("vercel", duration, "timeForBilling", (int, float), "deployment.duration", optional=True)
    cpu = _need("vercel", duration, "cpuTimeForBilling", (int, float), "deployment.duration", optional=True)
    if (billing is not None and billing < 0) or (cpu is not None and cpu < 0):
        raise ProviderError("vercel", "DIVERGED", "deployment.duration is negative")
    resource = _need("vercel", raw, "resourceConfig", dict, "deployment", optional=True) or {}
    machine = _need("vercel", resource, "buildMachine", dict, "deployment.resourceConfig", optional=True) or {}
    return {"deployment_id": view["deployment_id"], "state": view["state"],
            "billable_minutes": None if billing is None else math.ceil(billing / 60000),
            "cpu_minutes": None if cpu is None else math.ceil(cpu / 60000),
            "cores": _need("vercel", machine, "cores", int, "buildMachine", optional=True)}


VERCEL_STATES = frozenset({"BUILDING", "CANCELED", "DELETED", "ERROR", "INITIALIZING", "QUEUED", "READY"})
VERCEL_IN_FLIGHT = frozenset({"BUILDING", "INITIALIZING", "QUEUED"})


def _day_start(epoch):
    return datetime.fromtimestamp(epoch, timezone.utc).replace(hour=0, minute=0, second=0, microsecond=0).timestamp()


def vercel_team_activity(team_id, now=None, fetch=_fetch):
    """Today's deployments across the team, and those still building, per project (GET /v6/deployments).

    Counts every deployment Vercel made, ACP-authorized or not: dashboard redeploys and unmetered
    projects use the same build capacity.
    """
    now = time.time() if now is None else now

    def load():
        total, in_flight, per_project, until, truncated = 0, 0, {}, None, True
        for _ in range(MAX_DEPLOYMENT_PAGES):
            query = {"since": int(_day_start(now) * 1000), "limit": 100}
            if until:
                query["until"] = until
            raw = fetch("vercel", _vercel_url("/v6/deployments", team_id, **query),
                        _vercel_token(team_id))
            rows = _need("vercel", raw, "deployments", list, "deployments")
            for row in rows:
                _need("vercel", row, "uid", str, "deployments[]")
                _need("vercel", row, "created", (int, float), "deployments[]")
                state = _need("vercel", row, "state", str, "deployments[]", optional=True) or \
                    _need("vercel", row, "readyState", str, "deployments[]")
                if state not in VERCEL_STATES:
                    raise ProviderError("vercel", "DIVERGED", "deployments[].state is unknown")
                total += 1
                if state in VERCEL_IN_FLIGHT:
                    in_flight += 1
                    for key in (_need("vercel", row, "projectId", str, "deployments[]", optional=True),
                                _need("vercel", row, "name", str, "deployments[]", optional=True)):
                        if key:
                            per_project[key] = per_project.get(key, 0) + 1
            page = _need("vercel", raw, "pagination", dict, "deployments", optional=True) or {}
            until = page.get("next")
            if not until or not rows:
                truncated = False
                break
        return {"deployments_today": total, "in_flight": in_flight, "projects_in_flight": per_project,
                "truncated": truncated}

    return _cached(_CACHE, ("vercel-activity", team_id), CAPACITY_TTL, now, load)


def vercel_teams(now=None, fetch=_fetch):
    """Every team the gateway's Vercel credential can read (GET /v2/teams), for the coverage audit."""
    now = time.time() if now is None else now

    def load():
        # Not team-scoped: this lists the scopes the credential itself can see.
        teams, until = [], None
        for _ in range(MAX_PROJECT_PAGES):
            query = {"limit": 20}
            if until:
                query["until"] = until
            raw = fetch("vercel", "https://api.vercel.com/v2/teams?" + urlencode(query),
                        os.getenv("ACP_VERCEL_TOKEN", "").strip())
            for row in _need("vercel", raw, "teams", list, "teams"):
                teams.append({"id": _need("vercel", row, "id", str, "teams[]"),
                              "slug": _need("vercel", row, "slug", str, "teams[]")})
            page = _need("vercel", raw, "pagination", dict, "teams", optional=True) or {}
            until = page.get("next")
            if not until:
                break
        else:
            raise ProviderError("vercel", "DIVERGED", "the team list does not end")
        return sorted(teams, key=lambda t: t["id"])

    return _cached(_CACHE, ("vercel-teams",), SETTINGS_TTL, now, load)


def vercel_team_projects(team_id, now=None, fetch=_fetch):
    """Every project in the team with its git link (GET /v9/projects), for the coverage audit."""
    now = time.time() if now is None else now

    def load():
        # A project object carries its whole build configuration, so a page of 100 can pass the 1 MiB
        # response cap; 20 at a time stays well inside it.
        projects, after = [], None
        for _ in range(MAX_PROJECT_PAGES):
            query = {"limit": 20}
            if after:
                query["from"] = after
            raw = fetch("vercel", _vercel_url("/v9/projects", team_id, **query),
                        _vercel_token(team_id))
            for row in _need("vercel", raw, "projects", list, "projects"):
                link = _need("vercel", row, "link", dict, "projects[]", optional=True) or {}
                repo = None
                if link.get("type") == "github":
                    repo = f"{_need('vercel', link, 'org', str, 'projects[].link')}/" \
                           f"{_need('vercel', link, 'repo', str, 'projects[].link')}"
                projects.append({"id": _need("vercel", row, "id", str, "projects[]"),
                                 "name": _need("vercel", row, "name", str, "projects[]"),
                                 "linked_repository": repo})
            page = _need("vercel", raw, "pagination", dict, "projects", optional=True) or {}
            after = page.get("next")
            if not after:
                break
        return sorted(projects, key=lambda p: p["id"])

    return _cached(_CACHE, ("vercel-projects", team_id), SETTINGS_TTL, now, load)


def vercel_branch_enabled(config, branch):
    """False when a vercel.json turns git deployments off for this branch."""
    git = (config or {}).get("git")
    if not isinstance(git, dict) or "deploymentEnabled" not in git:
        return True
    setting = git["deploymentEnabled"]
    if isinstance(setting, bool):
        return setting
    if isinstance(setting, dict):
        # Vercel's rules: patterns are minimatch globs (`*` stops at `/`, `**` crosses it), a branch no
        # rule names deploys, and a branch several rules name deploys if any of them is true.
        matched = [enabled for pattern, enabled in setting.items()
                   if isinstance(enabled, bool) and _branch_glob(pattern).fullmatch(branch or "")]
        return True if not matched else any(matched)
    return True


def _branch_glob(pattern):
    out, i = "", 0
    while i < len(pattern):
        if pattern.startswith("**", i):
            out, i = out + ".*", i + 2
        elif pattern[i] == "*":
            out, i = out + "[^/]*", i + 1
        elif pattern[i] == "?":
            out, i = out + "[^/]", i + 1
        else:
            out, i = out + re.escape(pattern[i]), i + 1
    return re.compile(out)


def vercel_would_build(project, config, claim, branch, trigger):
    """(would_build, why). A CLI deploy always builds; a git push builds unless turned off."""
    if trigger == "cli_deploy":
        return True, "a CLI deploy always builds"
    repo = project.get("repository") or {}
    if (repo.get("owner") or "").lower() != (claim.get("owner") or "").lower() or \
            (repo.get("name") or "").lower() != (claim.get("name") or "").lower():
        return False, "the Vercel project is not connected to this repository"
    if trigger == "acp_deploy":
        # Git-triggered builds may be off (git.deploymentEnabled); a deployment ACP creates builds regardless.
        return True, "ACP creates this deployment from the connected repository, so it always builds"
    if not vercel_branch_enabled(config, branch):
        return False, "vercel.json git.deploymentEnabled turns this branch off"
    if project.get("ignore_command") or (config or {}).get("ignoreCommand"):
        return True, "an Ignored Build Step may skip this build; ACP counts it"
    return True, "Vercel builds every push to a connected repository"


# ---------------------------------------------------------------- Railway

RAILWAY_PROJECT_QUERY = """
query AcpProject($projectId: String!) {
  project(id: $projectId) {
    id name workspaceId
    services(first: 50) { edges { node { id name
      serviceInstances(first: 20) { edges { node { environmentId source { repo image } } } } } } }
    deploymentTriggers(first: 50) { edges { node { id branch repository provider serviceId environmentId } } }
    deployments(first: 100) { edges { node { id status createdAt serviceId } } }
  }
}"""

RAILWAY_LIMIT_QUERY = """
query AcpLimit($workspaceId: String!) {
  workspace(workspaceId: $workspaceId) { id customer { usageLimit { hardLimit softLimit isOverLimit } } }
}"""

RAILWAY_QUERIES = frozenset({RAILWAY_PROJECT_QUERY, RAILWAY_LIMIT_QUERY})
DEPLOYMENT_STATUSES = frozenset({"BUILDING", "CRASHED", "DEPLOYING", "FAILED", "INITIALIZING", "NEEDS_APPROVAL",
                                 "QUEUED", "REMOVED", "REMOVING", "SKIPPED", "SLEEPING", "SUCCESS", "WAITING"})


def _railway(query, variables, fetch):
    if query not in RAILWAY_QUERIES:
        raise ProviderError("railway", "UNAVAILABLE", "query is not allowlisted")
    raw = fetch("railway", RAILWAY_GRAPHQL, os.getenv("ACP_RAILWAY_TOKEN", "").strip(),
                body={"query": query, "variables": variables})
    if isinstance(raw, dict) and raw.get("errors"):
        raise ProviderError("railway", "UNAVAILABLE", "the GraphQL API returned errors")
    return _need("railway", raw, "data", dict, "response")


def _edges(provider, connection, where):
    edges = _need(provider, connection, "edges", list, where)
    return [_need(provider, edge, "node", dict, where + ".edges[]") for edge in edges]


def railway_project(project_id, now=None, fetch=_fetch):
    """Services, their sources, deploy-on-push triggers and recent deployments."""
    now = time.time() if now is None else now

    def load():
        project = _need("railway", _railway(RAILWAY_PROJECT_QUERY, {"projectId": project_id}, fetch),
                        "project", dict, "data")
        services = []
        for node in _edges("railway", _need("railway", project, "services", dict, "project"), "project.services"):
            sources = []
            for inst in _edges("railway", _need("railway", node, "serviceInstances", dict, "service"),
                               "service.serviceInstances"):
                source = _need("railway", inst, "source", dict, "serviceInstance", optional=True) or {}
                sources.append({"environment_id": _need("railway", inst, "environmentId", str, "serviceInstance"),
                                "repo": _need("railway", source, "repo", str, "source", optional=True),
                                "image": _need("railway", source, "image", str, "source", optional=True)})
            services.append({"id": _need("railway", node, "id", str, "service"),
                             "name": _need("railway", node, "name", str, "service"), "instances": sources})
        triggers = [{"branch": _need("railway", t, "branch", str, "trigger"),
                     "repository": _need("railway", t, "repository", str, "trigger"),
                     "service_id": _need("railway", t, "serviceId", str, "trigger", optional=True),
                     "environment_id": _need("railway", t, "environmentId", str, "trigger")}
                    for t in _edges("railway", _need("railway", project, "deploymentTriggers", dict, "project"),
                                    "project.deploymentTriggers")]
        per_day = {}
        for dep in _edges("railway", _need("railway", project, "deployments", dict, "project"),
                          "project.deployments"):
            status = _need("railway", dep, "status", str, "deployment")
            if status not in DEPLOYMENT_STATUSES:
                raise ProviderError("railway", "DIVERGED", "deployment.status is unknown")
            created = _need("railway", dep, "createdAt", str, "deployment")
            try:
                day = datetime.fromisoformat(created.replace("Z", "+00:00")).strftime("%Y-%m-%d")
            except ValueError:
                raise ProviderError("railway", "DIVERGED", "deployment.createdAt is not a timestamp") from None
            per_day[day] = per_day.get(day, 0) + 1
        return {"id": _need("railway", project, "id", str, "project"),
                "name": _need("railway", project, "name", str, "project"),
                "workspace_id": _need("railway", project, "workspaceId", str, "project", optional=True),
                "services": services, "triggers": triggers,
                "deployments_per_day": dict(sorted(per_day.items(), reverse=True))}

    return _cached(_CACHE, ("railway-project", project_id), SETTINGS_TTL, now, load)


def railway_usage_limit(workspace_id, now=None, fetch=_fetch):
    """The workspace's soft and hard usage limits, in dollars."""
    now = time.time() if now is None else now

    def load():
        workspace = _need("railway", _railway(RAILWAY_LIMIT_QUERY, {"workspaceId": workspace_id}, fetch),
                          "workspace", dict, "data")
        customer = _need("railway", workspace, "customer", dict, "workspace")
        limit = _need("railway", customer, "usageLimit", dict, "customer", optional=True)
        if limit is None:
            return {"hard_limit": None, "soft_limit": None, "over_limit": False}
        return {"hard_limit": _need("railway", limit, "hardLimit", int, "usageLimit", optional=True),
                "soft_limit": _need("railway", limit, "softLimit", int, "usageLimit"),
                "over_limit": _need("railway", limit, "isOverLimit", bool, "usageLimit")}

    return _cached(_CACHE, ("railway-limit", workspace_id), SETTINGS_TTL, now, load)


def railway_would_build(project, service_ids, claim, branch, trigger):
    if trigger == "railway_up":
        return True, "railway up always builds and deploys"
    slug = f"{claim.get('owner')}/{claim.get('name')}".lower()
    for trigger_row in project["triggers"]:
        if service_ids and trigger_row["service_id"] not in service_ids:
            continue
        if trigger_row["repository"].lower() == slug and trigger_row["branch"] == branch:
            return True, f"Railway deploys pushes to {branch}"
    return False, "no Railway deploy trigger watches this branch"


# ---------------------------------------------------------------- GitHub Actions

def _github(path, token_for, owner, fetch):
    return fetch("github_actions", "https://api.github.com" + path, token_for(owner))


def github_file(owner, name, path, sha, token_for, fetch=_fetch):
    """A small file's text at an exact commit, or None when it does not exist."""
    try:
        raw = _github(f"/repos/{quote(owner)}/{quote(name)}/contents/{quote(path)}?ref={quote(sha)}",
                      token_for, owner, fetch)
    except ProviderError as exc:
        if exc.detail == "HTTP 404":
            return None
        raise
    if _need("github_actions", raw, "type", str, "content") != "file":
        return None
    if _need("github_actions", raw, "encoding", str, "content") != "base64":
        raise ProviderError("github_actions", "DIVERGED", "content.encoding is not base64")
    try:
        return base64.b64decode(_need("github_actions", raw, "content", str, "content")).decode("utf-8")
    except (ValueError, UnicodeDecodeError):
        raise ProviderError("github_actions", "DIVERGED", "content is not UTF-8 text") from None


def github_json_file(owner, name, path, sha, token_for, fetch=_fetch, fallback_ref=None):
    """A JSON file at an exact commit. For a commit GitHub has not received yet (a pre-push), the file
    is read at fallback_ref (the branch, else the default branch), as github_workflows does: the
    commit's own copy cannot be read, and reading nothing would assume the provider's default."""
    text = github_file(owner, name, path, sha, token_for, fetch)
    if text is None and fallback_ref is not None and re.fullmatch(r"[0-9a-f]{40}|[0-9a-f]{64}", sha or "") \
            and not _github_commit_exists(owner, name, sha, token_for, fetch):
        try:
            for ref in ([fallback_ref] if fallback_ref else []) + [None]:
                ref = ref or _github_default_branch(owner, name, token_for, fetch)
                text = github_file(owner, name, path, ref, token_for, fetch)
                if text is not None or _github_commit_exists(owner, name, ref, token_for, fetch):
                    break
        except ProviderError:
            text = None                      # unreadable at the branch too: the provider's default applies
    if text is None:
        return None
    try:
        value = json.loads(text)
    except ValueError:
        raise ProviderError("github_actions", "DIVERGED", f"{path} is not JSON") from None
    return value if isinstance(value, dict) else None


class _UnsupportedPattern(ValueError):
    """A filter pattern ACP cannot interpret exactly; the caller assumes the workflow runs."""


def _compile_pattern(body):
    """GitHub filter grammar as [(accepts, min, loop)]: * stops at /, ** crosses it, ? is zero or
    one of the preceding character, + is one or more, [a-z] is a class, backslash escapes."""
    tokens, i, n = [], 0, len(body)
    while i < n:
        c = body[i]
        if c == "*":
            double = body.startswith("**", i)
            i += 2 if double else 1
            tokens.append(((lambda ch: True) if double else (lambda ch: ch != "/"), 0, True))
            continue
        if c in "?+":
            if not tokens or tokens[-1][1:] != (1, False):
                raise _UnsupportedPattern(body)       # nothing single to repeat
            accepts = tokens.pop()[0]
            tokens.append((accepts, 0, False) if c == "?" else (accepts, 1, True))
            i += 1
            continue
        if c == "[":
            j, ranges = i + 1, []
            if j < n and body[j] in "!^":
                raise _UnsupportedPattern(body)       # negated classes are not documented
            while j < n and body[j] != "]":
                lo = body[j]
                if lo == "\\":
                    j += 1
                    if j >= n:
                        raise _UnsupportedPattern(body)
                    lo = body[j]
                if j + 2 < n and body[j + 1] == "-" and body[j + 2] != "]":
                    hi = body[j + 2]
                    if hi < lo:
                        raise _UnsupportedPattern(body)
                    ranges.append((lo, hi))
                    j += 3
                else:
                    ranges.append((lo, lo))
                    j += 1
            if j >= n or not ranges:
                raise _UnsupportedPattern(body)       # unterminated or empty class
            tokens.append(((lambda ch, r=tuple(ranges): any(a <= ch <= b for a, b in r)), 1, False))
            i = j + 1
            continue
        if c == "\\":
            i += 1
            if i >= n:
                raise _UnsupportedPattern(body)
            c = body[i]
        tokens.append(((lambda ch, lit=c: ch == lit), 1, False))
        i += 1
    return tokens


def _pattern_matches(tokens, branch):
    """Set-of-states simulation: time is O(len(tokens) * len(branch)), whatever the pattern."""
    n = len(tokens)

    def close(states):
        out = set()
        for k in states:
            out.add(k)
            while k < n and tokens[k][1] == 0:
                k += 1
                out.add(k)
        return out

    states = close({0})
    for ch in branch:
        step = set()
        for k in states:
            if k < n and tokens[k][0](ch):
                step.add(k if tokens[k][2] else k + 1)
                if tokens[k][2]:
                    step.add(k + 1)
        states = close(step)
        if not states:
            return False
    return n in states


def _branch_matches(patterns, branch):
    """GitHub filter patterns, a leading ! negates. Raises _UnsupportedPattern for any pattern
    ACP cannot read exactly, or a non-scalar one; callers then assume the workflow runs."""
    matched = False
    for pattern in patterns:
        if isinstance(pattern, bool) or not isinstance(pattern, (str, int)):
            raise _UnsupportedPattern("not a scalar")
        pattern = str(pattern)
        negate = pattern.startswith("!")
        if _pattern_matches(_compile_pattern(pattern[1:] if negate else pattern), branch):
            matched = not negate
    return matched


class _NoAliasLoader(yaml.SafeLoader):
    """Workflow text is repository-controlled: aliases can expand a small file into an
    exponentially large structure, so a document that uses one is treated as unparseable."""

    def compose_node(self, parent, index):
        if self.check_event(yaml.events.AliasEvent):
            raise yaml.YAMLError("YAML aliases are not accepted")
        return super().compose_node(parent, index)


def _trigger_name(value):
    if isinstance(value, (str, int, bool)):
        return str(value)
    raise ValueError("trigger name is not a scalar")


def _triggers(document):
    # YAML 1.1 reads the bare key `on` as the boolean True.
    on = document.get("on", document.get(True))
    if isinstance(on, str):
        return {on: None}
    if isinstance(on, list):
        return {_trigger_name(item): None for item in on}
    if isinstance(on, dict):
        return {_trigger_name(key): value for key, value in on.items()}
    return {}


def _self_hosted(runs_on):
    """Whether a job's runs-on names only self-hosted runners. GitHub bills those no hosted minutes;
    anything else (a hosted image, a runner group, a larger runner, an expression) is assumed hosted."""
    labels = runs_on.get("labels") if isinstance(runs_on, dict) and runs_on.get("group") is None else runs_on
    labels = [labels] if isinstance(labels, str) else labels
    return isinstance(labels, list) and any(isinstance(label, str) and label.strip().lower() == "self-hosted"
                                            for label in labels)


# GitHub's standard hosted images, free on public repositories. Anything else that is not self-hosted (a larger
# runner, a runner group, an expression) may be billed even there.
STANDARD_RUNNER = re.compile(r"\A(ubuntu|windows|macos)-(latest|\d+(\.\d+)?)(-arm)?\Z")


def _standard_runner(runs_on):
    labels = [runs_on] if isinstance(runs_on, str) else runs_on
    return isinstance(labels, list) and len(labels) == 1 and isinstance(labels[0], str) and \
        bool(STANDARD_RUNNER.match(labels[0].strip()))


# What GitHub takes from the included minutes for one minute on its standard images.
RUNNER_MULTIPLIERS = {"macos": 10, "windows": 2}
JOB_MINUTES_MAX = 360                                # GitHub stops a hosted job there when the workflow sets no limit


def _runner_multiplier(runs_on):
    labels = runs_on.get("labels") if isinstance(runs_on, dict) else runs_on
    text = " ".join(str(label) for label in (labels if isinstance(labels, list) else [labels])).lower()
    return next((factor for name, factor in RUNNER_MULTIPLIERS.items() if name in text), 1)


def _matrix_size(strategy):
    """How many jobs a matrix starts, from its literal lists; an axis ACP cannot read counts once."""
    matrix = strategy.get("matrix") if isinstance(strategy, dict) else None
    if not isinstance(matrix, dict):
        return 1
    axes = [len(v) for k, v in matrix.items() if k not in ("include", "exclude") and isinstance(v, list) and v]
    include = matrix.get("include")
    return min(256, math.prod(axes) if axes else len(include) if isinstance(include, list) and include else 1)


def _job_minutes_cap(job):
    limit = job.get("timeout-minutes")
    limit = limit if isinstance(limit, (int, float)) and not isinstance(limit, bool) and limit > 0 else JOB_MINUTES_MAX
    return math.ceil(limit) * _runner_multiplier(job.get("runs-on")) * _matrix_size(job.get("strategy"))


def analyse_workflow(path, text):
    """What a workflow runs on and whether it is bounded."""
    try:
        document = yaml.load(text, Loader=_NoAliasLoader)  # SafeLoader subclass
        triggers = _triggers(document) if isinstance(document, dict) else None
    except (yaml.YAMLError, ValueError):
        return {"path": path, "parse_error": True}
    if triggers is None:
        return {"path": path, "parse_error": True}
    jobs = document.get("jobs") if isinstance(document.get("jobs"), dict) else {}
    top_concurrency = document.get("concurrency") is not None
    unbounded, uncontrolled, matrix, hosted, larger = [], [], [], [], []
    minutes_cap = 0
    for job_id, job in jobs.items():
        if not isinstance(job, dict):
            continue
        if not _self_hosted(job.get("runs-on")):
            minutes_cap += _job_minutes_cap(job)
            hosted.append(str(job_id))               # a reusable workflow call's runners are not known here
            if not _standard_runner(job.get("runs-on")):
                larger.append(str(job_id))           # possibly billed even on a public repository
        if job.get("uses"):
            continue                                 # reusable workflow calls take no timeout
        if job.get("timeout-minutes") is None:
            unbounded.append(str(job_id))
        if not top_concurrency and job.get("concurrency") is None:
            uncontrolled.append(str(job_id))
        strategy = job.get("strategy")
        if isinstance(strategy, dict) and strategy.get("matrix") is not None:
            matrix.append(str(job_id))
    return {"path": path, "parse_error": False, "triggers": triggers,
            "jobs_without_timeout": unbounded, "jobs_without_concurrency": uncontrolled,
            "has_concurrency": top_concurrency or (bool(jobs) and not uncontrolled),
            "matrix_jobs": matrix, "hosted_jobs": hosted, "larger_runner": larger, "minutes_cap": minutes_cap}


def workflow_runs_on(analysis, event, branch, files=None):
    """(runs, why) for a push to branch, a workflow_dispatch or a rerun. `files`, the push's changed paths
    when ACP knows them, lets a path filter be read; without them ACP assumes a path filter lets the run start."""
    if analysis.get("parse_error"):
        return True, "the workflow could not be parsed, so ACP assumes it runs"
    triggers = analysis["triggers"]
    if event in ("workflow_dispatch", "rerun"):
        return (event == "rerun" or "workflow_dispatch" in triggers,
                "manual runs are enabled" if "workflow_dispatch" in triggers else "no workflow_dispatch trigger")
    if "push" not in triggers:
        return False, "no push trigger"
    rules = triggers["push"] if isinstance(triggers["push"], dict) else {}
    try:
        if rules.get("branches") is not None:
            patterns = rules["branches"] if isinstance(rules["branches"], list) else [rules["branches"]]
            if not _branch_matches(patterns, branch):
                return False, "the push branch filter excludes this branch"
        elif rules.get("branches-ignore") is not None:
            patterns = rules["branches-ignore"] if isinstance(rules["branches-ignore"], list) else [rules["branches-ignore"]]
            if _branch_matches(patterns, branch):
                return False, "branches-ignore excludes this branch"
        elif rules.get("tags") is not None:
            return False, "the push trigger only runs for tags"
    except _UnsupportedPattern:
        return True, "a branch filter could not be read exactly, so ACP assumes it runs"
    if rules.get("paths") is not None or rules.get("paths-ignore") is not None:
        if files is None:
            return True, "a path filter may skip this run; ACP counts it"
        try:
            return _paths_run(rules, files)
        except _UnsupportedPattern:
            return True, "a path filter could not be read exactly, so ACP assumes it runs"
    return True, "runs on pushes to this branch"


def _paths_run(rules, files):
    """(runs, why) for a push path filter, by GitHub's rules: `paths` runs when a changed file matches (a later
    !pattern excludes it again); `paths-ignore` runs unless every changed file is ignored. Raises
    _UnsupportedPattern when both are given or paths-ignore negates, which GitHub does not define here."""
    if rules.get("paths") is not None and rules.get("paths-ignore") is not None:
        raise _UnsupportedPattern("paths and paths-ignore together")
    key = "paths" if rules.get("paths") is not None else "paths-ignore"
    patterns = rules[key] if isinstance(rules[key], list) else [rules[key]]
    if key == "paths-ignore" and any(str(p).startswith("!") for p in patterns):
        raise _UnsupportedPattern("a negated paths-ignore pattern")
    hits = [f for f in files if _branch_matches(patterns, f)]
    if key == "paths":
        return (True, "the path filter matches a changed file") if hits else \
            (False, "the path filter matches none of the commit's changed files")
    return (False, "paths-ignore covers every changed file") if len(hits) == len(files) else \
        (True, "a changed file is outside paths-ignore")


# A push to a branch with an open pull request starts that PR's pull_request runs (event type
# synchronize), whether or not the workflow also runs on push. Opening a pull request (opened),
# reopening one (reopened) or marking a draft ready (ready_for_review) start them too.
PULL_REQUEST_EVENTS = ("pull_request", "pull_request_target")
PULL_REQUEST_DEFAULT_TYPES = ("opened", "synchronize", "reopened")
PULL_REQUEST_ACTIVITY = ("opened", "reopened", "ready_for_review")


def has_pull_request_trigger(analysis):
    return bool(analysis.get("parse_error")) or any(e in analysis["triggers"] for e in PULL_REQUEST_EVENTS)


def pull_request_runs_on(analysis, bases, activity="synchronize"):
    """(runs, why) for a pull_request event of type `activity` on pull requests into `bases` (their base
    branches): synchronize for a push to a branch with open pull requests, or opened, reopened or
    ready_for_review for that action on one pull request."""
    if analysis.get("parse_error"):
        return True, "the workflow could not be parsed, so ACP assumes it runs"
    pushed = activity == "synchronize"
    for event in PULL_REQUEST_EVENTS:
        if event not in analysis["triggers"]:
            continue
        rules = analysis["triggers"][event] if isinstance(analysis["triggers"][event], dict) else {}
        types = rules.get("types")
        types = PULL_REQUEST_DEFAULT_TYPES if types is None else types if isinstance(types, list) else [types]
        if activity not in [str(t) for t in types]:
            continue                                 # this workflow does not run for this activity type
        for base in bases:
            try:
                if rules.get("branches") is not None:
                    patterns = rules["branches"] if isinstance(rules["branches"], list) else [rules["branches"]]
                    if not _branch_matches(patterns, base):
                        continue
                elif rules.get("branches-ignore") is not None:
                    patterns = rules["branches-ignore"] if isinstance(rules["branches-ignore"], list) \
                        else [rules["branches-ignore"]]
                    if _branch_matches(patterns, base):
                        continue
            except _UnsupportedPattern:
                return True, f"a {event} branch filter could not be read exactly, so ACP assumes it runs"
            what = f"runs on {event} for the open pull request into {base}" if pushed else \
                f"runs on {event} ({activity}) for a pull request into {base}"
            if rules.get("paths") is not None or rules.get("paths-ignore") is not None:
                return True, f"{what}; a path filter may skip it, ACP counts it"
            return True, what
    return False, "no pull_request trigger runs for this branch's open pull requests" if pushed else \
        f"no pull_request trigger runs when a pull request into {', '.join(bases)} is {activity.replace('_', ' ')}"


def github_open_pull_request_bases(owner, name, branch, token_for, fetch=_fetch):
    """The base branches of this repository's open pull requests whose head is `branch`. Never cached:
    pull requests open and close between pushes."""
    raw = _github(f"/repos/{quote(owner)}/{quote(name)}/pulls?state=open&per_page=100"
                  f"&head={quote(owner, safe='')}:{quote(branch, safe='')}", token_for, owner, fetch)
    if not isinstance(raw, list):
        raise ProviderError("github_actions", "DIVERGED", "the pull request list is not a list")
    bases = []
    for pull in raw:
        base = _need("github_actions", pull, "base", dict, "pull request")
        ref = _need("github_actions", base, "ref", str, "pull request base")
        if ref not in bases:
            bases.append(ref)
    return bases


def _github_commit_exists(owner, name, sha, token_for, fetch):
    return _github_ref_sha(owner, name, sha, token_for, fetch) is not None


def github_workflows(owner, name, sha, token_for, fetch=_fetch, fallback_ref=None):
    """Every workflow file at an exact commit, analysed. Immutable per commit, so cached.

    A pre-push asks about a commit GitHub has not received yet. Its workflows cannot be read, so
    they are read at fallback_ref (the branch's current head, else the default branch) and marked
    `read_at`; that answer moves with the branch and is never cached. "No workflows" is believed
    only for a commit GitHub has."""
    def listing_at(ref):
        try:
            return _github(f"/repos/{quote(owner)}/{quote(name)}/contents/.github/workflows?ref={quote(ref)}",
                           token_for, owner, fetch)
        except ProviderError as exc:
            if exc.detail == "HTTP 404":
                return None
            raise

    def analyse(listing, ref):
        if not isinstance(listing, list):
            raise ProviderError("github_actions", "DIVERGED", "the workflow listing is not a list")
        paths = []
        for entry in listing[:MAX_WORKFLOW_FILES]:
            path = _need("github_actions", entry, "path", str, "contents[]")
            if _need("github_actions", entry, "type", str, "contents[]") == "file" and \
                    path.endswith((".yml", ".yaml")):
                paths.append(path)
        # Read concurrently: a repository with many workflows read one by one outlasted the push hook's
        # time limit. Results keep the listing's order.
        with ThreadPoolExecutor(max_workers=min(8, len(paths) or 1)) as pool:
            texts = list(pool.map(lambda path: github_file(owner, name, path, ref, token_for, fetch), paths))
        return [analyse_workflow(path, text) for path, text in zip(paths, texts) if text is not None]

    exact = bool(re.fullmatch(r"[0-9a-f]{40}|[0-9a-f]{64}", sha or ""))
    hit = _CACHE.get(("workflows", owner.lower(), name.lower(), sha)) if exact else None
    if hit:
        return hit[1]
    listing = listing_at(sha)
    if listing is not None:
        results = analyse(listing, sha)
    elif not exact or _github_commit_exists(owner, name, sha, token_for, fetch):
        results = []                                 # the commit is there and has no workflows
    else:
        for ref in ([fallback_ref] if fallback_ref else []) + [None]:
            ref = ref or _github_default_branch(owner, name, token_for, fetch)
            head = _github_ref_sha(owner, name, ref, token_for, fetch)
            if head is None:
                continue                             # no such branch on GitHub yet
            # The branch head is a commit, so its analysis is cached like any commit's: repeated pre-pushes
            # of one branch read its workflows once.
            return [dict(a, read_at=ref) for a in github_workflows(owner, name, head, token_for, fetch)]
        raise ProviderError("github_actions", "UNAVAILABLE",
                            "neither the commit nor its branch is on GitHub, so its workflows cannot be read; "
                            "publish the commit to refs/acp/<sha> first (`acp push` does this), then ask again")
    if not exact:
        return results                               # a branch name moves; only a commit is cacheable
    return _cached(_CACHE, ("workflows", owner.lower(), name.lower(), sha), None, 0, lambda: results)


def _github_ref_sha(owner, name, ref, token_for, fetch):
    """The commit a branch (or any ref GitHub resolves) points at, or None when GitHub has no such ref.

    Read from the commit list, one entry long: GET /commits/{ref} carries every file's patch, and a
    commit that touches many files outgrew the response cap (1 MB), refusing the push it described."""
    try:
        raw = _github(f"/repos/{quote(owner)}/{quote(name)}/commits?sha={quote(ref, safe='')}&per_page=1",
                      token_for, owner, fetch)
    except ProviderError as exc:
        if exc.detail in ("HTTP 404", "HTTP 409", "HTTP 422"):    # 409: the repository has no commits yet
            return None
        raise
    if not isinstance(raw, list):
        raise ProviderError("github_actions", "DIVERGED", "the commit list is not a list")
    if not raw:
        return None
    sha = _need("github_actions", raw[0], "sha", str, "commit")
    if not re.fullmatch(r"[0-9a-f]{40}|[0-9a-f]{64}", sha):
        raise ProviderError("github_actions", "DIVERGED", "commit.sha is not an object id")
    return sha


def github_commit_tree(owner, name, sha, token_for, fetch=_fetch):
    """The tree id of a commit (GET /git/commits/{sha}), or None when GitHub has no such commit. A commit's tree
    never changes, so this is what a CI result is keyed by."""
    try:
        raw = _github(f"/repos/{quote(owner)}/{quote(name)}/git/commits/{quote(sha)}", token_for, owner, fetch)
    except ProviderError as exc:
        if exc.detail in ("HTTP 404", "HTTP 409", "HTTP 422"):    # 409: the repository has no commits yet
            return None
        raise
    tree = _need("github_actions", _need("github_actions", raw, "tree", dict, "commit"), "sha", str, "commit.tree")
    if not re.fullmatch(r"[0-9a-f]{40}|[0-9a-f]{64}", tree):
        raise ProviderError("github_actions", "DIVERGED", "commit.tree.sha is not an object id")
    return tree


def github_repository_public(owner, name, token_for, now=None, fetch=_fetch):
    """Whether GitHub serves the repository as public. Its standard hosted runners are free there, so their runs cost
    nothing to count. Cached like other settings: visibility rarely changes."""
    now = time.time() if now is None else now

    def load():
        raw = _github(f"/repos/{quote(owner)}/{quote(name)}", token_for, owner, fetch)
        private = _need("github_actions", raw, "private", bool, "repository")
        return not private
    try:
        return _cached(_CACHE, ("github-public", owner.lower(), name.lower()), SETTINGS_TTL, now, load)
    except ProviderError:
        return False                                 # unknown visibility: count the run, as for a private one


def _github_default_branch(owner, name, token_for, fetch):
    raw = _github(f"/repos/{quote(owner)}/{quote(name)}", token_for, owner, fetch)
    return _need("github_actions", raw, "default_branch", str, "repository")


def github_runs_per_day(owner, name, token_for, days=7, now=None, fetch=_fetch):
    now = time.time() if now is None else now
    counts = {}
    for offset in range(days):
        day = _day(now - offset * 86400)
        raw = _github(f"/repos/{quote(owner)}/{quote(name)}/actions/runs?created={day}&per_page=1",
                      token_for, owner, fetch)
        counts[day] = _need("github_actions", raw, "total_count", int, "workflow runs")
    return counts


def github_check_runs(owner, name, ref, token_for, fetch=_fetch):
    """Check runs on a ref's head commit, by app, so posture shows what each push sets off."""
    raw = _github(f"/repos/{quote(owner)}/{quote(name)}/commits/{quote(ref, safe='')}/check-runs?per_page=100",
                  token_for, owner, fetch)
    total = _need("github_actions", raw, "total_count", int, "check runs")
    by_app = {}
    for run in _need("github_actions", raw, "check_runs", list, "check runs"):
        _need("github_actions", run, "name", str, "check_runs[]")
        app = run.get("app") if isinstance(run.get("app"), dict) else {}
        slug = app.get("slug") if isinstance(app.get("slug"), str) else "unknown"
        by_app[slug] = by_app.get(slug, 0) + 1
    return {"ref": ref, "total": total, "by_app": dict(sorted(by_app.items()))}


# GitHub's compare response carries every changed file's patch: a production commit some forty commits
# behind main outgrew the response cap (1 MB). Pages after the first omit files and commits but still
# carry status, ahead_by and behind_by, which is all ACP reads.
COMPARE_STATUS_ONLY = "?per_page=1&page=2"

MAX_CHECK_RUN_PAGES = 3      # 300 check runs on one commit
# A finished check run passes with these conclusions; any other conclusion fails it.
CHECK_PASSING = frozenset({"success", "neutral", "skipped"})


def github_commit_order(owner, name, base, head, token_for, fetch=_fetch):
    """Where `head` stands against `base`: identical, ahead (built on top of it), behind (older) or diverged.
    unknown when GitHub has either commit missing."""
    try:
        raw = _github(f"/repos/{quote(owner)}/{quote(name)}/compare/{quote(base)}...{quote(head)}{COMPARE_STATUS_ONLY}",
                      token_for, owner, fetch)
    except ProviderError as exc:
        if exc.detail in ("HTTP 404", "HTTP 422"):
            return "unknown"
        raise
    status = _need("github_actions", raw, "status", str, "compare")
    if status not in ("identical", "behind", "ahead", "diverged"):
        raise ProviderError("github_actions", "DIVERGED", f"compare.status {status!r} is not recognised")
    return status


def github_merge_sides(owner, name, branch, head, token_for, fetch=_fetch):
    """The three commits a merge of `head` into `branch` is made from: {base, head, merge_base}, or None when there
    is nothing to work out: the head already contains the branch or is already in it, or GitHub lacks either.

    GitHub's own test merge is not used: it does not exist for a pull request that conflicts, and it can stay on an
    older branch head while the pull request reads as mergeable."""
    base = _github_ref_sha(owner, name, branch, token_for, fetch)
    if base is None:
        return None
    try:
        raw = _github(f"/repos/{quote(owner)}/{quote(name)}/compare/{quote(base)}...{quote(head)}{COMPARE_STATUS_ONLY}",
                      token_for, owner, fetch)
    except ProviderError as exc:
        if exc.detail in ("HTTP 404", "HTTP 422"):               # no such commit, or no common history
            return None
        raise
    fork = _need("github_actions", _need("github_actions", raw, "merge_base_commit", dict, "compare"), "sha", str,
                 "compare.merge_base_commit")
    if not re.fullmatch(r"[0-9a-f]{40}|[0-9a-f]{64}", fork):
        raise ProviderError("github_actions", "DIVERGED", "compare.merge_base_commit.sha is not an object id")
    return None if fork in (base, head) else {"base": base, "head": head, "merge_base": fork}


def merged_workflows(owner, name, sides, token_for, fetch=_fetch):
    """The workflows a merge leaves on the branch, each marked with the side it comes from (`merged_from`).

    A side that left a workflow as it was at the merge base gives way to the other. Sides are compared by what ACP
    checks (triggers, limits, runners), so an edit to a step counts as no change. When both sides changed one, the
    result is not known before the merge, so the head's copy is checked."""
    base, head, fork = ({a["path"]: a for a in github_workflows(owner, name, sides[side], token_for, fetch)}
                        for side in ("base", "head", "merge_base"))
    out = []
    for path in sorted({*base, *head}):
        ours, theirs, before = base.get(path), head.get(path), fork.get(path)
        if ours == theirs or ours == before:
            kept, side = theirs, "head"
        elif theirs == before:
            kept, side = ours, "base"
        else:
            kept, side = theirs or ours, "both"
        if kept is not None:                                     # None: one side deleted it, the other left it alone
            out.append({**kept, "merged_from": side})
    return out


MAX_COMMIT_FILE_PAGES = 3    # 300 files: past GitHub's own diff limit a path filter no longer skips a run


def _settled_commit_files(owner, name, sha, token_for, fetch):
    """The paths a single-parent commit changes, when its parent's CI finished green; None when ACP cannot tell
    that CI skipped for this commit alone would have tested its tree: a merge commit, more files than GitHub
    filters by, a commit too large to read, or a parent whose checks are missing, pending or failed."""
    files, parents = [], None
    try:
        for page in range(1, MAX_COMMIT_FILE_PAGES + 1):
            raw = _github(f"/repos/{quote(owner)}/{quote(name)}/commits/{quote(sha)}?per_page=100&page={page}",
                          token_for, owner, fetch)
            if parents is None:
                parents = _need("github_actions", raw, "parents", list, "commit")
            batch = _need("github_actions", raw, "files", list, "commit")
            for entry in batch:
                files.append(_need("github_actions", entry, "filename", str, "commit.files[]"))
                previous = entry.get("previous_filename")
                if isinstance(previous, str):
                    files.append(previous)           # a rename touches both paths
            if len(batch) < 100:
                break
        else:
            return None
    except ProviderError as exc:
        if exc.detail in ("HTTP 404", "HTTP 422", "response exceeds the size cap"):
            return None
        raise
    if len(parents) != 1 or not files:
        return None
    parent = _need("github_actions", parents[0], "sha", str, "commit.parents[]")
    raw = _github(f"/repos/{quote(owner)}/{quote(name)}/commits/{quote(parent)}/check-runs"
                  f"?filter=latest&per_page=100", token_for, owner, fetch)
    total = _need("github_actions", raw, "total_count", int, "check runs")
    runs = _need("github_actions", raw, "check_runs", list, "check runs")
    if total == 0 or total > len(runs) or any(
            _need("github_actions", r, "status", str, "check_runs[]") != "completed"
            or r.get("conclusion") not in CHECK_PASSING for r in runs):
        return None
    return files


def github_release_readiness(owner, name, sha, branch, token_for, fetch=_fetch):
    """Whether a commit may be deployed to production: merged into `branch`, and its CI finished green.

    Returns {"sha", "branch", "merged", "checks": {"total", "pending": [...], "failed": [...]},
    "ci_expected"}. `merged` is True when the commit is the branch head or behind it (an ancestor).
    The check runs are GitHub's latest per name on the commit, every app's included."""
    if not re.fullmatch(r"[0-9a-f]{40}|[0-9a-f]{64}", sha or ""):
        raise ProviderError("github_actions", "UNAVAILABLE", "the commit is not a full object id")
    try:
        raw = _github(f"/repos/{quote(owner)}/{quote(name)}/compare/{quote(branch, safe='')}...{quote(sha)}"
                      f"{COMPARE_STATUS_ONLY}",
                      token_for, owner, fetch)
        status = _need("github_actions", raw, "status", str, "compare")
        if status not in ("identical", "behind", "ahead", "diverged"):
            raise ProviderError("github_actions", "DIVERGED", f"compare.status {status!r} is not recognised")
        merged = status in ("identical", "behind")
    except ProviderError as exc:
        if exc.detail not in ("HTTP 404", "HTTP 422"):
            raise
        merged = False                               # the commit or the branch is not on GitHub
    pending, failed, total, seen = [], [], 0, 0
    # An unmerged commit is refused for that alone; its checks are not read.
    for page in range(1, MAX_CHECK_RUN_PAGES + 1 if merged else 1):
        raw = _github(f"/repos/{quote(owner)}/{quote(name)}/commits/{quote(sha)}/check-runs"
                      f"?filter=latest&per_page=100&page={page}", token_for, owner, fetch)
        total = _need("github_actions", raw, "total_count", int, "check runs")
        runs = _need("github_actions", raw, "check_runs", list, "check runs")
        for run in runs:
            label = _need("github_actions", run, "name", str, "check_runs[]")
            state = _need("github_actions", run, "status", str, "check_runs[]")
            conclusion = run.get("conclusion")
            if state != "completed" or conclusion is None:
                pending.append(label)
            elif conclusion not in CHECK_PASSING:
                failed.append(f"{label} ({conclusion})")
        seen += len(runs)
        if seen >= total or not runs:
            break
    if seen < total:
        # More check runs than ACP reads: the unread ones are not known to be green.
        pending.append(f"{total - seen} more check run(s) ACP did not read")
    ci_expected = False
    if merged and total == 0:
        # No check run yet: CI that runs on pushes to this branch has not started, or there is none.
        workflows = [a for a in github_workflows(owner, name, sha, token_for, fetch)
                     if workflow_runs_on(a, "push", branch)[0]]
        ci_expected = bool(workflows)
        if ci_expected:
            # A path filter that skips every changed file starts no run, so none will ever arrive.
            files = _settled_commit_files(owner, name, sha, token_for, fetch)
            if files is not None:
                ci_expected = any(workflow_runs_on(a, "push", branch, files)[0] for a in workflows)
    return {"sha": sha, "branch": branch, "merged": merged, "ci_expected": ci_expected,
            "checks": {"total": total, "pending": pending, "failed": failed}}


def github_release(owner, name, tag, token_for, fetch=_fetch):
    """A published release: the commit its tag names and its two files, {"commit", "manifest", "archive"} with each
    file as {"id", "size", "sha256"}. Raises ProviderError; a release that is not shaped like one is DIVERGED."""
    base = f"/repos/{quote(owner)}/{quote(name)}"
    ref = _need("github", _github(f"{base}/git/ref/tags/{quote(tag, safe='')}", token_for, owner, fetch), "object",
                dict, "tag")
    if _need("github", ref, "type", str, "tag.object") == "tag":
        ref = _need("github", _github(f"{base}/git/tags/{quote(_need('github', ref, 'sha', str, 'tag.object'))}",
                                      token_for, owner, fetch), "object", dict, "tag")
    if _need("github", ref, "type", str, "tag.object") != "commit":
        raise ProviderError("github", "DIVERGED", "the tag does not name a commit")
    raw = _github(f"{base}/releases/tags/{quote(tag, safe='')}", token_for, owner, fetch)
    if _need("github", raw, "draft", bool, "release") or _need("github", raw, "prerelease", bool, "release"):
        raise ProviderError("github", "DIVERGED", "the release is a draft or a pre-release")
    files = {"manifest": [], "archive": []}
    for asset in _need("github", raw, "assets", list, "release"):
        label = _need("github", asset, "name", str, "assets[]")
        kind = "manifest" if label == "manifest.json" else "archive" if label.endswith(".tar.gz") else None
        if kind is None:
            continue
        digest_ = _need("github", asset, "digest", str, "assets[]", optional=True) or ""
        if _need("github", asset, "state", str, "assets[]") != "uploaded" or \
                not re.fullmatch(r"sha256:[0-9a-f]{64}", digest_):
            raise ProviderError("github", "DIVERGED", f"GitHub has no finished upload with a sha256 for {label[:80]}")
        files[kind].append({"id": _need("github", asset, "id", int, "assets[]"),
                            "size": _need("github", asset, "size", int, "assets[]"), "sha256": digest_[7:]})
    if len(files["manifest"]) != 1 or len(files["archive"]) != 1:
        raise ProviderError("github", "DIVERGED", "the release needs one manifest.json and one .tar.gz")
    return {"commit": _need("github", ref, "sha", str, "tag.object"), "manifest": files["manifest"][0],
            "archive": files["archive"][0]}


def github_release_file(owner, name, asset, cap, token_for, send=_transfer):
    """One release file's bytes, checked against the size and sha256 GitHub lists. GitHub answers with a redirect to
    its own download host, followed once and without ACP's token."""
    if asset["size"] > cap:
        raise ProviderError("github", "DIVERGED", f"a release file is larger than {cap // 1024 // 1024} MiB")
    url = f"https://api.github.com/repos/{quote(owner)}/{quote(name)}/releases/assets/{asset['id']}"
    headers = {"Accept": "application/octet-stream", "User-Agent": "acp-gateway"}
    try:
        raw = send("github", Request(url, headers={**headers, "Authorization": "Bearer " + token_for(owner)}), cap,
                   _REDIRECT_OPENER)
    except _Redirected as moved:
        parts = urlsplit(moved.location)
        if parts.scheme != "https" or parts.hostname not in RELEASE_HOSTS or parts.port not in (None, 443):
            raise ProviderError("github", "UNAVAILABLE", "the download host is not allowlisted") from None
        raw = send("github", Request(moved.location, headers=headers), cap)
    if len(raw) != asset["size"] or hashlib.sha256(raw).hexdigest() != asset["sha256"]:
        raise ProviderError("github", "DIVERGED", "a downloaded release file does not match GitHub's sha256")
    return raw


def github_actions_spend(owner, token_for, now=None, fetch=_fetch):
    """This month's Actions spend, when the enhanced billing API lets ACP read it."""
    now = datetime.fromtimestamp(time.time() if now is None else now, timezone.utc)
    for kind in ("organizations", "users"):
        try:
            raw = _github(f"/{kind}/{quote(owner)}/settings/billing/usage?year={now.year}&month={now.month}",
                          token_for, owner, fetch)
        except ProviderError as exc:
            if exc.kind == "DIVERGED":
                raise
            continue
        items = _need("github_actions", raw, "usageItems", list, "billing usage")
        total = 0.0
        for item in items:
            if _need("github_actions", item, "product", str, "usageItems[]").lower() == "actions":
                total += float(_need("github_actions", item, "netAmount", (int, float), "usageItems[]"))
        return {"readable": True, "account_kind": kind, "actions_net_amount": round(total, 2)}
    return {"readable": False}


ACTIONS_ESTIMATE_TTL = 6 * 3600
ACTIONS_ESTIMATE_RUNS = 5


def _run_minutes(owner, name, run_id, token_for, fetch):
    """Linux-equivalent minutes one finished run used on hosted runners: each job rounded up, as GitHub bills it."""
    raw = _github(f"/repos/{quote(owner)}/{quote(name)}/actions/runs/{run_id}/jobs?per_page=100",
                  token_for, owner, fetch)
    total = 0
    for job in _need("github_actions", raw, "jobs", list, "run jobs"):
        started = _need("github_actions", job, "started_at", str, "jobs[]", optional=True)
        ended = _need("github_actions", job, "completed_at", str, "jobs[]", optional=True)
        labels = _need("github_actions", job, "labels", list, "jobs[]")
        if not started or not ended or job.get("conclusion") == "skipped" or _self_hosted(labels):
            continue
        try:
            seconds = (datetime.fromisoformat(ended.replace("Z", "+00:00"))
                       - datetime.fromisoformat(started.replace("Z", "+00:00"))).total_seconds()
        except ValueError:
            raise ProviderError("github_actions", "DIVERGED", "a job time is not a timestamp") from None
        total += math.ceil(max(seconds, 0) / 60) * _runner_multiplier(labels)
    return total


def workflow_minutes(owner, name, path, token_for, now=None, fetch=_fetch):
    """The median minutes of a workflow's last few finished runs, or None when it has none ACP can use. Cancelled
    and skipped runs say nothing about what a run costs, so they are left out."""
    now = time.time() if now is None else now

    def load():
        raw = _github(f"/repos/{quote(owner)}/{quote(name)}/actions/workflows/{quote(path.rsplit('/', 1)[-1])}"
                      "/runs?status=completed&per_page=20", token_for, owner, fetch)
        runs = [_need("github_actions", run, "id", int, "workflow_runs[]")
                for run in _need("github_actions", raw, "workflow_runs", list, "workflow runs")
                if run.get("conclusion") in ("success", "failure", "timed_out")][:ACTIONS_ESTIMATE_RUNS]
        with ThreadPoolExecutor(max_workers=len(runs) or 1) as pool:
            used = [m for m in pool.map(lambda run: _run_minutes(owner, name, run, token_for, fetch), runs) if m]
        return statistics.median_high(used) if used else None

    key = ("workflow-minutes", owner.lower(), name.lower(), path)
    minutes = _cached(_CACHE, key, ACTIONS_ESTIMATE_TTL, now, load)
    if minutes is None:
        _CACHE.pop(key, None)                        # a first run that finishes now is used by the next request
    return minutes


def estimate_actions(evidence, owner, name, account, token_for, now=None, fetch=_fetch):
    """Put `account` and `estimated_minutes` on every hosted Actions run this request would start (#149), and the
    month's Actions bill beside them. A workflow with no usable history is taken at its jobs' timeouts, the most it
    can use, so a reading that fails never makes a run look cheaper than it is."""
    caps = {w["path"]: w.get("minutes_cap") for w in evidence.get("workflows") or []}

    def estimate(build):
        if build["provider"] != "github_actions" or not build["would_build"]:
            return build
        try:
            minutes, source = workflow_minutes(owner, name, build["project_id"], token_for, now, fetch), "history"
        except ProviderError:
            minutes = None
        if minutes is None:
            minutes, source = caps.get(build["project_id"]) or JOB_MINUTES_MAX, "timeouts"
        return {**build, "account": account, "estimated_minutes": minutes, "estimate_source": source}

    # Read concurrently, like the workflow files: the push hook waits for this answer.
    with ThreadPoolExecutor(max_workers=min(8, len(evidence["builds"]) or 1)) as pool:
        builds = list(pool.map(estimate, evidence["builds"]))
    if not any("estimated_minutes" in b for b in builds):
        return evidence
    try:
        spend = _cached(_CACHE, ("actions-spend", owner.lower()), 3600, time.time() if now is None else now,
                        lambda: github_actions_spend(owner, token_for, now, fetch))
    except ProviderError:
        spend = {"readable": False}
    body = {k: v for k, v in evidence.items() if k not in ("available", "digest")}
    body["builds"] = builds
    return {"available": True, **body, "digest": digest(body), "actions_spend": spend}


# ---------------------------------------------------------------- composition

def _branch(ref):
    return ref[len("refs/heads/"):] if ref and ref.startswith("refs/heads/") else ref


def build_evidence(action, policy, claim, context, token_for, now=None, fetch=_fetch):
    """Which providers this action would build on, and what makes those builds risky.

    Returns {"available": True, "builds": [...], "workflows": [...], "digest": ...}
    or {"available": False, "kind": "UNAVAILABLE"|"DIVERGED", "provider": ..., "detail": ...}.
    """
    owner, name = claim.get("owner") or "", claim.get("name") or ""
    metered = policy.get("metered") or {}
    trigger = context.get("trigger")
    sha = context.get("new_sha")
    branch = _branch(context.get("ref"))
    if action == "production_merge":
        branch = (metered.get("production_branches") or ["main"])[0] if not branch else branch
    providers = metered.get("providers") or {}
    builds, workflows, sides = [], [], None
    try:
        if action == "production_merge" and trigger == "merge":
            # A merge builds its result, not the head: a branch behind its base keeps the base's newer files (#115).
            sides = github_merge_sides(owner, name, branch, sha, token_for, fetch)
        if trigger in ("push", "merge", "promote", "cli_deploy", "acp_deploy") and providers.get("vercel"):
            vercel = providers["vercel"]
            config_path = "vercel.json"
            project_ids = vercel.get("project_ids", [])
            if trigger == "acp_deploy" and context.get("projects"):
                # An ACP deploy builds the projects it selected, a preview-only one included (#228); a project the
                # policy does not bind is never read.
                bound = set(project_ids) | set(vercel.get("preview_project_ids", []))
                project_ids = [p for p in context["projects"] if p in bound]
            for project_id in project_ids:
                project = vercel_project(project_id, now, fetch, vercel.get("team_id"), fresh=trigger == "acp_deploy")
                if project.get("root_directory"):
                    config_path = project["root_directory"].strip("/") + "/vercel.json"
                config = github_json_file(owner, name, config_path, sha, token_for, fetch, fallback_ref=branch or "")
                if sides and config == github_json_file(owner, name, config_path, sides["merge_base"], token_for, fetch):
                    config = github_json_file(owner, name, config_path, sides["base"], token_for, fetch)
                runs, why = vercel_would_build(project, config, claim, branch, trigger)
                builds.append({"provider": "vercel", "project": project["name"], "project_id": project["id"],
                               "would_build": runs, "why": why,
                               **({"account": vercel_account(vercel.get("team_id"))}
                                  if vercel_account(vercel.get("team_id")) else {})})
        if trigger in ("push", "merge", "promote", "railway_up") and providers.get("railway"):
            railway = providers["railway"]
            project = railway_project(railway["project_id"], now, fetch)
            runs, why = railway_would_build(project, set(railway.get("service_ids") or []), claim, branch, trigger)
            builds.append({"provider": "railway", "project": project["name"], "project_id": project["id"],
                           "would_build": runs, "why": why,
                           **({"account": _account("railway", project["workspace_id"])} if project.get("workspace_id") else {})})
        if trigger in ("push", "merge", "promote", "workflow_dispatch", "rerun", "pull_request"):
            event = "push" if trigger in ("merge", "promote") else trigger
            analyses = merged_workflows(owner, name, sides, token_for, fetch) if sides else \
                github_workflows(owner, name, sha, token_for, fetch, fallback_ref=branch)
            # Read only when a workflow could run on a pull request: most pushes need no extra call.
            pr_bases = github_open_pull_request_bases(owner, name, branch, token_for, fetch) \
                if trigger == "push" and branch and any(has_pull_request_trigger(a) for a in analyses) else []
            for analysis in analyses:
                if trigger in ("workflow_dispatch", "rerun") and analysis["path"] != context.get("workflow"):
                    continue
                if trigger == "pull_request":
                    # Opening, reopening or readying one pull request runs the head's workflows for its base.
                    runs, why = pull_request_runs_on(analysis, [_branch(context.get("base_ref"))],
                                                     context.get("pr_event"))
                else:
                    runs, why = workflow_runs_on(analysis, event, branch)
                    if not runs and pr_bases:
                        runs, why = pull_request_runs_on(analysis, pr_bases)
                if runs and not analysis.get("parse_error") and not analysis.get("hosted_jobs", True):
                    runs, why = False, "runs only on self-hosted runners, so it uses no GitHub-hosted minutes"
                elif runs and not analysis.get("parse_error") and not analysis.get("larger_runner") and \
                        github_repository_public(owner, name, token_for, now, fetch):
                    runs, why = False, ("public repository: GitHub's standard hosted runners are free here, so the "
                                        "run is not counted")
                workflows.append({**analysis, "would_run": runs, "why": why})
                builds.append({"provider": "github_actions", "project": analysis["path"],
                               "project_id": analysis["path"], "would_build": runs, "why": why})
        release = None
        production = metered.get("production_branches") or ["main"]
        if trigger == "railway_up" or (trigger in ("cli_deploy", "acp_deploy") and branch in production):
            # A CLI deploy to production ships whatever commit it names, so ACP checks that commit:
            # merged into the production branch, and its CI finished green. A redeploy or promote of an
            # existing deployment ships that deployment's commit, whatever the caller's checkout holds.
            vercel = providers.get("vercel") or {}
            shipped = sha
            if trigger == "cli_deploy" and context.get("deployment"):
                shipped = vercel_deployment_sha(context["deployment"], vercel.get("team_id"), fetch)
            release = github_release_readiness(owner, name, shipped, production[0], token_for, fetch) \
                if re.fullmatch(r"[0-9a-f]{40}|[0-9a-f]{64}", shipped or "") else {"sha": None, "branch": production[0]}
            if trigger in ("cli_deploy", "acp_deploy") and release.get("sha"):
                # Never behind what production runs: a redeploy of an older deployment is a rollback.
                release["production"] = []
                for project_id in vercel.get("project_ids", []):
                    current = vercel_production_sha(project_id, vercel.get("team_id"), fetch)
                    if current == NEVER_IN_PRODUCTION:
                        # Nothing to roll back: the first production deployment has no order to check.
                        release["production"].append({"project_id": project_id, "sha": None, "order": "first"})
                        continue
                    release["production"].append({
                        "project_id": project_id, "sha": current,
                        "order": github_commit_order(owner, name, current, shipped, token_for, fetch)
                        if current else "unknown"})
    except ProviderError as exc:
        return {"available": False, "kind": exc.kind, "provider": exc.provider, "detail": exc.detail,
                **({"missing_setting": exc.missing_setting} if exc.missing_setting else {})}
    body = {"schema_version": SCHEMA_VERSION, "builds": builds,
            "workflows": [{k: v for k, v in w.items() if k != "triggers"} for w in workflows]}
    if release is not None:
        body["release"] = release
    if sides:
        body["merge"] = sides
    return {"available": True, **body, "digest": digest(body)}


def service_capacity(policy, building, now=None, fetch=_fetch):
    """Live state of each service this request would build on. Never raises: a provider that cannot be
    read is {"source": "unavailable"} and the decision falls back to ACP's own ledger for it.

    Vercel: today's deployments and builds in flight across the team. Railway: today's deployments and
    the workspace usage limit. GitHub Actions has no daily capacity reading, so it is ledger-only.
    """
    now = time.time() if now is None else now
    configured = (policy.get("metered") or {}).get("providers") or {}
    out = []
    for provider in sorted({b["provider"] for b in building}):
        try:
            if provider == "vercel":
                team = (configured.get("vercel") or {}).get("team_id") or os.getenv("ACP_VERCEL_TEAM_ID", "").strip()
                out.append({"provider": "vercel", "source": "live", **vercel_team_activity(team or None, now, fetch)})
            elif provider == "railway" and configured.get("railway"):
                project = railway_project(configured["railway"]["project_id"], now, fetch)
                limit = railway_usage_limit(project["workspace_id"], now, fetch) if project.get("workspace_id") \
                    else {"over_limit": False, "soft_limit": None, "hard_limit": None}
                out.append({"provider": "railway", "source": "live",
                            "deployments_today": project["deployments_per_day"].get(_day(now), 0),
                            "over_limit": limit["over_limit"], "soft_limit": limit["soft_limit"],
                            "hard_limit": limit["hard_limit"]})
            else:
                out.append({"provider": provider, "source": "ledger"})
        except ProviderError as exc:
            out.append({"provider": provider, "source": "unavailable", "kind": exc.kind, "detail": exc.detail})
    return out


def posture_snapshot(policy, token_for, now=None, fetch=_fetch, head_sha=None):
    """Everything the posture report needs for one governed repository.

    Each provider is read independently: one failing does not hide the others.
    """
    now = time.time() if now is None else now
    repo = policy["repository"]
    owner, name = repo["owner"], repo["name"]
    metered = policy.get("metered") or {}
    providers = metered.get("providers") or {}
    head = head_sha or (metered.get("production_branches") or ["main"])[0]
    snapshot = {"schema_version": SCHEMA_VERSION, "repository": f"{owner}/{name}",
                "fetched_at": datetime.fromtimestamp(now, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "vercel": [], "railway": None, "github_actions": None, "errors": []}

    def guarded(provider, work):
        try:
            return work()
        except ProviderError as exc:
            snapshot["errors"].append({"provider": exc.provider, "kind": exc.kind, "detail": exc.detail})
            return None

    for project_id in (providers.get("vercel") or {}).get("project_ids", []):
        team_id = (providers.get("vercel") or {}).get("team_id")
        project = guarded("vercel", lambda: vercel_project(project_id, now, fetch, team_id))
        if project:
            project = dict(project)
            project["deployments_per_day"] = guarded(
                "vercel", lambda: vercel_deployments_per_day(project_id, now=now, fetch=fetch, team_id=team_id)) or {}
            project["last_build_machine"] = guarded(
                "vercel", lambda: vercel_last_build_machine(project_id, now=now, fetch=fetch, team_id=team_id))
            project["vercel_json"] = guarded("github_actions", lambda: github_json_file(
                owner, name, (project.get("root_directory") or "").strip("/") + "/vercel.json"
                if project.get("root_directory") else "vercel.json", head, token_for, fetch))
            snapshot["vercel"].append(project)
    if providers.get("railway"):
        project = guarded("railway", lambda: railway_project(providers["railway"]["project_id"], now, fetch))
        if project:
            project = dict(project)
            if project.get("workspace_id"):
                project["usage_limit"] = guarded("railway", lambda: railway_usage_limit(
                    project["workspace_id"], now, fetch))
            snapshot["railway"] = project
    actions = {}
    actions["workflows"] = guarded("github_actions", lambda: github_workflows(
        owner, name, head, token_for, fetch)) or []
    actions["runs_per_day"] = guarded("github_actions", lambda: github_runs_per_day(
        owner, name, token_for, now=now, fetch=fetch)) or {}
    actions["check_runs"] = guarded("github_actions", lambda: github_check_runs(owner, name, head, token_for, fetch))
    actions["spend"] = guarded("github_actions", lambda: github_actions_spend(owner, token_for, now, fetch)) \
        or {"readable": False}
    snapshot["github_actions"] = actions
    return snapshot
