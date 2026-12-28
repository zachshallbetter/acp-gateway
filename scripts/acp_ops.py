"""What scripts/ff-merge.py and scripts/release.py share: git, the ACP decision and the owner's harness.

A script that pushes or deploys from a subprocess is invisible to the local Bash guards, which
read only the command line. So these scripts ask ACP themselves (the merge is an exact
git.protected_ref.update) and, before any push or deploy, check the one local control the guards
keep: the machine's hold (~/.claude/hooks/HOLD). Owner approval windows are retired; ACP decides.

The bearer token comes from the environment (`pistachio run --env-file .env.local` supplies it),
falling back to the macOS Keychain service "ACP Gateway Production", and is never printed.
Database connection strings stay in the environment of the process that uses them.
"""
from __future__ import annotations

import json
import os
from pathlib import Path
import re
import subprocess
import urllib.error
import urllib.parse
import urllib.request

# Unresolved secret references: Pistachio's schemes, and Latchkey's from before the rename (zachshallbetter/latchkey#122).
SECRET_SCHEMES = ("latchkey://", "pistachio://", "pist://")

ROOT = Path(__file__).resolve().parent.parent
# The bearer and admin tokens go only to ACP's own hosts over TLS (a loopback host over http for local
# tests), and never follow a redirect: urllib would resend the Authorization header to wherever it points.
# A self-hosted deployment names its own hosts in ACP_GATEWAY_HOSTS (comma-separated).
GATEWAY_HOSTS = tuple(h.strip().lower() for h in os.environ.get(
    "ACP_GATEWAY_HOSTS", "acp-gateway.vercel.app,acp-gateway-production.up.railway.app").split(",") if h.strip())


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise urllib.error.HTTPError(req.full_url, code, f"refused redirect to {newurl}", headers, fp)


urllib.request.install_opener(urllib.request.build_opener(_NoRedirect))


def checked_gateway(url: str) -> str:
    parts = urllib.parse.urlsplit(url)
    host = (parts.hostname or "").lower()
    if not ((parts.scheme == "https" and host in GATEWAY_HOSTS)
            or (parts.scheme in ("http", "https") and host in ("localhost", "127.0.0.1", "::1"))):
        raise SystemExit(f"error: ACP_GATEWAY_URL must be https:// on one of ACP_GATEWAY_HOSTS ({', '.join(GATEWAY_HOSTS)}) "
                         f"or a loopback host; refusing to send a token to {host or url!r}")
    return url.rstrip("/")


GATEWAY = checked_gateway(os.environ.get("ACP_GATEWAY_URL", f"https://{GATEWAY_HOSTS[0]}" if GATEWAY_HOSTS else ""))
KEYCHAIN_SERVICE = os.environ.get("ACP_KEYCHAIN_SERVICE", "ACP Gateway Production")
DECISION_FIELDS = ("decision", "reason", "request_id", "policy_id", "policy_version", "repository_trust",
                   "remedy", "detail", "authorized_action", "builds", "retry_after", "provider_error")
FULL_SHA = re.compile(r"\A(?:[0-9a-f]{40}|[0-9a-f]{64})\Z")
urlopen = urllib.request.urlopen


class Stop(Exception):
    """A refusal or failure the caller can act on: the message says what happened and what to do."""


class Unreachable(Stop):
    """ACP gave no answer, so nothing was decided: the same request may be asked again."""


def run(*args: str, cwd: Path | str = ROOT, input: str | None = None) -> subprocess.CompletedProcess:
    return subprocess.run(list(args), cwd=cwd, input=input, capture_output=True, text=True)


def git(checkout: Path | str, *args: str) -> str:
    result = run("git", *args, cwd=checkout)
    if result.returncode != 0:
        raise Stop(f"git {' '.join(args)} failed: {result.stderr.strip() or result.stdout.strip()}")
    return result.stdout.strip()


def github_repository(checkout: Path | str, remote: str) -> tuple[str, str]:
    """(owner, name) of a remote that points at github.com, from its URL alone."""
    url = git(checkout, "remote", "get-url", remote)
    match = re.fullmatch(r"(?:https://github\.com/|git@github\.com:|ssh://git@github\.com/)"
                         r"([A-Za-z0-9-]+)/([A-Za-z0-9._-]+?)(?:\.git)?/?", url)
    if not match:
        raise Stop(f"remote {remote!r} does not point at a github.com repository")
    return match.group(1), match.group(2)


def bearer(account: str) -> str:
    """The caller's token: the environment variable of that name (as `pistachio run` supplies it), else the Keychain."""
    value = os.environ.get(account, "").strip()
    if value.startswith(SECRET_SCHEMES):
        raise Stop(f"{account} is a Pistachio reference, not a value. Run this under "
                   "pistachio run --env-file .env.local -- ...")
    if value:
        return value
    result = run("security", "find-generic-password", "-s", KEYCHAIN_SERVICE, "-a", account, "-w")
    if result.returncode != 0 or not result.stdout.strip():
        raise Stop(f"{account} is neither in the environment nor in the Keychain under {KEYCHAIN_SERVICE!r}. "
                   "Run this under pistachio run --env-file .env.local -- ...")
    return result.stdout.strip()


def harness_gate(repo_name: str) -> str:
    """Refuse while the machine is on hold. Returns a short note.

    The hold is the owner's HOLD file in the harness directory: its text is the reason, or a default
    when empty. It is read as a plain file; nothing from the harness directory is executed here, since
    this process holds release secrets."""
    home = Path(os.path.expanduser(os.environ.get("HARNESS_HOME", "~/.claude/hooks")))
    if not home.is_dir():
        return "no owner harness on this machine; ACP is the only gate"
    hold_file = home / "HOLD"
    if not hold_file.exists():
        return "not on hold"
    try:
        reason = hold_file.read_text().strip()
    except OSError:
        reason = ""
    raise Stop(f"the machine is on hold ({reason or 'the owner put the machine on hold'}); "
               f"nothing was pushed or deployed for {repo_name}")


def authorize(token: str, owner: str, name: str, action: str, head_sha: str, context: dict, summary: str,
              agent_id: str, on_capability=None) -> dict:
    """One POST /internal/authorize. Returns the decision fields worth printing (never a token).
    `on_capability` receives the capability token, for a caller that must present it."""
    body = {"action": action, "agent_id": agent_id,
            "repository_claim": {"owner": owner, "name": name,
                                 "remote_url": f"https://github.com/{owner}/{name}.git", "head_sha": head_sha},
            "context": context,
            "principal": {"client_type": "acp-gateway-operator", "client_version": "1"},
            "request_provenance": {"source": "automation", "request_summary": summary}}
    request = urllib.request.Request(GATEWAY + "/internal/authorize", data=json.dumps(body).encode(),
                                     headers={"Authorization": "Bearer " + token,
                                              "Content-Type": "application/json"})
    try:
        with urlopen(request, timeout=30) as response:
            decision = json.load(response)
    except urllib.error.HTTPError as exc:
        try:
            detail = json.load(exc)
        except ValueError:
            detail = {}
        raise Stop(f"ACP answered {exc.code} {detail.get('error', '')}: {detail.get('detail', '')} "
                   f"{detail.get('remedy', '')}".rstrip())
    except (urllib.error.URLError, TimeoutError, ValueError) as exc:
        raise Unreachable(f"ACP could not be reached ({type(exc).__name__}); nothing was changed")
    if on_capability is not None and decision.get("capability_token"):
        on_capability(decision["capability_token"])
    return {key: decision.get(key) for key in DECISION_FIELDS}


def _post(token: str, route: str, body: dict, timeout: float, purpose: str) -> dict:
    """One authenticated POST to ACP. Returns its answer; a refusal or an outage is a Stop naming the remedy."""
    request = urllib.request.Request(GATEWAY + route, data=json.dumps(body).encode(),
                                     headers={"Authorization": "Bearer " + token,
                                              "Content-Type": "application/json"})
    try:
        with urlopen(request, timeout=timeout) as response:
            return json.load(response)
    except urllib.error.HTTPError as exc:
        try:
            detail = json.load(exc)
        except ValueError:
            detail = {}
        raise Stop(f"ACP answered {exc.code} {detail.get('error', '')}: {detail.get('detail', '')} "
                   f"{detail.get('remedy', '')}".rstrip())
    except (urllib.error.URLError, TimeoutError, ValueError) as exc:
        raise Stop(f"ACP could not be reached ({type(exc).__name__}) {purpose}")


def capability_check(token: str, capability: str) -> dict:
    """One POST /internal/capability-check: ACP posts the branch's authorization check on the allowed commit."""
    return _post(token, "/internal/capability-check", {"capability_token": capability}, 30,
                 "to post the authorization check")


def deploy(token: str, owner: str, name: str, sha: str, target: str, reason: str) -> dict:
    """One POST /internal/deploy: ACP decides the build and creates the Vercel deployment. Returns its answer."""
    body = {"repository": {"owner": owner, "name": name}, "sha": sha, "target": target, "reason": reason}
    return _post(token, "/internal/deploy", body, 90, "to start the build")


def require_allow(decision: dict, action: str, **exact: str) -> None:
    """Pass only an ALLOW whose authorized_action names this action and every exact field."""
    allowed = decision.get("authorized_action") or {}
    if (decision.get("decision") == "ALLOW" and allowed.get("action") == action
            and all(allowed.get(key) == value for key, value in exact.items())):
        return
    reason = decision.get("reason") or "no reason given"
    remedy = decision.get("remedy") or decision.get("detail") or ""
    raise Stop(f"ACP did not authorize {action}: {decision.get('decision')} {reason}. {remedy}".rstrip())


def get_json(url: str, timeout: float = 10) -> tuple[int, dict]:
    """GET an unauthenticated JSON route: (status, body), with an empty body when it isn't JSON."""
    try:
        with urlopen(urllib.request.Request(url), timeout=timeout) as response:
            return response.status, json.load(response)
    except urllib.error.HTTPError as exc:
        try:
            return exc.code, json.load(exc)
        except ValueError:
            return exc.code, {}
    except (urllib.error.URLError, TimeoutError, ValueError):
        return 0, {}
