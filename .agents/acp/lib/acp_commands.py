"""The everyday ACP commands: status, init, login, logout, push, deploy, ci, record, doctor, uninstall.

They sit on top of the decision client in acp.py and never widen what it does:
every remote effect still goes through `authorize`, one exact decision per step.
"""
from __future__ import annotations

import argparse
import getpass
import hashlib
import json
import os
import platform
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import quote, urlencode

import acp
import acp_endpoint_registry
import acp_paths

ZERO = "0" * 40
GITIGNORE_KEEP = ("!.agents/", "!**/.agents/", "!AGENTS.md")
GITIGNORE_LOCAL = (".agents/records/local/", ".agents/.upgrades/", ".env.local")
APP_INSTALL_URL = "https://github.com/apps/acp-agent-control-plane/installations/new"


def root() -> Path:
    return acp.PROJECT_ROOT


def git(*args: str, check: bool = False) -> subprocess.CompletedProcess:
    return subprocess.run(["git", "-C", str(root()), *args], capture_output=True, text=True, check=check)


def read_profile() -> tuple[Path, dict]:
    path = acp_paths.profile_path(root())
    try:
        return path, json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return path, {}


def local_log() -> Path:
    return acp_paths.local_records_dir(root()) / "acp-decisions.jsonl"


# ------------------------------------------------------------------ status

class Report:
    LEVELS = ("OK", "INFO", "WARN", "FAIL")

    def __init__(self):
        self.items: list[dict] = []

    def add(self, code: str, check: str, level: str, detail: str, fix: str | None = None) -> None:
        self.items.append({"code": code, "check": check, "level": level, "detail": detail, "fix": fix})

    def worst(self) -> str:
        return max((item["level"] for item in self.items), key=self.LEVELS.index, default="OK")

    def print(self, as_json: bool, cfg: dict) -> None:
        if as_json:
            acp.emit({"result": self.worst(), "checks": self.items}, cfg)
            return
        for item in self.items:
            line = f"{item['level']:<4} {item['code']} {item['check']:<14} {item['detail']}"
            print(acp.scrub(line, cfg))
            if item["fix"] and item["level"] in ("WARN", "FAIL"):
                print(acp.scrub(f"{'':19}fix: {item['fix']}", cfg))
        print({"OK": "ACP is ready.", "INFO": "ACP is ready.",
               "WARN": "ACP works; the warnings above have fixes.",
               "FAIL": "ACP is not ready: each FAIL above names its fix."}[self.worst()])


def file_digest(path: Path) -> str | None:
    try:
        return hashlib.sha256(path.read_bytes()).hexdigest()
    except OSError:
        return None


def deploy_indicators() -> list[str]:
    return acp.deploy_indicators(root())


def gateway(cfg: dict, path: str, auth: bool = True, timeout: float = 10.0) -> tuple[int | None, object]:
    try:
        return acp.call(cfg, "GET", path, auth=auth, timeout=timeout)
    except acp.Unreachable as exc:
        return None, str(exc)


def cmd_status(args, cfg) -> int:
    report = Report()
    project = root()
    _, profile = read_profile()
    provider = profile.get("authorizationProvider") if isinstance(profile.get("authorizationProvider"), dict) else {}

    report.add("S001", "python", "OK", f"Python {platform.python_version()}")

    if (project / ".agents").is_symlink():
        report.add("S002", "layout", "FAIL", ".agents is a symbolic link",
                   "replace it with a real directory; ACP and the bootstrap refuse to follow it")
    elif acp_paths.contained(project):
        report.add("S002", "layout", "OK", "contained (.agents/)")
    else:
        report.add("S002", "layout", "WARN", "legacy layout (scripts/, docs/ and PROJECT_PROFILE.json at the root)",
                   "move it under .agents/: python3 scripts/upgrade-project.py --from <bootstrap 0.7 checkout> --apply")
    ignored = git("check-ignore", "-q", ".agents/acp/acp")
    if ignored.returncode == 0:
        report.add("S002", "layout", "FAIL", "git ignores .agents/, so the client would never be committed",
                   "add '!.agents/' to this repository's .gitignore (or run: .agents/acp/acp doctor --fix)")

    if not profile:
        report.add("S003", "profile", "FAIL", f"no project profile at {acp_paths.profile_path(project).relative_to(project)}",
                   ".agents/acp/acp init")
    elif provider.get("name") == "none":
        report.add("S003", "profile", "INFO", "ACP is uninstalled for this project (authorizationProvider: none)")
    elif provider.get("name") != "acp-gateway":
        report.add("S003", "profile", "FAIL", "the profile does not name acp-gateway as its authorization provider",
                   ".agents/acp/acp init")
    else:
        detail = f"fail-closed {'on' if provider.get('failClosed', True) else 'OFF'}, endpoint set {cfg.get('endpoint_set') or '-'}"
        report.add("S003", "profile", "OK", detail)

    indicators = deploy_indicators()
    if indicators and not cfg.get("auto_deploy"):
        report.add("S012", "auto-deploy", "WARN",
                   f"{', '.join(indicators)} suggests main deploys automatically, but autoDeploy is not declared",
                   ".agents/acp/acp init (declares it, so a push to main also gets production.deploy)")
    elif cfg.get("auto_deploy"):
        refs = ", ".join(f"{rule['ref']}→{rule['environment']}" for rule in cfg["auto_deploy"])
        report.add("S012", "auto-deploy", "OK", f"declared: {refs}")

    context_tool = project / ".agents/bootstrap/scripts/gen-context.py"
    if context_tool.exists():
        check = subprocess.run([sys.executable, str(context_tool), "--check"], cwd=project,
                               capture_output=True, text=True)
        staged = subprocess.run(["git", "-C", str(project), "diff", "--cached", "--quiet"], capture_output=True)
        staged_check = None
        if staged.returncode == 1:                      # something is staged: the lock it would commit matters
            staged_check = subprocess.run([sys.executable, str(context_tool), "--check", "--staged"], cwd=project,
                                          capture_output=True, text=True)
        if check.returncode == 0 and (staged_check is None or staged_check.returncode == 0):
            report.add("S013", "context", "OK",
                       "compiled context is current" + (" (working tree and staged)" if staged_check else ""))
        elif check.returncode != 0:
            reason = next((line for line in check.stderr.splitlines() if line.startswith(("STALE", "ERROR"))), "stale")
            report.add("S013", "context", "WARN", reason, ".agents/bootstrap/bootstrap context")
        else:
            reason = next((line for line in staged_check.stderr.splitlines()
                           if line.startswith(("STALE", "ERROR"))), "staged lock is stale")
            report.add("S013", "context", "WARN", reason,
                       ".agents/bootstrap/bootstrap context --staged, then stage .agents/context-lock.json and llms*.txt")

    version = acp_paths.client_version()
    client_digest = file_digest(acp_paths.CLIENT_HOME / "lib" / "acp.py")

    hosted_ci_check(report, cfg, args.offline)
    ci_doc, ci_problems = load_ci()
    if ci_problems:
        report.add("S016", "ci-gates", "FAIL", "; ".join(ci_problems[:5]), ".agents/acp/acp ci validate")
    elif ci_doc:
        report.add("S016", "ci-gates", "OK", f"{len(ci_doc['gates'])} gate(s): {', '.join(g['name'] for g in ci_doc['gates'])}")
    else:
        report.add("S016", "ci-gates", "INFO", "no .agents/project/ci.json yet", ".agents/acp/acp ci init")
    if args.offline:
        report.add("S004", "client", "INFO", f"version {version} (offline: not compared with the latest release)")
        report.print(args.json, cfg)
        return 2 if report.worst() == "FAIL" else (1 if args.strict and report.worst() == "WARN" else 0)

    staged_publish_check(report)

    if cfg.get("endpoint_problems"):
        report.add("S005", "endpoints", "FAIL", "; ".join(cfg["endpoint_problems"]),
                   f".agents/acp/acp endpoints configure --set {cfg.get('endpoint_set') or 'production'} ...")
    elif not cfg.get("endpoints"):
        report.add("S005", "endpoints", "FAIL", "no ACP endpoint has both a URL and a credential",
                   ".agents/acp/acp login")
    else:
        names = ", ".join(endpoint["name"] for endpoint in cfg["endpoints"])
        report.add("S005", "endpoints", "OK", f"set {cfg.get('endpoint_set')}: {names}")

    reachable = bool(cfg.get("endpoints")) and not cfg.get("endpoint_problems")
    if reachable:
        status, body = gateway(cfg, "/ready", auth=False)
        if status == 200 and isinstance(body, dict) and body.get("status") == "ready":
            report.add("S007", "gateway", "OK", f"ready ({body.get('storage', 'storage unknown')}) via {cfg.get('active_endpoint')}")
        elif status is None:
            report.add("S007", "gateway", "FAIL", f"unreachable: {body}",
                       "retry; a cold endpoint can take a few seconds (--timeout raises the limit)")
            reachable = False
        else:
            report.add("S007", "gateway", "FAIL", f"not ready (HTTP {status})", "check the gateway deployment")
            reachable = False

    if reachable:
        status, body = gateway(cfg, "/internal/app-status")
        source = (cfg["endpoints"][0].get("token_source") if cfg.get("endpoints") else None) or "unknown source"
        if status == 200:
            report.add("S006", "credential", "OK", f"accepted (from {source})")
        elif status == 401:
            report.add("S006", "credential", "FAIL", f"the gateway rejected the token from {source}; this is not an outage",
                       ".agents/acp/acp login (stores a current token in the Keychain)")
            reachable = False
        else:
            report.add("S006", "credential", "WARN", f"could not verify (HTTP {status})")

    if reachable:
        status, body = gateway(cfg, "/internal/client-status?" + urlencode(
            {"version": version, "sha256": client_digest or ""}))
        if status == 200 and isinstance(body, dict):
            latest, known, current = body.get("latest"), body.get("known"), body.get("current")
            if current:
                report.add("S004", "client", "OK", f"{version} (current release)")
            elif known:
                report.add("S004", "client", "WARN", f"{version}; bootstrap {latest} is available",
                           ".agents/bootstrap/bootstrap upgrade")
            else:
                report.add("S004", "client", "WARN",
                           f"{version}, but this client's files match no released version (edited locally?)",
                           ".agents/bootstrap/bootstrap repair (restores the released files)")
        else:
            report.add("S004", "client", "INFO", f"version {version} (this gateway does not report releases yet)")

    if cfg.get("identity_error"):
        report.add("S008", "repository", "FAIL", cfg["identity_error"], "fix the origin remote or ACP_REPOSITORY_OWNER/NAME")
    elif not (cfg.get("owner") and cfg.get("name")):
        report.add("S008", "repository", "FAIL", "repository owner/name unknown (no origin remote)",
                   "git remote add origin https://github.com/OWNER/NAME.git, then .agents/acp/acp init")
    elif reachable:
        status, body = gateway(cfg, "/notice?" + urlencode({"owner": cfg["owner"], "name": cfg["name"]}), auth=False)
        if status == 200 and isinstance(body, dict):
            if body.get("governed") is not True:
                level = "FAIL" if cfg.get("fail_closed") else "WARN"
                report.add("S008", "policy", level, f"no ACP policy governs {cfg['owner']}/{cfg['name']}; "
                           "protected actions are refused",
                           ".agents/acp/acp init (ACP registers the repository, or says why not)")
            else:
                state = body.get("authorization_state")
                if state not in (None, "NORMAL"):
                    report.add("S008", "policy", "FAIL", f"{body.get('policy_id')}: {state} "
                               f"(incident {body.get('incident_id')})",
                               "a security administrator reviews the incident and runs the recovery flow")
                else:
                    report.add("S008", "policy", "OK", f"{body.get('policy_id')} v{body.get('policy_version')}, NORMAL")
                integrity = body.get("integrity") if isinstance(body.get("integrity"), dict) else {}
                if integrity.get("unresolved"):
                    report.add("S010", "integrity", "WARN", f"pinned control files differ: {integrity.get('status')}",
                               "the repository owner approves the change: (acp-gateway) scripts/policy-admin.py "
                               f"grant {cfg['owner']}/{cfg['name']} --checkout . --apply")
        else:
            report.add("S008", "policy", "WARN", f"could not read the repository notice (HTTP {status})")

        status, body = gateway(cfg, "/internal/installations")
        if status == 200 and isinstance(body, dict):
            accounts = {str(item.get("account") or item.get("login") or "").lower()
                        for item in body.get("installations") or body.get("accounts") or []}
            if cfg["owner"].lower() in accounts:
                report.add("S009", "github-app", "OK", f"installed for {cfg['owner']}")
            else:
                report.add("S009", "github-app", "FAIL",
                           f"the ACP GitHub App is not installed for {cfg['owner']}, so pushes cannot be verified",
                           f"install it for {cfg['owner']} (only this repository is needed): {APP_INSTALL_URL}")

    board_owner, board_number = cfg.get("board_owner"), cfg.get("board_number")
    if not (board_owner and board_number):
        report.add("S011", "board", "INFO", "no board bound", ".agents/acp/acp init --board OWNER/NUMBER")
    elif reachable:
        status, body = gateway(cfg, "/internal/projects?" + urlencode({"owner": board_owner}))
        boards = (body.get("projects") or body.get("boards") or []) if isinstance(body, dict) else []
        match = next((b for b in boards if str(b.get("number")) == str(board_number)), None)
        if match and match.get("allowed") is not False:
            report.add("S011", "board", "OK", f"{board_owner}#{board_number} {match.get('title') or ''}".strip())
        else:
            report.add("S011", "board", "WARN", f"{board_owner}#{board_number} is not visible or not allowed",
                       "check the App installation and the board allowlist")

    report.print(args.json, cfg)
    worst = report.worst()
    return 2 if worst == "FAIL" else (1 if args.strict and worst == "WARN" else 0)


# ------------------------------------------------------------------ init

def write_text(path: Path, text: str, dry_run: bool, label: str) -> None:
    if path.exists() and path.read_text(encoding="utf-8") == text:
        return
    print(f"{'would write' if dry_run else 'wrote'} {label}")
    if not dry_run:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")


def cmd_init(args, cfg) -> int:
    project = root()
    profile_path, profile = read_profile()
    if not profile_path.exists():
        profile_path = project / acp_paths.CONTAINED_PROFILE
    provider = dict(profile.get("authorizationProvider") or {})
    missing: list[str] = []

    owner, name = cfg.get("owner"), cfg.get("name")
    upstream = git("remote", "get-url", "upstream").stdout.strip()
    if upstream:
        up_owner, up_name = acp.owner_and_name(upstream)
        if (up_owner, up_name) != (owner, name):
            print(f"note: origin is {owner}/{name} and upstream is {up_owner}/{up_name}; ACP governs origin. "
                  "Set ACP_REMOTE_URL in .agents/board.env if the upstream is the governed repository.")
    if not (owner and name):
        missing.append("a GitHub origin remote (git remote add origin https://github.com/OWNER/NAME.git)")

    provider.setdefault("name", "acp-gateway")
    provider.setdefault("status", "declared")
    provider.setdefault("failClosed", True)
    provider.setdefault("authorizedEffectClassesMinimum", "E2")
    provider.setdefault("boardEnvFile", ".agents/board.env")
    provider["gatewayEndpointSet"] = args.endpoint_set or provider.get("gatewayEndpointSet") or "production"
    for key in ("gatewayUrlEnv", "gatewayTokenEnv", "checkScript"):
        provider.pop(key, None)
    provider.setdefault("clientScript", ".agents/acp/acp")

    board = dict(provider.get("board") or {})
    if args.board:
        board_owner, _, number = args.board.partition("/")
        if not number.isdigit():
            print("--board takes OWNER/NUMBER", file=sys.stderr)
            return 2
        board = {"owner": board_owner, "number": int(number)}
    elif not (board.get("owner") and board.get("number")) and owner and cfg.get("endpoints") and not args.offline:
        status, body = gateway(cfg, "/internal/projects?" + urlencode({"owner": owner}))
        boards = [b for b in ((body.get("projects") or body.get("boards") or []) if isinstance(body, dict) else [])
                  if b.get("allowed") is not False]
        if len(boards) == 1:
            board = {"owner": owner, "number": int(boards[0]["number"])}
            print(f"board: bound {owner}#{board['number']} ({boards[0].get('title')}), the only one ACP can see")
        elif boards:
            print(f"board: {len(boards)} boards are visible for {owner}; choose one with --board {owner}/NUMBER:")
            for item in boards[:20]:
                print(f"  {owner}/{item.get('number')}  {item.get('title')}")
    provider["board"] = {"owner": board.get("owner"), "number": board.get("number")}

    indicators = deploy_indicators()
    if args.auto_deploy is not None:
        provider["autoDeploy"] = [{"ref": "refs/heads/main", "environment": "production"}] if args.auto_deploy else []
    elif indicators and not provider.get("autoDeploy"):
        provider["autoDeploy"] = [{"ref": "refs/heads/main", "environment": "production"}]
        print(f"auto-deploy: {', '.join(indicators)} found, so refs/heads/main is declared as deploying production")
    provider.setdefault("autoDeploy", [])

    endpoint_ok = not cfg.get("endpoint_problems") and bool(cfg.get("endpoints"))
    if not endpoint_ok:
        missing.append(f"the machine endpoint set {provider['gatewayEndpointSet']!r} with a credential "
                       "(.agents/acp/acp endpoints configure …, then .agents/acp/acp login)")
    provider["status"] = "bound" if owner and name and board.get("owner") and endpoint_ok else "declared"
    profile["authorizationProvider"] = provider
    profile.setdefault("projectId", (name or project.name).lower())
    profile.setdefault("projectName", name or project.name)
    write_text(profile_path, json.dumps(profile, indent=2) + "\n", args.dry_run, str(profile_path.relative_to(project)))

    lines = ["# ACP repository identity and board binding. Committed; never a credential."]
    if owner and name:
        lines.append(f"ACP_REMOTE_URL=https://github.com/{owner}/{name}.git")
    if board.get("owner") and board.get("number"):
        lines += [f"ACP_BOARD_OWNER={board['owner']}", f"ACP_BOARD_NUMBER={board['number']}",
                  f"GH_PROJECT_OWNER={board['owner']}", f"GH_PROJECT_NUMBER={board['number']}"]
    write_text(project / ".agents/board.env", "\n".join(lines) + "\n", args.dry_run, ".agents/board.env")

    gitignore = project / ".gitignore"
    existing = gitignore.read_text(encoding="utf-8").splitlines() if gitignore.exists() else []
    additions = [line for line in (*GITIGNORE_LOCAL, *GITIGNORE_KEEP) if line not in existing]
    if additions:
        block = ["", "# ACP: per-machine state stays out; .agents/ and AGENTS.md stay in", *additions]
        write_text(gitignore, "\n".join(existing + block) + "\n", args.dry_run, ".gitignore")

    if owner and name and not args.offline:
        if args.dry_run:
            print(f"would: ask ACP to register {owner}/{name}")
        elif endpoint_ok:
            print(acp.scrub(f"registration: {register_with_acp(cfg)}", cfg))
        if args.protect:
            print(f"branch protection: {protect_default_branch(f'{owner}/{name}', not args.dry_run)[1]}")

    if missing:
        print("still needed:")
        for item in missing:
            print(f"  - {item}")
    print("next: .agents/acp/acp status")
    return 0


# ------------------------------------------------------------------ registration and branch protection

def register_with_acp(cfg: dict) -> str:
    """Ask ACP one harmless question. ACP registers an ungoverned repository on its first request, so this is enough."""
    repository = f"{cfg['owner']}/{cfg['name']}"
    body = {"action": "repository.read", "principal": acp.principal(cfg), "context": {},
            "repository_claim": {k: v for k, v in (("owner", cfg["owner"]), ("name", cfg["name"]),
                                                   ("remote_url", cfg.get("remote"))) if v}}
    try:
        status, answer = acp.call(cfg, "POST", "/internal/authorize", body)
    except acp.Unreachable as exc:
        return f"not checked: {exc}. ACP registers {repository} on its first request."
    if status != 200 or not isinstance(answer, dict):
        return f"not checked: the gateway answered HTTP {status}. ACP registers {repository} on its first request."
    if answer.get("policy_id"):
        return f"{repository} is governed by {one_line(answer['policy_id'])} v{answer.get('policy_version')}"
    return f"ACP did not register {repository}: {one_line(answer.get('detail') or answer.get('reason'))}"


# What every default branch gets: no force push and no deletion. Fast-forward pushes and merges are unaffected.
DEFAULT_BRANCH_RULES = ("deletion", "non_fast_forward")
DEFAULT_BRANCH_RULESET = {
    "name": "Protect default branch", "target": "branch", "enforcement": "active", "bypass_actors": [],
    "conditions": {"ref_name": {"include": ["~DEFAULT_BRANCH"], "exclude": []}},
    "rules": [{"type": rule} for rule in DEFAULT_BRANCH_RULES]}


def gh_api(path: str, body: dict | None = None) -> tuple[object, str | None]:
    """(answer, None) from one GitHub call with the user's own `gh` sign-in, or (None, why not). A body makes it a POST."""
    command = ["gh", "api", path, *(["--method", "POST", "--input", "-"] if body is not None else [])]
    try:
        result = subprocess.run(command, input=json.dumps(body) if body is not None else None,
                                stdin=subprocess.DEVNULL if body is None else None,
                                capture_output=True, text=True, timeout=30)
    except FileNotFoundError:
        return None, "the GitHub CLI (gh) is not installed"
    except (OSError, subprocess.TimeoutExpired) as exc:
        return None, f"gh did not answer: {type(exc).__name__}"
    if result.returncode != 0:
        return None, one_line(result.stderr or result.stdout, 200) or f"gh exited {result.returncode}"
    try:
        return json.loads(result.stdout), None
    except ValueError:
        return None, "gh returned no JSON"


def branch_protection(repository: str) -> tuple[str, str]:
    """(PROTECTED | UNPROTECTED | UNKNOWN, detail) for a repository's default branch, from rulesets and classic rules."""
    repo, problem = gh_api(f"repos/{repository}")
    branch = repo.get("default_branch") if isinstance(repo, dict) else None
    if not branch:
        return "UNKNOWN", problem or "GitHub named no default branch"
    ref = quote(branch, safe="")
    rules, problem = gh_api(f"repos/{repository}/rules/branches/{ref}")
    if not isinstance(rules, list):
        return "UNKNOWN", problem or "GitHub's rules answer was not a list"
    missing = set(DEFAULT_BRANCH_RULES) - {rule.get("type") for rule in rules if isinstance(rule, dict)}
    if not missing:
        return "PROTECTED", f"{branch} refuses force pushes and deletion (ruleset)"
    classic, problem = gh_api(f"repos/{repository}/branches/{ref}/protection")
    if isinstance(classic, dict):
        for rule, setting in (("deletion", "allow_deletions"), ("non_fast_forward", "allow_force_pushes")):
            if (classic.get(setting) or {}).get("enabled") is False:
                missing.discard(rule)
        if not missing:
            return "PROTECTED", f"{branch} refuses force pushes and deletion (branch protection)"
    elif "HTTP 404" not in (problem or ""):
        return "UNKNOWN", problem or "GitHub's protection answer was not an object"
    allowed = [label for rule, label in (("non_fast_forward", "force pushes"), ("deletion", "deletion")) if rule in missing]
    return "UNPROTECTED", f"{branch} allows {' and '.join(allowed)}"


def protect_default_branch(repository: str, apply: bool) -> tuple[bool, str]:
    """(protected, line to print). Adds DEFAULT_BRANCH_RULESET when a rule is missing; never edits an existing rule."""
    state, detail = branch_protection(repository)
    if state == "PROTECTED":
        return True, f"{repository}: {detail}"
    if state == "UNKNOWN":
        return False, f"{repository}: not checked: {detail}"
    if not apply:
        return False, f"{repository}: {detail}; would add a ruleset that refuses both"
    created, problem = gh_api(f"repos/{repository}/rulesets", DEFAULT_BRANCH_RULESET)
    if created is None:
        return False, f"{repository}: {detail}; GitHub did not add the ruleset: {problem}"
    state, detail = branch_protection(repository)
    return state == "PROTECTED", f"{repository}: {'protected now; ' if state == 'PROTECTED' else ''}{detail}"


def owned_repositories(owner: str) -> tuple[list[str], str | None]:
    """The owner's repositories this sign-in administers, archived ones and forks left out."""
    found: list[str] = []
    for page in range(1, 11):
        batch, problem = gh_api(f"user/repos?affiliation=owner,organization_member&per_page=100&page={page}")
        if not isinstance(batch, list):
            return [], problem or "GitHub's repository list was not a list"
        found += [repo["full_name"] for repo in batch
                  if repo["owner"]["login"].lower() == owner.lower() and not repo["archived"] and not repo["fork"]
                  and (repo.get("permissions") or {}).get("admin")]
        if len(batch) < 100:
            break
    return sorted(found, key=str.lower), None


def cmd_protect_branch(args, cfg) -> int:
    repositories = list(args.repositories)
    if args.owner:
        owned, problem = owned_repositories(args.owner)
        if problem:
            print(f"could not list {args.owner}'s repositories: {problem}", file=sys.stderr)
            return 2
        repositories += [name for name in owned if name not in repositories]
    elif not repositories and cfg.get("owner") and cfg.get("name"):
        repositories = [f"{cfg['owner']}/{cfg['name']}"]
    if not repositories or any(not re.fullmatch(r"[\w.-]+/[\w.-]+", name) for name in repositories):
        print("name repositories as OWNER/NAME, or --owner LOGIN for all of that owner's", file=sys.stderr)
        return 2
    results = [protect_default_branch(name, args.apply) for name in repositories]
    for _, line in results:
        print(line)
    protected = sum(ok for ok, _ in results)
    print(f"{protected} of {len(results)} protected" + ("" if args.apply or protected == len(results)
                                                      else "; dry run: pass --apply to protect the rest"))
    return 0 if protected == len(results) else 1


# ------------------------------------------------------------------ login / logout

def keychain_account(cfg: dict) -> str:
    return cfg.get("token_env") or "ACP_GATEWAY_TOKEN"


def cmd_login(args, cfg) -> int:
    account = args.account or keychain_account(cfg)
    if platform.system() != "Darwin" or not shutil.which("security"):
        print(f"No macOS Keychain here. Set {account} in the environment (CI secrets, or a git-ignored .env.local) "
              "instead; ACP reads it from there.")
        return 0
    print(f"Storing the ACP token in the Keychain item '{acp.KEYCHAIN_SERVICE}' / {account}.")
    print("Paste it when asked (it is not shown, and not passed on any command line).")
    result = subprocess.run(["security", "add-generic-password", "-U", "-s", acp.KEYCHAIN_SERVICE, "-a", account,
                             "-w"], check=False)
    if result.returncode != 0:
        print("the Keychain did not store the token", file=sys.stderr)
        return 2
    fresh = acp.settings()
    status, _ = gateway(fresh, "/internal/app-status") if fresh.get("endpoints") else (None, None)
    print("token stored and accepted by the gateway" if status == 200 else
          "token stored; the gateway did not accept it yet (run .agents/acp/acp status)")
    return 0 if status == 200 else 1


def cmd_logout(args, cfg) -> int:
    account = args.account or keychain_account(cfg)
    if platform.system() != "Darwin" or not shutil.which("security"):
        print(f"No Keychain here; unset {account} wherever you set it.")
        return 0
    if not args.yes:
        answer = input(f"Delete the Keychain item '{acp.KEYCHAIN_SERVICE}' / {account}? [y/N] ")
        if answer.strip().lower() not in ("y", "yes"):
            print("kept")
            return 0
    result = subprocess.run(["security", "delete-generic-password", "-s", acp.KEYCHAIN_SERVICE, "-a", account],
                            capture_output=True, text=True)
    print("deleted" if result.returncode == 0 else "no such Keychain item")
    return 0


# ------------------------------------------------------------------ push

def run_acp(*argv: str) -> tuple[int, dict, str]:
    command = [sys.executable, str(Path(acp.__file__).resolve()), "--project-root", str(root()), *argv]
    result = subprocess.run(command, capture_output=True, text=True)
    try:
        body = json.loads(result.stdout) if result.stdout.strip().startswith("{") else {}
    except ValueError:
        body = {}
    return result.returncode, body, result.stderr


AUTOMATIC_TRIGGERS = {"push", "pull_request", "pull_request_target", "schedule", "merge_group", "deployment_status",
                      "workflow_run", "release", "issues", "issue_comment"}


def workflow_triggers(text: str) -> set[str]:
    """The trigger names of a workflow's top-level `on:`, read without a YAML library (the client has no
    dependencies). A form it cannot read returns {"unreadable"}, which callers treat as automatic."""
    lines = text.splitlines()
    start = next((i for i, l in enumerate(lines) if re.match(r"""^(on|"on"|'on'):""", l)), None)
    if start is None:
        return set()
    inline = lines[start].split(":", 1)[1].split(" #")[0].strip()
    if inline:
        if inline.startswith("["):
            return {t.strip().strip("'\"") for t in inline.strip("[]").split(",") if t.strip()}
        return {"unreadable"} if inline.startswith("{") else {inline.strip("'\"")}
    names, indent = set(), None
    for line in lines[start + 1:]:
        if line.strip() and not line.startswith((" ", "\t", "#")):
            break
        m = re.match(r"^( +)([A-Za-z_]+):", line)
        if m and (indent is None or len(m.group(1)) == indent):
            indent = len(m.group(1))
            names.add(m.group(2))
    return names


def hosted_ci_check(report: "Report", cfg: dict, offline: bool) -> None:
    """S015: workflows that start automatically on GitHub-hosted runners. In a private repository those minutes are
    billed; internal CI and the local gate replace them (acp-gateway#161). Public repositories run standard hosted
    runners free. A release workflow (a push of tags only, or a `release` event) runs once per deliberate release,
    not on every push, so it is named but not flagged; the push guard governs tag pushes."""
    flows = sorted((root() / ".github" / "workflows").glob("*.y*ml"))
    automatic, releases = [], []
    for path in flows:
        text = path.read_text(encoding="utf-8", errors="replace")
        triggers = workflow_triggers(text) & (AUTOMATIC_TRIGGERS | {"unreadable"})
        runners = re.findall(r"(?m)^\s+runs-on:\s*(.+)$", text)
        hosted = not runners or any("self-hosted" not in r for r in runners)
        if not (triggers and hosted):
            continue
        pushes = [f for event, f in workflow_info(path.name, text)["triggers"] if event == "push"]
        released = {"release"} | ({"push"} if pushes and all("tags:" in f and "branches" not in f for f in pushes)
                                  else set())
        if triggers - released:
            automatic.append(f"{path.name} ({', '.join(sorted(triggers))})")
        else:
            releases.append(path.name)
    if not automatic:
        report.add("S015", "hosted-ci", "INFO" if releases else "OK",
                   f"only release workflows start on GitHub-hosted runners, once per release: {', '.join(releases)}"
                   if releases else "no workflow starts automatically on GitHub-hosted runners")
        return
    visibility = "" if offline or not cfg.get("owner") else \
        (gh_text("api", f"repos/{cfg.get('owner')}/{cfg.get('name')}", "--jq", ".private") or "").strip()
    fix = ("trigger each on workflow_dispatch only (started by hand), or run it on self-hosted runners, and make "
           "`.agents/acp/acp gate` the check of record")
    if visibility == "false":
        report.add("S015", "hosted-ci", "INFO", f"public repository, standard hosted runners are free: {', '.join(automatic)}")
    elif visibility == "true":
        report.add("S015", "hosted-ci", "FAIL", f"private repository: billed GitHub-hosted CI starts automatically: "
                   f"{', '.join(automatic)}", fix)
    else:
        report.add("S015", "hosted-ci", "WARN", f"automatic GitHub-hosted CI ({', '.join(automatic)}); could not tell "
                   "whether the repository is private", fix)


def staged_publish_check(report: "Report") -> None:
    """S014: `refs/acp/<sha>` refs on origin. `acp push` removes its stage ref once the protected ref is updated,
    so one that remains is a publish that stopped between its two steps, or a removal ACP refused."""
    listing = git("ls-remote", "origin", "refs/acp/*", "refs/heads/*")
    if listing.returncode != 0:
        report.add("S014", "staged-publish", "WARN", "could not list origin's refs", "check the network and `origin`")
        return
    staged, heads = [], {}
    for line in listing.stdout.splitlines():
        sha, _, ref = line.partition("\t")
        if ref.startswith("refs/acp/"):
            staged.append((sha, ref))
        elif ref.startswith("refs/heads/"):
            heads.setdefault(sha, []).append(ref.removeprefix("refs/heads/"))
    if not staged:
        report.add("S014", "staged-publish", "OK", "no staged publish is waiting on origin")
        return
    default = (git("symbolic-ref", "--quiet", "refs/remotes/origin/HEAD").stdout.strip().rsplit("/", 1)[-1]
               or "main")
    for sha, ref in staged:
        if sha in heads:
            report.add("S014", "staged-publish", "INFO",
                       f"{ref} is left over: {sha[:7]} is already {', '.join(heads[sha])} on origin",
                       f"git push origin :{ref}")
        else:
            report.add("S014", "staged-publish", "WARN",
                       f"{ref} holds {sha[:7]}, staged by `acp push` but never published to a branch",
                       f".agents/acp/acp push {sha} --to {default}  (or remove it: git push origin :{ref})")


def remote_sha(ref: str) -> str | None:
    out = git("ls-remote", "origin", ref).stdout.split()
    return out[0] if out else None


def run_pre_push(remote_ref: str, sha: str, old: str) -> bool:
    hook_dir = git("rev-parse", "--git-path", "hooks").stdout.strip()
    hook = (root() / hook_dir if not Path(hook_dir).is_absolute() else Path(hook_dir)) / "pre-push"
    if not hook.is_file() or not os.access(hook, os.X_OK):
        return True
    print(f"running the project's pre-push hook for {remote_ref} before asking ACP …")
    stdin = f"refs/heads/acp-push {sha} {remote_ref} {old}\n"
    result = subprocess.run(["git", "-C", str(root()), "hook", "run", "pre-push", "--to-stdin=/dev/stdin", "--",
                             "origin", git("remote", "get-url", "origin").stdout.strip()],
                            input=stdin, text=True)
    return result.returncode == 0


PUSH_PRIORITY_COMMAND = ('acp push --priority {blocking} --priority-reason "<why, 8 to 512 characters>" '
                         '(or ACP_PRIORITY="{blocking}: <why>")')


def print_notes(decision: dict, refused: bool) -> None:
    """What the gateway attached to a decision: on a refusal what blocks first (what follows the wait, when to
    retry, how to ask for priority), then its recommendations, which never block."""
    stream = sys.stderr if refused else sys.stdout
    notes = []
    if refused:
        notes += [note for note in (acp.after_wait_line(decision), acp.retry_line(decision),
                                    acp.priority_hint(decision, PUSH_PRIORITY_COMMAND)) if note]
    notes += acp.advice_lines(decision)
    for note in notes:
        print(f"  {note}", file=stream)


def stage_ref_for(stage: str | None, sha: str) -> str:
    """Where a protected push publishes its commit first, so ACP can verify it on GitHub.

    By default a ref outside refs/heads/ and refs/tags/: Vercel, Railway and GitHub Actions build
    branches and tags only, so the temporary copy starts no build. Pushed under refs/heads/acp/ it
    started a preview build of every protected push. --stage names a branch to keep instead."""
    return f"refs/heads/{stage}" if stage else f"refs/acp/{sha[:12]}"


def authorize_and_push(action: str, ref: str, old: str, new: str, summary: str,
                       priority: tuple[str, ...] = ()) -> bool:
    for step in (["report", "--event", "PROTECTED_EFFECT_PENDING", "--checkpoint", "PRE_PUSH", "--action", action,
                  "--ref", ref], ["snapshot", "--checkpoint", "PRE_PUSH"]):
        code, _, err = run_acp(*step)
        if code not in (0,):
            print(f"{step[0]} failed: {err.strip()[:300]}", file=sys.stderr)
            return False
    code, decision, err = run_acp("authorize", "--action", action, "--ref", ref, "--old-sha", old, "--new-sha", new,
                                  "--summary", summary, "--provenance", "interactive_user", *priority)
    deploy = decision.get("deploy_decision")
    if deploy:
        print(f"  production.deploy: {deploy.get('decision')} {deploy.get('reason')} {deploy.get('request_id')}")
        print_notes(deploy, deploy.get("decision") != "ALLOW")
    print(f"  {action} {ref}: {decision.get('decision')} {decision.get('reason')} {decision.get('request_id')}")
    print_notes(decision, code != 0)
    if code != 0:
        for line in err.strip().splitlines()[-3:]:
            print(f"  {line}", file=sys.stderr)
        remedy = (decision.get("gateway_decision") or {}).get("remedy") or decision.get("remedy")
        if remedy:
            print(f"  remedy: {remedy}", file=sys.stderr)
        return False
    push = subprocess.run(["git", "-C", str(root()), "push", "--no-verify", "-q", "origin", f"{new}:{ref}"],
                          capture_output=True, text=True)
    if push.returncode != 0 or remote_sha(ref) != new:
        print(f"  push to {ref} failed: {push.stderr.strip()[:300]}", file=sys.stderr)
        return False
    print(f"  pushed {new[:7]} to {ref}")
    return True


def cmd_push(args, cfg) -> int:
    sha = git("rev-parse", args.rev).stdout.strip()
    if not sha:
        print(f"no such revision: {args.rev}", file=sys.stderr)
        return 2
    branch = git("symbolic-ref", "--quiet", "--short", "HEAD").stdout.strip()
    target = args.to or branch
    if not target:
        print("detached HEAD: name the branch to update with --to", file=sys.stderr)
        return 2
    target_ref = f"refs/heads/{target}"
    try:
        acp.priority_context(args.priority, args.priority_reason, os.environ.get("ACP_PRIORITY"))
    except ValueError as exc:
        print(exc, file=sys.stderr)
        return 2
    priority = ("--priority", args.priority, "--priority-reason", args.priority_reason) if args.priority else ()
    default = (git("symbolic-ref", "--quiet", "refs/remotes/origin/HEAD").stdout.strip().rsplit("/", 1)[-1]
               or "main")
    protected = target in (default, "main", "master") or bool(args.protected)
    git("fetch", "-q", "origin")
    old = remote_sha(target_ref) or ZERO
    if old != ZERO and git("merge-base", "--is-ancestor", old, sha).returncode != 0:
        print(f"{target} on origin is not an ancestor of {sha[:7]}; ACP push only fast-forwards "
              "(rebase or merge first)", file=sys.stderr)
        return 2
    if old == sha:
        print(f"{target} is already at {sha[:7]}")
        return 0
    if args.dry_run:
        steps = ([f"publish {sha[:7]} to {stage_ref_for(args.stage, sha)} (git.remote.update)"]
                 if protected else [])
        steps.append(f"update {target_ref} {old[:7]} → {sha[:7]} "
                     f"({'git.protected_ref.update' if protected else 'git.remote.update'})")
        if protected and any(rule["ref"] == target_ref for rule in cfg.get("auto_deploy") or []):
            steps.append("production.deploy, obtained with the ref update (autoDeploy)")
        print("would:\n  " + "\n  ".join(steps))
        return 0
    if not args.no_verify and not run_pre_push(target_ref, sha, old):
        print("the pre-push hook refused; nothing was asked of ACP or pushed", file=sys.stderr)
        return 3
    summary = args.summary or f"acp push {sha[:7]} to {target}"
    if protected:
        stage_ref = stage_ref_for(args.stage, sha)
        stage = args.stage or stage_ref
        if not authorize_and_push("git.remote.update", stage_ref, remote_sha(stage_ref) or ZERO, sha, summary, priority):
            return 4
        if not authorize_and_push("git.protected_ref.update", target_ref, old, sha, summary, priority):
            if not args.stage:
                print(f"  {sha[:7]} is staged on {stage_ref} but {target} was not updated. Finish it with "
                      f"`.agents/acp/acp push {sha} --to {target}` once the refusal above is resolved; "
                      "`acp status` reports it until then (S014).", file=sys.stderr)
            return 4
        if not args.stage:
            code, decision, _ = run_acp("authorize", "--action", "git.remote.update", "--ref", stage_ref,
                                        "--old-sha", sha, "--new-sha", ZERO, "--summary", f"remove {stage} after push")
            if code == 0:
                git("push", "--no-verify", "-q", "origin", f":{stage_ref}")
            else:
                print(f"  kept {stage} on origin (ACP did not allow removing it: {decision.get('reason')})")
    elif not authorize_and_push("git.remote.update", target_ref, old, sha, summary, priority):
        return 4
    return 0


# ------------------------------------------------------------------ deploy

DEPLOY_PROVIDERS = ("railway", "vercel")


def railway_command(checkout: Path, args) -> list[str]:
    """The Railway CLI call that deploys exactly the files of `checkout`, from the linked project root."""
    command = ["railway", "up", str(checkout), "--path-as-root", "--ci"]
    command += ["--service", args.service] if args.service else []
    return command + (["--environment", args.environment] if args.environment else [])


def deploy_vercel(cfg, sha: str, target: str, ref: str, summary: str, wait_minutes: int, rebuild: bool = False) -> int:
    """Ask ACP to create the Vercel deployment (POST /internal/deploy). ACP decides it as a metered build and
    creates it from GitHub with its own token; no Vercel CLI or token is used here. Waits while CI runs."""
    body = {"repository": {"owner": cfg["owner"], "name": cfg["name"]}, "sha": sha, "target": target,
            "reason": summary, "agent_id": cfg["agent_id"]}
    if target == "preview":
        body["ref"] = ref
    if rebuild:
        body["rebuild"] = True     # build it again although it is deployed (an environment variable changed)
    deadline = time.monotonic() + wait_minutes * 60
    while True:
        try:
            status, out = acp.call(cfg, "POST", "/internal/deploy", body, timeout=60)
        except acp.Unreachable as exc:
            print(f"  ACP is unreachable: {exc}", file=sys.stderr)
            return 4
        out = out if isinstance(out, dict) else {}
        print(f"  deploy {target} {sha[:12]}: {out.get('decision') or out.get('error')} "
              f"{out.get('reason') or out.get('detail') or ''} {out.get('request_id') or ''}".rstrip())
        if status == 200 and out.get("decision") == "ALLOW":
            for d in out.get("deployments") or []:
                print(f"  {d.get('project')}: {d.get('url')} ({d.get('state')}"
                      + (", already deployed" if d.get("existing") else "") + ")")
            return 0
        wait, remaining = out.get("retry_after"), deadline - time.monotonic()
        if out.get("reason") == "CI_PENDING" and type(wait) is int and remaining > 0 and not out.get("after_wait"):
            print(f"  {out.get('detail')} Asking again in {min(wait, int(remaining)) or 1}s.")
            time.sleep(max(1, min(wait, remaining)))
            continue
        if out.get("remedy"):
            print(f"  remedy: {out['remedy']}", file=sys.stderr)
        return 4


def cmd_deploy(args, cfg) -> int:
    """Deploy one commit once ACP allows it. Vercel: ACP creates the deployment (production ships a merged commit
    with green CI; --preview ships a pushed branch). Railway: ACP checks the merged commit, then this deploys a
    clean checkout of it, so what ships is exactly what ACP checked, never uncommitted files."""
    git("fetch", "-q", "origin")
    default = (git("symbolic-ref", "--quiet", "refs/remotes/origin/HEAD").stdout.strip().rsplit("/", 1)[-1]
               or "main")
    if (args.preview or args.rebuild) and args.provider != "vercel":
        print("--preview and --rebuild are for vercel only", file=sys.stderr)
        return 2
    branch = git("branch", "--show-current").stdout.strip() if args.preview else default
    if args.preview and not branch:
        print("--preview deploys a branch: check one out (a detached HEAD names none)", file=sys.stderr)
        return 2
    rev = args.rev or ("HEAD" if args.preview else f"origin/{default}")
    sha = git("rev-parse", "--verify", "--quiet", f"{rev}^{{commit}}").stdout.strip()
    if not sha:
        print(f"no such revision: {rev}", file=sys.stderr)
        return 2
    ref = f"refs/heads/{branch}"
    target = "preview" if args.preview else "production"
    summary = args.summary or f"acp deploy {args.provider} {target} {sha[:12]} from {branch}"
    if args.provider == "vercel":
        if args.preview and remote_sha(ref) != sha:
            print(f"push {branch} first: Vercel builds {sha[:12]} from GitHub, and origin/{branch} is not at it",
                  file=sys.stderr)
            return 2
        if args.dry_run:
            print(f"would: ask ACP to deploy {sha[:12]} of {branch} to Vercel {target} (POST /internal/deploy), "
                  f"waiting up to {args.wait_minutes} minutes for its CI")
            return 0
        return deploy_vercel(cfg, sha, target, ref, summary, args.wait_minutes, args.rebuild)
    trigger = "railway_up"
    if args.dry_run:
        print(f"would: ask ACP for hosted_build ({trigger}) of {sha[:12]} on {default}, waiting up to "
              f"{args.wait_minutes} minutes for its CI; then run "
              + " ".join(railway_command(Path("<clean checkout>"), args)))
        return 0
    deadline = time.monotonic() + args.wait_minutes * 60
    while True:
        code, decision, err = run_acp("authorize", "--action", "hosted_build", "--trigger", trigger, "--ref", ref,
                                      "--new-sha", sha, "--reason", summary, "--summary", summary,
                                      "--provenance", "interactive_user")
        print(f"  hosted_build {args.provider} {sha[:12]}: {decision.get('decision')} {decision.get('reason')} "
              f"{decision.get('request_id')}")
        if code == 0:
            print_notes(decision, False)
            break
        wait = decision.get("retry_after")
        remaining = deadline - time.monotonic()
        # Wait out pending CI only when nothing refuses the deploy after it (after_wait).
        if decision.get("reason") == "CI_PENDING" and type(wait) is int and remaining > 0 \
                and not decision.get("after_wait"):
            print(f"  {decision.get('detail')} Asking again in {min(wait, int(remaining)) or 1}s.")
            time.sleep(max(1, min(wait, remaining)))
            continue
        print_notes(decision, True)
        for line in err.strip().splitlines()[-3:]:
            print(f"  {line}", file=sys.stderr)
        remedy = (decision.get("gateway_decision") or {}).get("remedy") or decision.get("remedy")
        if remedy:
            print(f"  remedy: {remedy}", file=sys.stderr)
        return 4
    scratch = Path(tempfile.mkdtemp(prefix=f"acp-deploy-{sha[:12]}-"))
    checkout = scratch / "src"
    try:
        added = git("worktree", "add", "--detach", "-q", str(checkout), sha)
        if added.returncode != 0:
            print(f"  could not check out {sha[:12]}: {added.stderr.strip()[:300]}", file=sys.stderr)
            return 5
        deployed = subprocess.run(railway_command(checkout, args), cwd=str(root()))
        if deployed.returncode != 0:
            print(f"  {args.provider} deploy of {sha[:12]} failed (exit {deployed.returncode})", file=sys.stderr)
            return 5
        print(f"  deployed {sha[:12]} to {args.provider}")
        return 0
    finally:
        shutil.rmtree(scratch, ignore_errors=True)
        git("worktree", "prune")


# ------------------------------------------------------------------ record

def cmd_record(args, cfg) -> int:
    path = local_log()
    entries = []
    if path.exists():
        for line in path.read_text(encoding="utf-8").splitlines():
            try:
                entries.append(json.loads(line))
            except ValueError:
                continue
    if args.list or not (args.request_id or args.all):
        for entry in entries[-args.limit:]:
            print(f"{entry.get('observedAt', '')[:19]}  {entry.get('request_id') or '-':<16}  "
                  f"{entry.get('decision') or '-':<6} {entry.get('action') or '-':<26} "
                  f"{(entry.get('context') or {}).get('ref') or ''}")
        if not entries:
            print("no decisions logged on this machine yet")
        return 0
    chosen = entries if args.all else [e for e in entries if e.get("request_id") in set(args.request_id)]
    if not chosen:
        print("no matching decisions", file=sys.stderr)
        return 2
    ledger = acp_paths.records_dir(root()) / "evidence.jsonl"
    ledger.parent.mkdir(parents=True, exist_ok=True)
    known = ledger.read_text(encoding="utf-8") if ledger.exists() else ""
    added = 0
    with ledger.open("a", encoding="utf-8") as handle:
        for entry in chosen:
            if entry.get("request_id") and entry["request_id"] in known:
                continue
            handle.write(json.dumps({"gate": "acp-decision", "type": "acp_authorization",
                                     "disposition": "Observed", **entry}, sort_keys=True) + "\n")
            added += 1
    print(f"added {added} decision(s) to {ledger.relative_to(root())}; commit it with your next change")
    return 0


# ------------------------------------------------------------------ doctor

def cmd_doctor(args, cfg) -> int:
    local_fixes(args, cfg)
    if args.fix:
        cfg = acp.settings()
    checks = DoctorChecks(cfg, args.offline)
    checks.run()
    checks.print(cfg)
    return 0 if checks.passed() else 1


def local_fixes(args, cfg) -> None:
    project = root()
    fixes = []
    gitignore = project / ".gitignore"
    existing = gitignore.read_text(encoding="utf-8").splitlines() if gitignore.exists() else []
    if git("check-ignore", "-q", ".agents/acp/acp").returncode == 0 or any(
            line not in existing for line in GITIGNORE_LOCAL):
        fixes.append(("keep .agents/ tracked and per-machine state ignored in .gitignore", lambda: append_gitignore(gitignore, existing)))
    tool = project / ".agents/bootstrap/scripts/gen-context.py"
    if tool.exists() and subprocess.run([sys.executable, str(tool), "--check"], cwd=project,
                                        capture_output=True).returncode != 0:
        fixes.append(("regenerate the compiled context", lambda: subprocess.run([sys.executable, str(tool)], cwd=project)))
    if tool.exists():
        hooks = git("rev-parse", "--git-path", "hooks").stdout.strip()
        hook = (project / hooks if hooks and not Path(hooks).is_absolute() else Path(hooks or ".git/hooks")) / "pre-commit"
        if not hook.exists():
            fixes.append(("install the pre-commit hook that keeps the context lock current",
                          lambda: subprocess.run([sys.executable, str(tool), "--install-hook"], cwd=project)))
    if deploy_indicators() and not cfg.get("auto_deploy"):
        fixes.append(("declare that main deploys production (autoDeploy)", lambda: declare_auto_deploy()))
    for label, apply in fixes:
        if not args.fix:
            print(f"would: {label}")
            continue
        if not args.yes and input(f"{label}? [Y/n] ").strip().lower() in ("n", "no"):
            continue
        apply()
        print(f"done: {label}")
    if fixes and not args.fix:
        print("pass --fix to apply (each is asked; --yes applies all)")


# The guards the harness installer wires into the agent's settings file (harness/install.py WANTED).
HARNESS_GUARDS = ("push_guard.py", "build_guard.py", "subagent_guard.py", "secret_guard.py")
HARNESS_INSTALL = "python3 ~/Projects/_formal-project-bootstrap/harness/install.py"
WORKFLOW_TRIGGER_FILTERS = {"push": ("branches", "branches-ignore", "tags", "tags-ignore", "paths", "paths-ignore"),
                            "pull_request": ("branches", "branches-ignore", "paths", "paths-ignore")}
CONCURRENCY_YAML = ("concurrency:\n  group: ${{ github.workflow }}-${{ github.ref }}\n"
                    "  cancel-in-progress: true")
TRIGGER_YAML = ("on:\n  push:\n    branches: [main]\n  pull_request:\n"
                "    paths-ignore: ['**.md', 'docs/**']")
PRUNE_DIRS = {"node_modules", ".git", "target", "dist", "build", ".next", ".turbo", "_worktrees"}


def one_line(text: object, limit: int = 300) -> str:
    return " ".join(str(text).split())[:limit]


def yaml_lines(text: str) -> list[tuple[int, str]]:
    """(indent, content) of each significant line: blank lines and comments are left out."""
    out = []
    for raw in text.splitlines():
        stripped = raw.strip()
        if stripped and not stripped.startswith("#"):
            out.append((len(raw) - len(raw.lstrip(" ")), stripped))
    return out


def yaml_key(content: str) -> tuple[str, str] | None:
    match = re.match(r"""^["']?([A-Za-z0-9_.-]+)["']?\s*:(?:\s+(.*)|$)""", content)
    return (match.group(1), (match.group(2) or "").split(" #")[0].strip()) if match else None


def yaml_children(lines: list[tuple[int, str]], index: int) -> list[tuple[int, str]]:
    """The lines nested under lines[index]."""
    indent, out = lines[index][0], []
    for line in lines[index + 1:]:
        if line[0] <= indent:
            break
        out.append(line)
    return out


def workflow_issues(text: str) -> list[tuple[str, str, str]]:
    """(level, problem, fix) for one workflow file: concurrency, job timeouts and trigger filters."""
    lines = yaml_lines(text)
    top = {key[0]: i for i, (indent, content) in enumerate(lines)
           if indent == 0 and (key := yaml_key(content))}
    issues: list[tuple[str, str, str]] = []
    jobs = {}
    if "jobs" in top:
        body = yaml_children(lines, top["jobs"])
        if body:
            job_indent = body[0][0]
            starts = [i for i, (indent, content) in enumerate(body) if indent == job_indent and yaml_key(content)]
            for n, start in enumerate(starts):
                end = starts[n + 1] if n + 1 < len(starts) else len(body)
                block = body[start + 1:end]
                child_indent = block[0][0] if block else job_indent + 2
                children = {key[0] for indent, content in block
                            if indent == child_indent and (key := yaml_key(content))}
                jobs[yaml_key(body[start][1])[0]] = children
    if "concurrency" not in top and not any("concurrency" in children for children in jobs.values()):
        issues.append(("FAIL", "no concurrency group, so a superseded run keeps using minutes",
                       "add at the top level:\n" + CONCURRENCY_YAML))
    for job, children in jobs.items():
        if "timeout-minutes" not in children and "uses" not in children:
            issues.append(("FAIL", f"job {job!r} has no timeout-minutes",
                           f"add under jobs.{job}:\n  timeout-minutes: 10"))
    on_key = next((name for name in ("on", "true") if name in top), None)
    triggers: dict[str, bool] = {}          # event -> has a branch, tag or path filter
    if on_key:
        index = top[on_key]
        inline = yaml_key(lines[index][1])[1]
        if inline:
            for event, filters in WORKFLOW_TRIGGER_FILTERS.items():
                if re.search(rf"\b{event}\b", inline):
                    flow = re.search(rf"\b{event}\s*:\s*\{{([^}}]*)\}}", inline)
                    triggers[event] = bool(flow and any(name in flow.group(1) for name in filters))
        else:
            body = yaml_children(lines, index)
            for n, (indent, content) in enumerate(body):
                if indent != body[0][0]:
                    continue
                key = yaml_key(content)
                event = key[0] if key else content.lstrip("- ").strip()
                if event not in WORKFLOW_TRIGGER_FILTERS:
                    continue
                nested = {k[0] for i, c in yaml_children(body, n) if (k := yaml_key(c))}
                triggers[event] = bool(nested & set(WORKFLOW_TRIGGER_FILTERS[event])) or bool(
                    key and key[1].startswith("{") and any(name in key[1] for name in WORKFLOW_TRIGGER_FILTERS[event]))
    if triggers.get("push") is False:
        issues.append(("FAIL", "runs on a push to every branch",
                       "restrict the triggers, for example:\n" + TRIGGER_YAML))
    if triggers.get("pull_request") is False:
        issues.append(("WARN", "runs on every pull request, docs-only changes included",
                       "add a path filter, for example:\n" + TRIGGER_YAML))
    return issues


class DoctorChecks:
    """The adoption check: every item is PASS, WARN or FAIL, and every gap names its fix."""

    def __init__(self, cfg: dict, offline: bool):
        self.cfg, self.offline = cfg, offline
        self.items: list[tuple[str, str, str, list[str]]] = []

    def add(self, level: str, code: str, message: str, *fixes: str) -> None:
        self.items.append((level, code, one_line(message, 600), [fix for fix in fixes if fix]))

    def passed(self) -> bool:
        return all(level == "PASS" for level, *_ in self.items)

    def print(self, cfg: dict) -> None:
        for level, code, message, fixes in self.items:
            print(acp.scrub(f"{level} {code} {message}", cfg))
            for fix in fixes:
                first, *rest = fix.splitlines()
                print(acp.scrub(f"     fix: {first}", cfg))
                for line in rest:
                    print(acp.scrub(f"          {line}", cfg))
        failing = sum(level == "FAIL" for level, *_ in self.items)
        warning = sum(level == "WARN" for level, *_ in self.items)
        print("doctor: all checks pass" if self.passed() else f"doctor: {failing} failing, {warning} to review")

    def run(self) -> None:
        self.profile()
        self.registry()
        self.accounts()
        if not self.offline:
            self.readiness()
            self.coverage()
        self.harness()
        self.register()
        self.vercel()
        self.workflows()
        if not self.offline:
            self.protection()

    def profile(self) -> None:
        path, profile = read_profile()
        label = str(path.relative_to(root())) if path.is_relative_to(root()) else str(path)
        provider = profile.get("authorizationProvider") if isinstance(profile.get("authorizationProvider"), dict) else {}
        if not profile or provider.get("name") != "acp-gateway":
            self.add("FAIL", "D001", f"{label} does not bind acp-gateway as the authorization provider",
                     ".agents/acp/acp init")
        elif not isinstance(provider.get("gatewayEndpointSet"), str) or not provider["gatewayEndpointSet"]:
            self.add("FAIL", "D001", f"{label} has no authorizationProvider.gatewayEndpointSet",
                     ".agents/acp/acp init (writes gatewayEndpointSet: \"production\"), or set it to the name of a "
                     "set in the machine endpoint registry")
        else:
            self.add("PASS", "D001", f"{label} selects endpoint set {provider['gatewayEndpointSet']!r}")

    def registry(self) -> None:
        cfg = self.cfg
        if cfg.get("endpoint_problems"):
            name = cfg.get("endpoint_set") or "production"
            self.add("FAIL", "D002", "; ".join(cfg["endpoint_problems"]),
                     f".agents/acp/acp endpoints configure --set-name {name} --shared-state-id <id> "
                     "--endpoint <name> <https-url> <ACP_GATEWAY_TOKEN account> [--endpoint ...]")
        else:
            names = ", ".join(spec["name"] for spec in cfg.get("endpoint_specs", []))
            self.add("PASS", "D002", f"registry {cfg.get('machine_registry_path')} has set "
                     f"{cfg.get('endpoint_set')!r}: {names}")

    def accounts(self) -> None:
        cfg = self.cfg
        specs = cfg.get("endpoint_specs") or []
        if not specs:
            self.add("WARN", "D003", "credentials not checked: no endpoint set could be read (D002)")
            return
        missing = set(cfg.get("missing_accounts") or [])
        sources = {item["name"]: item["token_source"] for item in cfg.get("endpoints", [])}
        for spec in specs:
            account = spec["keychain_account"]
            if account in missing:
                self.add("FAIL", "D003", f"endpoint {spec['name']}: no credential for account {account}",
                         f".agents/acp/acp login --account {account} (stores it in the macOS Keychain; elsewhere "
                         f"set {account} in the environment)")
            else:
                self.add("PASS", "D003", f"endpoint {spec['name']}: credential present ({sources.get(spec['name'])})")

    def readiness(self) -> None:
        specs = self.cfg.get("endpoint_specs") or []
        if not specs:
            self.add("WARN", "D004", "endpoints not probed: no endpoint set could be read (D002)")
        for spec in specs:
            name, expected = spec["name"], spec.get("state_authority_id")
            try:
                status, body = acp.probe_ready({"name": name, "url": spec["url"]})
            except acp.Unreachable as exc:
                self.add("FAIL", "D004", f"endpoint {name} {spec['url']}: /ready is unreachable ({exc})",
                         "retry (a cold endpoint takes a few seconds); if it stays down the ACP operator inspects "
                         "the deployment, and protected effects stay blocked until it answers")
                continue
            if not (status == 200 and isinstance(body, dict) and body.get("status") == "ready"
                    and body.get("storage") == "postgres"):
                self.add("FAIL", "D004", f"endpoint {name}: /ready answered HTTP {status} and is not ready on PostgreSQL",
                         "the ACP operator inspects the gateway's runtime and storage logs")
                continue
            reported = body.get("state_authority_id")
            problem = acp.state_identity_problem(reported, expected) if expected else None
            if not problem:
                self.add("PASS", "D004", f"endpoint {name}: ready on PostgreSQL"
                         + (f", state authority {expected}" if expected else ""))
            elif not reported:
                self.add("FAIL", "D004", f"endpoint {name}: {problem}",
                         f"the ACP operator sets ACP_SHARED_STATE_ID={expected} on that host and redeploys")
            else:
                self.add("FAIL", "D004", f"endpoint {name}: {problem}",
                         "the ACP operator confirms which database this endpoint uses; correct the registry only if "
                         "its stateAuthorityId is wrong (.agents/acp/acp endpoints configure --replace-set ...)")

    def coverage(self) -> None:
        cfg = self.cfg
        if cfg.get("endpoint_problems") or not cfg.get("endpoints"):
            self.add("WARN", "D005", "enrollment not checked: no endpoint with a credential (D002, D003)")
            return
        if not (cfg.get("owner") and cfg.get("name")):
            self.add("FAIL", "D005", "repository owner/name unknown (no origin remote)",
                     "git remote add origin https://github.com/OWNER/NAME.git, then .agents/acp/acp init")
            return
        repository = f"{cfg['owner']}/{cfg['name']}"
        status, body = gateway(cfg, "/internal/coverage?" + urlencode({"owner": cfg["owner"], "name": cfg["name"]}))
        if status is None:
            self.add("WARN", "D005", f"enrollment not checked: {body}", "retry once the gateway answers (D004)")
        elif status == 404:
            self.add("WARN", "D005", "enrollment not checked: this gateway is too old for the coverage check "
                     "(no /internal/coverage)", "the ACP operator redeploys acp-gateway at a version that has it")
        elif status == 401:
            self.add("FAIL", "D005", "the gateway rejected the credential for the coverage check",
                     ".agents/acp/acp login")
        elif status != 200 or not isinstance(body, dict):
            self.add("WARN", "D005", f"enrollment not checked: the gateway answered HTTP {status}")
        else:
            self.enrollment(repository, body)

    def enrollment(self, repository: str, body: dict) -> None:
        enroll = one_line(body.get("enroll_command") or
                          f"the repository owner runs (acp-gateway) scripts/policy-admin.py enroll {repository} --apply")
        register = ".agents/acp/acp init (ACP registers the repository, or says why not)"
        projects = [item for item in body.get("projects") or [] if isinstance(item, dict)]
        if body.get("governed") is not True:
            self.add("FAIL", "D005", f"no ACP policy governs {repository}; protected actions are refused", register)
        gaps = 0
        for item in projects:
            state = item.get("status")
            if state == "METERED":
                continue
            gaps += 1
            label = f"{item.get('provider')} project {item.get('name') or item.get('project_id')}"
            linked = item.get("linked_repository")
            fix = one_line(item.get("command") or enroll)
            level = "FAIL" if state in ("UNMETERED_GOVERNED", "UNGOVERNED", "MISLINKED") else "WARN"
            self.add(level, "D005", f"{label} is {one_line(state)}" + (f" (linked to {one_line(linked)})" if linked else ""),
                     fix)
        if body.get("governed") is True and not gaps:
            self.add("PASS", "D005", f"{repository} is governed and "
                     + (f"{len(projects)} provider project(s) are metered" if projects else "no provider project builds it"))

    def harness(self) -> None:
        # The installer records where it put the guards (harness.json beside the endpoint registry);
        # HARNESS_HOME and HARNESS_SETTINGS override it.
        try:
            record = json.loads(acp_endpoint_registry.registry_path(dict(os.environ)).with_name("harness.json")
                                .read_text(encoding="utf-8"))
        except (OSError, ValueError, acp_endpoint_registry.EndpointRegistryError):
            record = {}
        record = record if isinstance(record, dict) else {}
        hooks_dir = os.environ.get("HARNESS_HOME") or record.get("hooks")
        settings_file = os.environ.get("HARNESS_SETTINGS") or record.get("settings")
        if not (isinstance(hooks_dir, str) and hooks_dir and isinstance(settings_file, str) and settings_file):
            self.add("FAIL", "D006", "no harness is recorded on this machine (harness.json beside the endpoint "
                     "registry, or HARNESS_HOME and HARNESS_SETTINGS)",
                     f"{HARNESS_INSTALL} --dry-run, then without --dry-run (from the main bootstrap checkout)")
            return
        hooks = Path(hooks_dir).expanduser()
        try:
            wired = json.dumps(json.loads(Path(settings_file).expanduser().read_text(encoding="utf-8")).get("hooks", {}))
        except (OSError, ValueError, AttributeError):
            wired = ""
        missing = [name for name in HARNESS_GUARDS if name not in wired or not (hooks / name).exists()]
        if missing:
            self.add("FAIL", "D006", f"harness hooks not installed: {', '.join(missing)}",
                     f"{HARNESS_INSTALL} --dry-run, then without --dry-run (from the main bootstrap checkout)")
        else:
            self.add("PASS", "D006", "push, build, subagent and secret guards are installed")

    def register(self) -> None:
        reg = Path(os.environ.get("HARNESS_REG") or Path.home() / "Projects/_worktrees/.register/reg").expanduser()
        install = f"{HARNESS_INSTALL} (links the register to harness/reg)"
        if not reg.exists():
            self.add("FAIL", "D007", f"the register is not at {reg}", install)
            return
        try:
            result = subprocess.run([str(reg), "status"], capture_output=True, text=True, timeout=30)
        except (OSError, subprocess.SubprocessError) as exc:
            self.add("FAIL", "D007", f"reg status could not run ({type(exc).__name__})", install)
            return
        if result.returncode == 0:
            self.add("PASS", "D007", "the register answers (reg status exit 0)")
        else:
            lines = (result.stdout + result.stderr).strip().splitlines()
            self.add("FAIL", "D007", f"reg status exited {result.returncode}: {lines[0] if lines else 'no output'}",
                     "run `reg status` and follow what it prints")

    def files(self, name: str) -> list[Path]:
        found = []
        for dirpath, dirnames, filenames in os.walk(root()):
            depth = Path(dirpath).relative_to(root()).parts
            dirnames[:] = [] if len(depth) >= 3 else [d for d in dirnames if d not in PRUNE_DIRS]
            if name in filenames:
                found.append(Path(dirpath) / name)
        return sorted(found)

    def vercel(self) -> None:
        configs = self.files("vercel.json")
        if not configs:
            self.add("PASS", "D008", "no vercel.json: Vercel builds are configured outside this tree")
        for path in configs:
            label = str(path.relative_to(root()))
            try:
                config = json.loads(path.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                self.add("FAIL", "D008", f"{label} is not valid JSON", f"fix the JSON in {label}")
                continue
            git_config = config.get("git") if isinstance(config, dict) and isinstance(config.get("git"), dict) else {}
            enabled = git_config.get("deploymentEnabled", True)
            restricted = (isinstance(config, dict) and bool(config.get("ignoreCommand"))) or enabled is False or (
                isinstance(enabled, dict) and False in enabled.values())
            if restricted:
                self.add("PASS", "D008", f"{label} limits which branches Vercel builds")
            else:
                self.add("WARN", "D008", f"{label} lets every pushed branch build on Vercel",
                         f"in {label} turn git deploys off, so deploys run on request through the CLI ACP meters:\n"
                         '  "git": { "deploymentEnabled": false }\n'
                         "or build only main:\n"
                         '  "ignoreCommand": "[ \\"$VERCEL_GIT_COMMIT_REF\\" != \\"main\\" ]"')

    def workflows(self) -> None:
        folder = root() / ".github" / "workflows"
        files = sorted(folder.glob("*.y*ml")) if folder.is_dir() else []
        if not files:
            self.add("PASS", "D009", "no GitHub Actions workflows")
        for path in files:
            label = str(path.relative_to(root()))
            try:
                issues = workflow_issues(path.read_text(encoding="utf-8"))
            except (OSError, UnicodeError):
                self.add("FAIL", "D009", f"{label} could not be read", f"check the permissions of {label}")
                continue
            if not issues:
                self.add("PASS", "D009", f"{label}: concurrency, job timeouts and trigger filters are set")
                continue
            level = "FAIL" if any(item[0] == "FAIL" for item in issues) else "WARN"
            self.add(level, "D009", f"{label}: " + "; ".join(item[1] for item in issues),
                     *(f"{label}, {item[2]}" for item in issues))


    def protection(self) -> None:
        if not (self.cfg.get("owner") and self.cfg.get("name")):
            self.add("WARN", "D010", "branch protection not checked: repository owner/name unknown (D005)")
            return
        state, detail = branch_protection(f"{self.cfg['owner']}/{self.cfg['name']}")
        if state == "UNKNOWN":
            self.add("WARN", "D010", f"branch protection not checked: {detail}", "gh auth status")
        elif state == "PROTECTED":
            self.add("PASS", "D010", detail)
        else:
            self.add("FAIL", "D010", f"{detail} on GitHub", ".agents/acp/acp protect-branch --apply")


def append_gitignore(path: Path, existing: list[str]) -> None:
    additions = [line for line in (*GITIGNORE_LOCAL, *GITIGNORE_KEEP) if line not in existing]
    if additions:
        path.write_text("\n".join(existing + ["", "# ACP: per-machine state stays out; .agents/ stays in",
                                              *additions]) + "\n", encoding="utf-8")


def declare_auto_deploy() -> None:
    path, profile = read_profile()
    provider = profile.setdefault("authorizationProvider", {})
    provider["autoDeploy"] = [{"ref": "refs/heads/main", "environment": "production"}]
    path.write_text(json.dumps(profile, indent=2) + "\n", encoding="utf-8")


# ------------------------------------------------------------------ uninstall

def cmd_uninstall(args, cfg) -> int:
    project = root()
    client = project / ".agents/acp"
    path, profile = read_profile()
    governed = None
    if cfg.get("owner") and cfg.get("endpoints") and not cfg.get("endpoint_problems"):
        status, body = gateway(cfg, "/notice?" + urlencode({"owner": cfg["owner"], "name": cfg["name"]}), auth=False)
        governed = isinstance(body, dict) and body.get("governed") is True
    plan = [f"move {client.relative_to(project)}/ to .agents/.upgrades/acp-removed-<time>/ (a backup, git-ignored)",
            f"set {path.relative_to(project)} authorizationProvider to {{\"name\": \"none\"}}",
            "keep .agents/records/ and every decision already recorded"]
    print("ACP uninstall " + ("plan:" if not args.apply else "steps:"))
    for line in plan:
        print(f"  - {line}")
    if governed:
        print(f"warning: a policy still governs {cfg['owner']}/{cfg['name']} on the gateway, so ACP keeps refusing "
              "protected actions there. The repository owner removes it with (acp-gateway) "
              f"scripts/policy-admin.py unregister {cfg['owner']}/{cfg['name']} --apply")
    if not args.apply:
        print("dry run: pass --apply to uninstall")
        return 0
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    backup = project / ".agents/.upgrades" / f"acp-removed-{stamp}"
    backup.parent.mkdir(parents=True, exist_ok=True)
    if profile:
        profile["authorizationProvider"] = {"name": "none", "removedAt": datetime.now(timezone.utc).isoformat()}
        path.write_text(json.dumps(profile, indent=2) + "\n", encoding="utf-8")
    if client.exists():
        shutil.move(str(client), str(backup))
    print(f"uninstalled; the client is kept at {backup.relative_to(project)} until you delete it. "
          ".agents/acp/acp logout is no longer available, so remove the Keychain item with "
          f"security delete-generic-password -s '{acp.KEYCHAIN_SERVICE}' -a {keychain_account(cfg)}")
    return 0


# ------------------------------------------------------------------ ci

# GitHub-hosted runner labels, the name shown for them, and the minute multiplier GitHub bills them at.
RUNNERS = (("macos", "macOS", 10), ("windows", "Windows", 2), ("ubuntu", "Linux", 1), ("self-hosted", "self-hosted", 0))
TRIGGER_NAMES = {"workflow_dispatch": "by hand", "pull_request": "pull request", "pull_request_target":
                 "pull request (target)", "workflow_call": "called by another workflow", "merge_group": "merge queue",
                 "deployment_status": "deployment status", "repository_dispatch": "API dispatch"}


def unquote(value: str) -> str:
    value = value.strip()
    return value[1:-1] if len(value) >= 2 and value[0] == value[-1] and value[0] in "'\"" else value


def runner_of(value: str) -> tuple[str, int | None]:
    """(label, billed-minute multiplier) for a runs-on value; None when it is unknown or chosen at run time."""
    lowered = value.lower()
    if "${{" in lowered:
        return "chosen at run time", None
    for key, label, rate in RUNNERS:
        if key in lowered:
            return label, rate
    return value or "unknown", None


def block_values(lines: list[tuple[int, str]], index: int) -> str:
    """An inline value, or the `- item` lines nested under lines[index], as one short string."""
    inline = yaml_key(lines[index][1])[1]
    if inline.startswith("[") and inline.endswith("]"):
        return ", ".join(unquote(item) for item in inline[1:-1].split(",") if item.strip())
    if inline:
        return unquote(inline)
    items = [unquote(content[1:].strip()) for _, content in yaml_children(lines, index) if content.startswith("-")]
    return ", ".join(items)


def workflow_info(path: str, text: str) -> dict:
    """What one workflow file says about itself: name, purpose, triggers, inputs and jobs."""
    about: list[str] = []
    for raw in text.splitlines():
        stripped = raw.strip()
        if stripped.startswith("#"):
            about.append(stripped.lstrip("#").strip())
        elif stripped or about:
            break
    lines = yaml_lines(text)
    top = {key[0]: i for i, (indent, content) in enumerate(lines) if indent == 0 and (key := yaml_key(content))}
    name = unquote(yaml_key(lines[top["name"]][1])[1]) if "name" in top else Path(path).stem
    triggers: list[tuple[str, str]] = []
    inputs: dict[str, dict] = {}
    on_key = next((key for key in ("on", "true") if key in top), None)
    if on_key:
        inline = yaml_key(lines[top[on_key]][1])[1]
        if inline:
            triggers = [(event, "") for event in re.findall(r"[a-z_]+", inline)]
        else:
            body = yaml_children(lines, top[on_key])
            for n, (indent, content) in enumerate(body):
                if indent != body[0][0]:
                    continue
                key = yaml_key(content)
                event = key[0] if key else content.lstrip("- ").strip()
                nested = yaml_children(body, n)
                filters = []
                if nested:
                    child = nested[0][0]
                    for m, (i, c) in enumerate(nested):
                        k = yaml_key(c)
                        if i == child and k and event != "workflow_dispatch":
                            filters.append(f"{k[0]}: {block_values(nested, m)}" if event != "schedule" else "")
                        elif i == child and c.startswith("-") and event == "schedule":
                            filters.append(unquote(c.split("cron:", 1)[-1]))
                    if event == "workflow_dispatch":
                        spot = next((m for m, (i, c) in enumerate(nested)
                                     if i == child and (yaml_key(c) or ("",))[0] == "inputs"), None)
                        if spot is not None:
                            fields = yaml_children(nested, spot)
                            for m, (i, c) in enumerate(fields):
                                if i == fields[0][0] and (k := yaml_key(c)):
                                    spec = {}
                                    props = yaml_children(fields, m)
                                    for p, (pi, pc) in enumerate(props):
                                        if pi == props[0][0] and (pk := yaml_key(pc)):
                                            spec[pk[0]] = block_values(props, p)
                                    inputs[k[0]] = spec
                triggers.append((event, "; ".join(f for f in filters if f)))
    jobs: list[dict] = []
    if "jobs" in top:
        body = yaml_children(lines, top["jobs"])
        for n, (indent, content) in enumerate(body):
            if not body or indent != body[0][0] or not (key := yaml_key(content)):
                continue
            fields = yaml_children(body, n)
            props = {}
            for m, (i, c) in enumerate(fields):
                if fields and i == fields[0][0] and (k := yaml_key(c)):
                    props[k[0]] = block_values(fields, m)
            timeout = props.get("timeout-minutes", "")
            jobs.append({"id": key[0], "runner": props.get("runs-on", ""), "uses": props.get("uses", ""),
                         "timeout": int(timeout) if timeout.isdigit() else None,
                         "if": props.get("if", "").replace("${{", "").replace("}}", "").strip()})
    return {"path": path, "file": Path(path).name, "name": name, "about": " ".join(about),
            "triggers": triggers, "inputs": inputs, "jobs": jobs,
            "manual": any(event == "workflow_dispatch" for event, _ in triggers)}


def gh_text(*args: str) -> str | None:
    try:
        result = subprocess.run(["gh", *args], capture_output=True, text=True, timeout=30)
    except (OSError, subprocess.TimeoutExpired):
        return None
    return result.stdout if result.returncode == 0 else None


def ci_repository(args, cfg) -> tuple[str, str, str]:
    """(owner, name, ref) for `acp ci`: --repo, else this project's repository; ref defaults to the default branch."""
    if args.repo:
        owner, _, name = args.repo.partition("/")
        default = (gh_text("api", f"repos/{owner}/{name}", "-q", ".default_branch") or "").strip() or "main"
        return owner, name, args.ref or default
    git("fetch", "-q", "origin")
    default = (git("symbolic-ref", "--quiet", "refs/remotes/origin/HEAD").stdout.strip().rsplit("/", 1)[-1]
               or "main")
    return cfg.get("owner") or "", cfg.get("name") or "", args.ref or default


def ci_workflows(args, owner: str, name: str, ref: str) -> list[dict]:
    """Every .github/workflows file on `ref`: from the local clone of this project, or through gh for --repo."""
    found = []
    if args.repo:
        listing = gh_text("api", f"repos/{owner}/{name}/contents/.github/workflows?ref={ref}", "-q",
                          '.[] | select(.name | test("\\\\.ya?ml$")) | .path')
        for path in (listing or "").split():
            text = gh_text("api", f"repos/{owner}/{name}/contents/{path}?ref={ref}", "-H",
                           "Accept: application/vnd.github.raw")
            if text is not None:
                found.append(workflow_info(path, text))
        return found
    tree = f"origin/{ref}" if git("rev-parse", "--verify", "--quiet", f"origin/{ref}").returncode == 0 else "HEAD"
    for path in git("ls-tree", "--name-only", tree, ".github/workflows/").stdout.split():
        if path.endswith((".yml", ".yaml")):
            found.append(workflow_info(path, git("show", f"{tree}:{path}").stdout))
    return found


def summary_of(text: str, limit: int = 200) -> str:
    """The first sentences of a file's header comment, cut at a word, never mid-word."""
    text = one_line(text, 10_000)
    if len(text) <= limit:
        return text
    cut = text[:limit]
    end = max(cut.rfind(". "), cut.rfind(": "))
    return cut[:end + 1] if end >= limit // 2 else cut.rsplit(" ", 1)[0] + " …"


def cost_line(flow: dict, visibility: str | None) -> str:
    if visibility == "public":
        return "free on GitHub-hosted standard runners (this repository is public)"
    total, open_ended = 0, []
    for job in flow["jobs"]:
        if job["uses"]:
            continue
        _, rate = runner_of(job["runner"])
        if rate == 0:
            continue
        if job["timeout"] is None or rate is None:
            open_ended.append(job["id"])
        else:
            total += job["timeout"] * rate
    line = (f"up to {total} billed minutes if every job runs to its timeout (Linux 1x, Windows 2x, macOS 10x)"
            if total else "")
    if open_ended:
        line += ("; " if line else "") + (f"cannot be estimated for {', '.join(open_ended)} "
                                          "(no timeout-minutes, or a runner chosen at run time)")
    return line if visibility == "private" else line + "; visibility unknown, so this assumes billed minutes"


# ------------------------------------------------------------------ ci.json: the project's gates

CI_WHEN = ("pull_request", "pre_merge", "release")
CI_RUNNERS = ("linux", "macos", "gpu")
CI_REQUIRES = ("xcode", "simulator", "blender", "adobe", "docker", "cuda")
CI_GATE_FIELDS = {"name", "command", "when", "runner", "timeoutMinutes", "paths", "requires", "secrets"}


def ci_path() -> Path:
    return root() / ".agents" / "project" / "ci.json"


def ci_templates_dir() -> Path:
    return root() / ".agents" / "bootstrap" / "templates" / "ci"


def validate_ci(doc) -> list[str]:
    """Every problem with a ci.json document, field by field (schemas/ci.schema.json, without a dependency)."""
    if not isinstance(doc, dict):
        return ["ci.json must be a JSON object"]
    problems = [f"unknown field {k!r}" for k in sorted(set(doc) - {"formatVersion", "template", "toolchain", "gates"})]
    if doc.get("formatVersion") != 1:
        problems.append("formatVersion must be 1")
    toolchain = doc.get("toolchain", {})
    if not isinstance(toolchain, dict) or set(toolchain) - {"files", "versions"}:
        problems.append("toolchain takes only files and versions")
    else:
        files, versions = toolchain.get("files", []), toolchain.get("versions", {})
        if not isinstance(files, list) or not all(isinstance(f, str) and f for f in files):
            problems.append("toolchain.files must be a list of paths")
        if not isinstance(versions, dict) or not all(isinstance(v, str) and v for v in versions.values()):
            problems.append("toolchain.versions must map tool names to version strings")
    gates = doc.get("gates")
    if not isinstance(gates, list) or not gates:
        return problems + ["gates must be a non-empty list"]
    seen = set()
    for n, gate in enumerate(gates):
        where = f"gates[{n}]"
        if not isinstance(gate, dict):
            problems.append(f"{where} must be an object")
            continue
        where = f"gate {gate.get('name', n)!r}"
        problems += [f"{where}: unknown field {k!r}" for k in sorted(set(gate) - CI_GATE_FIELDS)]
        name = gate.get("name")
        if not isinstance(name, str) or not re.fullmatch(r"[a-z0-9][a-z0-9_-]{0,39}", name):
            problems.append(f"{where}: name must be lowercase letters, digits, - or _, up to 40")
        elif name in seen:
            problems.append(f"{where}: the name is used twice")
        seen.add(name)
        if not isinstance(gate.get("command"), str) or not 1 <= len(gate["command"].strip()) <= 512:
            problems.append(f"{where}: command must be 1 to 512 characters")
        when = gate.get("when")
        if not isinstance(when, list) or not when or any(w not in CI_WHEN for w in when) or len(set(when)) != len(when):
            problems.append(f"{where}: when must list one or more of {', '.join(CI_WHEN)}")
        if gate.get("runner") not in CI_RUNNERS:
            problems.append(f"{where}: runner must be one of {', '.join(CI_RUNNERS)}")
        timeout = gate.get("timeoutMinutes")
        if not isinstance(timeout, int) or isinstance(timeout, bool) or not 1 <= timeout <= 360:
            problems.append(f"{where}: timeoutMinutes must be 1 to 360")
        for key, allowed in (("paths", None), ("requires", CI_REQUIRES), ("secrets", None)):
            value = gate.get(key, [])
            if not isinstance(value, list) or not all(isinstance(v, str) and v for v in value):
                problems.append(f"{where}: {key} must be a list of strings")
            elif allowed and any(v not in allowed for v in value):
                problems.append(f"{where}: requires takes {', '.join(allowed)}")
            elif key == "secrets" and any(not re.fullmatch(r"[A-Z][A-Z0-9_]*", v) for v in value):
                problems.append(f"{where}: secrets are environment names such as NPM_TOKEN")
    return problems


def load_ci() -> tuple[dict | None, list[str]]:
    """(document, problems); (None, []) when the project has no ci.json."""
    path = ci_path()
    if not path.exists():
        return None, []
    try:
        doc = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        return None, [f"ci.json is not valid JSON: {exc}"]
    return doc, validate_ci(doc)


def detect_ci_template(project: Path) -> str:
    """The template that fits the project's stack, from the files it has."""
    def has(*globs):
        return any(any(project.glob(g)) for g in globs)
    if has("*.xcodeproj", "*/*.xcodeproj"):
        return "swift-app"
    if has("Package.swift"):
        return "swift-package"
    if has("Cargo.toml"):
        return "rust"
    if has("package.json"):
        return "node-vercel"
    if has("**/*.cu") or has("pyproject.toml") and "cuda" in (project / "pyproject.toml").read_text(errors="ignore").lower():
        return "gpu"
    if has("pyproject.toml", "requirements.txt", "setup.py"):
        return "python"
    return "docs"


def toolchain_digest(doc: dict | None) -> str | None:
    """The digest of ci.json's declared tool versions, computed exactly as ACP does (record_key("toolchain",
    "name=version", ... sorted)). Toolchain files are part of the tree already; versions of outside tools are not."""
    versions = ((doc or {}).get("toolchain") or {}).get("versions") or {}
    if not isinstance(versions, dict) or not versions:
        return None
    fields = ["toolchain", *sorted(f"{k}={v}" for k, v in versions.items())]
    return hashlib.sha256(json.dumps(fields, separators=(",", ":")).encode()).hexdigest()


def cmd_ci_init(args, cfg) -> int:
    """Write .agents/project/ci.json from the template that fits the stack (or --template)."""
    path = ci_path()
    if path.exists() and not args.force:
        print(f"{path.relative_to(root())} exists; edit it, or pass --force to replace it", file=sys.stderr)
        return 2
    name = args.template or detect_ci_template(root())
    source = ci_templates_dir() / f"{name}.json"
    if not source.exists():
        known = ", ".join(sorted(p.stem for p in ci_templates_dir().glob("*.json")))
        print(f"no template {name!r}; templates: {known}", file=sys.stderr)
        return 2
    path.write_text(source.read_text(encoding="utf-8"), encoding="utf-8")
    print(f"wrote {path.relative_to(root())} from the {name} template; adjust the commands to this project's gate, "
          f"then run `.agents/acp/acp ci validate`")
    return 0


def job_run_steps(text: str) -> dict[str, list[str]]:
    """job id -> its steps' `run:` commands, in order. Only `run:` keys of items under the job's `steps:` count
    (`defaults: run:` is a setting, not a command). A `|` block keeps its lines and a `>` block is folded into one
    line, as YAML reads them. A step runs in the job's or its own `working-directory`, as on GitHub."""
    lines = yaml_lines(text)
    top = {key[0]: i for i, (indent, content) in enumerate(lines) if indent == 0 and (key := yaml_key(content))}
    if "jobs" not in top:
        return {}
    jobs, out = yaml_children(lines, top["jobs"]), {}
    for n, (indent, content) in enumerate(jobs):
        if indent != jobs[0][0] or not yaml_key(content):
            continue
        job_id, steps, workdir, steps_at = yaml_key(content)[0], [], None, None
        body = yaml_children(jobs, n)
        base = body[0][0] if body else 0
        for m, (i, c) in enumerate(body):
            key = yaml_key(c)
            if i != base or not key:
                continue
            if key[0] == "defaults":
                for _, dc in yaml_children(body, m):
                    if (dk := yaml_key(dc)) and dk[0] == "working-directory":
                        workdir = unquote(dk[1])
            elif key[0] == "steps":
                steps_at = m
        items = yaml_children(body, steps_at) if steps_at is not None else []
        groups: list[list[tuple[int, str]]] = []
        for i, c in items:
            if i == items[0][0] and c.startswith("- "):
                groups.append([(i + 2, c[2:].strip())])
            elif groups:
                groups[-1].append((i, c))
        for step in groups:
            command, cwd = None, workdir
            for k, (i, c) in enumerate(step):
                key = yaml_key(c)
                if i != step[0][0] or not key:
                    continue
                if key[0] == "working-directory":
                    cwd = unquote(key[1])
                elif key[0] == "run":
                    value = key[1]
                    if value in ("|", ">", "|-", ">-", "|+", ">+", ""):
                        block = [bc for _, bc in yaml_children(step, k)]
                        command = (" " if value.startswith(">") else "\n").join(block)
                    else:
                        command = unquote(value)
            if command:
                steps.append(f"(cd {shlex.quote(cwd)} && {command})" if cwd else command)
        out[job_id] = steps
    return out


def job_env_expressions(text: str) -> set[str]:
    """Job ids whose `env:` (the job's or a step's) sets a value from a GitHub expression, which a runner outside
    GitHub does not have, so a draft gate from that job needs review."""
    lines = yaml_lines(text)
    top = {key[0]: i for i, (indent, content) in enumerate(lines) if indent == 0 and (key := yaml_key(content))}
    if "jobs" not in top:
        return set()
    jobs, found = yaml_children(lines, top["jobs"]), set()
    for n, (indent, content) in enumerate(jobs):
        if indent != jobs[0][0] or not yaml_key(content):
            continue
        body = yaml_children(jobs, n)
        for m, (_, c) in enumerate(body):
            key = yaml_key(c.removeprefix("- "))
            if key and key[0] == "env" and any("${{" in ec for _, ec in yaml_children(body, m)):
                found.add(yaml_key(content)[0])
    return found


def cmd_ci_migrate(args, cfg) -> int:
    """Draft ci.json gates from .github/workflows: one gate per job that runs commands. Prints the draft for
    review; --write saves it when the project has no ci.json yet. Never touches a workflow."""
    # The checkout's own workflows at HEAD: the draft describes what this branch's CI runs.
    flows = []
    for path in git("ls-tree", "--name-only", "HEAD", ".github/workflows/").stdout.split():
        if path.endswith((".yml", ".yaml")):
            text = git("show", f"HEAD:{path}").stdout
            flows.append((workflow_info(path, text), text))
    gates, skipped = [], []
    for flow, text in flows:
        steps = job_run_steps(text)
        events = {event for event, _ in flow["triggers"]}
        tag_push = all("tags" in f for e, f in flow["triggers"] if e == "push") and "push" in events
        when = sorted(({"pull_request"} if events & {"pull_request", "pull_request_target", "merge_group"} else set())
                      | ({"pre_merge"} if (events & {"workflow_dispatch"} or ("push" in events and not tag_push)
                                           or not events) else set())
                      | ({"release"} if events & {"release"} or tag_push else set()), key=CI_WHEN.index) or ["pre_merge"]
        if "release" in when and not events & {"pull_request", "pull_request_target", "merge_group"}:
            when = ["release"]                       # a release workflow, even one that can also be started by hand
        for job in flow["jobs"]:
            commands = steps.get(job["id"], [])
            if job["uses"] or not commands:
                skipped.append(f"{flow['file']}:{job['id']} (no run steps)")
                continue
            runner = str(job["runner"] or "").lower()
            gates.append({"_env_expressions": job["id"] in job_env_expressions(text),
                          "name": re.sub(r"[^a-z0-9_-]", "-", f"{Path(flow['file']).stem}-{job['id']}".lower())[:40].strip("-"),
                          "_full_length": len("set -e\n" + "\n".join(commands)),
                          "command": ("set -e\n" + "\n".join(commands))[:512],
                          "when": when, "runner": "macos" if "macos" in runner else ("gpu" if "gpu" in runner else "linux"),
                          "timeoutMinutes": job["timeout"] if isinstance(job["timeout"], int) and 1 <= job["timeout"] <= 360 else 30})
    if not gates:
        print("no workflow job with run steps to draft from; start from a template: .agents/acp/acp ci init", file=sys.stderr)
        return 2
    from_env = {g["name"] for g in gates if g.pop("_env_expressions")}
    too_long = {g["name"] for g in gates if g.pop("_full_length") > 512}
    review = [g["name"] for g in gates if "${{" in g["command"] or "GITHUB_" in g["command"] or g["name"] in from_env]
    doc = {"formatVersion": 1, "template": "migrated", "gates": gates}
    text = json.dumps(doc, indent=2) + "\n"
    print(text, end="")
    if skipped:
        print(f"skipped (actions only, no commands to run locally): {', '.join(skipped)}", file=sys.stderr)
    if review:
        print(f"review by hand (GitHub expressions or variables that do not exist locally): {', '.join(review)}",
              file=sys.stderr)
    if too_long:
        print(f"cut at 512 characters, so incomplete (move the steps into a script the gate runs, such as "
              f"scripts/ci/<gate>.sh): {', '.join(sorted(too_long))}", file=sys.stderr)
    if args.write:
        if ci_path().exists():
            print(f"{ci_path().relative_to(root())} exists; not overwritten", file=sys.stderr)
            return 2
        ci_path().write_text(text, encoding="utf-8")
        print(f"wrote {ci_path().relative_to(root())}; review each command against what the workflow ran", file=sys.stderr)
    problems = validate_ci(doc)
    for problem in problems:
        print(f"draft problem: {problem}", file=sys.stderr)
    return 1 if problems else 0


def cmd_ci_queue(args, cfg) -> int:
    """Queue this branch head's gates in ACP for internal runners (POST /internal/ci-jobs/enqueue)."""
    problem = acp.require(cfg, repository=True)
    if problem:
        print(problem, file=sys.stderr)
        return 2
    branch = git("symbolic-ref", "--quiet", "--short", "HEAD").stdout.strip()
    sha = git("rev-parse", "HEAD").stdout.strip()
    if not branch or remote_sha(f"refs/heads/{branch}") != sha:
        print(f"acp ci queue: push {branch or 'the branch'} first; jobs are queued for a branch head on GitHub",
              file=sys.stderr)
        return 2
    body = {"repository": {"owner": cfg["owner"], "name": cfg["name"]}, "ref": f"refs/heads/{branch}", "sha": sha,
            "reason": args.reason or "pull_request"}
    return acp.post(cfg, "/internal/ci-jobs/enqueue", body, args)


def cmd_ci_validate(args, cfg) -> int:
    doc, problems = load_ci()
    if doc is None and not problems:
        print("no .agents/project/ci.json; create one with .agents/acp/acp ci init", file=sys.stderr)
        return 2
    for problem in problems:
        print(f"ci.json: {problem}", file=sys.stderr)
    if not problems:
        print(f"ci.json: {len(doc['gates'])} gate(s) valid: {', '.join(g['name'] for g in doc['gates'])}")
    return 1 if problems else 0


def cmd_ci(args, cfg) -> int:
    """List the workflows a repository has, what starts each one, what it runs on and what a run can cost."""
    if args.ci_command == "run":
        return cmd_ci_run(args, cfg)
    if args.ci_command in ("init", "migrate", "validate", "queue"):
        return {"init": cmd_ci_init, "migrate": cmd_ci_migrate, "validate": cmd_ci_validate,
                "queue": cmd_ci_queue}[args.ci_command](args, cfg)
    owner, name, ref = ci_repository(args, cfg)
    if not owner or not name:
        print("no repository: run inside a project with an origin on GitHub, or pass --repo OWNER/NAME",
              file=sys.stderr)
        return 2
    visibility = (gh_text("api", f"repos/{owner}/{name}", "-q", ".visibility") or "").strip() or None
    flows = ci_workflows(args, owner, name, ref)
    managed = [line.split("\t", 1) for line in (gh_text(
        "api", f"repos/{owner}/{name}/actions/workflows", "-q",
        '.workflows[] | select(.path | startswith(".github/workflows/") | not) | "\\(.name)\\t\\(.path)"') or ""
    ).splitlines() if "\t" in line]
    if args.json:
        print(json.dumps({"repository": f"{owner}/{name}", "ref": ref, "visibility": visibility,
                          "workflows": flows, "github_managed": [{"name": n, "path": p} for n, p in managed]},
                         indent=2))
        return 0
    billing = {"public": "public: GitHub-hosted standard runners are free",
               "private": "private: GitHub-hosted minutes are billed"}.get(visibility or "", "visibility unknown")
    print(f"{owner}/{name} on {ref} ({billing})")
    if not flows:
        print(f"\nNo workflows in .github/workflows/ on {ref}, so nothing here can be started with "
              "`acp ci run` or `gh workflow run`. This repository's checks run locally: use the check its "
              "README or AGENTS.md documents.")
    for flow in flows:
        print(f"\n{flow['name']}  ({flow['path']})")
        if flow["about"]:
            print(f"  about:   {summary_of(flow['about'])}")
        starts = ", ".join(f"{TRIGGER_NAMES.get(event, event)}" + (f" ({detail})" if detail else "")
                           for event, detail in flow["triggers"])
        print(f"  starts:  {starts or 'nothing (no on: triggers found)'}")
        for key, spec in flow["inputs"].items():
            detail = [spec.get("description", "")]
            if spec.get("options"):
                detail.append(f"one of: {spec['options']}")
            if spec.get("required") == "true" and not spec.get("default"):
                detail.append("required")
            default = f" = {spec['default']}" if spec.get("default") else ""
            print(f"  input:   {key}{default}  {'; '.join(d for d in detail if d)}")
        for job in flow["jobs"]:
            if job["uses"]:
                print(f"  job:     {job['id']}: calls {job['uses']}")
                continue
            label, _ = runner_of(job["runner"])
            limit = f", up to {job['timeout']} min" if job["timeout"] is not None else ", no time limit"
            when = f", only if {one_line(job['if'], 80)}" if job["if"] else ""
            print(f"  job:     {job['id']}: {label}{limit}{when}")
        if flow["manual"]:
            print(f"  cost:    {cost_line(flow, visibility)}")
            example = " ".join(f"-f {key}=<value>" for key, spec in flow["inputs"].items()
                               if spec.get("required") == "true" and not spec.get("default"))
            print(f"  run:     acp ci run {Path(flow['file']).stem}" + (f" {example}" if example else "")
                  + (f"   (from a checkout of {owner}/{name})" if args.repo else ""))
        else:
            print("  run:     cannot be started by hand (no workflow_dispatch trigger)")
    for label, path in managed:
        print(f"\n{label}  ({path})\n  managed by GitHub: it runs on GitHub's own schedule and cannot be "
              "started with `acp ci run` or `gh workflow run`")
    return 0


def resolve_workflow(flows: list[dict], wanted: str) -> tuple[dict | None, str]:
    key = wanted.lower()
    for test in (lambda f: f["file"].lower() == key or f["path"].lower() == key,
                 lambda f: Path(f["file"]).stem.lower() == key,
                 lambda f: f["name"].lower() == key):
        hits = [flow for flow in flows if test(flow)]
        if len(hits) == 1:
            return hits[0], ""
        if len(hits) > 1:
            return None, f"{wanted!r} matches {', '.join(f['file'] for f in hits)}; name the file"
    known = ", ".join(f"{Path(f['file']).stem} ({f['name']})" for f in flows) or "none"
    return None, f"no workflow {wanted!r}; this repository has: {known}"


def cmd_ci_run(args, cfg) -> int:
    """Start one workflow by hand: check its inputs, ask ACP for manual_ci, then `gh workflow run`."""
    if args.repo and args.repo.lower() != f"{cfg.get('owner')}/{cfg.get('name')}".lower():
        print(f"acp ci run starts workflows of this project's repository ({cfg.get('owner')}/{cfg.get('name')}), "
              "which ACP checks against this checkout. Run it from a checkout of "
              f"{args.repo} (or pass --project-root).", file=sys.stderr)
        return 2
    args.repo = None
    owner, name, ref = ci_repository(args, cfg)
    flows = ci_workflows(args, owner, name, ref)
    flow, problem = resolve_workflow(flows, args.workflow)
    if not flow:
        print(problem, file=sys.stderr)
        return 2
    if not flow["manual"]:
        starts = ", ".join(TRIGGER_NAMES.get(event, event) for event, _ in flow["triggers"]) or "nothing"
        print(f"{flow['file']} cannot be started by hand: it has no workflow_dispatch trigger (it starts on: "
              f"{starts}).", file=sys.stderr)
        return 2
    values = {}
    for pair in args.field or []:
        key, sep, value = pair.partition("=")
        if not sep:
            print(f"-f takes KEY=VALUE, not {pair!r}", file=sys.stderr)
            return 2
        values[key] = value
    unknown = sorted(set(values) - set(flow["inputs"]))
    if unknown:
        print(f"{flow['file']} has no input {', '.join(unknown)}; its inputs: "
              f"{', '.join(flow['inputs']) or 'none'}", file=sys.stderr)
        return 2
    for key, spec in flow["inputs"].items():
        options = [o.strip() for o in spec.get("options", "").split(",") if o.strip()]
        if key in values and options and values[key] not in options:
            print(f"input {key} must be one of {', '.join(options)}", file=sys.stderr)
            return 2
        if key not in values and spec.get("required") == "true" and not spec.get("default"):
            print(f"input {key} is required: {spec.get('description') or 'no description'}", file=sys.stderr)
            return 2
    sha = remote_sha(f"refs/heads/{ref}")
    if not sha:
        print(f"no branch {ref} on origin", file=sys.stderr)
        return 2
    command = ["gh", "workflow", "run", flow["file"], "-R", f"{owner}/{name}", "--ref", ref,
               *[part for key, value in values.items() for part in ("-f", f"{key}={value}")]]
    summary = args.summary or f"acp ci run {flow['file']} on {ref} at {sha[:12]}"
    if args.dry_run:
        print(f"would: ask ACP for manual_ci ({flow['path']}) on {ref} at {sha[:12]}, then run {' '.join(command)}")
        return 0
    code, decision, err = run_acp("authorize", "--action", "manual_ci", "--trigger", "workflow_dispatch",
                                  "--workflow", flow["path"], "--ref", f"refs/heads/{ref}", "--new-sha", sha,
                                  "--reason", summary, "--summary", summary, "--provenance", "interactive_user")
    print(f"  manual_ci {flow['file']} {sha[:12]}: {decision.get('decision')} {decision.get('reason')} "
          f"{decision.get('request_id')}")
    if code != 0:
        print_notes(decision, True)
        for line in err.strip().splitlines()[-3:]:
            print(f"  {line}", file=sys.stderr)
        remedy = (decision.get("gateway_decision") or {}).get("remedy") or decision.get("remedy")
        if remedy:
            print(f"  remedy: {remedy}", file=sys.stderr)
        return 4
    print_notes(decision, False)
    started = time.time()
    result = subprocess.run(command, capture_output=True, text=True)
    if result.returncode != 0:
        print(f"  gh workflow run failed: {one_line(result.stderr)}", file=sys.stderr)
        return 5
    run = None
    for _ in range(10):
        listing = gh_text("run", "list", "-R", f"{owner}/{name}", "--workflow", flow["file"], "--branch", ref,
                          "--event", "workflow_dispatch", "-L", "1", "--json", "databaseId,url,createdAt")
        latest = (json.loads(listing) if listing else [None])[:1]
        created = latest[0] and datetime.fromisoformat(latest[0]["createdAt"].replace("Z", "+00:00")).timestamp()
        if latest[0] and created >= started - 10:
            run = latest[0]
            break
        time.sleep(2)
    if not run:
        print(f"  started {flow['file']} on {ref}; see gh run list -R {owner}/{name} --workflow {flow['file']}")
        return 0
    print(f"  started {flow['name']} on {ref}: {run['url']}")
    if args.watch:
        return subprocess.run(["gh", "run", "watch", str(run["databaseId"]), "-R", f"{owner}/{name}",
                               "--exit-status"]).returncode
    print(f"  watch: gh run watch {run['databaseId']} -R {owner}/{name}")
    return 0


# ------------------------------------------------------------------ gate

RECEIPT_LINE = re.compile(r"^reg: receipt (rcpt-[0-9a-f]+)", re.M)


def register_path() -> Path:
    return Path(os.environ.get("HARNESS_REG") or Path.home() / "Projects/_worktrees/.register/reg").expanduser()


def cmd_gate(args, cfg) -> int:
    """Run the project's local gate through the build register and report the result to ACP, which records it
    and posts it as the commit's `ACP local gate` check. Exits with the gate's own status."""
    command = args.command[1:] if args.command[:1] == ["--"] else args.command
    if args.command[:1] != ["--"] and "--no-report" in command:
        # `acp gate fast --no-report`: the flag after a gate name lands in the command remainder.
        command, args.no_report = [c for c in command if c != "--no-report"], True
    gate_name = None
    if len(command) == 1 and args.command[:1] != ["--"]:
        doc, problems = load_ci()
        if problems:
            print("acp gate: " + "; ".join(problems), file=sys.stderr)
            return 2
        gate = next((g for g in (doc or {}).get("gates", []) if g["name"] == command[0]), None)
        if gate is None:
            names = ", ".join(g["name"] for g in (doc or {}).get("gates", [])) or "none (no ci.json)"
            print(f"acp gate: no gate {command[0]!r} in .agents/project/ci.json (gates: {names}); "
                  "or pass a command after --", file=sys.stderr)
            return 2
        gate_name, command = gate["name"], ["sh", "-c", gate["command"]]
        args.ci_doc = doc
    if not command:
        print("acp gate: name a gate from .agents/project/ci.json (acp gate fast), or give a command after --",
              file=sys.stderr)
        return 2
    problem = acp.require(cfg, repository=True)
    if problem and not args.no_report:
        print(problem, file=sys.stderr)
        return 2
    branch = git("symbolic-ref", "--quiet", "--short", "HEAD").stdout.strip()
    sha = git("rev-parse", "HEAD").stdout.strip()
    if not args.no_report:
        # A report is for the exact commit at a branch head on GitHub; anything else ACP refuses after the run.
        if not branch:
            print("acp gate: HEAD is detached; check out the branch the result is for (or pass --no-report)",
                  file=sys.stderr)
            return 2
        if git("status", "--porcelain", "--untracked-files=no").stdout.strip():
            print("acp gate: uncommitted changes would make the result not the commit's; commit or stash them "
                  "(or pass --no-report)", file=sys.stderr)
            return 2
        if remote_sha(f"refs/heads/{branch}") != sha:
            print(f"acp gate: origin/{branch} is not at {sha[:12]}; push it first so ACP can match the result to "
                  "the branch head (or pass --no-report)", file=sys.stderr)
            return 2
    tree = git("rev-parse", "HEAD^{tree}").stdout.strip()
    toolchain = toolchain_digest(getattr(args, "ci_doc", None)) if gate_name else None
    if gate_name and not args.no_report and not getattr(args, "force", False):
        # A pass on this exact tree, gate and toolchain is not run again: a squash merge, a rebase or another
        # agent's run of the same code already settled it (acp-gateway#163).
        query = urlencode({k: v for k, v in (("owner", cfg["owner"]), ("name", cfg["name"]), ("tree", tree),
                                             ("gate", gate_name), ("toolchain", toolchain)) if v})
        try:
            status, seen = acp.call(cfg, "GET", f"/internal/ci-results?{query}", timeout=args.timeout)
        except acp.Unreachable:
            status, seen = 0, {}
        if status == 200 and isinstance(seen, dict) and seen.get("passed"):
            result = seen.get("result") or {}
            print(f"acp gate: {gate_name} already passed on this tree ({str(result.get('sha', ''))[:12]}, "
                  f"{result.get('source', 'reported')}); not run again. --force runs it anyway.")
            return 0
    reg = register_path()
    run = [str(reg), "build", "--label", f"{cfg.get('name') or root().name}/{gate_name or 'gate'}", "--", *command] \
        if reg.exists() else command
    log_dir = acp_paths.local_records_dir(root()) / "gate"
    log_dir.mkdir(parents=True, exist_ok=True)
    log_path = log_dir / f"{sha[:12]}-{int(time.time())}.log"
    started = time.time()
    with open(log_path, "wb") as log:
        proc = subprocess.Popen(run, cwd=root(), stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        for chunk in iter(lambda: proc.stdout.read1(65536), b""):
            sys.stdout.buffer.write(chunk)
            sys.stdout.buffer.flush()
            log.write(chunk)
        code = proc.wait()
    took = round(time.time() - started, 1)
    output = log_path.read_bytes()
    receipt = RECEIPT_LINE.search(output.decode("utf-8", "replace"))
    shown = command[2] if gate_name else " ".join(command)
    gate = {"command": shown[:512], "exit_code": min(max(code, 0), 255), "duration_seconds": took,
            "log_sha256": hashlib.sha256(output).hexdigest(), "machine_id": platform.node()[:128] or "unknown"}
    if receipt:
        gate["receipt_id"] = receipt.group(1)
    if gate_name:
        gate["name"] = gate_name
    if toolchain:
        gate["toolchain_sha256"] = toolchain
    print(f"acp gate: exit {code} in {took}s; log {log_path}", file=sys.stderr)
    if args.no_report:
        return code
    body = {"repository": {"owner": cfg["owner"], "name": cfg["name"]}, "ref": f"refs/heads/{branch}",
            "sha": sha, "gate": gate}
    reported = acp.post(cfg, "/internal/ci-report", body, args)
    if reported != 0:
        print("acp gate: the result was not recorded; rerun to report it again", file=sys.stderr)
        return code or reported
    return code


# ------------------------------------------------------------------ parser

def register(sub) -> None:
    p = sub.add_parser("status", help="is ACP set up and current? one line per check, each with its fix")
    p.add_argument("--json", action="store_true")
    p.add_argument("--offline", action="store_true", help="local checks only")
    p.add_argument("--strict", action="store_true", help="exit 1 on warnings")
    p.set_defaults(fn=cmd_status)

    p = sub.add_parser("init", help="generate or refresh this project's ACP settings (profile, board.env, .gitignore)")
    p.add_argument("--board", help="OWNER/NUMBER of the ProjectsV2 board to bind")
    p.add_argument("--endpoint-set", help="machine endpoint set (default: the profile's, else production)")
    p.add_argument("--auto-deploy", dest="auto_deploy", action="store_true", default=None,
                   help="declare that main deploys production")
    p.add_argument("--no-auto-deploy", dest="auto_deploy", action="store_false")
    p.add_argument("--no-protect", dest="protect", action="store_false",
                   help="leave the default branch's GitHub protection as it is")
    p.add_argument("--offline", action="store_true", help="ask neither the gateway nor GitHub")
    p.add_argument("--dry-run", action="store_true")
    p.add_argument("--yes", action="store_true", help="non-interactive (CI)")
    p.set_defaults(fn=cmd_init)

    p = sub.add_parser("protect-branch", help="refuse force pushes to and deletion of the default branch on GitHub")
    p.add_argument("repositories", nargs="*", metavar="OWNER/NAME", help="default: this project's repository")
    p.add_argument("--owner", help="every repository of this account you administer, except archived ones and forks")
    p.add_argument("--apply", action="store_true", help="add the missing protection (default: a dry run)")
    p.set_defaults(fn=cmd_protect_branch)

    p = sub.add_parser("login", help="store the gateway token in the macOS Keychain (hidden prompt)")
    p.add_argument("--account", help="Keychain account (default: the endpoint's)")
    p.set_defaults(fn=cmd_login)

    p = sub.add_parser("logout", help="remove the gateway token from the Keychain (asks first)")
    p.add_argument("--account")
    p.add_argument("--yes", action="store_true")
    p.set_defaults(fn=cmd_logout)

    p = sub.add_parser("push", help="publish a commit through ACP: hook, then one exact approval per step")
    p.add_argument("rev", nargs="?", default="HEAD")
    p.add_argument("--to", help="branch to update (default: the current branch)")
    p.add_argument("--stage", help="branch to publish the commit on first and keep (default: a temporary "
                                    "refs/acp/<sha>, which no provider builds)")
    p.add_argument("--protected", action="store_true", help="treat the target as a protected ref")
    p.add_argument("--summary", help="why, recorded with the decisions")
    p.add_argument("--no-verify", action="store_true", help="skip the pre-push hook (it is otherwise run first)")
    p.add_argument("--priority", choices=acp.PRIORITY_BLOCKING,
                   help="ask ACP to run this ahead of a metered limit because it blocks this work (default: ACP_PRIORITY)")
    p.add_argument("--priority-reason", help="why, 8 to 512 characters; required with --priority")
    p.add_argument("--dry-run", action="store_true")
    p.set_defaults(fn=cmd_push)

    p = sub.add_parser("deploy", help="deploy a merged commit to production once ACP finds its CI green "
                                      "(vercel: ACP creates the deployment; --preview for a pushed branch)")
    p.add_argument("provider", choices=DEPLOY_PROVIDERS)
    p.add_argument("rev", nargs="?", help="commit to deploy (default: origin's default branch; HEAD with --preview)")
    p.add_argument("--preview", action="store_true",
                   help="vercel only: a preview of the checked-out branch's pushed HEAD instead of production")
    p.add_argument("--rebuild", action="store_true",
                   help="vercel only: build the commit again although it is deployed, after an environment variable "
                        "changed")
    p.add_argument("--service", help="Railway service (default: the linked one)")
    p.add_argument("--environment", help="Railway environment (default: the linked one)")
    p.add_argument("--summary", help="why, 8 to 512 characters, recorded with the decision")
    p.add_argument("--wait-minutes", type=int, default=30, help="how long to wait for CI to finish (default 30)")
    p.add_argument("--dry-run", action="store_true")
    p.set_defaults(fn=cmd_deploy)

    p = sub.add_parser("record", help="list this machine's ACP decisions, or copy chosen ones into the evidence ledger")
    p.add_argument("request_id", nargs="*")
    p.add_argument("--all", action="store_true")
    p.add_argument("--list", action="store_true")
    p.add_argument("--limit", type=int, default=20)
    p.set_defaults(fn=cmd_record)

    p = sub.add_parser("doctor", help="check this project is set up for ACP, with the exact fix for each gap")
    p.add_argument("--fix", action="store_true", help="also apply the safe local fixes, asking before each")
    p.add_argument("--yes", action="store_true", help="with --fix, apply every fix without asking")
    p.add_argument("--offline", action="store_true", help="skip the checks that ask a gateway or GitHub")
    p.set_defaults(fn=cmd_doctor)

    p = sub.add_parser("ci", help="list the repository's workflows: what starts each, its runners, inputs and cost; "
                                  "`ci run NAME` starts one through ACP")
    p.add_argument("ci_command", nargs="?", choices=("list", "run", "init", "migrate", "validate", "queue"),
                   default="list")
    p.add_argument("workflow", nargs="?", help="with run: the workflow's file, file stem or name")
    p.add_argument("-f", "--field", action="append", metavar="KEY=VALUE", help="with run: a workflow_dispatch input")
    p.add_argument("--repo", help="OWNER/NAME to list instead of this project's repository (read through gh)")
    p.add_argument("--ref", help="branch to read and run (default: the default branch)")
    p.add_argument("--summary", help="with run: why, 8 to 512 characters, recorded with the decision")
    p.add_argument("--watch", action="store_true", help="with run: follow the run until it finishes")
    p.add_argument("--json", action="store_true", help="list as JSON")
    p.add_argument("--dry-run", action="store_true")
    p.add_argument("--template", help="with init: the ci.json template (default: detected from the stack)")
    p.add_argument("--force", action="store_true", help="with init: replace an existing ci.json")
    p.add_argument("--write", action="store_true", help="with migrate: save the draft when there is no ci.json yet")
    p.add_argument("--reason", choices=("pull_request", "pre_merge", "release"),
                   help="with queue: which gates to queue (default pull_request)")
    p.set_defaults(fn=cmd_ci)

    p = sub.add_parser("gate", help="run the local gate through the build register and report the result to ACP, "
                                    "which posts it as the commit's check")
    p.add_argument("command", nargs=argparse.REMAINDER, help="-- the gate command")
    p.add_argument("--no-report", action="store_true", help="run and log it, but report nothing to ACP")
    p.add_argument("--force", action="store_true", help="run it even when it already passed on this tree")
    p.set_defaults(fn=cmd_gate)

    p = sub.add_parser("uninstall", help="remove the ACP client from this project (dry run unless --apply)")
    p.add_argument("--apply", action="store_true")
    p.set_defaults(fn=cmd_uninstall)
