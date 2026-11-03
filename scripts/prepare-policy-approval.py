#!/usr/bin/env python3
"""Print a reviewable, non-mutating ACP policy-registration proposal.

This prepares baseline policies for the ACP gateway and site repositories.
It neither signs nor installs policies; signing and registration require the
production ACP credentials and the approved release path.
"""
from __future__ import annotations

import json
import os
from pathlib import Path
import runpy
import sys
from types import SimpleNamespace
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
import gateway  # noqa: E402

_REGISTRATION = runpy.run_path(
    str(ROOT / "scripts" / "register-policy.py"), run_name="policy_proposal"
)

TARGETS = (
    {
        "owner": "zachshallbetter",
        "name": "acp-gateway",
        "policy_id": "zachshallbetter-acp-gateway",
        "board": "zachshallbetter:43",
    },
    {
        "owner": "zachshallbetter",
        "name": "zachshallbetter.com",
        "policy_id": "zachshallbetter-zachshallbetter-com",
        "board": "zachshallbetter:42",
        "additional_actions": ["database.migrate"],
    },
)


def proposal(target: dict, actions: list[str]) -> dict:
    args = SimpleNamespace(
        source=None,
        owner=target["owner"],
        name=target["name"],
        remote=f"https://github.com/{target['owner']}/{target['name']}.git",
        policy_id=target["policy_id"],
        actions=",".join(actions),
        board=[target["board"]],
    )
    policy = _REGISTRATION["build_policy"](args)
    digest = gateway.policy_digest(policy)
    return {
        "policy": policy,
        "digest": digest,
        "signature_status": "pending production ACP_POLICY_SIGNING_KEY",
    }


def main() -> int:
    import argparse

    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument(
        "--request-admin-authorization",
        action="store_true",
        help="ask live ACP for policy.modify; records an authorization audit event, changes no policy",
    )
    args = parser.parse_args()
    entries = [proposal(target, sorted(set(gateway.DEFAULT_PROTECTED_ACTIONS)
                                      | set(target.get("additional_actions", []))))
               for target in TARGETS]
    unsigned_registry = [entry["policy"] for entry in entries]
    _REGISTRATION["validate"](unsigned_registry, "", "")
    output = {
        "request": "ACP_POLICY_REGISTRATION_PROPOSAL",
        "status": "review_required",
        "side_effects": (["one ACP policy.modify authorization request, recorded in its audit log"]
                          if args.request_admin_authorization else []),
        "policies": entries,
        "validation": "local schema only; no production signature or current-registry merge",
        "version_note": "version 1 is proposed; registration must preserve existing policies and increment any existing target version",
        "required_before_registration": [
            "owner approves these exact repository, board, and action scopes",
            "sign the policies with the production ACP policy-signing key",
            "authorize policy.modify with the separate ACP policy-admin credential",
            "deploy the updated production policy registry through the approved path",
            "move the associated work items to Ready before protected implementation",
        ],
    }

    if args.request_admin_authorization:
        gateway_token = os.environ.get("ACP_GATEWAY_TOKEN", "")
        admin_token = os.environ.get("ACP_POLICY_ADMIN_TOKEN", "")
        missing = [name for name, value in (
            ("ACP_GATEWAY_TOKEN", gateway_token),
            ("ACP_POLICY_ADMIN_TOKEN", admin_token),
        ) if not value]
        if missing:
            print("error: missing Production environment variable(s): " + ", ".join(missing),
                  file=sys.stderr)
            return 2
        request_body = {
            "agent_id": "codex-policy-approval",
            "actor_id": "owner:approved-policy-scope",
            "session_id": "codex-policy-approval",
            "repository_claim": {
                "owner": "zachshallbetter",
                "name": "acp-gateway",
                "remote_url": "https://github.com/zachshallbetter/acp-gateway.git",
            },
            "action": "policy.modify",
            "context": {},
        }
        request = Request(
            "https://acp-gateway.vercel.app/internal/authorize",
            data=json.dumps(request_body, separators=(",", ":")).encode(),
            headers={
                "Authorization": "Bearer " + gateway_token,
                "X-ACP-Admin-Authorization": "Bearer " + admin_token,
                "Content-Type": "application/json",
                "Accept": "application/json",
            },
            method="POST",
        )
        try:
            with urlopen(request, timeout=10) as response:
                decision = json.loads(response.read(16384))
        except (HTTPError, URLError, TimeoutError, ValueError, OSError):
            print("error: ACP authorization request failed; response omitted", file=sys.stderr)
            return 2
        output["authorization_check"] = {
            "decision": decision.get("decision"),
            "reason": decision.get("reason"),
            "code": decision.get("code"),
            "request_id": decision.get("request_id"),
            "policy_changed": False,
            "deployment_created": False,
        }
        output["status"] = "admin_authorized" if decision.get("decision") == "ALLOW" else "denied"
    print(json.dumps(output, indent=2, sort_keys=True))
    return 0 if not args.request_admin_authorization or output["status"] == "admin_authorized" else 1


if __name__ == "__main__":
    raise SystemExit(main())
