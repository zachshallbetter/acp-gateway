#!/usr/bin/env python3
"""Validate unsigned project policy proposals without activating them."""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
import gateway  # noqa: E402

ALLOWED_FIELDS = gateway.POLICY_PROPOSAL_FIELDS
MAX_PROPOSAL_BYTES = gateway.POLICY_PROPOSAL_MAX_BYTES


def validate_proposal(raw: object) -> dict:
    return gateway.validate_policy_proposal(raw)


def load_proposal(path: Path) -> object:
    proposal_path = path.absolute()
    if proposal_path.suffix.lower() != ".json":
        raise ValueError("proposal path must end in .json")
    proposal_roots = [parent for parent in proposal_path.parents if parent.name == "policy-proposals"]
    if len(proposal_roots) != 1 or not proposal_path.is_file():
        raise ValueError("proposal must be a regular JSON file under policy-proposals/")
    proposal_root = proposal_roots[0]
    if not proposal_path.resolve().is_relative_to(proposal_root.resolve()):
        raise ValueError("proposal must resolve inside policy-proposals/")
    part = proposal_path
    while part != proposal_root.parent:
        if part.is_symlink():
            raise ValueError("proposal paths cannot contain symlinks")
        part = part.parent
    if proposal_path.stat().st_size > MAX_PROPOSAL_BYTES:
        raise ValueError(f"proposal exceeds the {MAX_PROPOSAL_BYTES}-byte limit")
    def unique_object(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError("proposal contains a duplicate JSON object key")
            result[key] = value
        return result
    def reject_constant(value):
        raise ValueError("proposal contains a non-finite JSON number")
    return json.loads(proposal_path.read_text(encoding="utf-8"), object_pairs_hook=unique_object,
                      parse_constant=reject_constant)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("proposal", type=Path)
    args = parser.parse_args()
    try:
        raw = load_proposal(args.proposal)
        policy = validate_proposal(raw)
    except (OSError, UnicodeError, json.JSONDecodeError, ValueError) as exc:
        print(f"policy proposal invalid: {exc}", file=sys.stderr)
        return 1
    print(json.dumps({
        "valid": True,
        "status": "proposal_only",
        "policy_id": policy["policy_id"],
        "version": policy["version"],
        "repository": f"{policy['repository']['owner']}/{policy['repository']['name']}",
        "protected_actions": policy["protected_actions"],
        "activation": "not performed; ACP operator review, signature, and activation are separate",
    }, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
