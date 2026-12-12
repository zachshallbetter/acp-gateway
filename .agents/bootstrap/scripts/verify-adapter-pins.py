#!/usr/bin/env python3
"""Verify the pins of the bundled protocol adapters against local checkouts. Read-only.

A pin is a claim about a source. This checks the claim: the pinned commit exists in the repository the adapter
names, the protocol's package exists at that commit, and the version the adapter declares is the version the package
declared there.

    verify-adapter-pins.py --checkout ../protocols --checkout ../intent-evidence-project-engine

A checkout is matched to an adapter by the name of its origin remote, or by its directory name when it has no
remote. With no checkout for a repository the pin is reported UNVERIFIED: this script never fetches. Pass --require
to make UNVERIFIED a failure, which is the form to run before a release.

States, one line per pinned protocol:
  VERIFIED     commit, package and version all hold
  BEHIND       VERIFIED, and the checkout's HEAD has a different version or a changed package (a re-pin to consider)
  DRIFT        the commit is missing, the package is missing at that commit, the version differs, or a record
               this bootstrap writes no longer satisfies the pinned protocol's own schema
  UNVERIFIED   no checkout was given for the repository
  SKIPPED      a sha256 pin; content digests are verified by the pin-digest procedure, not here

Exit 0 when nothing is in DRIFT (and, with --require, nothing is UNVERIFIED); 1 otherwise; 2 on bad input.
"""
from __future__ import annotations

import argparse
import importlib.util
import json
import subprocess
import sys
from pathlib import Path

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent))
from layout import Layout, find_project_root  # noqa: E402

ROOT = find_project_root(Path(__file__).resolve().parent)
LAYOUT = Layout(ROOT)


def git(checkout: Path, *args: str) -> tuple[int, str]:
    result = subprocess.run(["git", "-C", str(checkout), *args], capture_output=True, text=True, check=False)
    return result.returncode, result.stdout.strip()


def repository_name(url: str) -> str:
    name = url.rstrip("/").rsplit("/", 1)[-1]
    return name[:-4] if name.endswith(".git") else name


def checkout_name(checkout: Path) -> str:
    code, url = git(checkout, "config", "--get", "remote.origin.url")
    return repository_name(url) if code == 0 and url else checkout.resolve().name


def package_prefix(protocol: dict) -> str:
    """'' when the repository is the package itself, else the package directory with a trailing slash."""
    source = protocol["canonicalSource"].strip("/")
    return "" if source in ("", ".", repository_name(protocol["repository"])) else f"{source}/"


def iepe_contract(checkout: Path, commit: str, prefix: str, protocol: dict) -> str | None:
    """What differs between the IEPE reference file this bootstrap writes and IEPE's schema at the pin, or None.

    A structural comparison without a JSON Schema library: required keys, unknown keys, and const or enum values.
    """
    code, text = git(checkout, "show", f"{commit}:{prefix}schemas/protocol-reference.schema.json")
    if code != 0:
        return f"no {prefix}schemas/protocol-reference.schema.json at {commit[:12]}"
    try:
        schema = json.loads(text)
    except json.JSONDecodeError:
        return "the pinned protocol-reference schema is not valid JSON"
    spec = importlib.util.spec_from_file_location("fpb_init_project", Path(__file__).with_name("init-project.py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    reference = module.iepe_reference(protocol["repository"], commit, protocol["version"])
    properties = schema.get("properties", {})
    problems = [f"missing required {key!r}" for key in schema.get("required", []) if key not in reference]
    if schema.get("additionalProperties") is False:
        problems += [f"unknown key {key!r}" for key in reference if key not in properties]
    for key, rule in properties.items():
        if key not in reference:
            continue
        if "const" in rule and reference[key] != rule["const"]:
            problems.append(f"{key} is {reference[key]!r}, schema requires {rule['const']!r}")
        if "enum" in rule and reference[key] not in rule["enum"]:
            problems.append(f"{key} {reference[key]!r} is not one of {rule['enum']}")
    return "; ".join(problems) or None


def eqp_contract(checkout: Path, commit: str, prefix: str, protocol: dict) -> str | None:
    """What differs between the dispositions an FPB qualification record may carry and EQP's at the pin, or None."""
    code, text = git(checkout, "show", f"{commit}:{prefix}schemas/qualification-attestation.schema.json")
    if code != 0:
        return f"no {prefix}schemas/qualification-attestation.schema.json at {commit[:12]}"
    try:
        upstream = set(json.loads(text)["properties"]["disposition"]["enum"])
    except (json.JSONDecodeError, KeyError, TypeError):
        return "the pinned qualification-attestation schema has no disposition enum"
    local_schema = Path(__file__).resolve().parents[1] / "schemas/qualification-record.schema.json"
    local = set(json.loads(local_schema.read_text(encoding="utf-8"))["properties"]["disposition"]["enum"])
    if local == upstream:
        return None
    return f"FPB records allow {sorted(local)}, EQP defines {sorted(upstream)}"


CONTRACTS = {"iepe": ("the IEPE reference this bootstrap writes does not fit IEPE's schema", iepe_contract),
             "eqp": ("FPB qualification dispositions differ from EQP's", eqp_contract)}


def verify(label: str, protocol: dict, checkouts: dict[str, Path]) -> tuple[str, str]:
    pin = protocol.get("revisionOrDigest", "")
    if pin.startswith("sha256:"):
        return "SKIPPED", "content digest; see the pin-digest procedure"
    if not pin.startswith("git:") or not protocol.get("repository"):
        return "DRIFT", "not a git pin with a named repository; run validate-protocol-adapters.py"
    commit = pin[4:]
    checkout = checkouts.get(repository_name(protocol["repository"]))
    if checkout is None:
        return "UNVERIFIED", f"no checkout given for {protocol['repository']}"
    if git(checkout, "cat-file", "-e", f"{commit}^{{commit}}")[0] != 0:
        return "DRIFT", f"commit {commit[:12]} is not in {checkout}"
    prefix = package_prefix(protocol)
    code, declared = git(checkout, "show", f"{commit}:{prefix}VERSION")
    if code != 0:
        return "DRIFT", f"no {prefix}VERSION at {commit[:12]}"
    declared = declared.lstrip("v")
    if declared != protocol["version"]:
        return "DRIFT", f"adapter says {protocol['version']}, {prefix}VERSION at {commit[:12]} says {declared}"
    if protocol.get("id") in CONTRACTS:
        what, check = CONTRACTS[protocol["id"]]
        difference = check(checkout, commit, prefix, protocol)
        if difference:
            return "DRIFT", f"{what} at {commit[:12]}: {difference}"
    head_code, head_version = git(checkout, "show", f"HEAD:{prefix}VERSION")
    if head_code == 0 and head_version.lstrip("v") != declared:
        return "BEHIND", f"pinned {declared}; the checkout's HEAD has {head_version.lstrip('v')}"
    changed_code, changed = git(checkout, "diff", "--name-only", commit, "HEAD", "--", prefix or ".")
    if changed_code == 0 and changed:
        return "BEHIND", f"{len(changed.splitlines())} file(s) under {prefix or 'the repository'} changed since the pin"
    return "VERIFIED", f"{protocol['version']} at {commit[:12]}"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
    parser.add_argument("--checkout", action="append", default=[], metavar="DIR",
                        help="a local checkout of a pinned repository; repeat for each")
    parser.add_argument("--require", action="store_true", help="fail when a pin cannot be verified")
    parser.add_argument("--json", action="store_true", help="print one JSON object instead of lines")
    args = parser.parse_args()

    checkouts: dict[str, Path] = {}
    for item in args.checkout:
        path = Path(item)
        if git(path, "rev-parse", "--git-dir")[0] != 0:
            print(f"INVALID: {item} is not a git checkout", file=sys.stderr)
            return 2
        checkouts[checkout_name(path)] = path

    results: list[dict[str, str]] = []
    for path in sorted(LAYOUT.path("protocol_profiles").glob("*/adapter.json")):
        try:
            adapter = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            print(f"INVALID: {path}: {exc}", file=sys.stderr)
            return 2
        for protocol in [adapter.get("protocol", {}), *adapter.get("companions", [])]:
            label = f"{adapter.get('adapterId')}:{protocol.get('id')}"
            try:
                state, detail = verify(label, protocol, checkouts)
            except (KeyError, AttributeError):
                state, detail = "DRIFT", "pin is incomplete; run validate-protocol-adapters.py"
            results.append({"pin": label, "state": state, "detail": detail})

    failing = {"DRIFT"} | ({"UNVERIFIED"} if args.require else set())
    failed = [item for item in results if item["state"] in failing]
    if args.json:
        print(json.dumps({"format": "1", "pins": results, "ok": not failed}, indent=2))
    else:
        for item in results:
            print(f"{item['state']:<10} {item['pin']:<14} {item['detail']}")
        counts = {state: sum(1 for item in results if item["state"] == state) for state in
                  ("VERIFIED", "BEHIND", "DRIFT", "UNVERIFIED", "SKIPPED")}
        print("adapter pins: " + ", ".join(f"{count} {state}" for state, count in counts.items() if count))
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
