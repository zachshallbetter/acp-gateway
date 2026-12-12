#!/usr/bin/env python3
"""Validate every bundled protocol adapter without external dependencies."""
from __future__ import annotations

import json
import re
import sys
from pathlib import Path

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent))
from layout import Layout, find_project_root  # noqa: E402

ROOT = find_project_root(Path(__file__).resolve().parent)
LAYOUT = Layout(ROOT)
CURRENT_BOOTSTRAP = LAYOUT.path("version").read_text(encoding="utf-8").strip()
REQUIRED = {"format", "adapterId", "protocol", "supportedBootstrap", "authority", "mappings", "unsupported", "compatibility", "checks", "migration"}
DIMENSIONS = {"syntax", "schema", "behavior", "semantics", "authority", "evidence"}
PIN = re.compile(r"^(git:[0-9a-f]{40}|sha256:[0-9a-f]{64})$")
REPOSITORY = re.compile(r"^https://\S+$")


def check_pin(where: str, protocol: object, errors: list[str]) -> str | None:
    """One pinned protocol: every field present, an immutable pin, a named owning repository."""
    if not isinstance(protocol, dict):
        errors.append(f"{where} must be an object")
        return None
    for field in ("id", "version", "revisionOrDigest", "canonicalSource", "repository"):
        if not isinstance(protocol.get(field), str) or not protocol[field]:
            errors.append(f"{where}.{field} is required")
    pin = protocol.get("revisionOrDigest")
    if isinstance(pin, str) and pin and not PIN.fullmatch(pin):
        errors.append(f"{where}.revisionOrDigest {pin!r} is not git:<40 hex> or sha256:<64 hex>; a short or symbolic revision is not a pin")
    source = protocol.get("canonicalSource")
    if isinstance(source, str) and source != source.strip():
        errors.append(f"{where}.canonicalSource {source!r} has surrounding whitespace")
    repository = protocol.get("repository")
    if isinstance(repository, str) and repository and not REPOSITORY.fullmatch(repository):
        errors.append(f"{where}.repository {repository!r} is not an https URL")
    return protocol.get("id") if isinstance(protocol.get("id"), str) else None


def contract_states() -> list[str]:
    """The states an FPB interaction contract may be in, read from its schema."""
    schema = LAYOUT.schema("interaction-contract.schema.json")
    try:
        return list(json.loads(schema.read_text(encoding="utf-8"))["properties"]["state"]["enum"])
    except (OSError, ValueError, KeyError, TypeError):
        return []


def main() -> int:
    schema = LAYOUT.schema("protocol-adapter.schema.json")
    if not schema.exists():
        print(f"INVALID: missing {schema}", file=sys.stderr)
        return 2
    adapters = sorted(LAYOUT.path("protocol_profiles").glob("*/adapter.json"))
    if LAYOUT.path("installation").exists():
        # A project validates the adapters it selected; the bootstrap repository validates every bundled one.
        try:
            profile = json.loads(LAYOUT.path("profile").read_text(encoding="utf-8"))
        except (OSError, ValueError):
            profile = {}
        selected = set(profile.get("protocolAdapters") or profile.get("profiles") or [])
        adapters = [path for path in adapters if path.parent.name in selected]
    if not adapters:
        print("OK protocol adapters: none selected")
        return 0
    errors: list[str] = []
    ids: set[str] = set()
    for path in adapters:
        try:
            value = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            errors.append(f"{path}: {exc}")
            continue
        missing = REQUIRED - set(value)
        if missing:
            errors.append(f"{path}: missing {sorted(missing)}")
        ident = value.get("adapterId")
        if ident in ids:
            errors.append(f"duplicate adapter id: {ident}")
        ids.add(ident)
        pinned = [check_pin(f"{path}: protocol", value.get("protocol", {}), errors)]
        companions = value.get("companions", [])
        if not isinstance(companions, list):
            errors.append(f"{path}: companions must be an array")
            companions = []
        for index, companion in enumerate(companions):
            pinned.append(check_pin(f"{path}: companions[{index}]", companion, errors))
        named = [ident for ident in pinned if ident]
        if len(named) != len(set(named)):
            errors.append(f"{path}: a protocol is pinned more than once: {sorted(named)}")
        states = value.get("mappings", {}).get("states")
        if states is not None and (not isinstance(states, dict) or not all(
                isinstance(key, str) and isinstance(target, str) and target for key, target in states.items())):
            errors.append(f"{path}: mappings.states must map state names to state names")
        if value.get("adapterId") == "icp":
            # ICP section 5.1: a project may define its own states but must map each to one canonical state.
            unmapped = [state for state in contract_states() if not isinstance(states, dict) or state not in states]
            if unmapped:
                errors.append(f"{path}: mappings.states leaves FPB contract states unmapped: {unmapped}")
        compatibility = value.get("compatibility", {})
        if set(compatibility) != DIMENSIONS:
            errors.append(f"{path}: compatibility must contain exactly {sorted(DIMENSIONS)}")
        for section in ("imports", "projects", "lifecycle", "evidence"):
            if not isinstance(value.get("mappings", {}).get(section), list):
                errors.append(f"{path}: mappings.{section} must be an array")
        supported = value.get("supportedBootstrap")
        if supported not in {CURRENT_BOOTSTRAP, f"{CURRENT_BOOTSTRAP.rsplit('.', 1)[0]}.x"}:
            errors.append(f"{path}: supportedBootstrap {supported!r} does not cover FPB {CURRENT_BOOTSTRAP}")
    if errors:
        print("INVALID PROTOCOL ADAPTERS", file=sys.stderr)
        print("\n".join(f"- {error}" for error in errors), file=sys.stderr)
        return 1
    print(f"OK protocol adapters: {len(adapters)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
