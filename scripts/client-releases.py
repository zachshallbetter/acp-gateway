#!/usr/bin/env python3
"""client-releases.py -- record the machinery files of every formal-project-bootstrap release.

    python3 scripts/client-releases.py [--bootstrap CHECKOUT] [--write | --check]

Reads each release tag (vX.Y.Z) of formal-project-bootstrap, from a checkout or (by
default) from a temporary clone of its GitHub repository, and lists the sha256 of
every file a release installs as machinery: scripts/, schemas/, .agents/skills/,
docs/ and NEW_AGENT_PROMPT.md (before 0.7), and .agents/acp/, .agents/bootstrap/
and .agents/skills/ (0.7 onward). Project-owned files (AGENTS.md, .agents/project/,
.agents/records/, the intent, profile, bindings, rules, contracts) are left out, so a change to them still
needs an exact artifact grant. With --write it replaces client_releases.json,
which the gateway reads to accept a pinned client file that a release ships.

--check only compares the published tags with client_releases.json, without cloning:
exit 0 when every release is recorded, 3 when some are not (they are named).
"""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent.parent
TARGET = HERE / "client_releases.json"
SOURCE = "https://github.com/zachshallbetter/formal-project-bootstrap.git"
MACHINERY = re.compile(r"\A(scripts/[^/]+\.py|schemas/[^/]+\.json|docs/[^/]+\.md|\.agents/skills/.+|NEW_AGENT_PROMPT\.md"
                       r"|\.agents/acp/.+|\.agents/bootstrap/(?!templates/).+)\Z")
TAG = re.compile(r"\Av(\d+)\.(\d+)\.(\d+)\Z")


def git(bootstrap: Path, *args: str) -> bytes:
    return subprocess.run(["git", "-C", str(bootstrap), *args], capture_output=True, check=True).stdout


def release_files(bootstrap: Path, tag: str) -> dict[str, str]:
    files = {}
    for line in git(bootstrap, "ls-tree", "-r", "-z", tag).decode().split("\0"):
        if not line:
            continue
        meta, _, path = line.partition("\t")
        mode, kind, blob = meta.split()
        if kind != "blob" or mode not in ("100644", "100755") or not MACHINERY.match(path):
            continue
        files[path] = hashlib.sha256(git(bootstrap, "cat-file", "blob", blob)).hexdigest()
    return files


def version_key(tag: str) -> tuple[int, ...]:
    return tuple(int(n) for n in TAG.match(tag).groups())


def published_tags(source: str) -> list[str]:
    """Every release tag of a bootstrap repository (a URL or a path), oldest first."""
    listed = subprocess.run(["git", "ls-remote", "--tags", "--refs", source], capture_output=True, text=True,
                            check=True, timeout=30).stdout
    names = (line.rpartition("refs/tags/")[2] for line in listed.splitlines())
    return sorted((tag for tag in names if TAG.match(tag)), key=version_key)


def unrecorded(source: str = SOURCE, target: Path | None = None) -> list[str]:
    """Published releases client_releases.json does not list: ACP takes their client files for unknown ones."""
    recorded = json.loads((target or TARGET).read_text(encoding="utf-8"))["releases"]
    return [tag[1:] for tag in published_tags(source) if tag[1:] not in recorded]


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--bootstrap", help="formal-project-bootstrap checkout with its tags (default: clone it)")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--write", action="store_true")
    mode.add_argument("--check", action="store_true", help="exit 3 when a published release is not recorded")
    args = parser.parse_args()
    if args.check:
        missing = unrecorded(args.bootstrap or SOURCE)
        print(f"not recorded: {', '.join(missing)}; run scripts/client-releases.py --write" if missing
              else "every published release is recorded")
        return 3 if missing else 0
    if args.bootstrap:
        return record(Path(args.bootstrap).expanduser().resolve(), args.write)
    with tempfile.TemporaryDirectory(prefix="acp-client-releases-") as tmp:
        subprocess.run(["git", "clone", "--quiet", "--bare", SOURCE, tmp], check=True)
        return record(Path(tmp), args.write)


def record(bootstrap: Path, write: bool) -> int:
    tags = sorted((t for t in git(bootstrap, "tag", "--list", "v*").decode().split() if TAG.match(t)),
                  key=version_key)
    releases = {tag[1:]: release_files(bootstrap, tag) for tag in tags}
    document = {"format": 1, "source": "formal-project-bootstrap release tags", "releases": releases}
    text = json.dumps(document, indent=2, sort_keys=True) + "\n"
    for version, files in releases.items():
        print(f"{version}: {len(files)} machinery files")
    if write:
        TARGET.write_text(text, encoding="utf-8")
        print(f"wrote {TARGET.name}")
    else:
        print("dry run: pass --write to replace client_releases.json")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
