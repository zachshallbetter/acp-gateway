#!/usr/bin/env python3
"""Start a private ACP instance against the shared PostgreSQL authority."""
import argparse
import json
import os
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parent.parent


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", type=Path, default=ROOT / ".env.local.json")
    args = parser.parse_args()
    path = args.config.resolve()
    if not path.is_file():
        parser.error(f"config file does not exist: {path}")
    if path.stat().st_mode & 0o077:
        parser.error("config must be readable only by its owner (chmod 600)")
    try:
        config = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        parser.error(f"cannot read config JSON: {exc}")
    if not isinstance(config, dict) or any(
        not isinstance(key, str) or not key.startswith("ACP_") or not isinstance(value, str)
        for key, value in config.items()
    ):
        parser.error("config must be an object of ACP_* string environment variables")
    if not config.get("ACP_GATEWAY_TOKEN") or not config.get("ACP_POLICY_SIGNING_KEY"):
        parser.error("ACP_GATEWAY_TOKEN and ACP_POLICY_SIGNING_KEY are required")
    if not (config.get("ACP_POLICY") or config.get("ACP_POLICY_FILE")):
        parser.error("a signed ACP_POLICY or ACP_POLICY_FILE is required")
    if config.get("ACP_STORAGE_BACKEND") != "postgres":
        parser.error("local operator mode requires ACP_STORAGE_BACKEND=postgres")
    if not config.get("ACP_DATABASE_URL"):
        parser.error("ACP_DATABASE_URL must point to the shared state database")
    file_state = ("ACP_SECURITY_STATE_FILE", "ACP_INCIDENT_STATE_FILE", "ACP_AUDIT_LOG",
                  "ACP_TRUST_STATE_FILE")
    if any(config.get(name) for name in file_state):
        parser.error("PostgreSQL mode cannot also configure a file-backed state or audit store")
    os.environ.update(config)
    os.environ["ACP_BIND_HOST"] = "127.0.0.1"
    os.environ["ACP_REQUIRE_PRODUCTION_CONTROLS"] = "1"
    os.environ["ACP_AUDIT_HASH_CHAIN"] = "1"
    os.environ.setdefault("PORT", "8080")
    sys.path.insert(0, str(ROOT))
    from gateway import main as serve
    serve()


if __name__ == "__main__":
    main()
