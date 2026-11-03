#!/usr/bin/env bash
# Validate the shared ACP client wiring for an existing bootstrap project.
set -euo pipefail

if [ "$#" -ne 1 ] || [ "$1" = "-h" ] || [ "$1" = "--help" ]; then
  printf 'usage: %s <formal-project-bootstrap repository>\n' "$0"
  printf 'This check does not write credentials, register policy, or activate governance.\n'
  [ "$#" -eq 1 ] && exit 0
  exit 2
fi

REPO="$(cd "$1" && git rev-parse --show-toplevel)" || {
  echo "error: expected a Git repository" >&2
  exit 2
}

for rel in .formal-bootstrap.json PROJECT_PROFILE.json scripts/acp.py scripts/acp-check.py; do
  if [ ! -f "$REPO/$rel" ]; then
    echo "error: $REPO is missing $rel" >&2
    echo "remedy: initialize or upgrade it with formal-project-bootstrap before checking ACP" >&2
    exit 2
  fi
done

python3 - "$REPO/PROJECT_PROFILE.json" <<'PY'
import json
import sys
from pathlib import Path

profile = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
provider = profile.get("authorizationProvider") or {}
endpoint_set = provider.get("gatewayEndpointSet")
if not isinstance(endpoint_set, str) or not endpoint_set:
    raise SystemExit("error: profile must select authorizationProvider.gatewayEndpointSet")
if provider.get("gatewayUrlEnv") or provider.get("gatewayTokenEnv"):
    raise SystemExit("error: remove legacy per-repository gateway bindings through a reviewed bootstrap upgrade")
PY

echo "ACP endpoint registry and board/policy status for $REPO:"
(cd "$REPO" && python3 scripts/acp.py endpoints list)
(cd "$REPO" && python3 scripts/acp-check.py --allow-ungoverned --json)
cat <<'EOF'
Local wiring check complete. An ungoverned result is not authorization: policy
registration, signing, board allowlisting, and activation remain separate
reviewed operator actions. Protected effects still require an exact ACP ALLOW.
EOF
