#!/usr/bin/env bash
# Verify an installed macOS app's signature after an install (see ../references/signing-and-install.md).
#
#   check-app-signature.sh APP [--expect-team TEAMID] [--previous OLD.app] [--launchd-label LABEL]
#
# Fails (exit 1) when the app is ad-hoc signed, its signature doesn't verify, its team differs from --expect-team or
# from the --previous app's team, or the launchd job LABEL (in the user's GUI domain) shows a spawn failure.
# Exit 2 on a usage error. Reads signatures only; changes nothing.
set -uo pipefail

usage() { sed -n '4p' "$0" | sed 's/^# *//' >&2; exit 2; }

app="" expect="" previous="" label=""
while [ $# -gt 0 ]; do
  case "$1" in
    --expect-team) [ $# -ge 2 ] || usage; expect="$2"; shift 2 ;;
    --previous) [ $# -ge 2 ] || usage; previous="$2"; shift 2 ;;
    --launchd-label) [ $# -ge 2 ] || usage; label="$2"; shift 2 ;;
    -h|--help) usage ;;
    -*) usage ;;
    *) [ -z "$app" ] || usage; app="$1"; shift ;;
  esac
done
[ -n "$app" ] || usage
[ -d "$app" ] || { echo "FAIL  $app: not found" >&2; exit 1; }

failed=0
fail() { echo "FAIL  $*"; failed=1; }
ok() { echo "ok    $*"; }

# codesign -dv prints to stderr. Signature=adhoc marks an ad-hoc signature; TeamIdentifier=not set goes with it.
info() { codesign -dv "$1" 2>&1; }
team_of() { info "$1" | sed -n 's/^TeamIdentifier=//p'; }

details="$(info "$app")"
team="$(printf '%s\n' "$details" | sed -n 's/^TeamIdentifier=//p')"
if printf '%s\n' "$details" | grep -q '^Signature=adhoc'; then
  fail "$app is signed ad-hoc (privacy grants, Keychain items and launch constraints won't match)"
elif [ -z "$team" ] || [ "$team" = "not set" ]; then
  fail "$app has no team identifier"
else
  ok "$app signed by team $team"
fi

if ! codesign --verify --deep "$app" >/dev/null 2>&1; then
  fail "signature doesn't verify: codesign --verify --deep --verbose=2 \"$app\""
elif strict="$(codesign --verify --deep --strict "$app" 2>&1)"; then
  ok "signature verifies (deep, strict)"
else
  # --strict also rejects detritus such as a com.apple.FinderInfo xattr a copy picked up; the signature still holds.
  ok "signature verifies (deep); --strict notes: $(printf '%s\n' "$strict" | tail -1)"
fi

if [ -n "$expect" ] && [ "$team" != "$expect" ]; then
  fail "team is '${team:-none}', expected $expect"
fi

if [ -n "$previous" ]; then
  if [ -d "$previous" ]; then
    prev_team="$(team_of "$previous")"
    if [ "$prev_team" != "$team" ]; then
      fail "team changed from '${prev_team:-none}' ($previous) to '${team:-none}'"
    else
      ok "same team as $previous"
    fi
  else
    fail "--previous $previous: not found"
  fi
fi

if [ -n "$label" ]; then
  job="$(launchctl print "gui/$(id -u)/$label" 2>/dev/null)"
  if [ -z "$job" ]; then
    fail "launchd job $label isn't loaded in gui/$(id -u)"
  elif printf '%s\n' "$job" | grep -Eq 'job state = spawn failed|needs LWCR update'; then
    fail "launchd job $label can't spawn ($(printf '%s\n' "$job" | grep -m1 'last exit code' | sed 's/^[[:space:]]*//'))"
  else
    ok "launchd job $label: $(printf '%s\n' "$job" | grep -m1 'state = ' | sed 's/^[[:space:]]*//')"
  fi
fi

[ "$failed" = 0 ] && echo "PASS" || echo "FAILED: treat this install as failed"
exit "$failed"
