#!/usr/bin/env bash
# Sign a built macOS app with a Developer ID, notarize it and staple the ticket. The owner runs this: it uses the
# signing identity in their keychain and a notary profile they stored, and reads no secret itself.
#
#   SIGN_IDENTITY="Developer ID Application: Name (TEAMID)" NOTARY_PROFILE=<profile> \
#     sign-and-notarize.sh path/to/App.app [path/to/App.entitlements]
#
# One-time setup, by the owner only:
#   - the Developer ID Application identity in the login keychain (security find-identity -v -p codesigning)
#   - a notary profile: xcrun notarytool store-credentials <profile> --apple-id <id> --team-id <TEAMID>
#     (it prompts for an app-specific password and keeps it in the keychain)
#
# Embedded extensions (Contents/PlugIns/*.appex) are signed first with their own entitlements, then the app on its
# own; a --deep app signature would replace the extensions' entitlements with the app's. Their entitlements are kept
# except com.apple.security.get-task-allow, which Xcode's development signing adds and notarization rejects.
set -euo pipefail

identity="${SIGN_IDENTITY:?Set SIGN_IDENTITY to the 'Developer ID Application: …' identity}"
profile="${NOTARY_PROFILE:?Set NOTARY_PROFILE to a notarytool keychain profile}"
app="${1:?usage: sign-and-notarize.sh App.app [App.entitlements]}"
entitlements="${2:-}"
[ -d "$app" ] || { echo "no app at $app" >&2; exit 1; }
[ -z "$entitlements" ] || [ -f "$entitlements" ] || { echo "no entitlements at $entitlements" >&2; exit 1; }

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

shopt -s nullglob
for ext in "$app"/Contents/PlugIns/*.appex; do
  ext_ent="$work/$(basename "$ext").entitlements"
  if codesign -d --entitlements :- "$ext" > "$ext_ent" 2>/dev/null && [ -s "$ext_ent" ]; then
    # Xcode's development signing adds get-task-allow, which the notary service rejects.
    /usr/libexec/PlistBuddy -c "Delete :com.apple.security.get-task-allow" "$ext_ent" >/dev/null 2>&1 || true
    codesign --force --options runtime --timestamp --entitlements "$ext_ent" --sign "$identity" "$ext"
  else
    codesign --force --options runtime --timestamp --sign "$identity" "$ext"
  fi
done

if [ -n "$entitlements" ]; then
  codesign --force --options runtime --timestamp --entitlements "$entitlements" --sign "$identity" "$app"
else
  codesign --force --options runtime --timestamp --sign "$identity" "$app"
fi
codesign --verify --deep --strict --verbose=2 "$app"

zip="$work/$(basename "$app" .app).zip"
ditto -c -k --keepParent "$app" "$zip"
echo "Submitting to the notary service (profile: $profile)…"
xcrun notarytool submit "$zip" --keychain-profile "$profile" --wait
xcrun stapler staple "$app"
spctl --assess --type execute --verbose=4 "$app"
echo "Signed, notarized and stapled: $app"
