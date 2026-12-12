# Signing and installing a macOS app

## Why the signature matters

macOS ties privacy grants (Files and Folders, Calendars, Contacts, Local Network, Automation), Keychain items, login
items and launchd agents registered with `SMAppService` to the app's code signature. An ad-hoc signature changes with
every build, so each rebuild can silently lose those grants. A signature from another team breaks every requirement
that names the original team.

- **Development builds:** sign with a stable Apple Development identity (`security find-identity -v -p codesigning`).
  Pass the app's entitlements file, or entitlements such as a team-prefixed App Group are lost.
- **Distributed or installed builds:** sign with the Developer ID Application identity, the hardened runtime
  (`--options runtime`) and a secure timestamp, then notarize and staple (`scripts/sign-and-notarize.sh`).
- **Embedded extensions** (widgets, Share) keep their own sandbox and entitlements. Sign them first with their own
  entitlements, then the app on its own. A `--deep` signature of the app gives them the app's entitlements. Drop
  `com.apple.security.get-task-allow` from what you carry over: Xcode's development signing adds it, and the notary
  service rejects the whole archive for it ("The executable requests the com.apple.security.get-task-allow
  entitlement", status Invalid).
- **Hardened runtime entitlements:** `com.apple.security.automation.apple-events` (in-process AppleScript),
  `personal-information.calendars`, `personal-information.addressbook`, `personal-information.location` and
  `device.audio-input`. Without them, a notarized build is refused without a prompt. With them, the system still asks
  the user.

## The silent ad-hoc fallback

A packaging script that tries an identity and then falls back to `codesign --sign -` when signing fails keeps
working, and replaces a team-signed app with an ad-hoc one. Signing fails in non-interactive or agent sessions that
can't reach the private key, or when the Keychain is locked.

In one incident, an install-only build replaced a Developer ID–signed release this way. The app ran, every data
source synced and the smoke tests passed, but launchd refused the app's login agent:

```text
job state = spawn failed
last exit code = 78: EX_CONFIG
properties = … | needs LWCR update | has LWCR
```

The registered agent's code requirement (its launch constraint) named the original team, so the ad-hoc binary
couldn't satisfy it.

**Rule:** after every install, run

```bash
scripts/check-app-signature.sh /Applications/App.app --previous ~/Backups/App-prev.app --launchd-label com.example.app.helper
```

and treat its failure as a failed install. Restore the backup, or have the owner sign with the right identity. Prefer
a packaging script that stops when the requested identity fails over one that falls back.

Re-signing and reinstalling may not be enough. In the same incident, the correctly signed build and a fresh
`SMAppService` re-registration left launchd's constraint as an empty `cdhash` list, still `needs LWCR update`, while
`sfltool dumpbtm` showed the agent enabled and allowed. Turning the app off and on in System Settings › General ›
Login Items & Extensions rebuilt it, and the agent ran at once. Ask the owner for that toggle first. A restart comes
next. `sfltool resetbtm` clears every app's login items and background permissions, so it's the owner's last resort.

## Install hygiene

- Back up the installed app before replacing it (`ditto` it to a dated folder), quit it, copy the new one, and open
  it in the background.
- A launchd agent that runs the app's own binary should notice that its executable changed and exit, so launchd
  starts the new build. Check `launchctl print gui/$UID/<label>` afterwards: `state = running`, or waiting with no
  spawn failure.
- Don't relaunch an app the owner is using without being asked. Wait for idle, or say what's pending.
