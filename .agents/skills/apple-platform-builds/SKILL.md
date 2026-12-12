---
name: apple-platform-builds
description: Use when building, testing, signing or installing Swift or Xcode projects for macOS, iOS, watchOS or tvOS — swift build, xcodebuild, simulators, Swift 6 strict concurrency, codesign, notarization, or replacing an installed app. Covers one build at a time on a shared Mac, the Release-config check, signature and launchd checks after an install, and counting Swift warnings correctly.
---

# Apple Platform Builds

## Requirements

Use the project's own build, test and install commands. This skill says how to run them safely on a shared Mac and how to prove an Apple build or install; it doesn't replace the project's recipes. Where the project binds a build register (`harness/reg` in this bootstrap), every Swift or Xcode build goes through it.

1. **One Xcode or Swift build at a time per Mac.** `swift build`, `xcodebuild`, self-test runs, app packaging and simulator suites each hold the build register or the project's build lock for the whole job. Never run two of your own builds in parallel, and never build one branch while another branch's tests run: timing and OCR checks fail under that load. Launch long waits detached and wait on a lock or a PID you own, never on a `ps | grep` count.
2. **Never build in a release checkout.** Build each change in its own worktree. A queued run builds the worktree as it is on disk when it takes the lock, so never edit a worktree with a run pending.
3. **Never launch a bare build binary** (`swift run`, `.build/debug/<App>`) to see whether it works. A bare binary can read the login Keychain, take over the installed app's sockets, or run as a second instance with the real settings. Build with `set -o pipefail`, check the exit status, and then run only test or render flags the app documents.
4. **A Release-config build in every proof.** Release-only failures (optimizer crashes, `#if DEBUG` code, dead-code stripping) don't show in a debug build. For SwiftPM, `swift build -c release -Xswiftc -Onone` is the cheap check. For Xcode, build `-configuration Release` with one reused `-derivedDataPath`, and delete it afterwards.
5. **Simulators one per lock.** Use one named simulator per platform, held under a lock for the whole suite. Erase and shut it down under that lock. Kill only your own `xcodebuild` (by its `-derivedDataPath`), never with a blanket `pkill`. `xcodebuild` can hang after the tests finish, so watch the log for `Test Suite 'All tests'`.
6. **Before queuing a Swift 6 change,** read the diff against `references/swift6-checklist.md`. Each item there cost at least one failed build.
7. **Count warnings with `scripts/swift-warnings.sh`,** against the branch's real merge base. A narrow grep undercounts.
8. **After any install of a macOS app,** run `scripts/check-app-signature.sh` against the installed app and the build it replaced. An ad-hoc signature, another team, or a launchd agent that can't spawn is a failed install, even when the app runs and smoke tests pass. See `references/signing-and-install.md`.
9. **Signing with a Developer ID and notarizing is the owner's step.** `scripts/sign-and-notarize.sh` uses a keychain identity and a stored notary profile, and never reads a secret. Never import keys, store credentials or create profiles on the owner's behalf.
10. **Report what ran.** Say which builds, suites, simulators and Release checks ran, which were skipped and why, and the revision each ran on. A skipped check is not a passed one.
