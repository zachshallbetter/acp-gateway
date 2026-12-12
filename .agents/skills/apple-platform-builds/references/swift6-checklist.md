# Swift 6 pre-build checklist

Read the diff for these before spending a build. Each one failed at least one build during a Swift 6
strict-concurrency migration of a large SwiftUI/AppKit app.

- **New protocol requirement:** `grep -rn ": <Protocol>"` for every conformer, test fakes included. A signature change
  (for example a `@MainActor` completion) updates the protocol, its extension defaults and every fake together.
- **Closure-typed stored properties whose default reads a main-actor singleton:** type them `@MainActor () -> T` and
  write `{ @MainActor in … }`.
- **No closure literal inside a ternary** for a `@MainActor` or `@Sendable` parameter (`x ? { … } : nil` errors).
  Declare a typed optional and set it with `if`. Grep `\? \{ .* in .*\} *: *nil`.
- **Never make a fake's callback typealias `@Sendable`:** every test closure becomes `@Sendable` and can't call the
  test's main-actor helpers. Use `@MainActor` fakes. A typealias made `@Sendable` can break type inference far away
  (`ambiguous use of Task.init`).
- **`@Sendable` captures:** a closure passed where the type says `@Sendable` can't capture a struct holding
  `UserDefaults`. Capture the suite name (a `String`) and rebuild the defaults inside.
- **Values worker queues read off the main actor:** hold them in a small lock-guarded box (`NSLock` around a value)
  that the main actor writes and the queues read, rather than reading a `@MainActor` settings object from a queue.
- **Test helpers:** match the arity of each suite's `check` helper. Put defaulted parameters last and labelled: one
  unlabeled argument binds to a defaulted first parameter.
- **Read the line above before adding an attribute:** a second `@MainActor` is an error.
- **Names reused in one scope:** check an appended block's `let`/`var` names against the function's own. `let x = x`
  in the same scope is a redeclaration.
- **Making a helper `static`:** grep every unqualified call. Instance callers need `Self.name`, and an unqualified
  name can resolve to a C function instead (`clock` → `clock()`).
- **Callbacks moved to an `AsyncStream` or a main-actor `Task`:** main-actor jobs and `DispatchQueue.main.async`
  blocks aren't FIFO relative to each other. Hold a fake's next event until the test has polled.
- **Optional chaining flattens:** `self?.f()` with `f() -> T?` is `T?`. Capture the callee first.
- **Cross-file access:** a type used from another file must not be `private`. When adding rows to a large SwiftUI
  `body`, move a section into its own `@ViewBuilder` property: large bodies time out the type checker.
- **Scripted edits:** never append a trailing comment by replacing a line prefix, because the rest of the line lands
  in the comment. Put comments on their own line and read the edited line before committing.
- **One failed build doesn't show every error:** after fixing the first one, grep the diff for the same pattern.
- **Never pass `-Xswiftc -no-whole-module-optimization` to `swift build -c release`:** the build fails with "unable to
  open dependencies file".
- **Optional-role checks as a `switch`,** never `guard let` plus an array `contains`: that shape crashed the Release
  optimizer.
- **Deprecated types** warn wherever they are named, including `X.self as Proto.Type`. Fix them; don't hide them.
- **Hardened runtime:** a new privacy-gated API (Apple Events, Calendars, Contacts, location, microphone) needs its
  entitlement as well as its `Info.plist` usage string. Without the entitlement, a notarized build is refused
  silently, with no prompt. See `signing-and-install.md`.
- **Foundation surprises worth a test:** `FileManager.contentsOfDirectory(at:)` fails on a symlinked directory
  ("couldn't be opened", Cocoa error 256), while `contentsOfDirectory(atPath:)` follows the link. Resolve with
  `resolvingSymlinksInPath()` before listing or watching a user folder: iCloud Drive keeps Downloads, Desktop and
  Documents behind links.

Cheap checks are fine on a loaded Mac: a single-file `xcrun swiftc -typecheck`, or typechecking only the files an
extension or Watch target compiles.
