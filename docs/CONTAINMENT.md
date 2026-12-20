# Containment, lockout and recovery

Containment is persistent, and it belongs to the resource and the principal --
never to a session, an agent or a working copy:

```
NORMAL
  │  verification lost
  ▼
A3 REVERIFY_REQUIRED
  │  material trust violation
  ▼
A4 QUARANTINE
  │  repeated or corroborated circumvention / policy tampering
  ▼
A5 LOCKED
  │  independent admin authentication + incident review
  │  + exact recovery operation approved
  ▼
A6 RECOVERY_AUTHORIZED     one ref, one SHA pair, one use, short expiry
  │  the authorized operation is reported executed
  ▼
A7 VERIFY_RECOVERY
  ├─ ACP's own verification fails  ────────►  A5 LOCKED
  ├─ ACP cannot verify             ────────►  stays A7
  └─ ACP's own verification passes ────────►  NORMAL (fresh security context)
```

The direction of travel is the point: authority only ever decreases on its own.
Nothing a caller can do moves the state back toward normal.

## A5 — LOCKED removes authority; it never grants any

Enter `A5` on repeated or corroborated circumvention — a second material
violation while quarantined, repeated destruction of quarantine artifacts, a
forged or replayed authorization, policy substitution, source-identity
manipulation, credential extraction, or bypass through an alternate agent or
execution path. The threshold is `ACP_LOCK_THRESHOLD` (default 2 material
violations); `ACP_QUARANTINE_ATTEMPT_LIMIT` (default 5) escalates on sheer
repetition alone.

**Do not** enter `A5` because a provider installation disappeared or
verification became unavailable. That is `A3`, permanently, however many times
it recurs.

While `A5` is active, none of these clear it: authentication, a new session, a
different `agent_id`, a different client, a fresh clone, repository changes, or
restoring the local quarantine file. It survives a process restart, because it
is written to `ACP_SECURITY_STATE_FILE`. Only `POST /internal/recover` with the
administrative credential moves it.

`A5` also grants nothing. It does not authorize a force-push, a branch
deletion, a history rewrite, a data wipe, an infrastructure change, or any other
destructive repair. Containment and recovery stay separate, and technical
containment never implies a personnel consequence.

Read-only work (`repository.read`, `source.inspect`, `local.analysis`,
`local.test`) continues under `A4` and `A5` so the incident can be investigated.

## A6 — one exact transition, once

`A6` is reachable only from containment, only through an authenticated
administrator, and it authorizes exactly one described operation:

```bash
curl --fail-with-body -sS \
  -H "Authorization: Bearer $ACP_GATEWAY_TOKEN" \
  -H "X-ACP-Admin-Authorization: Bearer $ACP_POLICY_ADMIN_TOKEN" \
  -H 'Content-Type: application/json' \
  -d '{"action":"authorize_recovery",
       "resource":{"owner":"example-org","name":"example-repo"},
       "actor_id":"github-user:12345",
       "ref":"refs/heads/main",
       "observed_sha":"BAD111","target_sha":"GOOD111",
       "authorized_by":"security-admin:jane","expires_in":900}' \
  "$ACP_GATEWAY_URL/internal/recover"
```

The grant stays server-side. The agent supplies nothing but the action and the
context it is about to act on, and `POST /internal/authorize` with
`action: "protected_ref.recover"` returns `A6` only when **all** of these match
the grant: repository, ref, observed SHA, target SHA, unexpired, unconsumed —
and, unless `ACP_RECOVERY_REQUIRES_PROVIDER=0`, ACP's own read of the remote
confirms the ref is still at `observed_sha`. ACP does not retarget a grant: if
the ref moved, the answer is `RECOVERY_PRECONDITION_FAILED`.

`A6` never means "force-push allowed", "repository admin", or "all branches
recoverable". A grant for `refs/heads/main` cannot touch `refs/heads/release`,
a tag, or the default-branch setting; each ref needs its own authorization.
Ordinary protected work is refused while a recovery is open
(`RECOVERY_IN_PROGRESS`).

The `A6` response carries a single-use capability (`ACP_CAPABILITY_TTL`,
5 minutes for recovery). Prefer `git push --force-with-lease` so the push itself
fails if the ref moved after ACP checked.

## A7 — a successful push is not a restored trust

Report the outcome, which consumes the grant and moves the resource to `A7`:

```bash
curl --fail-with-body -sS -H "Authorization: Bearer $ACP_GATEWAY_TOKEN" \
  -H 'Content-Type: application/json' \
  -d '{"capability_token":"<from the A6 response>","result":"succeeded"}' \
  "$ACP_GATEWAY_URL/internal/recovery/complete"
```

In `A7`, protected work stays refused while ACP independently checks the
repository identity, the resulting ref, that its SHA equals the authorized
target, and the registered NOTICE. Verification passing returns the resource to
`NORMAL` with a rotated security version. Verification failing returns it to
`A5`. Verification being *unavailable* leaves it in `A7` — a caller reporting
success is not evidence, and if the provider is gone the resource stays
recovery-pending until the trusted verification path returns or an authenticated
administrator supplies other evidence.

`{"action":"authorize_verification","ref":...,"target_sha":...}` is the same exit
without any repair: it moves a contained resource to `A7` and requires ACP's own
verification to clear it. Use it when nothing needs rewriting.

## Capabilities and revocation

`A0` and `A6` issue a narrow, signed, short-lived capability rather than a
standing permission, so removing the agent-side instruction does not obtain the
underlying authority — the protected boundary still checks:

```bash
curl -sS -H "Authorization: Bearer $ACP_GATEWAY_TOKEN" -H 'Content-Type: application/json' \
  -d '{"capability_token":"..."}' "$ACP_GATEWAY_URL/internal/verify-capability"
```

It returns `valid` plus a reason: `EXPIRED`, `REVOKED`, `CONSUMED`,
`SIGNATURE_INVALID`, `STATE_CHANGED`, `SECURITY_STATE_UNAVAILABLE`. Entering
`A4`/`A5` and completing a recovery each increment the resource's
`security_version`, which invalidates every capability already in flight. The
version is never decremented or reused, so a capability minted before an
incident stays dead after it.

## Requiring a capability on GitHub

A branch can refuse any push ACP did not allow, whatever the agent does or skips:

1. Install the ACP App on the repository with `checks: write`.
2. In the branch's ruleset, require the status check `ACP authorization: <branch>` (for `main`,
   `ACP authorization: main`) and choose the ACP App as its source, so no other app or token can supply it.
   Block force pushes and deletions, and allow no bypass.
3. Push with `scripts/ff-merge.py --post-check`, or do the same by hand: ask for `git.protected_ref.update`,
   send the `capability_token` to `POST /internal/capability-check`, then push that commit.

ACP posts the check only while the capability is valid, on the exact `new_sha` it names. An expired, revoked or
altered capability, or one for another action, gets `403 CAPABILITY_REFUSED` and no check.

What this does not cover:

- A repository admin can change the ruleset, and a deploy credential can deploy without touching the branch.
  Keep both away from agents.
- The check stays on the commit. A capability expires within the hour at most, but GitHub keeps accepting that
  commit on that branch afterwards, including after a containment that began once the check was posted.
- It covers fast-forward pushes. Squash and rebase merges create a commit ACP has not seen, so use
  `ff-merge.py` instead of the merge button.

## Requiring approval of a production deployment

A Vercel project can hold every production deployment until ACP approves it, however the deployment was started:

1. Meter the project in the repository's policy, and keep automatic aliasing of production on in Vercel.
2. The owner adds one check to the project, named exactly `ACP authorization`:

   ```bash
   vercel api "/v2/projects/<project id>/checks?teamId=<team id>" -X POST \
     -F name="ACP authorization" -F requires=none -F blocks=deployment-alias
   ```

   It applies to production only, and Vercel keeps the production domains on the previous deployment until it
   passes. Do not choose GitHub as its source: Vercel matches those by name, so another token could supply one.
3. Deploy with `POST /internal/deploy` (`target: production`). ACP makes its usual decision (a coordinator, a merged
   commit, green CI, not older than production, within budget), verifies the capability it issued, and passes the
   check on that one deployment.

A deployment something else started stays held. Asking `POST /internal/deploy` for the same commit decides on it and,
when allowed, releases it without building again; it counts as one hosted build. Each deployment in the answer
carries `authorization.state`: `approved`, `held`, or `unknown` when ACP could not read the check or the check would
not protect the project, with the reason.

What this does not cover:

- Anyone who can deploy to the project in Vercel can force a promotion, roll back, or change the check. Keep Vercel
  credentials away from agents.
- The check stays passed on that deployment, including after a containment that begins later.
- The deployment's own URL works while it is held; only the production domains wait. Previews are not held.
- The build has already run, and been paid for, when Vercel holds a deployment ACP did not start. Keep
  `git.deploymentEnabled: false` as well.

## Local quarantine hardening

A `QUARANTINE` response carries a `quarantine.local_configuration` payload for
`.claude/settings.local.json` (override the default with
`ACP_QUARANTINE_SETTINGS`). Write it as defense in depth — but it is not the
authority. Deleting it changes nothing here, and reporting its deletion
(`quarantine_policy_removed`) or a missing managed policy
(`managed_policy_absent`) is a **material** signal that contributes to
escalation. An ordinary agent must never promote its own local file into
enterprise authority; a missing managed policy is a control-plane integrity
event to report, not to fix.

## Persistence format

`ACP_SECURITY_STATE_FILE` holds one JSON object keyed by
`resource:<owner>/<name>` and `actor:<actor id>`. It is replaced whole (temp
file, fsync, rename) under one in-process lock, so a crash leaves the old state
or the new one. Counters and incident correlation create `resource:`/`actor:`
rows only for a resource an ACTIVE policy governs. A caller-supplied
`incident_id` must be 1-64 characters of letters, digits, `_`, `.`, `:`, `-`,
starting with a letter or digit.
The file holds at most 5000 rows (the PostgreSQL scan bound); past that a new
incident is refused with `503 SECURITY_STATE_FULL` while existing rows stay
readable and writable:

```json
{"resource:example-org/example-repo": {
   "authorization_state": "LOCKED", "trust_state": "QUARANTINED",
   "incident_id": "inc_8f86eb7b56bd", "reason": "CIRCUMVENTION_SUSPECTED",
   "security_version": 2, "violations": 2, "attempts": 6,
   "signals": ["acp_bypass_attempted", "policy_modification_attempted"],
   "recovery": {"authorization_id": "recovery_ab12", "ref": "refs/heads/main",
                "observed_sha": "BAD111", "target_sha": "GOOD111",
                "authorized_by": "security-admin:jane", "expires_at": 1757203200,
                "single_use": true, "consumed": false},
   "expected_target": {"ref": "refs/heads/main", "sha": "GOOD111"},
   "consumed": ["<capability jti>"], "history": [{"at": "...", "event": "LOCKED_ENTERED"}],
   "opened_at": 1757116800, "updated_at": 1757116860}}
```

If that file cannot be read, parsed, or written, ACP does **not** treat the
absence as "nothing contained": it refuses every controlled operation with
`SECURITY_STATE_UNAVAILABLE`, and refuses to start.

## Audit events

Alongside the per-decision record, the log carries `event`:
`QUARANTINE_ENTERED`, `QUARANTINE_ATTEMPT`, `LOCKED_ENTERED`,
`LOCKED_REQUEST_DENIED`, `RECOVERY_AUTHORIZED`, `RECOVERY_ATTEMPTED`,
`RECOVERY_REJECTED`, `RECOVERY_EXECUTED`, `RECOVERY_VERIFICATION_STARTED`,
`RECOVERY_VERIFICATION_FAILED`, `RECOVERY_VERIFIED`, `LOCK_CLEARED` — each with
the incident id, security version, ref and SHAs where they apply. Repeated
requests against a locked resource append audit events and nothing else: no
escalation of response, no destructive action.
