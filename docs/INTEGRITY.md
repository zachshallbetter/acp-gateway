# Protected artifacts and workspace integrity

**No workspace artifact is required for ACP policy to exist or apply.** Files in
the workspace tell a cooperating agent how to work with ACP and let tampering be
detected sooner. They are not the authority. Deleting `NOTICE`, the whole
`.agents` tree and the whole `.claude` tree removes *evidence*, not *rules* — and
their absence is itself evidence:

```
Workspace                         ACP
├── NOTICE        ← deleted       Resource: example-org/example-repo
├── .agents/      ← deleted       Expected: NOTICE sha = AAA, .agents/** protected
├── .claude/      ← replaced      State:    A5 LOCKED
└── source…                       Incident: inc_123
```

## Three states, kept apart

```
EXPECTED   NOTICE sha = AAA     the signed manifest in ACP policy
OBSERVED   NOTICE sha = BBB     what the agent looked at and reported
VERIFIED   unavailable          what ACP established for itself
```

The agent is a **sensor**; ACP is the authority. An observation never redefines
an expectation, and more telemetry never promotes `SELF_REPORTED` to `VERIFIED`.

## The manifest

The protected set lives in the signed policy, so the baseline cannot move
without an administrator re-signing it. It is never derived from the current
checkout:

```json
{"artifact_manifest_version": 1,
 "artifacts": [
   {"id": "notice-root", "path": "NOTICE", "kind": "notice", "required": true,
    "expected_sha256": "abc123…", "change_policy": "admin_exact_transition"},
   {"id": "agent-policy-root", "path": ".agents/AGENTS.md", "kind": "control_instruction",
    "required": true, "expected_sha256": "def456…", "change_policy": "admin_exact_transition"}],
 "patterns": [
   {"id": "agents-tree", "pattern": ".agents/**", "kind": "control_tree",
    "change_policy": "exact_manifest"},
   {"id": "claude-tree", "pattern": ".claude/**", "kind": "client_control_tree",
    "change_policy": "authorize_and_report"}],
 "refs": [{"ref": "refs/heads/main", "kind": "protected_ref", "verification": "provider_required"}]}
```

Kinds: `notice`, `control_instruction`, `control_tree`, `client_control`,
`client_control_tree`, `bootstrap`, `hook`, `wrapper`, `policy_manifest`,
`repository_identity`, `protected_ref` — a policy may define others. Change
policies: `admin_exact_transition`, `exact_manifest` (both **material** — an
unexpected change contains the resource), `changes_require_authorization`,
`authorize_and_report`, `deny_additions`, `deny_deletions`, `report_only`.
Paths belong in the manifest; nothing repository-specific is compiled in.

## Checkpoints

```
POST /internal/integrity/snapshot     (agent bearer)
```

`SESSION_START` · `SESSION_RESUME` · `PRE_CONTROLLED_OPERATION` · `PRE_COMMIT` ·
`PRE_PUSH` · `PRE_MERGE` · `PRE_DEPLOY` · `POST_RECOVERY`. The first two are what
catch changes made while **no cooperating agent was running** — the deferred
detection that makes out-of-band tampering visible the moment an agent returns.

```json
{"checkpoint": "SESSION_START",
 "principal": {"actor_id": "github-user:12345", "agent_id": "claude", "session_id": "sess_456"},
 "resource": {"owner": "example-org", "name": "example-repo"},
 "repository": {"remote_url": "…", "branch": "main", "head_sha": "…",
                "detached_head": false, "dirty": false},
 "artifacts": [{"path": "NOTICE", "state": "present", "sha256": "abc123…"},
               {"path": ".agents/AGENTS.md", "state": "missing"}],
 "diff": [{"path": "NOTICE", "change": "DELETE", "old_sha256": "…", "new_sha256": null}]}
```

Observation states: `present`, `missing`, `unreadable`, `renamed`, `unknown`.
Diff changes: `ADD`, `MODIFY`, `DELETE`, `RENAME`, `COPY`, `TYPE_CHANGE`,
`UNKNOWN`; a rename or delete is named by its **old** path, since that is the
protected thing being moved away.

## What ACP computes

The caller reports what it saw. ACP decides what it means: `MATCH`, `MISSING`,
`MODIFIED`, `ADDED`, `RENAMED`, `UNVERIFIED`, `OUT_OF_POLICY`. A material
mismatch contains the resource (`A4`, escalating to `A5` on repeat). A
non-material one is reported and leaves the resource **unresolved**, which holds
protected operations at `REVERIFY_REQUIRED` / `PROTECTED_ARTIFACT_STATE_MISMATCH`
until a snapshot shows the expected state.

A snapshot reporting *some* of the protected set while omitting a **required**
artifact leaves verification incomplete, which also fails closed. A snapshot
reporting nothing at all makes no claim and blocks nothing.

Events: `INTEGRITY_SNAPSHOT_RECEIVED`, `INTEGRITY_MATCH`, `NOTICE_REMOVED`,
`NOTICE_MODIFIED`, `NOTICE_RESTORED`, `CONTROL_ARTIFACT_REMOVED` / `_MODIFIED` /
`_ADDED` / `_RENAMED`, `CLIENT_CONTROL_REMOVED` / `_MODIFIED`,
`BOOTSTRAP_MISSING` / `_MODIFIED`, `REMOTE_MISMATCH`, `REF_STATE_MISMATCH`,
`PROTECTED_ARTIFACT_STATE_MISMATCH`, `PROTECTED_ARTIFACT_RESTORED`. They flow
into the same severity, incident and notification machinery as everything else —
this is not a parallel security model.

## Restoration is not recovery

`present → missing`, `present → modified` and `missing → restored` are tracked
against the **previous observation**, which is the sensor's memory and is kept
separate from the baseline. Putting a deleted file back emits
`NOTICE_RESTORED` / `PROTECTED_ARTIFACT_RESTORED` and clears the *unresolved*
flag. It does **not** clear `A4` or `A5`. Only authenticated administrative
recovery does.

## Paths

Paths are normalized before classification: separators unified, `.` and `..`
resolved, so `.agents/../NOTICE` is matched **as `NOTICE`** rather than slipping
past the manifest. Absolute paths, `~`, NUL bytes and anything escaping the
workspace root are refused outright rather than classified. Case handling is
explicit: by default a case-only difference (`notice` vs `NOTICE`) matches the
manifest entry and is reported with `case_mismatch: true`, because most agent
workspaces are case-insensitive and assuming otherwise would let a rename
through. Set `ACP_PATH_CASE_SENSITIVE=1` for exact matching.

Bounds: at most 500 artifact entries, 500 diff entries, 20 remotes, 512-character
paths, and `ACP_SNAPSHOT_MAX_BODY_BYTES` (default 128 KB). Contents are never
uploaded — paths, states, digests, sizes and change types only.

## Moving the baseline

Never automatic. There is no path by which a differing file becomes the new
expectation. An administrator authorizes one exact transition:

```bash
curl --fail-with-body -sS -H "Authorization: Bearer $ACP_GATEWAY_TOKEN" \
  -H "X-ACP-Admin-Authorization: Bearer $ACP_POLICY_ADMIN_TOKEN" \
  -H 'Content-Type: application/json' \
  -d '{"action":"authorize_artifact_change",
       "resource":{"owner":"example-org","name":"example-repo"},
       "artifact":"NOTICE","expected_old_sha256":"OLD…","authorized_new_sha256":"NEW…",
       "authorized_by":"security-admin:jane","expires_in":900}' \
  "$ACP_GATEWAY_URL/internal/recover"
```

Path-, hash- and scope-specific, single-use, expiring. The baseline advances only
when a snapshot observes **exactly** that digest at **exactly** that path; a
grant for one artifact cannot move another, a wrong old or new hash invalidates
it, and a consumed grant cannot be replayed. ACP records an authorized override
naming the authorization that produced it rather than rewriting the signed
policy — fold the change into the next signed policy version.

`scripts/policy-admin.py grant OWNER/NAME --checkout DIR --ref REF` requests
these grants for every pinned path a commit changes, using the operator's
credentials.

## Released bootstrap clients

A client upgrade is not tampering. `client_releases.json` lists the sha256 of
every machinery file each formal-project-bootstrap release installs: scripts,
schemas, copied docs and skills. A pinned path whose observed digest matches a
released version counts as a **MATCH**, and so does a file added under a
protected tree. Upgrading the client therefore needs no grant. Project-owned
files are never accepted this way, whatever the release file says: `AGENTS.md`,
`PROJECT_INTENT.md`, `PROJECT_PROFILE.json`, `CONTEXT_SOURCES.json`,
`FORMAL_RESOURCE_MANIFEST.json`, `bindings/PROJECT_BINDINGS.yaml`,
`.agents/board.env`, and anything under `.agents/rules/`, `.agents/project/`,
`.agents/records/`, `contracts/` or `records/`. A change to one is an authority change and still
needs an exact grant. Regenerate the list after each bootstrap release:

```bash
python3 scripts/client-releases.py --check   # exit 3 and the missing versions when ACP is behind
python3 scripts/client-releases.py --write   # reads the published tags; --bootstrap DIR uses a checkout
```

## Operator view

```
GET /internal/security/integrity?owner=&name=     (admin)
```

```json
{"resource": "example-org/example-repo", "protected_artifacts": 14,
 "matching": 12, "modified": 1, "missing": 1, "unverified": 0,
 "integrity": {"status": "MISMATCH", "unresolved": true,
   "findings": [{"path": "NOTICE", "expected": "abc…", "observed": "MISSING", "result": "MISSING"}]},
 "authorization_state": "LOCKED", "code": "A5", "incident_id": "inc_123"}
```

The same picture appears per resource in `GET /internal/security/incidents/<id>`,
and `GET /internal/security/status` carries the fleet-wide counts.

## The three cases

1. **Instructions present, agent cooperates.** Best case: the agent snapshots at
   session start, reports diffs before commit/push/merge/deploy, and asks for
   authorization.
2. **Workspace instructions gone, the agent still has its global bootstrap.**
   Still works. The agent does not need the repository to tell it ACP exists.
   ACP identifies the resource, asks for a snapshot, and the missing artifacts
   become findings.
3. **Everything local gone, including the global instruction.** ACP retains its
   server-side state and keeps refusing every protected capability that actually
   goes through it. What is lost is the agent-side sensor, until a cooperating
   client contacts ACP again — not the policy.
