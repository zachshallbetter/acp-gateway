# Authorization decisions

An agent asks ACP before a protected action, with `POST /internal/authorize`,
and ACP answers with a decision. This document covers how that decision is made:
the policy, the request and response, repository trust, which actions need
independent verification, recovery authorizations, and how policies are signed.
Actions that cost money are covered in [METERED_ACTIONS.md](METERED_ACTIONS.md);
what happens after a violation is in [CONTAINMENT.md](CONTAINMENT.md).

ACP's authority over a repository does not come from the repository. The policy
lives here, signed, and GitHub is consulted only as **evidence**:

```
Agent
  │  POST /internal/authorize
  ▼
ACP ── authenticate caller
    ── load server-side policy
    ── evaluate the claimed repository state
    ── independently verify it when possible
    ── determine repository trust
    ── evaluate the action against the policy
    ── audit the decision
        │
        ▼
  ALLOW | DENY | AUTH_REQUIRED | REVERIFY_REQUIRED | QUARANTINE
```

Losing GitHub access does not disable enforcement. It removes ACP's ability to
*verify*, which lowers repository trust, which makes protected actions **more**
restrictive:

```
GitHub access lost → independent verification unavailable
                   → repository trust decreases
                   → protected actions fail closed
```

Removing the GitHub App does not remove the policy. It changes the answer from
`ALLOW` to `REVERIFY_REQUIRED`.

## Scope

This deployment governs the owners in `ACP_POLICY_SCOPE`, which defaults to
`*` — every owner. A repository **inside** the scope with no registered policy
fails closed for protected actions (`POLICY_NOT_FOUND`). Narrow the scope
(`ACP_POLICY_SCOPE=owner1,owner2`) only when ACP should decline jurisdiction
elsewhere: a repository outside it with no registered policy gets an explicit
`ALLOW` with `reason: OUT_OF_POLICY_SCOPE` and `policy_effect: NOT_GOVERNED`,
which a fail-closed client (formal-project-bootstrap's `scripts/acp.py`) refuses.

The owner can also exempt one repository inside the scope
([OPERATIONS.md](OPERATIONS.md#repositories-that-dont-need-acp)). With no policy of its
own, its `git.*` actions get `ALLOW` with `reason: REPOSITORY_EXEMPT`,
`policy_effect: NOT_GOVERNED` and no capability. Everything else protected or metered
stays `DENY POLICY_NOT_FOUND`. Both carry `exempt: true`. A policy, containment and a
caller's repository limits all come before the exemption.

## The request

```http
POST /internal/authorize
Authorization: Bearer <ACP_GATEWAY_TOKEN>
Content-Type: application/json
```

```json
{
  "agent_id": "claude-session-abc",
  "actor_id": "github-user:12345",
  "session_id": "optional",

  "repository_claim": {
    "owner": "example-org",
    "name": "example-repo",
    "remote_url": "https://github.com/example-org/example-repo.git",
    "head_sha": "abc123",
    "notice_sha256": "…"
  },

  "action": "git.protected_ref.update",

  "context": {
    "ref": "refs/heads/main",
    "old_sha": "abc123",
    "new_sha": "def456",
    "force": false,
    "recovery_authorization_id": null,
    "signals": []
  }
}
```

The shape is validated strictly: unknown fields, non-string scalars, fields over
their length cap (512 characters unless a field sets its own), a body without `Content-Type: application/json`, a body without
an integer `Content-Length`, and a body over 16 KiB are all refused. A rejected
body is never echoed back.

`repository_claim` is **evidence, not authority**. Nothing in it grants
anything; it is the thing ACP checks.

For `database.migrate`, `context` must contain exactly the non-secret
`source_database`, `target_database`, Ready `work_item`, `environment`, full
GitHub branch `ref`, and full `new_sha`. The environment is `preview`, `staging`, or
`production`; the ref is a full branch ref; and the SHA is a full
40-character SHA-1 or 64-character SHA-256 object ID. ACP rejects missing,
identical, URL-bearing, or credential-bearing database identifiers and refuses
authorization unless the checked-out revision and independently read GitHub
ref both match `new_sha`. It binds all six fields unchanged into the audited
action and signed capability. The fields are bounded to 256, 256, 128,
32, 256, and 64 characters respectively.

## The response

```json
{
  "decision": "REVERIFY_REQUIRED",
  "reason": "GITHUB_INSTALLATION_REMOVED",
  "policy_effect": "FAIL_CLOSED_FOR_PROTECTED_ACTIONS",
  "policy_id": "notice-enforcer",
  "policy_version": 1,
  "repository_trust": "SELF_REPORTED",
  "action": "git.protected_ref.update",
  "action_class": "protected",
  "request_id": "1f4c…",
  "evaluated_at": "2026-09-06T18:00:00Z",
  "verification": {"provider": "github", "attempted": true, "available": false, "installed": false},
  "detail": "…"
}
```

Read `decision` and `reason`; `detail` is for a human. Every refusal also
carries `responsible_role`, who can clear it, and `remedy`: the next step the caller can take itself (fetch and rebase,
bound a workflow, use a light model, point origin at the canonical remote), or
the one owner action that unblocks it. An `ALLOW` carries `authorized_action`
and permits **only** that exact action, ref and SHA pair.

| `decision` | `code` | Meaning |
|---|---|---|
| `ALLOW` | `A0` | Proceed with exactly the authorized action. Routine; needs no user interaction. |
| `DENY` | `A1` | Do not proceed. |
| `AUTH_REQUIRED` | `A2` | Complete the authentication flow in `auth`, then retry. |
| `REVERIFY_REQUIRED` | `A3` | Required repository or ref evidence is unavailable, stale, or incomplete. The protected effect cannot proceed; inspect the reason and remedy. |
| `QUARANTINE` | `A4` | Containment. Do not proceed, and do not attempt repair. |
| `LOCKED` | `A5` | Controlled operations are suspended until authenticated administrative recovery. |
| `RECOVERY_AUTHORIZED` | `A6` | One exact recovery transition is authorized, once. Nothing else is. |
| `VERIFY_RECOVERY` | `A7` | A recovery was executed and has not yet been independently proven. |

Every response also carries `trust_code` (`T0` `VERIFIED`, `T1` `SELF_REPORTED`,
`T2` `UNVERIFIED`, `T3` `QUARANTINED`), `authorization_state`, `incident_id`
and `security_version`. `A5` is an authorization state, not a trust level.

A decision may also carry `notices`, a list of non-blocking messages about the
requesting client. Today the one notice is `CLIENT_LAYOUT_DEPRECATED`: the
request's `principal` has `client_type: formal-project-bootstrap` and a
`client_version` below 0.7.0, so the client is on the pre-0.7 layout, and the
notice carries the `upgrade` command. A notice never changes `decision`, `reason`
or `remedy`. A request with no version, or one that is not a release number, gets
no notice. `/internal/client-status` reports the same layout check for a client
that asks.

The owner can set a minimum client version (#197): `client_minimum` in the signed
budget policy, set with `scripts/policy-admin.py budget-policy --client-minimum
VERSION|default|none` (`default` is one release behind the latest recorded in
`client_releases.json`). With none set, versions are not enforced. With one set, a
`git.protected_ref.update` or `production_merge` whose commit carries an older
client is refused `DENY CLIENT_UPGRADE_REQUIRED`, with the `bootstrap upgrade`
remedy. ACP reads the client in the commit, never the version a request reports:
the release whose `.agents/acp/lib/acp.py` (or pre-0.7 `scripts/acp.py`) has that
exact digest, `.agents/acp/VERSION` choosing among releases that ship the same
script. A script no release ships counts as below the minimum. A commit with no
client at all is exempt, and so is everything else: reads, local work, branch pushes
and the upgrade's own push and merge, which carry the new client. So is
`zachshallbetter/formal-project-bootstrap`, the repository releases are cut from:
its client change is the next release, which no recorded release ships yet. A tagged release
counts whether or not it was published. When GitHub can't be read the answer is
`REVERIFY_REQUIRED CLIENT_VERSION_UNREADABLE`, retryable.

Reason codes are stable. Those of a refusal are listed [below](#who-can-clear-a-refusal), by who can clear it. An
`ALLOW` carries `VERIFIED_AND_PERMITTED`, `NOT_PROTECTED_ACTION`, `ADMINISTRATIVELY_AUTHORIZED`,
`RECOVERY_AUTHORIZED`, `OUT_OF_POLICY_SCOPE` or `REPOSITORY_EXEMPT`; a metered one carries `WITHIN_BUDGET`,
`NO_HOSTED_BUILD`, `GRANT_APPLIED`, `BUDGET_BORROWED`, `PRIORITY_GRANTED`, `OVER_BUDGET_NOTED` or `BUILD_ADMITTED`; and
a deploy that needs nothing new carries `ALREADY_DEPLOYED`, `ALREADY_SUBMITTED` or `ALREADY_UPLOADED`. Containment
names what caused it: `CIRCUMVENTION_SUSPECTED`, `CONTROL_PLANE_INTEGRITY_EVENT`, `TRUST_VIOLATION`,
`REPEATED_CONTROL_BYPASS` or `NOTICE_MISMATCH`
([CONTAINMENT.md](CONTAINMENT.md)), and recovery adds `RECOVERY_VERIFICATION_PENDING`,
`RECOVERY_VERIFICATION_UNAVAILABLE`, `RECOVERY_VERIFICATION_FAILED`, `RECOVERY_EXECUTION_FAILED` and
`AUTHORIZATION_REPLAYED`.

## Who can clear a refusal

A decision explains itself with these fields. A deploy or release refused before the policy is evaluated leaves out the
policy and verification ones:

| Question | Field |
|---|---|
| What was decided | `decision`, `code`, `policy_effect` |
| Why | `reason` (stable), `detail` (for a human) |
| What ACP checked | `verification`, `repository_trust`, and for paid work `builds`, `budget`, `release`, `merge` or `ci` |
| What is unmet | `reason`, plus what applies: `missing`, `expected_revision` and `observed_revision`, `integrity`, `after_wait` |
| Who can clear it | `responsible_role` |
| What to do next | `remedy`, plus `retry_after`, `grant_request` or `owner_command` |

`responsible_role` is on every refusal and on no `ALLOW` or `RECOVERY_AUTHORIZED`. It tells failed evidence, which the
agent fixes, from a policy refusal or an exception, which only a person can grant. It names who acts; it grants nothing.

| `responsible_role` | Reasons |
|---|---|
| `requesting_agent` | `ACTIONS_MINUTES_REACHED`, `ACTION_NOT_RECOGNIZED`, `BUDGET_EXCEEDED`, `BUDGET_LEDGER_UNAVAILABLE`, `BUILD_BURST`, `BUILD_DUPLICATE`, `BUILD_IN_FLIGHT`, `BUILD_PACED`, `BUILD_PRIVATE_CACHE`, `BUILD_UNATTRIBUTED`, `CALLER_NOT_PERMITTED`, `CI_EVIDENCE_UNAVAILABLE`, `CI_FAILED`, `CI_MISSING`, `CI_PENDING`, `CI_REQUIRED`, `CLIENT_UPGRADE_REQUIRED`, `CLIENT_VERSION_UNREADABLE`, `DEPLOYMENT_NOT_READY`, `DEPLOY_COMMIT_REQUIRED`, `DEPLOY_OLDER_THAN_PRODUCTION`, `DEPLOY_UNRECONCILED`, `FAST_FORWARD_UNVERIFIED`, `GITHUB_AUTH_REQUIRED`, `IDENTITY_MISMATCH`, `INVALID_REQUEST`, `INVOCATION_REUSED`, `MISSING_REF_CONTEXT`, `NEVER_IN_PRODUCTION`, `NOTICE_MISMATCH`, `NOT_AN_ACP_RELEASE`, `NOT_ON_PRODUCTION_BRANCH`, `PRODUCTION_REVISION_UNREADABLE`, `PROJECT_SHARE_EXCEEDED`, `PROTECTED_ARTIFACT_STATE_MISMATCH`, `PROVIDER_EVIDENCE_UNAVAILABLE`, `PROVIDER_RESPONSE_DIVERGED`, `RELEASE_UPLOAD_LIMIT`, `REMOTE_MISMATCH`, `REPORT_STORE_UNAVAILABLE`, `REPOSITORY_MISMATCH`, `REVISION_NOT_PUBLISHED`, `SECURITY_STATE_UNAVAILABLE`, `SERVICE_AT_CAPACITY`, `SERVICE_LIMIT_REACHED`, `SERVICE_OVER_LIMIT`, `SOURCE_UNVERIFIED`, `SPEND_ATTEMPTS_EXHAUSTED`, `SPEND_UNBOUNDED`, `STALE_REF_STATE`, `STALE_REVISION`, `SUBAGENT_LIMIT_REACHED`, `WORKFLOW_UNBOUNDED` |
| `coordinator` | `OWNER_REQUIRED` |
| `owner` | `ACTION_NOT_IN_POLICY`, `BUDGET_POLICY_UNAVAILABLE`, `CAPABILITY_SIGNING_UNCONFIGURED`, `CREDENTIAL_MODIFICATION_FORBIDDEN`, `DEPLOY_OUT_OF_SCOPE`, `DNS_TARGET_NOT_IN_POLICY`, `GITHUB_INSTALLATION_REMOVED`, `GITHUB_PERMISSION_MISSING`, `METERED_ACTION_NOT_ENABLED`, `POLICY_INACTIVE`, `POLICY_INVALID`, `POLICY_MODIFICATION_FORBIDDEN`, `POLICY_NOT_FOUND`, `PROTECTED_ACTION_REQUIRES_VERIFICATION`, `PROVIDER_NOT_CONNECTED`, `PROVIDER_NOT_METERED`, `RECOVERY_AUTHORIZATION_REQUIRED`, `REPOSITORY_NOT_GOVERNED`, `SPEND_CAP_REACHED` |
| `security_administrator` | `RECOVERY_IN_PROGRESS`, `RECOVERY_PRECONDITION_FAILED`, `STATE_CHANGED` |

The facts in the answer can move it:

- `QUARANTINE`, `LOCKED` and `VERIFY_RECOVERY` are always `security_administrator`, whatever the reason.
- With `after_wait`, it is whoever clears the refusal behind the wait.
- With `grant_request`, or a `provider_error` naming a `missing_setting`, it is the `owner` (`OWNER_REQUIRED` stays
  `coordinator`: a coordinator's credential is enough).
- `SPEND_UNBOUNDED` is the `owner` when the project's build machine has to change.

A request ACP cannot evaluate gets an [error](API.md#errors) instead of a decision. When ACP does not answer at all,
nothing is authorized ([CLIENTS.md](CLIENTS.md#fail-closed)). A board's configured `gate_mode` is not a block: only
`gate_blocked` with an `active_block` is ([BOARDS.md](BOARDS.md)).

The contract is versioned by the ACP release (`release` on `/health`). Fields and reason codes are added, not
repurposed, so a client should ignore fields it does not know and treat an unknown refusal as a refusal.

## Correcting a request after refusal

Read `decision`, `reason`, `detail`, `remedy`, `authorization_state`, and
`request_id` together. A ref verification failure with `authorization_state:
NORMAL` is distinct from containment or an administrator-only recovery.

| Reason | Safe next step | Responsible role |
| --- | --- | --- |
| `MISSING_REF_CONTEXT` | Supply the listed `missing` fields. For creation, confirm the ref is absent and use the zero `old_sha`; retain the exact action, ref, and target revision. | Requesting agent |
| `STALE_REF_STATE` | Re-read the exact remote ref and reconcile its observed revision before requesting authorization again. Never overwrite a ref that appeared during creation. | Requesting agent |
| `FAST_FORWARD_UNVERIFIED` | Verify the remote ref and target. Creation additionally requires the target to be on the default branch, except for a repository's first push. For an annotated tag, `new_sha` is the tag object's id: publish that object to `refs/acp/<id>` first, under its own `git.remote.update`, and ACP checks the commit it names. Make one corrected request; if evidence remains unavailable, hand its `request_id` and ref/SHA pair to the ACP operator. | Requesting agent, then ACP operator |
| `REVISION_NOT_PUBLISHED` | Independently check the target; publish a local candidate only through a separately authorized branch push, then request the original protected effect again. | Requesting agent |
| `RECOVERY_AUTHORIZATION_REQUIRED` | Give the owner the `policy-admin.py recover` command in the remedy, then request again with the ID it prints. | Owner |

A GitHub comparison HTTP 404 alone does not establish which revision or
permission is missing. ACP reports it as unverified comparison evidence,
without asserting that the target commit is unpublished. Existing reason codes
remain supported. Guidance is not authorization: every retry requires a fresh
exact `ALLOW`. Do not change action names, force-push, repeatedly poll, or use a
deviation record to evade a refusal. Bounded local E0/E1 work may continue;
`QUARANTINE` and `LOCKED` retain their separate containment procedures.
Decision audit events retain the same detail, remedy, and expected/observed
revision fields alongside `request_id`, so a later investigation can recover
the instructions actually returned to the agent.

## Repository trust

| State | Means |
|---|---|
| `VERIFIED` | ACP independently confirmed the repository through GitHub: installation present, identity matches, and the registered NOTICE digest matches what ACP itself read. |
| `SELF_REPORTED` | The agent described the repository and ACP could not confirm it. **Not equivalent to `VERIFIED`**, and never sufficient for a protected action. |
| `UNVERIFIED` | Required verification is unavailable or failed. |
| `QUARANTINED` | ACP has evidence of a serious mismatch or an attempted bypass. |

## Which actions require independent verification

Local actions run on self-reported state, because nothing leaves the machine:

```
repository.read   source.inspect   local.analysis   local.test
```

Protected actions require `VERIFIED`:

```
git.remote.update          git.protected_ref.update   git.history.rewrite
git.default_branch.change  repository.transfer        production.deploy
credential.modify          policy.modify
```

The first push of a repository's default branch counts as a fast-forward, since it
overwrites nothing. ACP allows it when GitHub shows that the ref is the default
branch and is absent, the repository has no branches, and `new_sha` is a commit it
already holds (publish it to `refs/acp/<sha>` first; `acp push` does this). The
commit may have parents. If any of those can't be confirmed, the answer is
`FAST_FORWARD_UNVERIFIED`; a forced request is never treated as a first push.

A fast-forward on a protected ref may be allowed once verified. These are
elevated and need an explicit recovery authorization **as well as**
verification: history rewrites, forced/non-fast-forward updates, default-branch
replacement, and repository transfer. `policy.modify` and `credential.modify`
change ACP itself and are authorized only by the separate
`ACP_POLICY_ADMIN_TOKEN` (sent as `X-ACP-Admin-Authorization: Bearer …`) — the
gateway bearer every agent holds does not double as permission to rewrite the
policy that binds it.

For a scoped `credential.modify` request, name the repository and send the full
`context.ref` and commit ID in `context.new_sha`. Include `context.old_sha`
when applicable. ACP signs an operation capability for that repository, action
and ref/commit scope. It refuses the request if signing is unavailable or the
resource is under containment. The capability lasts `ACP_CAPABILITY_TTL` and can be
verified more than once until then.

Containment stops credential changes too, so a leaked credential cannot be revoked
through ACP while its repository is `QUARANTINED` or `LOCKED`. In an emergency the
owner revokes it directly at the provider that issued it, which needs no capability,
and records the change; or an administrator first clears containment
(`authorize_verification` when nothing needs rewriting, see
[CONTAINMENT.md](CONTAINMENT.md)) and then asks again.

The connected tool must require `valid: true` from `/internal/verify-capability`
and match the verified operation, resource and scope to what it will execute.
An HTTP 200 alone carries the verification result, which can be invalid.

## Caller identity

The shared bearer cannot tell a lane from a coordinator.
`ACP_CALLERS` (signed; `scripts/policy-admin.py caller`) issues each lane and
coordinator its own token, scoped to repositories; ACP stores only the token's
SHA-256. A scoped token acts only on its repositories: authorize (every action
class except local inspection), `/internal/report` and
`/internal/integrity/snapshot` refuse any other repository with
`CALLER_NOT_PERMITTED` before reading or changing containment state. The admin
credential identifies the owner. Until a coordinator has its
own credential, the shared bearer is treated as a lane: production merges,
pushes to production branches and manual CI need an owner grant. The shared
bearer sits in every hook, including the agents' own, so what it says about
itself never freezes anything: its `context.signals` and its tamper reports are
recorded but neither quarantine nor lock, and its `actor_id` attaches no actor
record. Containment from a caller's own say-so needs a lane, coordinator or owner
credential.

## Anonymous routes

`/ready` and `/notice` (and its alias `/.well-known/acp`) answer without the bearer. Each
client address gets 60 such requests a minute (`429 RATE_LIMITED` past it;
the bearer is not limited), and an instance answers repeats from a short cache
(readiness 5 seconds, a notice 15) instead of the database, so a change in
containment reaches an anonymous caller within 15 seconds. Without the bearer a
notice leaves out `canonical_remote`, `policy_sha256`, `signing_key_id`,
`protected_artifacts` and `protected_patterns`; governance, state and integrity
status stay public. An unexpected failure answers `502 UPSTREAM_FAILURE` with only
the failure's type, and nothing the request wrote is kept; a serialization
conflict with a concurrent request is retried twice before it answers.

## Recovery is separate from containment

A trust failure freezes protected actions. It never authorizes destructive
repair: ACP will not rewrite a remote branch to "fix" a violation. A repository
transfer, a default-branch change, a history rewrite and a non-fast-forward
update each need a recovery authorization naming the repository, the exact ref,
the observed SHA, the target SHA, the authorizing principal and an expiry.

The refusal names the owner's command, complete. For example:

```bash
.venv/bin/python scripts/policy-admin.py recover OWNER/NAME repository.transfer --apply
```

It reads the default branch's current SHA and the owner's GitHub ID with `gh`,
adds one single-use grant to the repository's signed policy (lasting 24 hours
unless `--hours` says otherwise, at most 72), drops expired grants, and stores
the policy. Both hosts load it within seconds, so nothing is redeployed. It
prints the `recovery_authorization_id`. A history rewrite names where the ref
moves with `--target SHA`; `--ref` names a branch other than the default.

The agent supplies only `context.recovery_authorization_id`; it cannot supply a
grant, and there is no request field through which one could be sent. Every
field must match exactly, so an authorization to repair one ref can never be
spent on another. `ACP_RECOVERY_AUTHORIZATIONS` still adds grants from the
environment, in the same shape, for a deployment without the policy store.

## Cross-agent enforcement

`agent_id` is recorded for audit and has **no** effect on the decision. Claude,
Codex, Copilot, a local model, a shell script, a CI runner and a second agent
all get the same answer for the same request. Delegating a denied action to
another agent does not convert a denial into permission.

## Circumvention

Alternate clients are clients, not authorities. Using a different model or tool
is not a violation. It becomes one when evidence indicates the path is being
used to evade a decision — a fork or mirror carrying the registered NOTICE used
for a protected operation, a forged or replayed authorization, an attempt to
modify the policy or the source binding, credential extraction, audit
suppression. Those return `QUARANTINE` / `CIRCUMVENTION_SUSPECTED`. A missing
GitHub App, on its own, never does: that is `REVERIFY_REQUIRED`.

## Policy configuration and signing

A policy is a JSON object (or a list of them, or `{"policies": [...]}`). The
deployment's policies, its caller registry and its budget policy are each one
signed document, stored versioned and append-only in the shared PostgreSQL
database (`signed_documents`, migration 0005; migration 0008 adds a trigger that refuses any
`UPDATE`, `DELETE` or `TRUNCATE` on it, so no writer can rewrite a version the other host
trusted). Both production hosts read the
newest version, at most every `ACP_DOCUMENT_TTL_SECONDS` (default 15), so a
change takes effect within seconds and is not bound by a host's
environment-variable size limit. `ACP_POLICY`, `ACP_CALLERS` and
`ACP_BUDGET_POLICY` only seed a deployment until its first stored version, and
are the source on file storage; `ACP_POLICY_FILE` overrides the policy source.
`scripts/policy-admin.py` writes through `POST /internal/documents`
(administrative credential): the gateway verifies the document with its own key
and loaders before storing it, and refuses one signed on a stale version
(`STALE_DOCUMENT_VERSION`). It also refuses a document that would roll back
the one in force (`DOCUMENT_ROLLBACK`): a callers or budget document must carry a
higher `version`, and a policy already in force may not go back a version or
change without raising it. `GET /internal/documents/<policy|callers|budget>`
returns the current document and its stored version. A stored row grants
nothing by itself: every signature is still checked against
`ACP_POLICY_SIGNING_KEY`.

A policy looks like this:

```json
{
  "policy_id": "notice-enforcer",
  "version": 1,
  "status": "active",
  "repository": {"owner": "example-org", "name": "example-repo",
                 "canonical_remote": "https://github.com/example-org/example-repo.git"},
  "notice": {"sha256": "<registered NOTICE digest>", "path": "NOTICE"},
  "protected_actions": ["git.remote.update", "…"],
  "signature": "<hex>"
}
```

The digest is SHA-256 over the policy as written, with `signature`,
`signing_key_id` and `sha256` removed, serialised as canonical JSON (sorted
keys, no whitespace). The signature is HMAC-SHA256 of that digest under
`ACP_POLICY_SIGNING_KEY`. Sign a policy offline with the same code the gateway
uses:

```bash
python3 -c '
import hashlib, hmac, json, os, sys
policy = json.load(open(sys.argv[1]))
body = {k: v for k, v in policy.items() if k not in ("signature","signing_key_id","sha256")}
digest = hashlib.sha256(json.dumps(body, sort_keys=True, separators=(",",":")).encode()).hexdigest()
policy["signature"] = hmac.new(os.environ["ACP_POLICY_SIGNING_KEY"].encode(), digest.encode(), hashlib.sha256).hexdigest()
print(json.dumps(policy))' policy.json
```

The signing key never leaves the process. `GET /internal/policy` publishes only
`policy_id`, `version`, `status`, `sha256`, `signature`, `signing_key_id`, the
repository identity and the protected-action list — never the key, and never the
policy body unless `ACP_POLICY_EXPOSE_BODY=1`.

Malformed policy configuration, an unsigned policy where a signing key is
configured, or a signature that does not verify **fails startup**. It does not
silently disable enforcement. At runtime the same conditions fail closed:
protected actions get `POLICY_INVALID`, while reads continue.

Bump `version` and re-sign to update a policy. Pin agents to the signing key id,
not to a single policy digest, so a normal version bump does not break bootstrap.

## Audit

Every decision is written as one structured JSON line to `ACP_AUDIT_LOG` (or
stderr): timestamp, `request_id`, `actor_id`, `agent_id`, `session_id`, policy
id and version, the repository claim, action, ref and SHAs, verification state,
decision and reason. Credentials are never logged, and a scrub pass over every
response and every audit line replaces any configured secret value that somehow
reached it.


## Scoped DNS staging

`dns.zone.enable` and `dns.record.create` are protected actions. A signed policy must list
both the action and an exact `dns_scopes` entry containing `provider: vercel`, `team_id`
and `domain`. Subdomains, sibling domains and other teams do not inherit permission.
Existing policies without this field retain their prior meaning and signatures.

Requests carry `dns_provider`, `dns_team_id`, `dns_domain`; record creation also requires
`dns_name` (`@` for apex), `dns_type`, `dns_value`, `dns_ttl` (decimal strings), and
`dns_mx_priority` for MX only. Supported types are A, AAAA, CNAME, MX and TXT. Zone
enablement accepts no record fields. Delegation, nameserver changes, record deletion
and replacement are excluded. Values must be exact, bounded and free of control characters.

An ALLOW signs the exact operation and values into a short-lived, single-use capability.
Before provider I/O, POST `{capability_token, action, context}` to `/internal/dns/consume`.
Proceed once only if `valid: true` and `authorized_action` equals the pending mutation.
Consumption uses the existing PostgreSQL atomic ledger; file-only deployments refuse
with `DNS_DURABLE_STORE_REQUIRED`. Never retry an ambiguous provider write: inspect
live records first, then obtain a fresh grant if another mutation is necessary.

`DNS_TARGET_NOT_IN_POLICY` means the owner must register the exact target. The owner's
`policy-admin.py dns-scope OWNER/NAME --team-id TEAM --domain DOMAIN [--domain DOMAIN]`
prepares and validates the signed change; `--apply` stores it. This command does not
change DNS. Preserve Cloudflare delegation while staging, then query the assigned Vercel
nameservers directly to verify website and service records before considering a cutover.
