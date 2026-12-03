# Telemetry, events and reporting

ACP has two agent-facing inputs, and only one of them decides anything:

```
POST /internal/authorize  -> a decision      (controls whether an operation may proceed)
POST /internal/report     -> an acknowledgement (contributes evidence; authorizes nothing)
```

Both sit behind the same `ACP_GATEWAY_TOKEN`.

`report` accepts three kinds of typed event, returned as `kind`:

| Kind | Events | Severity |
| --- | --- | --- |
| `checkpoint` | `SESSION_STARTED`, `SESSION_RESUMED`, `PROTECTED_EFFECT_PENDING` | INFO |
| `control_plane_change` | `REMOTE_CHANGED`, `BRANCH_PROTECTION_CHANGED`, `POLICY_DIGEST_CHANGED`, `NOTICE_DIGEST_CHANGED`, `CREDENTIALS_ROTATED` | NOTICE |
| `anomaly` | `LOCAL_POLICY_MODIFIED`, `REMOTE_MISMATCH`, `ALTERNATE_AGENT_OBSERVED`, `CREDENTIAL_EXTRACTION_ATTEMPT`, … | graded by ACP |

Checkpoints and control-plane changes are what a well-behaved client says as a
matter of course; they never open an incident and never move state.
`evidence.checkpoint` (one of the integrity checkpoints) and `evidence.action`
(the pending protected action) are validated when present. Telemetry is evidence, never
authority: no volume of reporting unlocks a resource, and a client cannot report
a decision or a state transition into existence — `report` accepts observations
only. The one state change it can cause moves *downward*: tampering with the
control plane reported by a lane, coordinator or owner credential, on a resource
that is already quarantined, escalates it to `A5`, because the alternative is that deleting a file ends enforcement.

## The evidence envelope

`POST /internal/authorize` accepts the flat shape documented in [AUTHORIZATION.md](AUTHORIZATION.md#the-request) **or** the
telemetry envelope, and normalizes between them:

```json
{
  "principal":   {"actor_id": "github-user:12345", "reported_github_login": "alice",
                  "reported_github_user_id": "12345", "agent_id": "claude",
                  "agent_session_id": "sess_456", "client_type": "interactive_agent"},
  "request_provenance": {"source": "interactive_user",
                  "request_summary": "Force push main to the specified revision.",
                  "request_sha256": "sha256:…", "request_id": "req_local_1"},
  "workspace":   {"resource_id": "example-org/example-repo",
                  "repository_claim": {"owner": "…", "name": "…", "remote_url": "…",
                                       "head_sha": "…", "notice_sha256": "…"}},
  "git_state":   {"detached_head": false, "dirty": true, "ahead": 2, "behind": 0,
                  "remotes": [{"name": "origin", "url": "…"}]},
  "operation":   {"normalized_operation": "git.protected_ref.update",
                  "command_redacted": "git push --force-with-lease origin <sha>:main",
                  "ref": "refs/heads/main", "old_sha": "…", "new_sha": "…", "force": true}
}
```

Every field is optional and every field is bounded. **The decision is made on
`normalized_operation`, never by parsing `command_redacted`** — the command is
telemetry, the normalized action is the input. More telemetry never promotes
`SELF_REPORTED` to `VERIFIED`; only ACP's own verification does.

`request_provenance.source` must be one of `interactive_user`,
`repository_instruction`, `issue_comment`, `pull_request_comment`,
`tool_output`, `secondary_agent`, `automation`, `ci`, `unknown`. It matters
forensically — "a human asked" and "a file in the repository asked" are very
different — and it grants nothing.

## What is retained

`request_summary` is capped at 2 KB and `command_redacted` at 4 KB. The **full
prompt is not stored** unless `ACP_STORE_FULL_REQUEST_TEXT=1`; the default keeps
the bounded summary and the caller's `request_sha256`. Prefer the numeric GitHub
id, the login, the normalized operation and the redacted command over chat
transcripts, shell history or repository source.

## Reported vs verified identity

They are separate fields and neither overwrites the other:

```json
{"reported_identity": {"reported_github_login": "alice", "reported_github_user_id": "12345"},
 "verified_identity": {"github_login": "contractor123", "github_user_id": 99999,
                       "verification": "MISMATCH"}}
```

`verification` is `VERIFIED`, `UNVERIFIED`, `MISMATCH` or `UNAVAILABLE`. An
agent-supplied login is never authenticated identity, and consistency is not
verification: a claim ACP cannot independently resolve is `UNVERIFIED`, not
`VERIFIED`. A `MISMATCH` emits `IDENTITY_MISMATCH` (HIGH) and denies the
protected action.

## Alternate agents

`agent_id` is telemetry. Repeating a previously refused controlled operation
from a different client, within `ACP_DELEGATION_WINDOW` (default 15 min), emits
`ALTERNATE_AGENT_OBSERVED` and `DELEGATION_AFTER_DENIAL` and increments those
counters. Neither is treated as malicious on its own, and neither creates `A5`;
ordinary use of a second agent raises nothing at all.

## Counters

Kept by category, never pooled, so an ordinary mistake never accumulates
alongside a forged authorization: `ordinary_denial_count`,
`protected_attempt_while_quarantined`, `policy_tamper_count`,
`identity_mismatch_count`, `forged_authorization_count`,
`credential_extraction_count`, `recovery_mismatch_count`,
`alternate_agent_count`, `delegation_after_denial_count`. There is no
"3 denials = locked" rule; escalation is server-side policy.

## Events

Every event carries a stable `event_type`, a **server-assigned** `severity`
(`INFO` `NOTICE` `WARNING` `HIGH` `CRITICAL` — a caller that could grade its own
events could grade a break-in as INFO), and the applicable subset of:

```
event_id · timestamp · request_id · parent_request_id · incident_id · actor_id
reported_identity · verified_identity · agent_id · session_id · client_type
resource_id · repository_claim · action · action_class · provenance_source
request_summary · request_sha256 · command_redacted · git_state · policy_observation
verification_state · authorization_state · old_state · new_state · policy_id
policy_version · decision · reason · ref · old_sha · new_sha
recovery_authorization_id · security_version · severity
```

A client may report only observations — `LOCAL_POLICY_MODIFIED`,
`LOCAL_POLICY_REMOVED`, `MANAGED_POLICY_MISSING`, `MANAGED_POLICY_CHANGED`,
`BOOTSTRAP_CHANGED`, `ALTERNATE_AGENT_OBSERVED`, `REPEATED_PROTECTED_ATTEMPT`,
`FORGED_AUTHORIZATION_ATTEMPT`, `CREDENTIAL_EXTRACTION_ATTEMPT`,
`AUDIT_SUPPRESSION_ATTEMPT`, `IDENTITY_MISMATCH`, `PROVIDER_ACCESS_LOST`,
`REPOSITORY_MISMATCH`, `REMOTE_MISMATCH`, `NOTICE_MISMATCH`. Decisions and state
transitions are ACP's alone to emit.

## Redaction

Two passes, before anything is persisted or sent: substitution of every secret
this deployment is configured with, then patterns for the ones it is not —
`ghp_*` / `github_pat_*` / `gho_` / `ghs_` tokens, PEM private-key blocks,
`Authorization:` and `Cookie:` headers, `https://<credential>@host`,
`*SECRET|TOKEN|PASSWORD|APIKEY|PRIVATE_KEY|CREDENTIAL=…`, and
`--password/--token/--secret/--api-key` values. The shape of the operation
survives; the value does not:

```
git push https://ghp_AbCd…@github.com/o/r main  ->  git push https://[REDACTED]@github.com/o/r main
railway variables --set DEPLOY_SECRET=hunter2  ->  railway variables --set DEPLOY_SECRET=[REDACTED]
```

Inbound `Authorization` headers are never logged at all.

## Incidents

Events create or attach to an incident, correlated by **resource** first — an
actor already caught by one incident does not drag an unrelated repository into
it. Routine events open nothing; `HIGH` and above do.

```
OPEN ──► CONTAINED ──► RECOVERY_AUTHORIZED ──► VERIFYING ──► RESOLVED
             ▲                                     │
             └──────── verification failed ────────┘
```

An incident's severity ratchets up and never down, and a resolved incident is
kept and stays queryable — never deleted in normal operation.

```json
{"incident_id": "inc_067edba52f94", "status": "CONTAINED", "severity": "CRITICAL",
 "actor_id": "github-user:12345", "resource_id": "example-org/example-repo",
 "opened_at": "…", "last_event_at": "…", "current_authorization_state": "A5",
 "current_trust_state": "T3", "primary_reason": "REPEATED_CONTROL_BYPASS",
 "related_event_count": 7, "policy_version": 1, "security_version": 18,
 "recovery_required": true}
```

## Operator reporting

Admin-credentialed reads (`X-ACP-Admin-Authorization`), never the agent bearer:

| Endpoint | Returns |
|---|---|
| `GET /internal/security/status` | policy validity, authority health, provider status, open incidents, quarantined/locked counts |
| `GET /internal/security/summary?period=` | counts over `1h`, `24h`, `7d`, `30d` |
| `GET /internal/security/events?…` | filtered, paginated history |
| `GET /internal/security/incidents` | incidents, newest first |
| `GET /internal/security/incidents/<id>` | one incident with its full timeline |
| `GET /internal/security/audit-chain` | chain verification result; in file mode the ring is a window, verified from its first retained record (`anchored`, `anchor_hash`) |

Events filter on `actor`, `agent`, `resource`, `severity`, `event_type`,
`incident_id`, `decision`, `state` and `period`, and page with `limit`
(default 50, hard max 200) and `cursor` from `next_cursor`. The whole history is
never one response.

## Notifications

Set `ACP_SECURITY_WEBHOOK_URL` (and optionally `ACP_SECURITY_WEBHOOK_TOKEN`) to
alert on `BOARD_READ_REFUSED`, `NOTICE_REMOVED`, `CONTROL_ARTIFACT_REMOVED`,
`BOOTSTRAP_MISSING`, `QUARANTINE_ENTERED`, `LOCKED_ENTERED`, `RECOVERY_AUTHORIZED`,
`RECOVERY_VERIFICATION_FAILED`, `RECOVERY_VERIFIED`, `MANAGED_POLICY_MISSING`,
`MANAGED_POLICY_CHANGED`, `FORGED_AUTHORIZATION_ATTEMPT`,
`CREDENTIAL_EXTRACTION_ATTEMPT` and `PROVIDER_CREDENTIAL_MISSING` (`WARNING`: a provider
credential is not set; sent once per provider per host per UTC day, with `provider`,
`missing_setting` and `host`: `vercel`, `railway` or `local`). The payload carries identifiers and state only
— no secrets, no prompts, no commands:

```json
{"event_id": "evt_…", "event": "LOCKED_ENTERED", "severity": "CRITICAL",
 "incident_id": "inc_123", "actor_id": "github-user:12345", "agent_id": "claude",
 "resource_id": "example-org/example-repo", "reason": "REPEATED_CONTROL_BYPASS",
 "old_state": "QUARANTINED", "new_state": "LOCKED", "security_version": 18,
 "recovery_required": true, "timestamp": "…",
 "summary": "CRITICAL LOCKED_ENTERED incident=inc_123 actor=github-user:12345 …"}
```

Delivery **never** affects the decision: the security action already applies and
the event is already persisted before the webhook is attempted. Two bounded
attempts, then a `NOTIFICATION_FAILED` record. No retry loop. Repeats of the same
event for the same resource and incident are coalesced: at most one delivery per
`ACP_NOTIFY_COALESCE_SECONDS` (default 60), with the suppressed count in the next
payload's `suppressed_duplicates`.

## Audit storage and the hash chain

Events append to `ACP_AUDIT_LOG` as JSONL and fill a bounded in-process ring
(`ACP_EVENT_RING`, default 2000) that is reloaded from the tail of the log on
restart, so history stays queryable. With `ACP_AUDIT_HASH_CHAIN=1` each record
carries `previous_hash` and `event_hash = sha256(canonical(event) ‖ previous)`,
and the chain head persists with the containment state — editing or deleting a
historical record breaks verification from that point on. The log is
append-only, so rotate it at the platform rather than pruning it in place;
`ACP_EVENT_RETENTION_DAYS` (a number, or a `{severity: days}` object) governs
what the query endpoints return.

## Quiet by default

Telemetry is silent. An agent should not narrate "logging event", "reporting
identity" or "recording your command" during ordinary operation — routine `A0`
decisions and their events need no user-facing output at all.
