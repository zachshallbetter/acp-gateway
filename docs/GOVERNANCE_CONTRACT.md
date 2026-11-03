# ACP governance contract

ACP reports three independent kinds of state. A result in one category never
stands in for a result in another.

| State | Authority | Examples | What it answers |
|---|---|---|---|
| Authorization | ACP's signed, server-side policy and durable security state | `ALLOW`, `DENY`, `AUTH_REQUIRED`, `REVERIFY_REQUIRED`, `QUARANTINE`, `LOCKED`, recovery states | May this exact action proceed under the evidence ACP checked? |
| Project readiness | The repository's issue, pull request, and project workflow | issue status, required evidence, owner, dependencies | Is the work understood and ready to be performed? |
| GitHub review and deployment | GitHub rulesets, reviews, checks, environments, and deployment records | review pending, check failing, deployment held | Has GitHub's configured review and delivery process completed? |

An ACP `ALLOW` grants only the exact action and scope in its capability. It does
not mark an issue ready, satisfy a pull-request review, pass a GitHub check, or
deploy a release. A GitHub check failure or outage is never an authorization
decision. A configured gate describes policy; an active block names the current
state that meets that gate. In board responses, the legacy `gate` field remains
the configured mode. Use `gate_mode`, `gate_status`, `gate_blocked`, and
`active_block` to determine whether the read is currently blocked.

## Decision explanation

Every response from `POST /internal/authorize` includes `explanation`:

- `authorization` repeats the decision, reason, authorization state, and policy
  effect in one object.
- `project_readiness` and `github_review_and_deployment` explicitly say
  `NOT_EVALUATED`. The authorization endpoint does not inspect those workflows.
- `evidence_checked` lists bounded check names and their states. Caller-reported
  signals are labelled as caller-reported, not independently verified evidence.
- `unmet_conditions` names the condition that prevented authorization.
- `responsible_role` and `next_step` route the issue to a human who can resolve
  it. This guidance does not grant that role any authority.

If GitHub verification, policy loading, or durable security state is unavailable,
controlled actions fail closed. A client must not convert transport or check-run
failure into `ALLOW`.

## GitHub mutation authorization scope

The authorization API recognizes four GitHub write actions:
`github.issue.create`, `github.issue.update`, `github.project.item.add`, and
`github.project.item.update`. Each request uses
`schema_version: "acp.github-mutation.v1"`, a repository claim, and only the
scope fields for that action. All include `operation_id` and `payload_sha256`;
issue updates add `issue_number`; project-item adds name `board_owner`,
`board_number`, and `issue_node_id`; project-item updates use the same board
identity and `item_id`. Unknown context fields are rejected. The operation ID
is also the 22–128 character URL-safe `Idempotency-Key`, with at least 128 bits
of randomness; keep it stable for that operation. Reusing it with a different
request body is rejected by the shared request-result store.

`payload_sha256` is SHA-256 over the exact UTF-8 bytes of the serialized GitHub
request body. The caller computes it once and must send those same bytes after
authorization; ACP's verifier does not receive the payload itself. ACP
currently issues a scoped capability and explanation; it does not execute
these GitHub writes. Mutation capabilities are single-use: the executor must call
`POST /internal/verify-capability` immediately before the GitHub write and
proceed only when it returns `valid: true`. Verification consumes the
capability, so an unknown write result must be reconciled against GitHub before
requesting a new decision; replaying the authorization response returns the
same already-consumed capability. HTTP idempotency of an authorization response
cannot make a separate GitHub mutation idempotent. Project-item operations additionally
require the exact owner and number to appear in the active policy's `boards`,
and every action must be explicitly listed in `protected_actions`. These
mutation capabilities cannot use owner overrides.

## Human roles and authority

| Role | Authority |
|---|---|
| Project policy maintainer | Proposes project policy in a repository pull request and responds to review. Cannot activate it. |
| Project owner | Defines project readiness and requests a scoped exception with a linked issue and evidence. Cannot approve their own exception unless independently granted that role. |
| Exception approver | Approves a narrow, expiring exception for the repository, environment, action, exact ref/revision, and use limit. Cannot weaken the platform baseline. |
| ACP operator | Validates a reviewed policy proposal against the platform baseline, signs the version, and activates it through ACP's protected release path. |
| Security administrator | Handles integrity containment and exact recovery under separate authenticated controls. |
| ACP platform administrator | Operates ACP-wide credentials and recovery. This authority is separate from repository roles. |
| Agent | Requests decisions, reads explanations, and follows remediation. It cannot approve exceptions, alter policy, clear containment, or administer ACP. |

The console supports server-side GitHub identity, installation and repository
discovery, and project-scoped role grants and revocations. A signed-in GitHub
repository administrator manages roles only for a repository where the ACP App
is installed. Each grant and revocation records the authenticated actor in the
shared audit stream. ACP roles do not grant GitHub repository access. Project
roles are not ACP platform administrator, security administrator, or recovery
authority; the gateway's administrator token remains server-side and is never
exposed to a browser or agent.

These role records establish project responsibility but do not yet authorize
policy activation, exception approval, or audit-data retrieval. Those
operations must independently enforce the relevant role, project scope, and
their workflow-specific evidence before they become available. Until those
checks ship, use reviewed GitHub issues and pull requests for human decisions
and the existing admin-only API for recovery.

### Policy activation trust contract

Policy activation uses a separate platform role and is not granted by
repository administration. A deployment may bootstrap platform administrators
from `ACP_PLATFORM_ADMIN_GITHUB_IDS`, a comma-separated list of numeric GitHub
user IDs validated at startup. An authenticated platform administrator may
then grant or revoke the ACP operator role. An empty list means no platform
administrator is configured, and activation stays unavailable. Project roles,
agents, and repository content cannot grant this role.

An activation request must identify one repository, merged pull request,
proposal path, merge commit, and expected proposal digest. ACP reads the merged
pull request and its reviews through the installed GitHub App. The pull request
must be merged, and its latest review from a project policy maintainer other
than the author must be `APPROVED`. ACP reads the proposal at the exact merge
commit and rejects a mismatch in repository identity, path, version, commit,
or digest. A later change to the default branch cannot change the bytes being
activated.

The policy baseline is the validator schema and required protected-action set
shipped by the ACP release handling the request. The activation receipt records
the ACP release identifier and a digest of that baseline. The proposal digest
is SHA-256 over ACP's canonical serialization of the validated unsigned policy;
the same digest identifies its immutable version. ACP signs that digest with
the server-held `ACP_POLICY_SIGNING_KEY` and records the key ID, never the key.

The active registry is the PostgreSQL `policy_heads` pointer to an immutable
signed policy version. Request handlers read those heads and verify the stored
body's repository identity, digest, signing key ID, and signature inside the
same serializable transaction as authorization. A missing version, mismatch, or
invalid signature makes the shared-state request unavailable; it never falls
back to a stale environment policy for that repository. The read and atomic
write paths are implemented: activation stores the signed version, advances
the repository head, stores an idempotency receipt, and appends its audit event
in one transaction. Validation, signing, or storage failure leaves the
previous head unchanged. A retry with the same request ID and contents returns
the original receipt; reusing the ID with different contents is rejected.

## Last Undo and PDP

For consequential actions, the receipt should make authority, evidence,
permission, consequence, reversibility, and the durable decision record
inspectable before execution. ACP's existing capability and audit trail provide
the decision and receipt boundary; the caller must still show consequences and
reversal cost before asking for human approval. Use PDP for high-stakes policy
choices and exceptions where judgment is required. Routine checks and ordinary
protected operations do not need a model panel.

## Policy proposals and activation

Project policy is proposed in `policy-proposals/` through a reviewed pull
request. The repository workflow validates syntax and the non-weakenable
protected-action baseline. Merge records the project owner's proposal; it does
not activate it. An ACP operator validates against the live platform baseline,
signs the exact version with the ACP-held key, and activates it through the
protected ACP release path. The repository never receives the signing key.

Exceptions must reference a real issue, verified approver, repository,
environment, action, exact ref and revision, expiry, and use limit. They cannot
cover integrity violations, ACP-wide administration, force-push recovery, or
recovery verification. Integrity containment, recovery, and platform
administration keep separate authority paths.

**Current implementation boundary:** the repository validates unsigned
proposals in pull requests, and ACP's console provides a role-governed
activation path that verifies the merged proposal and maintainer review at the
exact merge commit before signing and activating it. `policy.modify` remains
an authorization decision only; it does not change the active registry.
`scripts/register-policy.py --apply` updates only a local policy file. A merged
proposal stays inactive until an authenticated ACP operator activates it. The
workflow is implemented in this checkout but remains unverified against a
disposable PostgreSQL database and an isolated GitHub App/Vercel Preview
configuration; it has not been deployed or used to activate a live policy.
Do not report a proposal or merge as an active policy.

## Compatibility

This release is additive: existing decision names, reason codes, policy
signatures, endpoints, and the `gate` field remain. Older clients can ignore
`explanation` and the new board fields. The evidence App stays read-only. Policy
PR checks validate proposals only; they do not make authorization decisions.
Any later removal or reinterpretation of an existing field requires a separate
compatibility review.
