# Reading GitHub Projects boards

ACP lets agents read a GitHub Projects (ProjectsV2) board without holding a
GitHub credential. The gateway holds the GitHub App's private key (or, for
user-owned boards, a personal token), mints a short-lived installation token per
request, and returns the board. No credential reaches the agent.

This half of the gateway shares a process and a bearer token with the policy
service, and nothing else. If GitHub is unreachable, board reads stop; policy
decisions keep working and fail closed where they need GitHub's evidence.

## Endpoints

| Endpoint | Returns |
|---|---|
| `GET /internal/installations` | The accounts the App is installed on (`?refresh=1` bypasses the five-minute cache), each with its permissions measured against the App definition. |
| `GET /internal/projects?owner=` | That owner's boards, each with the number to ask for and whether the allowlist admits it. A board the allowlist does not admit is listed with only `number`, `closed` and `allowed`, except to the administrative credential. |
| `GET /internal/project-context?owner=&project=` | A live snapshot of one allowlisted board: its fields and every item, archived items included, read page by page. |
| `GET /internal/app-status` | Whether App credentials and the allowlist are configured. |
| `GET /internal/app-probe?owner=` | Mints an installation token for that owner and reports its permissions. |

The gateway asks the App for its own installations and picks the right one for
each `owner`, so adding an organization or a personal account is an App install,
not a configuration change. `ACP_GITHUB_INSTALLATIONS` pins an owner to an
installation when discovery should be skipped.

```bash
auth=(-H "Authorization: Bearer $ACP_GATEWAY_TOKEN")

# Which accounts can this gateway read?
curl --fail-with-body -sS "${auth[@]}" "$ACP_GATEWAY_URL/internal/installations"

# Which boards does one of them have?
curl --fail-with-body -sS "${auth[@]}" "$ACP_GATEWAY_URL/internal/projects?owner=<login>"

# Read one board.
curl --fail-with-body -sS "${auth[@]}" \
  "$ACP_GATEWAY_URL/internal/project-context?owner=<login>&project=<number>"
```

A board snapshot looks like this:

```json
{"snapshot": {"id": "…", "title": "…", "number": 3, "fields": […], "items": […]},
 "snapshot_source": "github-app",
 "allowed": true, "owner": "example-org", "owner_type": "organization",
 "items_fetched": 412, "items_total": 412, "truncated": false, "pages": 5}
```

`snapshot` is the ProjectsV2 payload from GitHub's GraphQL API.
`snapshot_source` is `github-app` or `personal-token`. Each item carries
`isArchived`; a coordinator building a work queue should leave archived items
out. Read completeness from `truncated`, `items_fetched` and `items_total`,
never from the item count: a count equal to the page size is a cap, not a total.
A board that a policy claims also carries an `acp` block (see
[Gating the board read](#gating-the-board-read)).

## What the board side does not do

- **No writes.** Claiming an item, setting a field or changing a board happens
  through the agent's own scoped credentials, never through this gateway.
- **No caching of board state.** Every snapshot mints a fresh installation
  token and runs a fresh query. The only in-process caches are the App's JWT,
  until it nears expiry, and the installation list (five minutes).
- **No webhooks or event queue.** The gateway is pull-only. Run a webhook
  receiver, if you need one, as a separate deployment: it has different failure
  modes, scaling and credential exposure.

## Which credential a board needs

ProjectsV2 boards hang off an owner, so only an **owner-level** grant reaches
them — and what is available depends on who owns the board:

- an **organization** board: the App's organization `Projects` permission
  (`organization_projects`) on that org's installation. This is the normal path.
- a **user** board: **no GitHub App can read one.** Projects exists as an App
  permission only at repository (classic) and organization level; there is no
  account-level Projects permission to grant, and a fine-grained PAT has no
  Projects permission either (both verified against GitHub's own settings pages,
  2026-09-02). The only credential that works is a **classic PAT** with
  `read:project`, supplied per owner as `ACP_GITHUB_TOKEN_<OWNER>`. It is held
  here exactly like the App key and never reaches a caller.

`repository_projects` is Projects (classic), repository-scoped: an installation
holding it reads zero ProjectsV2 boards, so the gateway does not count it.
`/internal/installations` reports each installation's raw `permissions` next to
a `projects_read` verdict and lists `personal_token_owners` by name (never
values); a board invisible for this reason comes back as
`PROJECTS_PERMISSION_MISSING`, naming the variable to set.

## The allowlist

`ACP_PROJECT_ALLOWLIST` is a comma list of numbers and ranges, optionally
qualified by owner. It is configuration, not a code edit:

```
2-9,11                                  # those numbers, for any owner
octocat:*                               # every board of that user
octocat:*,example-org:2-9,11            # per-owner; a qualification carries
                                        # across commas until the next one
*                                       # every board of every installed owner
```

Unqualified entries are the default bucket, used for any owner with no rule of
its own — so put them first, and prefer owner-qualified entries: a bare number
admits that board number on *every* installed owner. A malformed entry fails at
startup rather than silently allowing nothing.

### If a board is refused

`allowed=false` means the board is outside `ACP_PROJECT_ALLOWLIST` on this
service. That is a deployment change on both production hosts, not a client one: set
`ACP_PROJECT_ALLOWLIST` (for example `octocat:*,example-org:*`) on every host that serves the instance.

An `<owner>:*` entry admits every board that owner holds, which is what keeps a
newly created board from needing a gateway edit before it can be read.

## Gating the board read

Some cooperating clients make exactly **one** ACP call — `GET
/internal/project-context` — and never ask for an authorization decision. The
vendored `github-projects` skill is one: `gp_acp_context` in
`.agents/skills/github-projects/scripts/lib.sh` is its whole read protocol, and its write side is refused locally rather
than routed here.

For a client like that, the board read is the only place server-side state can
reach it. So a resource under containment does not get to keep borrowing ACP's
GitHub credential.

### Binding a board to a resource

The gate is **opt-in and inert** until a signed policy declares which boards
belong to the governed resource:

```json
{"policy_id": "notice-enforcer", "version": 2,
 "repository": {"owner": "example-org", "name": "example-repo", "canonical_remote": "…"},
 "boards": [{"owner": "example-org", "number": 3}],
 "…": "…"}
```

A deployment with no policy, or a policy with no `boards`, reads exactly as it
did before — same response, byte for byte, no added keys.

### What the gate does

`ACP_BOARD_READ_GATE` controls the threshold:

| Value | Board read refused when the resource is |
|---|---|
| `locked` (default) | `A5 LOCKED`, `A6 RECOVERY_AUTHORIZED`, `A7 VERIFY_RECOVERY` |
| `contained` | the above, plus `A4 QUARANTINE` |
| `off` | never — the pre-gate behaviour exactly |

`A4` still reads by default, because an operator investigating an incident needs
to see the board. `A6`/`A7` are reachable only *from* a lock, so a resource
mid-recovery has not regained trust and stays gated; the read returns when the
resource returns to `NORMAL`.

The refusal happens **before** an installation token is minted and before any
GitHub call, so it costs nothing upstream:

```json
{"error": "BOARD_READ_CONTAINED", "authorization_state": "LOCKED",
 "incident_id": "inc_0b852a4bca23", "policy_id": "notice-enforcer",
 "gate_mode": "locked", "gate_status": "ACTIVE_BLOCK", "gate_blocked": true,
 "active_block": {"reason": "RESOURCE_CONTAINED", "responsible_role": "security_administrator",
                  "next_step": "Review the incident and complete authenticated recovery."},
 "detail": "Board #3 of 'example-org' belongs to a resource under ACP containment (LOCKED), …",
 "remedy": "This is not a board or credential problem. …"}
```

A successful read of a claimed board carries an `acp` advisory block with the
resource, policy, authorization, integrity, and gate state. The legacy `gate`
field is only an alias for the configured read threshold; it is not the current
authorization state. `gate_mode` repeats that configuration, while
`gate_status`, `gate_blocked`, and `active_block` report whether this resource
is currently blocked. Thus `authorization_state: NORMAL` with `gate_mode:
locked` reports `gate_status: CLEAR`, `gate_blocked: false`, and
`active_block: null`. A real refusal reports `gate_status: ACTIVE_BLOCK`,
`gate_blocked: true`, and an `active_block` containing the state, incident,
responsible role, and next step. Clients must use those explicit status fields
and never infer a current lock from `gate` or `gate_mode` alone. Older `jq`
filters that ignore additional fields remain compatible.

### Clients that use `curl -f`

`curl -fsS` **discards the response body**. A client using it sees only
`curl: (22) The requested URL returned error: 403` and cannot show the operator
why the board went quiet — a refusal is indistinguishable from an upstream
failure at the terminal.

That is not fixable from this side, so the gate compensates: every refusal emits
`BOARD_READ_REFUSED` at `HIGH` into the audit log **and** fires the security
webhook. If you gate boards for a `curl -f` client, configure
`ACP_SECURITY_WEBHOOK_URL` — otherwise the reason exists only in the gateway
log. Clients that can be changed should use `--fail-with-body`.

### What this does and does not reach

The gate covers the board read. It does **not** make protected git operations
pass through ACP: a client that never calls `POST /internal/authorize` still
pushes, force-pushes, merges and deploys without asking. Closing that needs
either a client change or an enforcement point outside the agent — branch
protection, a server-side hook, or a deploy gate that verifies an ACP capability.
