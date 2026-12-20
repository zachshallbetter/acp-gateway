# Configuration

ACP is configured entirely through environment variables. Signed documents
(policies, caller credentials, the budget policy) are stored in the shared
database once a deployment has one; the matching variables only seed it. See
[OPERATIONS.md](OPERATIONS.md#self-hosting) for the order to set them in.

## Environment variables

| Variable | Required | Purpose |
|---|---|---|
| `ACP_GATEWAY_TOKEN` | yes | Bearer token every caller must present. Startup fails without it. |
| `ACP_GITHUB_APP_ID` | for App reads and checks | The GitHub App's numeric ID. Without it a CI report is recorded but its check run is not posted. |
| `ACP_GITHUB_PRIVATE_KEY` | for App reads and checks | The App's PEM private key, as a literal env value (not a file path). |
| `ACP_PROJECT_ALLOWLIST` | no | Which boards may be read; see [BOARDS.md](BOARDS.md#the-allowlist). Defaults to empty: no board is readable until this is set. |
| `ACP_GITHUB_INSTALLATIONS` | no | `owner:id,owner:id` — pin an owner to an installation, skipping discovery. Only needed to override. |
| `ACP_GITHUB_INSTALLATION_ID` | no | Legacy single installation. Used as a fallback if the installation list can't be fetched, or when a call names no owner. |
| `ACP_GITHUB_TOKEN_<OWNER>` | for user boards | A classic PAT with `read:project` for one owner, e.g. `ACP_GITHUB_TOKEN_OCTOCAT`. Takes precedence over the App for that owner. Required for **user-owned** boards; see [BOARDS.md](BOARDS.md#which-credential-a-board-needs). |
| `PORT` | no | Defaults to `8080`. |
| `ACP_BIND_HOST` | no | Address `python3 gateway.py` listens on. Defaults to `0.0.0.0`. |
| `ACP_CLIENT_RELEASES_FILE` | no | Path to the released-bootstrap-client list. Defaults to the bundled `client_releases.json`. |
| `ACP_POLICY` | for policy | The policy document as literal JSON. Seeds the shared database until its first stored version; the source on file storage. |
| `ACP_POLICY_FILE` | for policy | Path to the same, if you prefer a mounted file. Takes precedence over the database and `ACP_POLICY`. |
| `ACP_AUTO_ENROLL` | no | `0` stops ACP enrolling a repository on its first request (default on; see [OPERATIONS.md](OPERATIONS.md#enrolling-a-repository)). |
| `ACP_DOCUMENT_TTL_SECONDS` | no | How long a host keeps the signed documents it read from the database (default 15, at most 300). |
| `ACP_POLICY_SIGNING_KEY` | recommended | HMAC-SHA256 key for policy signatures. Set it and every policy must carry a valid `signature`. |
| `ACP_REQUIRE_PRODUCTION_CONTROLS` | no | `1`/`true`/`yes` makes startup fail unless the production controls are set. On file storage: policy signing, capability signing, `ACP_SECURITY_STATE_FILE`, `ACP_AUDIT_LOG` and audit hash chaining. On PostgreSQL: policy signing, capability signing, a database URL and audit hash chaining; PostgreSQL storage enforces these whether or not this is set. |
| `ACP_POLICY_SIGNING_KEY_ID` | no | Published key identifier. Defaults to `acp-policy-hmac-sha256`. |
| `ACP_POLICY_SCOPE` | no | Owners this deployment governs, comma-separated, or `*`. Defaults to `*`. |
| `ACP_POLICY_ADMIN_TOKEN` | for `policy.modify` | Separate bearer, sent as `X-ACP-Admin-Authorization`, for actions that change ACP itself. Without it those actions are always denied. |
| `ACP_RECOVERY_AUTHORIZATIONS` | no | JSON list of recovery grants added to those in the signed policy (`policy-admin.py recover`); see [AUTHORIZATION.md](AUTHORIZATION.md#recovery-is-separate-from-containment). |
| `ACP_TRUST_STATE_FILE` | no | Where last-known verification state is kept, so "installation lost" stays distinguishable from "never installed" across restarts. In-memory otherwise. |
| `ACP_AUDIT_LOG` | no | Append-only decision log. Defaults to stderr. |
| `ACP_POLICY_EXPOSE_BODY` | no | `1` to include the policy body in `GET /internal/policies/<id>`. Off by default: prefer authorization-by-decision. |
| `ACP_SECURITY_STATE_FILE` | for A4-A7 | Where containment, incidents, grants and security versions persist. Without it, containment is per-process and a restart loses it. |
| `ACP_LOCK_THRESHOLD` | no | Material violations before `A4` becomes `A5`. Default `2`. |
| `ACP_QUARANTINE_ATTEMPT_LIMIT` | no | Protected attempts while quarantined before escalation. Default `5`. |
| `ACP_QUARANTINE_SETTINGS` | no | JSON payload handed to the agent for `.claude/settings.local.json`. Defence in depth, not authority. |
| `ACP_RECOVERY_REQUIRES_PROVIDER` | no | `1` (default): ACP must confirm the observed SHA itself before issuing a recovery capability. |
| `ACP_CAPABILITY_SIGNING_KEY` | no | Key for capability MACs. Unset, a key derived from `ACP_POLICY_SIGNING_KEY` for this purpose alone (HMAC-SHA256 of `acp-capability-signing-v1`), so capabilities and policy signatures never share a key. |
| `ACP_CAPABILITY_TTL` | no | Seconds an `A0` capability lives. Default `60`; recovery capabilities get 5 minutes. |
| `ACP_INCIDENT_STATE_FILE` | no | Alias for `ACP_SECURITY_STATE_FILE`; one store holds containment, incidents and the chain head. |
| `ACP_EVENT_MAX_BODY_BYTES` | no | Body cap for `POST /internal/report`. Default `32768`. |
| `ACP_EVENT_RING` | no | In-process events kept for querying. Default `2000`. |
| `ACP_EVENT_RETENTION_DAYS` | no | A number, or `{"INFO":7,"WARNING":30,"HIGH":365,"CRITICAL":365}`. Governs query results, not the append-only log. |
| `ACP_SECURITY_WEBHOOK_URL` | no | Destination for high-severity control events. |
| `ACP_SECURITY_WEBHOOK_TOKEN` | no | Sent as `Authorization: Bearer` to that webhook. |
| `ACP_NOTIFY_COALESCE_SECONDS` | no | At most one webhook delivery per event, resource and incident per window; suppressed repeats are counted in the next delivery's `suppressed_duplicates`. Default `60`; `0` disables. |
| `ACP_NOTICE_LOOKUP_EVENT_SECONDS` | no | The unauthenticated `/notice` lookup audits one `NOTICE_LOOKUP` per governed resource per window per process (later lookups counted in `suppressed_lookups`). Default `300`; `0` audits every lookup. |
| `ACP_READY_POLICY_TTL_SECONDS` | no | How long `/ready` reuses its strict policy check when `ACP_REQUIRE_PRODUCTION_CONTROLS` is on. Default `10`; `0` checks every request. |
| `ACP_SHARED_STATE_ID` | for failover | The id `/ready` reports as `state_authority_id`. Set the same value on every host sharing one database; clients with a multi-endpoint set route only to hosts reporting the id they expect, and `scripts/release.py` refuses a release whose hosts disagree. Lowercase `[a-z0-9._:-]`, up to 128 characters; a malformed value makes `/ready` answer 503. |
| `ACP_HTTP_TIMEOUT_SECONDS` | no | Socket timeout for reading a request's line, headers and body; a stalled client is disconnected. Default `15`, clamped to 1–120. |
| `ACP_AUDIT_HASH_CHAIN` | with `postgres` | `1`/`true`/`yes` to hash-chain audit events. Required on PostgreSQL storage. |
| `ACP_STORE_FULL_REQUEST_TEXT` | no | `1` to retain the full request text. Off by default; only the bounded summary and its digest are kept. |
| `ACP_VERIFY_ACTOR_IDENTITY` | no | `0` to skip the provider lookup that turns `github-user:<id>` into a verified login. |
| `ACP_DELEGATION_WINDOW` | no | Seconds a refusal stays "recent" for alternate-agent detection. Default `900`. |
| `ACP_SNAPSHOT_MAX_BODY_BYTES` | no | Body cap for an integrity snapshot. Default `131072`. |
| `ACP_PATH_CASE_SENSITIVE` | no | `1` to compare protected paths case-sensitively. Default: case-insensitive matching, with the difference reported. |
| `ACP_BOARD_READ_GATE` | no | `locked` (default), `contained`, or `off`. Only has an effect once a policy declares `boards`. |
| `ACP_BUDGET_POLICY` | for metered actions | Signed deployment-wide limits. Without it, or a stored version, every metered action is refused (`BUDGET_POLICY_UNAVAILABLE`). Seeds the database like `ACP_POLICY`. |
| `ACP_STORAGE_BACKEND` | no | `file` or `postgres`. Defaults to `postgres` on Vercel and `file` elsewhere; the metered actions need `postgres`. |
| `ACP_DATABASE_URL` | with `postgres` | The PostgreSQL connection URL; `POSTGRES_URL`, then `DATABASE_URL`, are read if it is unset. A non-local host is upgraded to hostname-verified TLS. |
| `ACP_DATABASE_POOL_MAX` | no | Database connections per instance: default 1 on Vercel (at most 2) and 2 elsewhere (at most 4). |
| `ACP_DATABASE_TIMEOUT_SECONDS` | no | Seconds to wait for a pooled connection or to connect, 1 to 15, default 5. |
| `ACP_CALLERS` | no | Signed per-caller credentials: lane and coordinator token hashes, each scoped to repositories. Unset and not stored: every caller is the shared bearer. Seeds the database like `ACP_POLICY`. |
| `ACP_VERCEL_TOKEN` | for Vercel evidence | Vercel token ACP reads projects and deployments with, creates deployments for `POST /internal/deploy`, uploads and promotes releases for `POST /internal/deploy/release` and `/promote`, and passes the `ACP authorization` check on the production ones it approved. |
| `ACP_VERCEL_TEAM_ID` | no | Default Vercel team. A policy's `metered.providers.vercel.team_id` names the team its projects belong to and takes precedence, so projects in several teams can be metered. The token must reach every such team. |
| `ACP_RAILWAY_TOKEN` | for Railway evidence | Railway token for the fixed read-only project and usage-limit queries. |
| `ACP_GRANT_COMMAND_PREFIX` | no | How refusals that a grant would clear tell agents to run `scripts/policy-admin.py`. Defaults to `.venv/bin/python scripts/policy-admin.py`. |

`configured()` is `False` (and `/internal/app-status`, `/internal/app-probe`
report it) until the App ID and private key are set — `/health` still returns
`200` either way, so a deploy without App credentials still passes a basic
liveness check while clearly reporting it can't do App-authenticated reads yet.
The installation ID is deliberately no longer part of that: installations are
discovered per owner.

## The shared token, for one team

`ACP_GATEWAY_TOKEN` is one secret that authenticates every client of an instance as the same
caller (`caller_kind: shared`). Anyone holding it is indistinguishable from anyone else holding it, so
use it for one team that trusts each other, and read "what it cannot do" before you hand it out.

**It can** request decisions and send reports and snapshots. Its reports are recorded but never
quarantine or lock a repository or actor, because the token sits in every agent's hook. Production
deploys and merges, refreshing provider evidence and the full coverage audit need a coordinator or the
owner; grants need the admin token.

**It cannot** approve or administer. Changing policy, issuing grants, recovery and the containment
state need `ACP_POLICY_ADMIN_TOKEN`, sent in `X-ACP-Admin-Authorization` on top of a valid bearer;
holding the gateway token is never enough, and the gateway never accepts the admin token alone. Keep
the admin token and `ACP_POLICY_SIGNING_KEY` with the operator and out of every agent's environment.

**Registered caller tokens** (`policy-admin.py caller`; see [OPERATIONS.md](OPERATIONS.md#self-hosting), step 6) are the other kind of bearer. Each
has its own id, a `lane` or `coordinator` kind, and a list of repositories it may act on; ACP stores only
its sha256. A `lane` or `coordinator` caller's reports can quarantine and lock; the shared token's
cannot. A `coordinator` can also refresh provider evidence and run production actions. Re-running
`caller` with an existing id issues a new token and replaces the old one as soon as the gateway
reloads the callers document (`ACP_DOCUMENT_TTL_SECONDS`, 15 by default), with no overlap, and there is no command that deletes a caller.

**Generate and distribute.** Generate with `python3 -c "import secrets; print(secrets.token_urlsafe(32))"`.
Set it on the deployment, and give each client the same value through its own secret store, never in a
repository. The gateway refuses to start without it.

**Rotate.** There is one shared slot, so the moment the deployment holds the new value the old one is
refused, with `401 UNAUTHORIZED`, `Missing or wrong bearer token`, and the remedy `Send Authorization:
Bearer <ACP_GATEWAY_TOKEN>`. To rotate without interrupting anyone, move clients off the shared token
first:

1. Issue each client its own caller token: `policy-admin.py caller NAME --kind lane --repo OWNER/NAME
   --token-file NAME.token --apply`. A caller token is not touched by rotating the shared one.
2. Give each client its token and confirm a decision succeeds with it.
3. Generate a new shared token, set `ACP_GATEWAY_TOKEN` on every host that serves the instance (set all
   hosts before you restart any), and restart or redeploy. The old shared token now gets 401 everywhere.
4. Hand out the new shared token only to clients that still need it, or to none.

If you cannot move clients to caller tokens, rotation is a short outage: set the new value, restart, and
update each client's secret store; clients get 401 until they do. Rotate at once if the token appears in a
log, a commit or a screenshot.

A client cannot present two shared tokens at once, and the gateway accepts one: a rotation window where
old and new both work is not supported today. Multi-tenant hosting, where one deployment serves people who
must not act as each other, needs per-person identity; this token model does not provide it.

Metered builds also need a signed budget policy (`scripts/policy-admin.py budget-policy`) and the
provider tokens (`ACP_VERCEL_TOKEN`, `ACP_RAILWAY_TOKEN`).
