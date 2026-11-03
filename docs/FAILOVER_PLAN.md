# ACP multi-provider failover and shared-state implementation plan

**Current deployment reality (2026-11-02):** The owner confirms Railway has
been offline throughout this ACP implementation. It is not an available runtime
or migration source, and no work should depend on it. The active production
endpoint is `https://acp-gateway.vercel.app`; the workstation's `production`
endpoint set contains Vercel only. This is a single-endpoint configuration, not
failover. The 2026-11-02 project audit found `/health` returned successfully
for all seven clients; six passed PostgreSQL readiness and one readiness probe
failed. That project's onboarding result is unavailable until a later
authorized check.
The bootstrap client requires a second HTTPS endpoint with an independently
provisioned bearer and matching shared-state identity before it can route to a
fallback. Current project registration is separately incomplete. Four of the
seven repositories tracked by issue #20 pass both authentication and active
policy checks: Azimuth, CUDA Compatibility, Semantic CMS, and zachshallbetter-v3.
Semantic CMS has no owner or board binding. Clean Plate's read-only onboarding
check failed before policy inspection and it has no owner or board binding;
its policy state is therefore unverified. Erosion Lab and Rust Swift's
configured bearer was rejected, so their live policy state is unverified. Their
unsigned, boardless policy proposals are prepared in their project
repositories, validated against the ACP platform baseline, and remain inactive
pending reviewed PRs and ACP operator activation. These statements
supersede older Railway migration/cutover assumptions below; the dated records
remain historical evidence, not current operating instructions.

**Fresh board-gate and Vercel routing verification (2026-11-02):** An
authenticated read for `zachshallbetter/zachshallbetter.com` returned `/notice`
HTTP 200 with policy v1, `authorization_state: NORMAL`, controlled operations
`PERMITTED`, integrity `MATCH`, and `unresolved: false`. The authenticated
ProjectsV2 read for board `zachshallbetter` #42 also returned HTTP 200 and
`acp.authorization_state: NORMAL`, `integrity: MATCH`, and no incident, but
only the legacy `acp.gate: locked`; `gate_mode`, `gate_blocked`, and
`gate_status` were absent. A safe `repository.read` request returned HTTP 200,
`ALLOW` / `NOT_PROTECTED_ACTION`, policy v1, and receipt `be72bd3b7ffe1795`;
the live response did not include the `explanation` object required by the
current contract. No protected action was requested.

The legacy value is sourced from `ACP_BOARD_READ_GATE`, whose default is
`locked`; `board_gate` uses that mode only to refuse a board read when the
resource is in a configured blocking authorization state. The additive
contract fix was merged as PR #36 at
`3ff0b831c0073863bc072573b03549091964f393`, but its Git deployment
`dpl_92BpFtsPSnoGb1LRDbbcbbPscsG8` was promoted and returned 404 for
`/health`, `/notice`, and `/board`. Inspection showed that commit's tree lacks
the Vercel runtime entrypoint/configuration (`api/index.py`, `vercel.json`,
and `public/`). The exact source was promptly rolled back through Vercel to
the prior READY deployment `dpl_F9anHAxXoa8XvsTtgaLLKHDaGtnU` (source
`7815fc7c1284cb5dea3e11d9460c80df123a1be9`). Verification confirms the
production alias again points to that deployment and `/health` returns 200.
Authenticated `/notice` and board reads also succeed; the board still returns
the ambiguous legacy `gate: locked` beside `authorization_state: NORMAL`,
`integrity: MATCH`, and `allowed: true`. No protected operation was performed.
The gate contradiction is explained but not corrected in production. A local,
staged release candidate based on merged commit `3ff0b831` combines the contract fix with
the Vercel runtime entrypoint, route configuration, shared-state adapter,
migrations, Python dependency manifests, and adapter test. `vercel build --prod`
completed successfully, the documented gateway and Vercel adapter test scripts
passed, and the staged diff passes whitespace checks. The candidate is still
uncommitted and unpushed; its exact branch update and production deployment
still require matching ACP authorization. Its release must first be reviewed
against the live Preview database schema and route inventory, then receive
exact ACP approval for the final deployable source SHA before promotion.

**Vercel runtime-candidate packaging check (2026-11-02):** In the isolated
`fix/issue-11-vercel-gate-deploy` worktree at base `3ff0b831`, the staged
candidate now includes the Python API entrypoint, Vercel routing config,
PostgreSQL adapter and migrations. Vercel CLI 54.18.0, linked to the existing
`zachshallbetter/acp-gateway` project, completed `vercel build --prod` and
emitted a Python function artifact plus route configuration. The documented
gateway tests and the Vercel adapter tests passed; `git diff --cached --check`
passed. The production environment inventory lists the database URLs and
policy/capability signing keys as `sensitive`, so the local pull leaves those
values blank; this confirms configured variable names, not usable values or
runtime readiness. No database connection was made. The candidate's startup
requires the exact database migration history and audit-chain head, and the
request path fails closed if that schema is unavailable. PostgreSQL integration
was not rerun because this worktree has no disposable `ACP_TEST_DATABASE_URL`.
The staged candidate remains uncommitted and unpushed; no deployment or
protected action was performed.

**Current source regression pass (2026-11-02 21:46 UTC):** The documented
gateway test scripts plus policy activation, storage configuration, and state
import checks passed against the current dirty ACP root checkout: 16/16
scripts. This verifies local source behavior only; it does not validate the
isolated staged runtime candidate, connect to Neon, authorize an action, or
change GitHub or Vercel state. `test_state_import.py` skipped its two database
cases because no disposable import-test DSN was configured.

**Historical status (2026-10-27; superseded 2026-11-02):** an earlier check
recorded Vercel and Titan as live against Neon. That record is retained as
historical evidence only. It does not establish the current state: Railway has
been offline throughout this work, the active production endpoint is Vercel,
and the workstation endpoint set contains Vercel only. Do not use the earlier
Railway export, Titan deployment, or parity notes below as current setup
instructions without re-verifying them.

**Historical verification update (2026-11-01; re-verify before use):** Fresh
live checks through Vercel and
SSH to Titan both returned `/health` 200 and `/ready` 200 with PostgreSQL. Both
`/notice` responses identified policy `zachshallbetter-acp-gateway` v1, normal
authorization, and permitted controlled operations at that time. Those checks
confirmed both application endpoints were reachable then; they do not establish
regional database resilience, client failover, local operator availability, or
recovery from a Neon outage. Authenticated `/internal/app-status` checks on each
instance report PostgreSQL storage, policy/capability signing, persisted security
state, audit logging, and hash chaining enabled. The
Vercel Production bearer works against Vercel but receives HTTP 401 from Titan;
the endpoints therefore cannot yet be used by a single-credential failover
client. Keep the endpoint-to-credential association explicit; do not silently
reuse one provider's token or change service credentials to hide this mismatch.
The workstation has no default `.env.local.json` and no database URL in its
shell environment, so the local operator instance is not provisioned. Tailscale
reaches Titan but does not route the workstation to Neon; the local database
path and least-privilege credential still need an approved direct TLS or
private-proxy setup. The local runbook now reflects this distinction.
Vercel's newest Production deployment is still `7815fc7` and Titan is still
running image `sha256:c2cff537f77ad97bfad017b493d48654d6adaf3b5e84b301f1aa260bb0f93c91`.
The dirty shared-state candidate has not been released. Direct SQL parity was
not rechecked because the local Vercel environment runner did not expose a
usable database DSN. The documented gateway suite and local adapter/import
checks passed. A disposable loopback PostgreSQL cluster applied migrations
0001–0003; the state-adapter integration passed, and all six importer/restore
tests passed against two isolated test databases. A fresh rerun on 2026-11-01
applied migrations 0001–0003 and passed `test_postgres_store.py` against a
disposable PostgreSQL 14.24 loopback database. The cluster was stopped and
removed afterward. These tests establish local PostgreSQL behavior only, not
Neon parity or regional resilience. The first migration run exposed that the
documented migration command imported the storage adapter in file mode; the
runner now explicitly initializes PostgreSQL mode, and the documented command
passed without an extra backend setting. `titan connect check --full` also
fails in the local Titan helper before SSH because its environment setup points
to a missing path; direct SSH to the configured Titan alias succeeds, and the
ACP systemd service is active.

**Historical local implementation update (2026-11-01; re-verify repository
state before use):** The formal-bootstrap candidate
now supports an ordered Vercel-then-Titan endpoint set, distinct Keychain
bearers, and an explicitly selected loopback-only set. Multi-endpoint sets
require the same `stateAuthorityId`; each Gateway `/ready` response reports
`ACP_SHARED_STATE_ID`, and the client stops if an endpoint reports a mismatch.
`/ready` advertises route-specific POST idempotency only when PostgreSQL,
response encryption, and the shared-state ID are configured. Client retries
use one key and the same request body; valid decisions, untyped errors, and
integrity failures never fail over. Bootstrap tests cover these routing rules,
including mismatched state authority and ambiguous POST transport failure.
These code changes are local and uncommitted; no live failover drill has been
run. The current workstation registry has a `production` set containing only
Vercel; existing project profiles select that set, but three of the seven
migrated projects fail local bearer authentication. Fresh direct `/ready`
probes on 2026-11-01 returned only `status` and
`storage` from both live endpoints; neither exposes the state identity or
idempotency contract yet. Titan answers on HTTP port 8650 over the tailnet, but
the shared client requires HTTPS for remote endpoints, so Titan is not an
eligible client failover target until a TLS endpoint is provided. A distinct
Titan client bearer is also not provisioned. The shared-state identifier is a configuration
consistency check, not proof of database identity; before enabling routing,
verify both endpoints against the same Neon database by checking matching
state and audit-chain results. Local ACP, service configuration, and release
gates remain open.

**Historical workstation onboarding audit (2026-11-01; re-run before use):** Read-only
`scripts/onboard-project.sh` checks against the seven repositories in issue
#20 show that all seven profiles select the shared `production` endpoint set,
but the machine-local registry currently contains only the Vercel endpoint.
Azimuth (board `zachshallbetter` #38), CUDA Compatibility (`zachshallbetter`
#44), and `zachshallbetter-v3` (board `zachshallbetter` #42) pass configuration,
health, authentication, owner, board, and policy-notice checks. `semantic-cms`
passes configuration, health, authentication, and policy-notice checks, but
has no owner or board binding. Clean Plate, Erosion Lab, and Rust Swift pass
configuration and health checks but the gateway rejects the available bearer;
Clean Plate and Rust Swift also have no owner or board binding, while Erosion
Lab has owner `SnackStudio` and no board binding. Therefore, only three of the
seven are fully ready for the checked ACP board workflow. These results do not
make the Vercel-only endpoint set a failover set. Do not copy a production
credential into project files or silently replace a Keychain credential;
operator credential provisioning and verified board bindings remain explicit
setup steps. No credentials, policies, or project files were changed by this
audit.

**Verification update (2026-11-02):** Sequential read-only checks through
`scripts/onboard-project.sh` reconfirmed that Azimuth (board #38), CUDA
Compatibility (board #44), and `zachshallbetter-v3` (board #42) pass
configuration, health, authentication, owner, board, and active-policy checks.
`semantic-cms` passes configuration, health, authentication, and active-policy
checks but has no owner or board binding. Clean Plate, Erosion Lab, and Rust
Swift pass configuration and health checks but receive HTTP 401
`UNAUTHORIZED`; their available bearer credentials are not accepted. Erosion
Lab has owner `SnackStudio` but no board binding; Clean Plate and Rust Swift
have neither owner nor board binding. The shared production endpoint set still
contains only Vercel, so these results do not establish failover readiness.
No credentials, policies, board bindings, or project files were changed.

**ACP activation preview update (2026-11-02):** The current uncommitted ACP
console and activation implementation was deployed to the existing Vercel
project as Preview at
`https://acp-gateway-jypapqifh-zachshallbetter.vercel.app`. The page renders and
the API returns a structured `auth_available: false` response. Preview still
lacks GitHub OAuth, so sign-in and policy activation cannot be tested there
yet. No Production deployment, policy activation, or production environment
change was made. The local verification applied migrations 0001–0007 and passed
`test_postgres_store.py` against a disposable PostgreSQL 14 database; the
authorization, activation-evidence, console, onboarding, failover, and browser
HTTP tests passed, as did console type-check, tests, and build. These checks do
not replace an isolated Preview end-to-end test.

**Preview database setup (2026-11-02):** Reconnected to the existing Neon
project `acp-data-vercel` and created the expiring, schema-only branch
`acp-preview-schema-only` (expires 2026-11-09). Exact row counts for its copied
ACP state tables were zero. Created a separate empty `acp_preview` database on
that branch, applied migrations 0001–0007, and verified a dedicated
`acp_preview_runtime` login can connect with hostname-verified TLS. Vercel
Preview now has a Sensitive `ACP_DATABASE_URL` pointing only to that isolated
database; no Production database URL or production rows were copied. Preview
has console-encryption and gateway-token variables, but their distinction from
Production values has not been verified. `ACP_CONSOLE_BASE_URL` is set to the
verified Preview branch alias. GitHub OAuth is still unconfigured. The current
Preview deployment predates the new database and base-URL variables, so it
must be redeployed before those settings are active. Authenticated console and
policy-activation testing additionally require GitHub App OAuth credentials
and the matching Preview callback.
No Production settings or deployment were changed.

**Fresh live verification (2026-11-02 21:26 UTC):** Production
`/health` and `/ready` both returned 200; the public notice for
`zachshallbetter/zachshallbetter.com` returned 200 with authorization
`NORMAL`, controlled operations `PERMITTED`, and integrity `MATCH`. This is a
safe notice read, not a fresh authenticated board advisory or decision receipt.
The latest Preview deployment is
`dpl_6iE64JrNSUPYA3gSXK2LW9XH5WpC` at
`acp-gateway-2axju1cte-zachshallbetter.vercel.app`, created before the Preview
database and base-URL variables. `vercel env ls preview` shows four configured
Preview variables but no GitHub OAuth variables. Live Preview returned
`app_configured: false`, `/ready` reported `not_ready` with storage
`unavailable`, and `/notice` failed with `STATE_STORE_UNAVAILABLE`; it is not
ready for console or policy tests until redeployed with verified Preview-only
credentials and the isolated Neon database. An ACP bearer was exposed in an
earlier tool output and must be rotated before authenticated ACP requests.
No authenticated board read, protected action, or deployment was attempted.

**Deployment recheck (2026-11-02 21:50 UTC):** The Production alias still
resolves to `dpl_F9anHAxXoa8XvsTtgaLLKHDaGtnU`; its `/health` and `/ready`
both return 200. A newer READY deployment,
`dpl_92BpFtsPSnoGb1LRDbbcbbPscsG8`, returns 404 for both routes and is not
serving the Production alias. The latest Preview remains
`dpl_6iE64JrNSUPYA3gSXK2LW9XH5WpC`; `/health` returns 200 with
`app_configured: false`, while `/ready` returns 503. Vercel lists the four
Preview variables `ACP_CONSOLE_BASE_URL`, `ACP_DATABASE_URL`,
`ACP_CONSOLE_ENCRYPTION_KEY`, and `ACP_GATEWAY_TOKEN`; the two Preview database
and base-URL values were updated about an hour ago, after that deployment was
built. The Preview deployment therefore still does not consume them. No token
values were read. This remains a public health/readiness check only; the exposed
ACP bearer has not been confirmed rotated, so authenticated reads and any new
deployment remain paused.

At 21:52 UTC, a fresh unauthenticated Production `/notice` read again returned
`NORMAL`, `PERMITTED`, and `MATCH` for `zachshallbetter/zachshallbetter.com`.
It does not provide the board advisory or a decision receipt; it cannot confirm
that the configured board gate is clear.

The current Production alias is READY at `dpl_F9anHAxXoa8XvsTtgaLLKHDaGtnU`,
whose deployment predates the PR #36 merge and does not contain that fix. The
safe public notice confirms normal authorization and matching integrity, but
cannot verify the authenticated board advisory.

**Migration-scope change verification (2026-11-02):** PR #35 is open against
`main` and proposes binding `database.migrate` to the exact source and target
identifiers, Ready work item, environment, branch ref, and commit SHA. Its
scoped branch passed 42 gateway policy tests, 16 board-gate tests, and
`git diff --check HEAD^ HEAD`. This proves the local contract tests only; no
decision was requested and no database connection or migration occurred.

**Historical owner decision (2026-10-27; superseded 2026-11-02):** use the
existing Vercel project and Neon resource without adding paid resources. The
current Vercel endpoint remains `https://acp-gateway.vercel.app`. The earlier
plan to use Railway as a migration source and to establish Titan parity is not
current: Railway is offline and must not be treated as an available source,
runtime, or failover target. Any Titan or local endpoint must be re-verified
before it is added to the shared client configuration.

## Objective

Operate ACP on the existing Vercel production project. Titan and local operator
mode are future endpoints and must not be described as available until verified
again. All authorization decisions use the same containment, trust, recovery,
and audit state. Preserve existing fail-closed policy semantics. Use Git for
reviewed policy, schema, deployment history, and compact recovery checkpoints;
use a transactional database for live decisions.

"Parity" means equivalent ACP application instances on Vercel, Titan, and an
operator's local machine, all using the same release, verified policy, and
database authority. Railway is offline and excluded from runtime, migration,
and client endpoint sets. It does **not** mean
separate writable databases on each platform with periodic synchronization.
Vercel is an application host, not a place to run a peer database. The database
must itself have a supported quorum layout across independent failure domains.
If that authority has no quorum, every instance fails closed; no file, cache,
or Git checkpoint may authorize protected actions.

The local operator instance is a supported recovery endpoint: it binds to
loopback and uses the same database-backed state and policy. Titan's ACP
endpoint and administration are reachable over Tailscale; Neon is a separate
managed service, so Tailscale ACLs do not govern the laptop-to-Neon database
path. A local instance may use the shared Neon endpoint only over
hostname-verified TLS with a least-privilege identity and an explicitly
approved network path. If policy requires that path to stay on the tailnet,
the private proxy or network integration must be separately designed and
verified first. The local instance is not a second policy authority. A separate
local-only test mode may use synthetic data, but it must be unmistakably
non-production and unable to return production `ALLOW` decisions.

The design does not claim availability when a database quorum is lost. In that
case ACP must refuse state-changing and protected decisions rather than make a
decision from stale state. Readiness should report the loss clearly; no client
may interpret a timeout or refusal as authorization.

## Current implementation and gaps

- Local development defaults to the legacy single-process JSON-file path.
  Vercel defaults to PostgreSQL and rejects file-backed authority. PostgreSQL
  mode uses a bounded psycopg pool, hostname-verifying TLS for remote DSNs,
  validates exact migration history before every database transaction and
  through `/ready`, and refuses missing schema/database configuration rather
  than falling back to files.
- In PostgreSQL mode, request transactions cover containment, incidents,
  capability-use records, trust observations, integrity snapshots, and
  hash-chained audit insertion/head advancement. Audit/reporting queries and
  state listings are bounded. `/health` remains liveness; production `/ready`
  also requires a nonempty, correctly signed policy registry and required
  production controls.
- The Vercel Python Function adapter and catch-all rewrite in `api/index.py`
  and `vercel.json` are deployed. It forces PostgreSQL mode and does not depend
  on function-local durable storage. Query-bearing routes are tested and
  verified live; the adapter safely handles Vercel stripping its internal
  rewrite parameter. Runtime bundles exclude local environment files, private
  project instructions, docs, scripts, tests, and the migration importer.
- The first local `vercel build` on 2026-10-27 exposed workspace files in the
  generated Python Function `filePathMap`. `vercel.json` now explicitly excludes
  those paths and related build-only files; the rebuilt preview artifact passed
  an exact allowlist check for runtime source and pinned dependencies only. The
  prebuilt artifact is deployed to Preview as
  `https://acp-gateway-i8z4srk1u-zachshallbetter.vercel.app`; it was not promoted
  to Production. All Vercel environment variables are Production-only. Preview
  `/health` returns 200 with `app_configured: false`, and `/ready` returns 503
  with `storage: unavailable`, confirming the preview fails closed without
  production credentials or database access.
- A local Vercel rebuild on 2026-11-01 found `records/evidence.jsonl` and
  `state_import.py` still entered the function file map. The exclusions now
  remove repository records, environment files, bootstrap controls, and the
  importer; the rebuilt candidate contained 811 mapped paths and none matched
  the excluded classes. This is a local artifact check only; Production still
  serves the prior committed release.
- A further production-target Vercel build on 2026-11-01 found the ignored
  local `policies/production.json` was still entering the function file map.
  Added `policies/**` to the function exclusions and rebuilt locally. The final
  file map contains no policy bundle, records, environment files, or `.agents`
  controls, and includes the pinned cryptography runtime dependency used for
  response encryption. No deployment was performed.
- Vercel database pools default to one connection per warm instance (maximum
  two) to reduce per-instance pressure. This is not a global connection cap:
  platform scale-out still requires a measured concurrency budget and a
  database-side connection limit.
- Selected stateful POST routes now accept an opt-in idempotency key, store a
  canonical request digest, and replay an authenticated-encrypted response
  inside the shared PostgreSQL transaction. A disposable local PostgreSQL 14
  integration run passed exact replay, changed-body conflict, concurrent
  duplicate, keep-alive request isolation, and encryption-failure rollback
  checks. This code is local and untested against the production database.
  The local formal-bootstrap client candidate now selects configured endpoints
  by PostgreSQL readiness and can fail over read-only GETs on connection or
  502–504 failures. Stateful POSTs are not replayed because deployed endpoints
  do not yet advertise the shared idempotency contract. The client change has
  not been released or propagated to existing projects. One-use capability
  verification is intentionally non-replayable. Full
  legacy/database decision equivalence, concurrency/crash/retry drills,
  durable notification delivery, and cross-runtime validation remain
  incomplete. Those gaps prohibit production cutover.
- Policies are currently read from `ACP_POLICY` or `ACP_POLICY_FILE` and
  verified with an HMAC key. The repository has no tracked production policy
  bundle or versioned state snapshot format. Signing keys and service tokens
  must remain outside Git.
- New formal-bootstrap client candidates define ordered primary, cloud fallback,
  and explicit loopback-local endpoints with separate bearer bindings. Existing
  project clients and production deployments have not adopted this contract;
  server-side idempotency is not yet released, so POST failover remains disabled.
  The 2026-11-01 bootstrap checkout at `bfef2e859bec72feed39f1ebece97c3c0f12293a`
  passes its full `scripts/check-all.py` gate: 67 tests and a reproducible
  release archive. Its candidate includes time-bounded local/preview opt-outs
  and shared signed remote-grant client commands. It remains uncommitted and
  unreleased; the current Gateway deployment lacks migration 0003, so shared
  remote grants are not operational.
- The Railway production-hardening runbook is archived. Railway is offline and
  is not an available migration source, runtime, or failover target.
- Vercel's `acp-gateway` project is connected to Neon resource
  `acp-data-vercel`. A Production deployment is `READY` and aliased at `https://acp-gateway.vercel.app`; `/health` and
  `/ready` return 200. `/notice?owner=zachshallbetter&name=Azimuth` confirms
  the existing signed Azimuth policy is active. The `zachshallbetter.com`
  repository currently returns `governed: false` and needs its own active
  policy before the site can use ACP.
- Migrations 0001–0002 and the validated Railway backup were imported in one
  transaction. The importer verified 2 security records and 143 audit events.
  The temporary restore credential and route were removed after import. No
  trust-state backup was supplied, so zero trust observations were imported.
- Vercel's Neon connection string is an integration-managed Secret and is not
  available through local environment pull. Titan still needs the same
  least-privilege Neon DSN through its secure service environment; do not put
  it in Git, logs, or chat, or weaken TLS.
- Vercel deployment protection is disabled by the owner. ACP credentials that
  were previously readable config have been changed to Secret visibility and
  scoped to Production; all remaining `ACP_*` variables are Production-only.
  Neon integration variables remain Production-only. Preview does not receive
  production ACP authorization.
- The owner-approved policy bundle for `zachshallbetter/acp-gateway` (board
  #43) and `zachshallbetter/zachshallbetter.com` (board #42, including
  `database.migrate`) was activated in Vercel Production on 2026-10-27.
  Registry SHA-256:
  `504adf95af0d3368acc6478c963676b27a53ee979ad01c293bacc38cc313679f`.
  Live `/ready` and authenticated policy inspection passed; `/notice` reports
  both repositories governed at policy version 1. The one-time Vercel bootstrap
  exception and exact deployment are recorded below.
- One `policy.modify` request returned ACP `ALLOW` (`3f5b0258d028cddb`),
  authorizing the approved registry change. The initial deployment that would
  activate the Gateway's own policy is a bootstrap cycle: the live ACP cannot
  authorize `production.deploy` for an ungoverned repository. The owner-approved
  one-time activation exception is recorded below; it is scoped to the existing
  source revision and signed registry digest, not a standing owner bypass.
- The owner approved a one-time bootstrap exception on 2026-10-27 for exactly
  one Vercel Production redeploy of the then-current deployment, source `main` at
  `7815fc7c1284cb5dea3e11d9460c80df123a1be9`, solely to load the signed
  registry with SHA-256
  `504adf95af0d3368acc6478c963676b27a53ee979ad01c293bacc38cc313679f`.
  This exception does not authorize a Titan deployment or any later release;
  those require their own exact ACP `production.deploy` `ALLOW`.
- A later public probe on 2026-10-27 briefly returned `/ready` HTTP 503 with
  `storage: unavailable`; `/health` remained healthy and the next `/ready`
  probe returned `ready` with PostgreSQL. Vercel's runtime-error and warning
  log queries returned no entries for that window, so the transient storage
  failure's cause is undetermined. Treat this as an availability signal, not
  evidence of database parity or durable failover. A second check at 08:46 UTC
  again returned `storage: unavailable`; a direct recheck at 08:46:54 UTC
  returned `ready` with PostgreSQL, and the 30-minute runtime-error query was
  empty. This repeated intermittent readiness remains unexplained.
- Ordered client failover is implemented in the local formal-bootstrap candidate
  and passed its client checks on 2026-11-01. It is not released or installed in
  existing projects, and no live outage drill has verified endpoint switching.
- Titan ACP is installed and enabled on 2026-10-27 and is available only over
  Tailscale; its host address is omitted from this public runbook. The service uses the existing 52 MB amd64
  candidate image, pinned Python 3.12 base digest, non-root container user,
  read-only root filesystem, 512 MB memory limit, 1 CPU, and a one-connection
  database pool. It binds to the Tailscale address only. Its policy file is
  mounted read-only; credentials are root-owned with mode 0600. The database
  login is SQL-created `acp_runtime_app`, verified with
  `NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS`, and receives
  only ACP state-table DML plus migration-history reads. Its pooled DSN uses
  `sslmode=verify-full`; the runtime applies its bundled certifi CA path rather
  than a workstation-specific path. Titan `/health` and `/ready` return 200,
  `/notice` resolves the active ACP policy, and a session report posted there
  produced the same valid audit-chain head on Vercel. ACP deploy request
  `702e353e1020ce1a` returned `A0 ALLOW` for `production.deploy` on
  `refs/heads/main` at `7815fc7c1284cb5dea3e11d9460c80df123a1be9`; the capability
  was verified before restart. The image remains a candidate built from a dirty
  worktree, not a reproducible release artifact. The earlier CLI-created
  `acp_runtime` role has elevated privileges and still exists; establish whether
  Vercel depends on it before revoking it. Titan lacks Docker Buildx and its
  legacy builder is deprecated, so use a supported builder for the next release.
- Titan’s initial activation exposed and fixed two setup defects before it
  became ready: the systemd unit needed `EnvironmentFile` to pass credentials to
  Docker, and the first DSN referenced a Mac-only certifi path. The final unit
  passes the systemd-loaded variables explicitly and the portable DSN leaves
  `sslrootcert` to the runtime’s bundled certifi package. Both fixes were
  verified through the live `/ready` endpoint. The Vercel/Titan instances now
  share state, but the single Neon resource remains their common availability
  dependency.
- Read-only provider checks on 2026-10-26 found Railway project
  `agent-control-plane` with one production `acp-gateway` replica and a 50,000
  MB volume mounted at `/data` in `us-west2`; `/health` returned
  `app_configured: true` and `status: ok`. Railway lists variable names for
  policy/capability signing, state persistence, audit hashing, and required
  production controls. Their values were not read, so this does not prove that
  the controls are correctly valued, policies validate, or authenticated
  security validation passes. Railway staging has no service.
- A read-only Tailscale SSH check on 2026-10-26 found no
  `/ai/projects/acp-gateway` checkout or matching systemd service on Titan.
  A dedicated
  private ACP project board is now linked to this repository as project #43,
  with implementation issue #9, marked In Progress. This tracks work; it does
  not authorize production spending or mutation.
- Local tooling inspection on 2026-10-26 found PostgreSQL 14.24 server/client
  binaries, no CockroachDB binary, and no active Docker daemon. A disposable
  loopback PostgreSQL 14 cluster has since applied migrations 0001 and 0002 and
  passed synthetic state, incident, trust, artifact-grant, audit-chain, bounded
  query, and rollback checks through `test_postgres_store.py`. This does not
  prove CockroachDB compatibility, cross-runtime connectivity, concurrent
  transition safety, or regional failover.
- The owner supplied backups at `~/Downloads/security-state.json` and
  `~/Downloads/audit.jsonl`. Both were validated locally without exposing
  record contents; the audit chain verified successfully. Their permissions
  were restricted to owner read/write. These are migration fixtures, not a
  substitute for a consistent database snapshot or a live system of record.
- `scripts/import-state.py` now has a non-writing validation mode and an
  explicit transactional import mode restricted to an empty database with the
  exact migration history. Synthetic local import tests verified rollback and
  audit-chain continuity. The supplied files validated as 2 security records
  and 143 audit events and were imported to Neon on 2026-10-27, as recorded at
  the start of this plan. A separate trust-state backup was not supplied, so
  import-time trust-state parity remains unproven.
- `db_migrations.py` is the single canonical migration manifest;
  `scripts/migrate-db.py` uses a transaction and advisory lock and rejects
  history/checksum drift. The adapter and migrations have been exercised only
  on disposable local PostgreSQL with synthetic records. The migration runner
  and adapter must be tested against all supported target engines before any
  state import.
- Neon documentation describes high availability within one region, but no
  cross-region replication for a Neon project. A Neon outage affecting its
  region would therefore still remove the shared database authority unless a
  separately designed and tested recovery/replication path is added. Neon
  availability does not by itself meet the original region-failover objective.

**Fresh live storage check (2026-11-01):** Neon identifies `acp-data-vercel` as
`aws-us-west-2`, plan `launch_v3`, with one `main` branch and one active
read-write endpoint; no read-only endpoint or snapshot schedule is configured.
The endpoint group has one compute, autoscaling from 0.25 to 8 CU, and Neon
reports pooler disabled. The project reports 21,600 seconds of history
retention (six hours), and its automatic snapshot schedule is empty. Neon
scheduled snapshots support daily, weekly, or monthly frequency, not multiple
times per day; snapshot storage is billed separately at $0.09/GB-month, with
the first scheduled snapshot charged as full and later snapshots incremental.
See [Neon plans and snapshots](https://neon.com/docs/introduction/plans) and
the [snapshot schedule API](https://api-docs.neon.tech/reference/setsnapshotschedule).
No schedule was enabled because the recorded owner decision prohibits new
production database spend. If backups are needed several times daily, that
requires a separately designed encrypted backup job and an approved storage,
retention, and key-management path. Backups are recovery points, not writable
failover replicas. Production `schema_migrations` contains versions 1 and 2 only, so
the owner-override-grant table from migration 3 is not deployed. Read-only
counts show 4 security-state rows, 3 trust observations, and 617 audit events;
the sequence is contiguous from 1 to 617, every `previous_hash` link matches
the preceding stored event hash, and the stored chain head matches the last
event. This structural check does not recompute each event hash from its event
body. `acp_runtime` remains present with `CREATEROLE`, `CREATEDB`, `REPLICATION`,
and `BYPASSRLS`; `acp_runtime_app` has none of those attributes. Do not revoke
the older role until every runtime's active credential use is identified and
the credential-change action is authorized. Vercel `/health` and `/ready`
returned 200 during this check; authenticated app-status was not checked from
the workstation because no gateway bearer was available there. No production
database or service writes were made.

## Target architecture (not yet fully deployed)

```text
Clients ── Vercel ACP ── Neon (current production path)
       └── bounded failover to Titan/local ACP (future; not configured)
Git: policy/schema/releases/checkpoints
Encrypted object backup: database + audit archive
```

### Application instances

Vercel is the current ACP production instance and Railway is offline. Titan and
the local operator endpoint are future targets; neither is in the current
client endpoint set. Before enabling either, deploy the same ACP release and
configuration and verify shared database authority, policy version, signing
keys, and failover behavior. No instance may have an independent writable
state file. Do not fail over on an ACP denial, invalid policy, auth failure, or
integrity error. After failover and failure drills pass,
remove Railway service, routing, and credentials; never resume its old
file-backed release against stale state.

Titan runs as a separately managed service under the Titan host's documented
service and storage conventions, with a dedicated Tailscale identity and ACL.
Do not modify `titan-node`'s agent deployment or reuse its deploy script as an
ACP deployment path. Vercel runs a small Python Function adapter around ACP's
request handling; it must not start the long-lived `ThreadingHTTPServer` or
depend on the function filesystem for durable writes. Vercel's Python runtime
is currently documented as Beta; validate runtime limits, dependency bundling,
concurrency and database connectivity on the actual account before treating it
as an eligible failover target. Bound each warm instance's pool and account for
platform scale-out in one global connection budget.

### Shared database

Use one strongly consistent, multi-region SQL database configured for the
provider/region failure goal. **CockroachDB is the evaluation lead, not yet an
approved production choice.** Its documented region survival requires at
least three database regions and adds write latency; verify the actual managed
service tier, topology, limits, and recovery behavior. Do not infer whole-region
survival from “three replicas” or from a provider SLA. See the
[multi-region overview](https://www.cockroachlabs.com/docs/stable/multiregion-overview.html),
[transaction guidance](https://www.cockroachlabs.com/docs/stable/developer-basics.html),
and [current pricing](https://www.cockroachlabs.com/pricing/).

Prefer a managed cluster if its measured minimum viable HA footprint fits the
owner-approved spend ceiling. The current Cockroach Continuum pricing page
shows Standard and Mission Critical tiers with materially different example
costs; pricing alone does not prove the required failure guarantee. Do not
assume the cheapest tier provides region survival. If managed cost does not fit,
evaluate a deliberately operated three-region distributed SQL cluster and
record staffing, backup, upgrade, quorum, and incident costs. A two-node pair
or a single Titan host does not meet a three-region quorum goal. Keep the
logical cluster independent of Railway and Vercel. Titan is an ACP application
endpoint and Tailscale administration point, not the sole database authority.
Never substitute asynchronously replicated Postgres copies for the
transactional authority.

### Database access and Tailscale

- Keep Titan on Tailscale for administration and approved private service
  access. Use narrow ACLs/tags that grant only ACP operators and the ACP service
  the required ports. Do not expose Titan's existing PostgreSQL listener to the
  public Internet. Tailscale protects access to Titan; it does not place the
  managed Neon endpoint on the tailnet. A local operator instance that connects
  directly to Neon needs an explicitly approved, hostname-verified TLS path and
  a distinct least-privilege DB identity. If direct laptop-to-Neon access is
  disallowed, use a verified private proxy/network integration instead; never
  distribute a cluster-admin identity to app hosts or laptops.
- Use TLS and database-level service identities on every ACP-to-database
  connection, even when the route also uses Tailscale. Credentials are
  least-privilege, environment-specific, rotated, and stored in each provider's
  secret manager.
- Do not assume Vercel Connect makes a Vercel Function a tailnet node. Its
  Tailscale connector provides scoped provider credentials; verify the actual
  data path separately. Prefer a direct TLS database endpoint restricted to
  Vercel's supported static egress addresses, or an available private-network
  feature after account-plan verification. Vercel documents dynamic egress by
  default, Static IPs for Pro/Enterprise and Secure Compute for Enterprise;
  verify plan entitlement and regional coverage. See [Vercel's Tailscale Connect
  guide](https://vercel.com/connect/tailscale) and [egress options](https://vercel.com/kb/guide/how-to-allowlist-deployment-ip-address).
- Keep database peer replication on the database provider's supported private
  network or a tested Tailscale mesh. If a subnet router is used, advertise only
  the database routes and verify failover of the router itself.

Network layout must be tested from the deployed Vercel and Titan runtimes
before credentials or production state are moved. Tailscale protects network
paths; it does not replace TLS, database authentication, or ACP authorization.
Railway's path is used only to export state during migration, then removed.

## Canonical data model and transaction boundaries

Introduce one storage interface in ACP and one canonical relational model. Keep
queried fields typed; use versioned JSON only for audit evidence and explicit
snapshot blobs.

- `security_state`: one row per canonical resource or actor key, with typed
  authorization state, trust state, security version, counters, incident
  reference, timestamps, and the current versioned recovery/baseline snapshot.
- `incidents`: typed incident identity, state, severity, resource/principal
  references, and lifecycle timestamps.
- `recovery_grants`: typed scope, authorization id, expected ref/SHA pair,
  expiry, issuer, and consumption state. Unique constraints prevent duplicate
  authorization ids and one-use consumption.
- `consumed_capabilities`: capability identifier as a primary key plus resource
  and consumed timestamp. The insert/consume operation is atomic and
  idempotent.
- `trust_observations`: typed last-known provider/install verification for each
  repository. A missing or unavailable observation stays distinct from a
  verified one.
- `audit_events`: append-only, typed event metadata plus a versioned JSON
  evidence payload. Keep the chain head in a database row updated in the same
  transaction as event insertion. Deny application roles `UPDATE`/`DELETE` on
  historical events.
- `request_idempotency`: request key, principal, operation, and bounded response
  result/expiry so transport retries do not repeat transitions or issue a
  second one-use capability.

### Proposed typed schema

The owner has approved the failover direction. Migration
`migrations/0001_shared_state.sql` is the local prototype of this typed schema;
it is not yet a live contract or provider-validated migration. Keep
identity-bearing and operationally queried data in typed columns. Use `JSONB`
only for versioned audit evidence or explicit immutable snapshot blobs.

- `schema_migrations(version, checksum, applied_at)` records ordered migration
  history; a reused version with a different checksum is a startup error.
- `policy_heads(owner, repository, policy_id, policy_version, digest,
  signing_key_id, activated_at)` records the active signed policy digest. Policy
  contents remain in the signed repository/deployment bundle; an instance whose
  verified digest differs from the active row is not ready to authorize.
- `security_state(subject_kind, subject_id, authorization_state, trust_state,
  security_version, violations, attempts, incident_id, reason, expected_ref,
  expected_sha, recovery_authorization_id, opened_at, updated_at, cleared_at)`
  has primary key `(subject_kind, subject_id)`, checked enum domains and
  nonnegative versions/counters. It contains no untyped full-record JSON.
- `security_counters(subject_kind, subject_id, counter_name, counter_value)`
  has a composite primary key and a checked counter-name set matching
  `COUNTERS`; it preserves the existing independent counter categories.
- `security_signals(subject_kind, subject_id, signal)` has a composite primary
  key. State history is represented by audit events rather than duplicated in a
  mutable array.
- `incidents(incident_id, status, severity, actor_id, resource_owner,
  resource_name, primary_reason, recovery_required, security_version,
  related_event_count, opened_at, last_event_at, resolved_at,
  current_authorization_state, current_trust_state, authorization_id)` uses
  checked status/severity/trust values, typed repository/principal references,
  and indexes for open status, resource, actor, and last-event time.
- `recovery_grants(authorization_id, resource_owner, resource_name, incident_id,
  operation, ref, observed_sha, target_sha, authorized_by, expires_at,
  consumed_at, created_at)` binds one authorization to one resource, operation,
  ref, and SHA pair. Its primary key plus a conditional consume update prevents
  replay; relevant resource/ref/expiry fields are indexed.
- `consumed_capabilities(jti, resource_owner, resource_name, actor_id,
  consumed_at)` uses `jti` as the primary key and retains consumption for at
  least the maximum capability lifetime; never truncate a rolling list while a
  still-valid token could replay.
- `trust_observations(resource_owner, resource_name, provider,
  installation_state, observed_at, evidence_version)` has one row per
  repository/provider. `UNKNOWN`, `PRESENT`, and `ABSENT` stay distinct; an
  outage cannot be written as positive verification.
- `artifact_baselines(resource_owner, resource_name, path, sha256,
  authorization_id, authorized_by, advanced_at)` has a unique repository/path
  key. `artifact_change_grants` stores the typed expected/authorized digest
  pair, issuer, expiry, and consumption time, with unique authorization ids.
- `integrity_snapshots(snapshot_id, resource_owner, resource_name, status,
  unresolved, checked_at, checkpoint, evidence_version, evidence)` stores typed
  decision fields and bounded versioned evidence. Add a `(resource, checked_at)`
  index; do not index or retain arbitrary request payloads.
- `audit_events(sequence, event_id, event_type, occurred_at, severity,
  request_id, parent_request_id, incident_id, actor_id, agent_id, resource_id,
  policy_id, policy_version, evidence_version, evidence, previous_hash,
  event_hash)` has unique sequence, event id, and event hash. The application
  role receives `INSERT`/`SELECT`, never historical `UPDATE`/`DELETE`.
- `audit_chain_heads(chain_id, sequence, head_hash, updated_at)` has one
  authoritative row per chain; event insertion and head advancement commit in
  the same transaction.
- `request_idempotency(principal_id, idempotency_key, operation,
  request_digest, response_status, response_bytes, created_at, expires_at)` has
  primary key `(principal_id, idempotency_key)`. Reuse with a different digest
  is a conflict. `response_bytes` is bounded opaque replay data, not queryable
  JSON; encrypt it at rest and expire it after the agreed retry window, no
  longer than necessary to replay the request safely.
- `notification_outbox(outbox_id, event_id, destination_id, attempts,
  available_at, delivered_at, last_error_code)` is committed with the event;
  delivery uses bounded retry and cannot roll back a security decision.

Foreign keys bind incidents, grants, and audit references where the legacy
identity semantics permit it. Use restrictive deletes; state and audit history
are not cascade-deleted. Add indexes only for the defined query shapes:
resource/actor lookup, open incidents, audit time/sequence, event type/severity,
and unexpired idempotency/outbox work. Verify every index with representative
query plans before production. Migrations are additive first; contract changes
wait until old and new releases are proven compatible.

### File-state import and equivalence proof

The importer is a one-way, explicit migration command; normal application
startup never imports files or falls back to them. It reads immutable copies
of `ACP_SECURITY_STATE_FILE`, `ACP_TRUST_STATE_FILE`, and `ACP_AUDIT_LOG`,
validates the root shapes and every known discriminator, then maps:

- `resource:` and `actor:` records to typed security-state rows, counter and
  signal rows, grants, baselines, integrity snapshots, and legacy timeline
  entries;
- `incident:` records to typed incident rows;
- `chain:head` to a cross-check only—the imported audit records must reproduce
  the same verified head, never trust that cached value as proof;
- trust-file entries to typed provider observations while preserving unknown,
  unavailable, and positive evidence as distinct states;
- each JSONL audit record to an immutable audit row in original order while
  retaining its original event id, timestamp, previous hash and event hash.

Unknown fields or record kinds, invalid enum values, broken audit chains,
duplicate identities, missing audit history needed to validate a stored head,
or ambiguous legacy defaults abort the import without committing. Before the
single import transaction, retain a read-only source snapshot. After import,
compare per-table counts, canonical stable-order digests, policy digest,
trust observations, incident timelines, audit length/head, and full chain
verification. A golden fixture suite covers every legacy state, including
containment levels, recovery before/after use, capability replay, artifact
grant/baseline advancement, unresolved integrity, provider uncertainty, and
corrupt/missing files. For each fixture, compare the legacy and database-backed
authorization response fields (`decision`, `reason`, `code`, trust, state,
incident and security version) and assert identical refusal/consumption
behavior. No cutover is allowed until all fixtures and concurrent database
tests pass. PostgreSQL-local equivalence is necessary for the prototype but is
not evidence of CockroachDB semantics or multi-region availability.

### State transition transaction

For a write-capable request, require a bounded idempotency key and digest the
canonical validated request with the shared stable serializer. Run GitHub or
other remote verification before opening a transaction. Then, in one short
serializable transaction: claim or replay the idempotency row; lock and re-read
resource, actor, and incident state; compare the security version and active
policy digest; re-evaluate the decision using the latest state; conditionally
consume grants/capabilities; apply typed state changes; append the redacted
audit event and advance the chain head; store bounded response bytes; enqueue
notifications; and commit. Return only after commit. A conflicting security
version restarts evaluation against fresh state; bounded serialization retries
reuse the same request key and event identity. Unknown DB errors return an
explicit unavailable refusal and never consult local snapshots.

For each authorization or security transition, commit the state change,
capability/grant change, audit event, and chain-head update atomically. Commit
before returning a decision. Do not hold a transaction open while calling
GitHub or another network service: perform external verification first, then
begin a short transaction, re-read the security version and current state, and
re-evaluate before committing. If the version changed during verification,
restart the decision from current state.

Use serializable transactions or the database's equivalent. Retry only typed
serialization/transient failures, with a small bounded retry count and the same
idempotency key. Unknown database errors fail closed. Notifications run from a
transactional outbox after commit; notification delivery never rolls back a
security decision.

## Endpoint failover and request bounds

The formal-bootstrap candidate implements the shared client contract for
ordered ACP endpoints: Vercel and Titan. Railway is excluded after migration.
A stable health-checked router may replace client-side selection only if it is
not another single point of failure. The candidate is not released; production
clients must remain single-endpoint until the shared-state identity and
idempotency contract is deployed and verified.

Every supported client, including `formal-project-bootstrap/scripts/acp.py`,
must consume the same endpoint-list and health semantics. The local operator
runbook must provide a localhost endpoint as the final, explicitly invoked
route, not silently open a public listener. Local mode uses the same live state
authority; if it cannot reach quorum, it returns unavailable/deny. Do not ship
a separate local policy/state fork as “failover.”

- Retry only connection failures and explicitly transient service failures;
  never retry an ACP denial as though it were an outage.
- Retry stateful POST requests only with an idempotency key. Return the same
  recorded result for the same principal/request key; reject key reuse with a
  different request body.
- Require every endpoint in a multi-endpoint set to report the same configured
  shared-state identity; this catches configuration drift, while release drills
  must independently verify state and audit-chain parity against the same DB.
- Advertise POST idempotency only when PostgreSQL and response encryption are
  ready; bind the advertised route set to the shared-state identity and reuse
  the same key and request body across retries.
- Preserve existing request body and snapshot limits. Add explicit connect,
  query, and total request deadlines. Bound Vercel concurrency and database
  pool sizes so serverless scale-out cannot exhaust database connections. Set a
  hard global DB connection budget and admission limit; excess requests get a
  bounded retryable unavailable response, never an unbounded queue.
- Separate liveness, database readiness/quorum, policy validity, and GitHub
  provider status. A GitHub outage must not cause restart loops; endpoints that
  require GitHub evidence return the existing fail-closed result.
- Emit redacted metrics for request/decision latency, database connection
  saturation, transaction retries, idempotent replays, quorum/readiness, audit
  head, policy version, backup age, and failover counts. Logs never include
  secrets, request bodies, or full prompts.

## Git history, backups, and recovery

Use version control where it is strong and avoid turning it into a per-request
database:

- Commit reviewed, signed policy documents, schema migrations, deployment
  manifests, and backup/recovery tooling to the private repository. Keep
  signing keys, gateway/admin tokens, GitHub App keys, database credentials,
  and decryption keys out of Git.
- Export a compact, encrypted, integrity-checked checkpoint of security state,
  trust state, audit-chain head, policy digest, database schema version, and
  backup timestamp to a restricted private recovery repository several times
  per day. Start with a six-hour cadence and adjust after measuring state size
  and the acceptable Git-checkpoint RPO. The live database remains authoritative
  between checkpoints; Git checkpoints are for disaster recovery, not live
  synchronization.
- Keep full audit history and database point-in-time recovery in encrypted
  backup/object storage with independent credentials and retention. Archive
  immutable audit segments to Git only after measuring volume and reviewing
  retention/privacy implications; do not commit secrets or unredacted request
  content.
- Verify each backup by decrypting it in an isolated restore drill, checking
  schema and policy versions, record counts, canonical digests, and audit-chain
  continuity. A successful upload alone is not a verified backup.
- Define backup encryption-key recovery separately and keep an offline recovery
  copy. A backup whose key depends only on the failed provider is not a recovery
  plan.

### Request, storage, and cost controls

Start with deliberately low ceilings because ACP is a control plane, not a
high-volume data plane. Before load testing, set numeric limits for requests per
minute per caller and globally, concurrent requests per instance, database
connections per instance and globally, body bytes, query duration, transaction
retries, audit evidence bytes, retained audit days, checkpoint size, and monthly
spend. Reject excess requests with a stable retryable response and `Retry-After`
where applicable. Measure redacted metrics rather than retaining request
bodies. Use synthetic records for load tests. Establish a small baseline, then
increase one limit at a time while observing pool saturation, p95/p99 latency,
storage, and egress. Configure billing alerts below the approved ceiling and a
documented shutdown threshold; alerts must not silently reduce redundancy.

Include database compute across regions, durable storage, PITR/backups,
cross-region replication, egress, Vercel Static IPs or Secure Compute if needed,
Tailscale plan requirements, telemetry, and restore testing in the budget. The
current Cockroach Continuum pricing page shows examples of about $203/month for
2 vCPU and 100 GB on Standard and about $1,528/month for 12 vCPU and 100 GB on
Mission Critical, before transfer and topology variation. These are estimates,
not a quote or proof of HA. Re-run the vendor calculator for the selected
three-region layout before production purchase.

The database's replicated quorum gives zero loss for committed transactions
within its documented failure model. The Git checkpoint has a larger bounded
recovery gap (initially up to six hours); point-in-time recovery should narrow
that gap. Record the actual RPO/RTO demonstrated by drills rather than relying
on provider marketing targets.

## Migration and rollout

### Stage 0 — authorize and inventory

1. Bind this work to the ACP project board and a Ready work item before changing
   critical state code or production infrastructure. Define an outage-mode
   authorization path that permits local-only E0/E1 implementation when ACP is
   unreachable; it must not authorize deployment, policy mutation, credential
   changes, protected-ref writes, or production data migration. A work item is
   not implicitly Ready because ACP is unavailable.
2. Verify Railway project/service/environment, current deployment health,
   attached volume, production-hardening controls, and live policy source using
   documented sanitized workflows. Never print variable values or secrets.
3. Measure security-state, trust-state, and audit sizes/counts, event rate,
   current chain validity, and policy versions. Record no secret values.
4. Set approved cost ceilings, data-retention requirements, target regions,
   maximum connection/request rates, and measurable RPO/RTO targets. Set these
   before selecting the database tier or paying for a trial that converts to a
   paid cluster.
5. Inventory every ACP client and its current single-endpoint configuration,
   including project bootstrap scripts. Identify which clients support ordered
   failover and which need manual local-mode instructions.

### Stage 1 — prove the database and network

1. Use a disposable, loopback-only PostgreSQL database and synthetic fixtures
   for local schema, transaction, concurrency, and migration-equivalence
   development. Never connect tests to production or copy production state into
   the local database.
2. Evaluate the owner-provisioned Neon project `acp-data-vercel` alongside
   managed distributed SQL and self-managed alternatives. Verify its actual
   region, plan, HA/PITR settings, cross-provider connectivity, limits, and
   cost before considering it. Current Neon documentation describes same-
   region HA; do not assume it survives a regional outage. Record the provider
   decision as pending; local PostgreSQL is a test harness, not a production
   database decision.
3. Build a non-production distributed test only after the local schema and
   golden fixture suite are stable. Use real-shaped synthetic ACP records and
   measure transaction latency, connection use, retries, storage growth,
   checkpoint size, and cross-region failover.
4. Prove TLS/least-privilege connectivity from each runtime and Tailscale ACLs
   for Titan/admin paths only after a later deployment authorization.
5. No production database is purchased, connected, or provisioned in this
   local-only phase, including the already provisioned Neon project. Production
   cost ceiling, provider, network, and key distribution require separate
   recorded approval.

### Stage 2 — storage and state semantics

1. Continue versioned, forward-compatible schema migrations and add a database
   adapter behind one canonical ACP storage interface. Replace `_SECURITY`,
   `_TRUST_STATE`, `_CHAIN`, and `AUDIT` as authorities; retain only bounded
   caches for immutable/configuration data. File stores remain only as an
   explicit single-process local development/test adapter, never silently
   selected in production.
2. Make state transitions, recovery consumption, idempotency, audit insertion,
   and hash-head advancement transactional. Add typed database error mapping and
   bounded transient retries.
3. Preserve one canonical policy/state shape and test exact compatibility of
   old file fixtures with imported database records. Do not make a permissive
   default when a field is missing or unknown.
4. Test concurrent same-resource lock attempts, simultaneous recovery use,
   capability replay, request retry, provider verification racing with a lock,
   process crash before/after commit, and chain verification after restart.
5. Validate config at startup: production requires the database adapter, TLS
   verification, bounded pool/deadlines, compatible schema, valid policy
   signature, and unique instance identity. Unknown adapter, schema, policy, or
   transaction errors are fatal/fail-closed; never fall back to a local file.

### Stage 3 — safe data migration

1. Take an immutable pre-migration Railway volume snapshot and verify its
   security JSON, trust JSON, and audit chain. Preserve the original files
   read-only.
2. Quiesce state-changing requests briefly, import the snapshot once in a
   database transaction, and compare per-table counts, canonical digests,
   policy version/digest, chain head, and full chain verification. Abort without
   commit if any equivalence check differs.
3. Historical cutover steps are not executable: Railway is offline. Current
   clients use the verified Vercel endpoint only. Do not use Railway exports,
   local files, or old runtime credentials as a migration or rollback source.

### Historical Stage 4 — replace Railway with Vercel and Titan

This section records an earlier migration plan and is not a current operating
procedure. Railway is offline; Titan must be re-verified before it is treated
as a live endpoint.

The first client-level integration target is `zachshallbetter-v3`. On
2026-10-27, the public zach-core entries API returned 500 and Vercel runtime
errors confirmed Neon HTTP 402 quota exhaustion. The `zach-core` Vercel project
has newly-created `NEXT_NEON_*` variables, while its latest production
deployment is from 2026-10-23 and `api/_db.ts` does not resolve that prefix; the
older `STORAGE_*` variables remain configured. The target database contents and
source/target row parity are still unverified. The owner-reported 29 invalid
records among 354 Markdown files are not a verified complete archive fixture.
Do not seed or cut over based on those files. First fix the canonical database
resolver under its work contract, then verify source and target schema, counts,
and digests before changing the active connection. Site deployment and archive
repair remain governed by that repository's own authorization; its issue #5 is
currently Todo, its V3 profile is provisional/unbound, and the ACP notice says
the site repository is not governed.

1. Add the Vercel Python Function adapter and project configuration. Confirm
   its runtime, function duration, request limits, database connectivity, and
   connection pooling against the actual account plan. Keep the adapter thin
   and call the same tested request handler as Titan.
2. Add the Titan service and explicit host runbook: isolated service directory,
   durable logs/config, least-privilege service account, systemd unit installed
   deliberately, Tailscale identity/ACL, health checks, and rollback steps.
   The candidate artifacts are `Dockerfile.titan`, `.dockerignore`, and
   `deploy/titan/acp-gateway.service`. The image is only a build artifact until
   the repository has an active signed policy and an exact `production.deploy`
   authorization. Keep `/etc/acp-gateway/acp.env` outside Git, owned by root,
   with mode 0600;
   it must contain the shared least-privilege database DSN and the compatible
   signed policy/key set. Never start the service with file-backed state or
   with a public-interface bind.
3. Deploy both using the same database and signed policy version. Validate with
   the sanitized deployment validator and database-backed concurrency/replay
   checks. Remove Railway only after both pass and migration equivalence is
   accepted.
4. Exercise endpoint selection from representative clients. Do not silently
   bypass ACP or route a denial to another authorization system.
5. Add the local operator launch mode. Verify loopback binding, the approved
   TLS path from the workstation to Neon (or an explicitly approved private
   proxy), least-privilege credentials, exact release/policy match, and
   fail-closed behavior during DB/network loss. Test on a clean workstation
   before relying on it during an outage.

### Stage 5 — backups, routing, and operational proof

1. Enable point-in-time recovery and encrypted backup retention; verify restore
   before turning on scheduled Git checkpoints.
2. Start six-hour encrypted checkpoints and alert on missed uploads, stale
   checkpoint age, chain mismatch, disk/storage growth, or backup verification
   failure.
3. Enable ordered endpoint failover and bounded idempotent retry for clients.
4. Run and record the failure drills, update SLOs from measured RTO/RPO, then
   retire the Railway service and credentials after the cutover gates pass.
5. Publish the operator runbook with status links, outage classification, local
   startup/shutdown, credential renewal, quorum refusal behavior, escalation,
   recovery verification, and a tested route back to normal service.

## Required failure drills and release gates

- Stop Vercel: Titan and an operator's local endpoint continue against the same
  database authority. Repeat with Titan isolated; local mode works only while
  its approved Neon network path and database quorum remain available.
- Disable the retired Railway service after migration: Vercel, Titan, and local
  operator mode continue without Railway routing, storage, or credentials.
- Isolate Titan from Tailscale: cloud instances continue using the database;
  Titan reports not-ready and rejoins without overwriting newer state.
- Remove one database node/region: quorum remains, committed state and audit
  chain remain valid, and measured recovery is within the approved target.
- Remove database quorum: protected state-changing requests fail closed on all
  instances; no endpoint falls back to stale file state.
- Disable GitHub: board reads and provider-dependent authorization return the
  documented unavailable/reverification result; database health remains
  distinguishable from GitHub health.
- Restore from point-in-time backup and from a Git checkpoint in isolation;
  verify containment, policy version, one-use state, and audit chain before
  declaring recovery complete.
- Remove the operator laptop's Tailscale connection: the laptop cannot reach
  Titan over the tailnet. A local ACP may continue only if its separately
  approved direct Neon TLS path remains available; if it relies on a private
  proxy through Titan, it must report not-ready and fail closed.
- Roll deployments across versions while maintaining schema compatibility;
  test expansion and contraction before deleting old schema fields.

Release requires passing repository gates, database concurrency tests, clean
`git diff --check`, deployment validation on both active instances, and recorded
failure-drill evidence. No production deploy, policy change, database
provisioning, or credential rotation is authorized by this plan alone.

The local operator endpoint is an additional gate: it must use the released
artifact, loopback bind, production database authority, a rotatable
least-privilege credential, and a documented invocation path. Database
unavailability must produce an explicit refusal; a successful health check
alone does not prove that it can safely authorize.

## Decisions to record before Stage 1

- Managed CockroachDB multi-region versus a self-managed distributed SQL
  cluster, with the provider-supported region survival layout.
- Approved monthly/annual cost ceilings and cloud regions.
- Whether Vercel static egress or private connectivity is enabled on the actual
  team plan; Vercel Connect alone is not counted as a tunnel.
- Whether direct TLS from Titan and the operator workstation to Neon is
  acceptable under provider network controls, or a private proxy/network path
  is required.
- Audit retention period, encrypted archive location, and checkpoint cadence
  after measuring event volume.
- Numeric availability objective and permitted degraded operations when
  database quorum is unavailable.
- Managed-database spend after comparing the current three-region estimate
  with a self-managed design; do not proceed on a free-trial assumption.
- Local operator credential lifetime, issuance/revocation, Tailscale tags/ACL,
  and whether direct laptop-to-database access is allowed or a private proxy is
  required.
- Numeric traffic/storage caps, billing alert thresholds, audit retention, and
  behavior at each limit.

## End-state checklist

- [ ] Vercel, Titan, and local operator mode run the same signed ACP
      release and use the same policy and transactional database authority.
- [ ] Containment, trust observations, incidents, recovery grants, capability
      use, request idempotency, and audit chain commit atomically.
- [ ] No service authorizes from a process cache, stale file, or checkpoint.
- [ ] Clients retry only transient failures, with bounded attempts and stable
      idempotency keys for state-changing requests.
- [ ] Database quorum, policy, GitHub evidence, and endpoint health are reported
      independently; loss is visible and protected operations fail closed.
- [ ] Tailscale paths and cloud database connectivity are demonstrated from
      each actual runtime under least privilege.
- [ ] Traffic, pool, payload, latency, storage, retention, and spend ceilings
      are measured and alerts tested.
- [ ] Backups restore with verified counts, policy digest, state digest, and
      audit-chain continuity; RPO/RTO come from drills.
- [ ] Vercel, Titan, local-client, quorum-loss, provider-loss, and
      restore drills have recorded evidence.
- [ ] Railway state is imported and verified, then its ACP runtime, routing,
      and credentials are removed.
- [ ] Recovery, local startup, failure classification, credential rotation,
      and rollback are documented and exercised.
