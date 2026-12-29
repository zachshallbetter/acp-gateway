# HTTP API

Every route under `/internal/` needs `Authorization: Bearer <token>`: the shared
`ACP_GATEWAY_TOKEN` or a caller's own token (see
[CONFIGURATION.md](CONFIGURATION.md#the-shared-token-for-one-team)). Routes
marked **admin** also need the administrative credential in
`X-ACP-Admin-Authorization: Bearer <ACP_POLICY_ADMIN_TOKEN>`, on top of a valid
bearer. A request for an unknown route answers `404 NOT_FOUND` with this list in
`endpoints`.

## Routes

### Public

| Route | Purpose |
|---|---|
| `GET /health` | Liveness, for platform health checks. Names the running `release` ([CHANGELOG.md](../CHANGELOG.md)). Answers `200` even before App credentials are configured. |
| `GET /ready` | Readiness: the storage backend and schema are usable (and, with `ACP_REQUIRE_PRODUCTION_CONTROLS`, every policy passes the strict check). `503` otherwise. Names the running `release`, and `state_authority_id` when `ACP_SHARED_STATE_ID` is set. |
| `GET /notice?owner=&name=` | Whether a repository is governed and whether controlled operations are permitted, so an agent working in any copy can ask. `/.well-known/acp` is an alias. |

The public routes are rate limited per client address; see
[AUTHORIZATION.md](AUTHORIZATION.md#anonymous-routes).

### Decisions and evidence

| Route | Purpose |
|---|---|
| `POST /internal/authorize` | A decision for one action against the governing policy. See [AUTHORIZATION.md](AUTHORIZATION.md). |
| `POST /internal/verify-capability` | Check a capability at the protected boundary. See [CONTAINMENT.md](CONTAINMENT.md#capabilities-and-revocation). |
| `POST /internal/capability-check` | Verify a `git.protected_ref.update` capability and post `ACP authorization: <branch>` on its commit. See [CONTAINMENT.md](CONTAINMENT.md#requiring-a-capability-on-github). |
| `POST /internal/report` | Submit telemetry. It records evidence and never authorizes. See [TELEMETRY.md](TELEMETRY.md). |
| `POST /internal/integrity/snapshot` | Report observed workspace state against the protected manifest. See [INTEGRITY.md](INTEGRITY.md). |
| `POST /internal/recovery/complete` | Report the outcome of an authorized recovery operation. |
| `GET /internal/client-status?version=&sha256=` | Whether a formal-project-bootstrap client file is a known, current release, the owner's `minimum` version and whether this client is `below_minimum`. |
| `GET /internal/policy` | Identity, version, digest and signature of every policy held. |
| `GET /internal/policies/<policy_id>` | The same, for one policy. |

### Metering and CI

| Route | Purpose |
|---|---|
| `GET /internal/budget` | Today's metered use against every limit, billing accounts included (`limits.accounts`), `missing_credentials`: account credential settings that are not set, by name, and `refused`: today's refusals by reason, with the builds they avoided and their cost at the owner's per-account prices (docs/METERED_ACTIONS.md, Refusals). |
| `POST /internal/subagent/release` | Release a `heavy_subagent` lease when the subagent stops. |
| `GET /internal/coverage` | Live Vercel projects matched to governed, metered repositories. `?owner=&name=` narrows it to one repository; the full audit needs a coordinator, the owner or the admin credential. |
| `GET /internal/posture` | Every governed repository's build behaviour and risky settings, ranked, with fixes. |
| `POST /internal/posture/refresh` | Re-read the providers. Owner or coordinator credential. |
| `POST /internal/ci-report` | Record a gate result for a branch head and post it as a check run. Lane, coordinator or owner credential. See [CI.md](CI.md). |
| `GET /internal/ci-results?owner=&name=&tree=&gate=&toolchain=` | Whether a pass exists for that tree, gate and toolchain. |
| `POST /internal/ci-results/set-aside` | Set one failed result aside because the machine caused it: `{record_key, reason}`. The gate must run again; nothing passes. Coordinator or owner credential. See [CI.md](CI.md#setting-a-failure-aside). |
| `POST /internal/ci-jobs/enqueue` | Queue a branch head's gates. Lane, coordinator or owner credential. |
| `POST /internal/ci-jobs/state` | A runner asks whether it still holds the job it runs; `run: false` means stop. Runner credential. |
| `POST /internal/ci-jobs/cancel` | Cancel up to 50 queued or claimed jobs of one repository by id. Lane, coordinator or owner credential. |
| `POST /internal/deploy` | Create a Vercel deployment of one commit, as a metered hosted build. Body `{repository: {owner, name}, sha, target: preview\|production, reason, ref?, rebuild?, project?}`; a preview needs `ref`, production always ships the production branch. Without `project` it builds every project in the policy's `metered.providers.vercel.project_ids`. `project` builds one bound project only: one of those, or a preview-only project from `preview_project_ids`, which builds only as a preview (`PREVIEW_ONLY_PROJECT` 403 for production, `PROJECT_NOT_BOUND` 403 for any other id). A project linked to another repository is refused (`PROJECT_LINK_MISMATCH` 409); an unlinked one builds from this repository. Vercel makes a project's first deployment a production one unless it goes to a custom environment, so the first preview of a project with no deployment is built in the project's one custom environment (`environment: custom:<env id>`), and previews follow from there; a project with none or several is refused before anything is counted (`PREVIEW_WOULD_BE_PRODUCTION` 409). Vercel runs a project's Ignored Build Step for the deployments ACP creates too, so one that always exits 0 (`exit 0`, `true`, `:`), in `vercel.json` `ignoreCommand` or the project setting, would cancel every build: it is refused before anything is counted (`BUILD_ALWAYS_IGNORED` 409). Keep `git.deploymentEnabled: false` to stop Git builds instead. `PROVIDER_NOT_METERED` (409) names the team's projects git-linked to the repository in the `meter` command it gives. Decided as `hosted_build` with trigger `acp_deploy` (scope, budgets, pacing, a production commit merged with green CI and not behind production; production needs a coordinator). A live deployment of the same commit and target is returned (`ALREADY_DEPLOYED`) instead of building again. `rebuild: true` builds it again anyway, for an environment-variable change that needs a new build of the same commit; it is decided and counted like any other build. Answers the decision plus `deployments: [{project, project_id, deployment_id, url, state, inspector_url, existing, authorization?}]` (`authorization` on production when the project has the `ACP authorization` check: see [CONTAINMENT.md](CONTAINMENT.md#requiring-approval-of-a-production-deployment)); `DEPLOY_NOT_CREATED` (502) when the build was counted but Vercel refused it. Each deployment Vercel returns must name the approved project and environment (`target` null for a preview, `production` for production, `customEnvironment` for a first build); otherwise `DEPLOY_OUT_OF_SCOPE` (502, with `unapproved_deployment`) and it is not reported as the deployment. Under a dollar cap it stays held and a retry answers `DEPLOY_OUT_OF_SCOPE` until Vercel bills it. On an account with a dollar cap, each new build first reserves its bound (`spend_reserved_usd_cents`); refusals `SPEND_UNBOUNDED`, `SPEND_CAP_REACHED` (with `spend`), `DEPLOY_UNRECONCILED` and `ALREADY_SUBMITTED` are described in [METERED_ACTIONS.md](METERED_ACTIONS.md#dollar-cap). Lane, coordinator or owner credential. |
| `POST /internal/deploy/release` | Put a published GitHub release on Vercel without building it. Body `{repository: {owner, name}, tag, sha, manifest_sha256, reason, project?, deployment_id?}`. ACP downloads the release itself and checks it, then creates a production deployment that takes no traffic. Answers the decision plus `tag`, `sha` and `deployment: {project, deployment_id, url, state, existing, ...}`; the same release again answers `ALREADY_UPLOADED`, unless that upload failed, when it is uploaded again. A client waiting for `READY` sends the `deployment_id` it was given: the answer is then that deployment, failed (`ERROR`, `CANCELED`, `DELETED`) or not, and nothing is uploaded; one ACP did not upload for this release answers `DENY NOT_AN_ACP_RELEASE`. Refusals: `RELEASES_NOT_ENABLED` and `COORDINATOR_REQUIRED` (403), `RELEASE_NOT_VERIFIED` and `RELEASE_UNSUPPORTED` (409), `RELEASE_UPLOAD_LIMIT`, and those of a production deploy whose commit is unmerged or not green. See [METERED_ACTIONS.md](METERED_ACTIONS.md#published-releases). Coordinator or owner credential. |
| `POST /internal/deploy/promote` | Move production traffic to one deployment. Body `{repository: {owner, name}, deployment_id, reason, rollback?}`. Without `rollback` it must be a release ACP uploaded (`NOT_AN_ACP_RELEASE`), merged, green and not older than production. With `rollback: true` it must be a deployment Vercel says already served production (`NEVER_IN_PRODUCTION`). Answers the decision plus `deployment` and `promotion`: `succeeded`, or `pending` when Vercel has not finished after 20 seconds. `PROMOTION_FAILED` and `PROMOTION_UNCONFIRMED` (502) mean check what production runs; asking again for the same deployment is safe. Coordinator or owner credential. |
| `POST /internal/ci-jobs/claim` | A runner takes the oldest job its labels, tools and repositories allow. A `clone: acp` credential also gets `clone: {token, expires_at, repository}`, read-only for that repository. |
| `GET /internal/ci-jobs?owner=&name=` | A repository's queued, running and finished CI jobs. |
| `POST /internal/ci-logs?record_key=` | The reporter of a CI result sends its log (`text/plain`, at most 4 MiB). ACP redacts it and keeps it 30 days. See [CI.md](CI.md). |
| `GET /internal/ci-logs?record_key=&tail_bytes=` | A CI result's redacted log, its last MiB by default. |
| `GET /internal/ci-runs?owner=&name=&sha=` | A repository's CI results with timing, runner and log, and its pending jobs. |

### Boards

| Route | Purpose |
|---|---|
| `GET /internal/app-status` | Credential and allowlist configuration. |
| `GET /internal/app-probe?owner=` | Mint an installation token and report its permissions. |
| `GET /internal/installations` | Accounts the App can read. |
| `GET /internal/projects?owner=` | One owner's boards. |
| `GET /internal/project-context?owner=&project=` | A full snapshot of one allowlisted board. |

See [BOARDS.md](BOARDS.md).

### Administration (admin)

| Route | Purpose |
|---|---|
| `POST /internal/recover` | Containment, recovery and baseline grants. See [CONTAINMENT.md](CONTAINMENT.md). |
| `GET /internal/security-state?owner=&name=` | Containment state of one resource. |
| `GET /internal/security/status` | Policy, authority, provider and containment health. |
| `GET /internal/security/summary?period=` | Counts over `1h`, `24h`, `7d` or `30d`. |
| `GET /internal/security/events?…` | Filtered, paginated event history. |
| `GET /internal/security/incidents` | Incidents, newest first. |
| `GET /internal/security/incidents/<id>` | One incident with its full timeline. |
| `GET /internal/security/audit-chain` | Verify the tamper-evident audit chain. |
| `GET /internal/security/integrity?owner=&name=` | Expected against observed artifact state. |
| `GET /internal/documents/<policy\|callers\|budget>` | The current signed document and its stored version. |
| `POST /internal/documents` | Store the next version of a signed document. It takes effect without a redeploy. |
| `POST /internal/budget/grant` | Issue an owner grant past a budget or for production. |
| `GET /internal/enrollment[?refresh=1]` | Every repository the GitHub App can see: `GOVERNED`, or `NOT_SET_UP`, `CARRIES_CLIENT`, `ADOPT_FAILED`, `ADOPTING`, `PR_OPEN`, `SNOOZED`, `DECLINED`. Reused for 60 seconds unless refreshed. See [OPERATIONS.md](OPERATIONS.md#enrollment-offers). |
| `POST /internal/enrollment` | `{repository, decision}`: `add`, `later` (7 days), `never` (exempts it) or `ask`. Answers the repository's updated row. |
| `POST /internal/budget/spend-grant` | Issue an owner grant past the dollar cap for one build: `{account, owner, name, project_id, sha, target, max_usd_cents, expires_minutes, reason, request_id}`, used once. Administrative credential. |

A runner credential reaches only `POST /internal/ci-jobs/claim`, `POST /internal/ci-jobs/state`,
`POST /internal/ci-report`, `GET /internal/ci-results`, `POST /internal/ci-logs`,
`POST /internal/enrollment/claim` and `POST /internal/enrollment/result`.

## Errors

Every non-2xx response is JSON with a stable `error` code, a human `detail`,
usually a `remedy`, and whatever context makes the retry possible. A client
should read the body on failure (with `curl`, that means `--fail-with-body`,
not `-f`, which throws it away).

| `error` | Status | Means / what to do |
|---|---|---|
| `UNAUTHORIZED` | 401 | Send `Authorization: Bearer <ACP_GATEWAY_TOKEN>`. |
| `OWNER_REQUIRED` | 400 | Add `?owner=`. Body carries `owners_available`. |
| `PROJECT_REQUIRED` | 400 | `?project=` must be a board number; body points at `/internal/projects?owner=`. |
| `PROJECT_NOT_ALLOWED` | 403 | Board is outside `ACP_PROJECT_ALLOWLIST`; body carries the current value and the entry to add. |
| `OWNER_NOT_INSTALLED` | 404 | Install the App on that account (body carries the install URL and `owners_available`). No redeploy follows. |
| `PROJECTS_PERMISSION_MISSING` | 403 | The installation exists but holds no owner-level Projects read; body carries its `permissions` and `account_type`. |
| `PROJECT_NOT_FOUND` | 404 | No such board for that owner; body points at the board listing. |
| `OWNER_NOT_VISIBLE` | 404 | The login didn't resolve to a user or org. |
| `APP_NOT_CONFIGURED` | 503 | Gateway has no App credentials. |
| `INSTALLATION_LOOKUP_FAILED` / `UPSTREAM_FAILURE` | 502 | GitHub side; retry, then check `/internal/app-probe`. |
| `RATE_LIMITED` | 429 | An anonymous `/ready` or `/notice` caller sent over 60 requests a minute from one address. Wait a minute, or send the bearer; the body carries `retry_after`. |
| `METHOD_NOT_ALLOWED` | 405 | A `GET` to a POST-only route, such as `/internal/authorize`. |
| `UNSUPPORTED_MEDIA_TYPE` | 415 | Send `Content-Type: application/json`. |
| `LENGTH_REQUIRED` | 411 | Send an integer `Content-Length`; chunked bodies are not accepted. |
| `REQUEST_TOO_LARGE` | 413 | Body over the route's cap: 16 KiB by default, 32 KiB for `/internal/report` (`ACP_EVENT_MAX_BODY_BYTES`), 128 KiB for `/internal/integrity/snapshot` (`ACP_SNAPSHOT_MAX_BODY_BYTES`), 2 MiB for `/internal/documents`. The body carries `max_bytes`. |
| `INVALID_JSON` / `INCOMPLETE_BODY` | 400 | The body did not parse or was truncated. It is not echoed back. |
| `INVALID_REQUEST` | 400 | The authorize request shape is wrong; the body names the field, never its value. |
| `POLICY_NOT_FOUND` | 404 | No such `policy_id` at `/internal/policies/<id>`. |
| `POLICY_INVALID` | 503 | The policy configuration will not load. Protected actions fail closed until it does. |
| `ADMIN_AUTHORIZATION_REQUIRED` | 403 | Containment, recovery and security state need `X-ACP-Admin-Authorization`, not the gateway bearer. |
| `ADMIN_REQUIRED` | 403 | Signed documents and budget grants need the administrative credential. |
| `COORDINATOR_REQUIRED` | 403 | Refreshing provider evidence, or setting a CI failure aside, needs a coordinator or the owner. |
| `CALLER_NOT_PERMITTED` | 403 | The caller's credential does not cover that repository, or the full coverage audit was asked for without a coordinator, owner or admin credential. |
| `CLONE_NOT_COVERED` | 409 | ACP's GitHub App cannot read the repository of the only claimable job, which stays queued. |
| `CLONE_TOKEN_UNAVAILABLE` | 502 | GitHub did not return a read-only token for exactly the job's repository; the job stays queued. |
| `RUNNER_NOT_PERMITTED` | 403 | A runner credential reaches only the four runner routes. |
| `CALLER_REQUIRED`, `CALLER_OUT_OF_SCOPE`, `RUNNER_REQUIRED`, `LABEL_NOT_PERMITTED` | 403 | The CI routes need a registered credential of the right kind, covering the repository and, for a runner, the job's label. |
| `REPOSITORY_NOT_GOVERNED` | 404 | No active policy governs the repository named in a CI request or a grant. |
| `JOB_NOT_FOUND` / `JOB_NOT_CLAIMED` / `JOB_MISMATCH` | 404 / 409 | A CI job report names a job that does not exist, is not claimed by this runner, or does not match the report. |
| `REVISION_MISMATCH` | 409 | The reported `sha` is not the head of `ref` on GitHub. |
| `CI_REPORT_CONFLICT` | 409 | A different exit code was already recorded for the same tree, gate and toolchain. `flaky: true` when it failed and now passes; the failure stands unless it is set aside. A runner's job ends either way. |
| `RESULT_NOT_FOUND` | 404 | No CI result the caller covers has that `record_key`. |
| `RESULT_PASSED` / `ALREADY_SET_ASIDE` | 409 | Only a failure can be set aside, and only once. |
| `NOT_THE_REPORTER` / `LOG_DIGEST_MISMATCH` | 403 / 409 | A log comes only from whoever reported the result, and only as the bytes its `log_sha256` names. |
| `LOG_STORE_UNAVAILABLE` | 503 | This endpoint holds no Blob credential; send logs to the Vercel endpoint. |
| `LOG_STORE_REFUSED` / `LOG_STORE_DIVERGED` | 502 | The Blob store refused, answered without a private URL, or holds a log that no longer matches its digest. |
| `TREE_UNAVAILABLE` | 502 | ACP could not read the commit's tree from GitHub. |
| `REPORT_STORE_UNAVAILABLE` | 503 | The CI result store is unavailable. |
| `DOCUMENT_INVALID` | 422 | A signed document failed verification or did not load. |
| `STALE_DOCUMENT_VERSION` / `DOCUMENT_ROLLBACK` | 409 | The document was signed on an older version, or would roll back the one in force. |
| `DOCUMENT_STORE_UNAVAILABLE` | 409 | The deployment has no database to store documents in. |
| `BUDGET_LEDGER_UNAVAILABLE` | 503 | Grants and metered actions need the PostgreSQL ledger. |
| `RESOURCE_REQUIRED` | 400 | The request must name a repository (`owner` and `name`). |
| `PROJECT_SNAPSHOT_INCOMPLETE` | 502 | GitHub stopped answering partway through a board snapshot. |
| `TOKEN_UNAVAILABLE` | 502 | No installation token or personal token could be obtained for the owner. |
| `SECURITY_STATE_FULL` | 503 | The containment store is at its row limit; existing rows stay readable and writable. |
| `STATE_STORE_UNAVAILABLE` | 503 | The shared database is unavailable, or a decision still conflicted with other requests after its retries. Requests that only read never conflict; a burst waits up to 5 seconds for a connection. |
| `NOT_FOUND` | 404 | No such route; the body lists the routes in `endpoints`. |
| `NOT_CONTAINED` | 409 | Nothing to recover: the resource is not under containment. |
| `CAPABILITY_INVALID` | 403 | The recovery capability was expired, revoked, consumed, or not signed by this deployment. |
| `RECOVERY_STATE_MISMATCH` | 409 | The capability does not correspond to the active recovery authorization. |
| `SECURITY_STATE_UNAVAILABLE` | 503 | The containment store is unreadable or unwritable; controlled operations are refused. |
| `INCIDENT_NOT_FOUND` | 404 | No such incident id. |
| `ARTIFACT_NOT_PROTECTED` | 409 | A baseline grant must name a path the manifest governs. |
| `BOARD_READ_CONTAINED` | 403 | The board belongs to a resource under containment. Not a board or credential fault. |

A refusal from `/internal/authorize` about an *action* is not an HTTP error: a
decision is a successful evaluation and comes back `200` with
`decision: "DENY"`. Only a malformed or unauthenticated request is a non-2xx.
