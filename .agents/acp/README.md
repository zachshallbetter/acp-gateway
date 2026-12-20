# ACP Integration

**Status:** Canonical provider binding  
**Provider:** `acp-gateway` — the Agent Control Plane authorization gateway  
**Binds:** `.agents/bootstrap/docs/AUTHORITY_MODEL.md`, `.agents/bootstrap/docs/EXECUTION_PROVIDER_CONTRACT.md`, `AGENTS.md` §9 and §17

ACP is the external authority that decides whether a protected effect may be caused. It is bound as the project's `protection` provider and as the `authorization` instrument for every effect class at or above the level declared in `.agents/project/profile.json`.

ACP does not replace project intent, the authority model, pinned resources, or the work graph. It is the instrument that **authorizes** a protected effect; every other record attached to that effect (evidence, receipt, telemetry report, claim, peer message, conversation instruction) merely observes, remembers, or pressures. This is the instrument stratification rule applied to one provider.

## Quick start

Everything ACP needs in a project lives in `.agents/acp/`, and one command runs it:

```bash
.agents/acp/acp init      # write the ACP settings, register with ACP, protect the default branch
.agents/acp/acp protect-branch   # refuse force pushes to and deletion of the default branch (dry run; --apply)
.agents/acp/acp login     # store the gateway token in the macOS Keychain (hidden prompt)
.agents/acp/acp status    # one line per check: OK / WARN / FAIL, each with its fix
.agents/acp/acp doctor    # adoption check: PASS / WARN / FAIL per check, each gap with its exact fix
.agents/acp/acp push      # publish a commit: your pre-push hook, then one exact approval per step
.agents/acp/acp deploy railway   # deploy the merged default branch once ACP finds its CI green
.agents/acp/acp deploy vercel    # ACP builds the merged default branch on Vercel once its CI is green
.agents/acp/acp deploy vercel --preview   # ACP builds a preview of this branch's pushed HEAD
.agents/acp/acp deploy vercel --rebuild   # build the deployed commit again after an environment variable changed
.agents/acp/acp ci               # the repository's workflows: what starts each, runners, inputs, cost
.agents/acp/acp ci run verify -f tier=full   # start one by hand, through ACP
.agents/acp/acp ci init                  # write .agents/project/ci.json from the template for this stack
.agents/acp/acp ci migrate               # draft gates from .github/workflows, for review
.agents/acp/acp gate fast                # run the named gate from ci.json and report its result
.agents/acp/acp gate -- cargo test --workspace   # or run any command as a one-off gate
```

- **`status`** checks, in order: Python, layout, profile, auto-deploy, compiled context, endpoints, gateway readiness, credential (and where it came from), client version against the latest release, policy and containment, the ACP GitHub App for the owner, pinned-file integrity, the board, and any `refs/acp/<sha>` stage ref left on origin by a publish that stopped before updating its branch (S014, with the command that finishes or removes it). Every WARN and FAIL prints its exact fix. Use `--json` for machines, `--offline` for local checks only, and `--strict` to exit 1 on warnings.
- **`init`** is idempotent. It detects the repository from `origin` (and says so when an `upstream` differs), picks the only visible board or lists the choices, and declares `autoDeploy` when `vercel.json`, `.vercel/project.json` or `netlify.toml` is present. It also makes sure `.gitignore` keeps `.agents/` tracked. It never writes a token. Then it sends ACP one `repository.read`, which is enough for ACP to register a repository no policy governs, and prints the policy or why ACP did not register it. Last, it protects the default branch on GitHub as `protect-branch` does (`--no-protect` skips that; `--offline` skips both).
- **`protect-branch`** makes GitHub refuse force pushes to and deletion of the default branch, by adding a ruleset named "Protect default branch" with your own `gh` sign-in. Fast-forward pushes (`acp push`) and merges are unaffected. It adds the ruleset only when a rule or branch protection does not already refuse both, and never edits existing protection. It is a dry run without `--apply`. Name repositories as `OWNER/NAME`, or pass `--owner LOGIN` for every repository of that account you administer (archived ones and forks left out). GitHub's Free plan has no rulesets on private repositories; the refusal is printed. An approved history rewrite or recovery of the default branch needs the owner to disable the ruleset first.
- **`push`** runs the project's own `pre-push` hook first, so a slow gate cannot outlive the roughly one-minute approval. For a protected ref it publishes the commit on a temporary `refs/acp/<sha>` ref, updates the ref, and gets `production.deploy` too where `autoDeploy` applies. It pushes the exact commit and removes the temporary ref. When ACP refuses the branch update after the commit is staged, `push` says so and prints the command that finishes it. The temporary ref is outside `refs/heads/`, so Vercel, Railway and GitHub Actions, which build branches and tags, start nothing for it; `--stage NAME` publishes on a branch you keep instead. `--dry-run` lists each step.
- **`push` notes.** A refusal prints what blocks first: `then: <REASON>, which waiting does not clear` when ACP names a refusal waiting behind this one (`after_wait`), `retry after Ns` when `retry_after` is set (it is left out when no wait helps), and, with `priority_request`, what priority waives and the exact command to ask for it (see below). Then each recommendation, as `advice (not blocking): <text>` where ACP marks it `blocking: false`, on an `ALLOW` and on a refusal. `acp deploy` waits out pending CI only when nothing follows it.
- **`status` S015** flags workflows that start automatically on GitHub-hosted runners: FAIL in a private repository (billed), INFO in a public one (standard runners are free). The fix is `workflow_dispatch` or self-hosted runners, with `acp gate` as the check of record.
- **`ci init|migrate|validate`** manage `.agents/project/ci.json`, the one file the local gate, ACP's internal runners and ACP's merge gate read (schema `.agents/bootstrap/schemas/ci.schema.json`). Each gate has a `name`, `command`, `when` (`pull_request`, `pre_merge`, `release`), `runner` (`linux`, `macos`, `gpu`) and `timeoutMinutes`, plus optional `paths`, `requires` (host tools such as `xcode` or `blender`) and `secrets` (none by default). `toolchain` lists the files and versions a pass depends on. `init` starts from the template for the stack: `swift-app`, `swift-package`, `rust`, `node-vercel`, `python`, `gpu`, `tool-bound` or `docs` (`--template` picks one). `migrate` drafts a gate per workflow job from its `run:` steps, flags any that use GitHub expressions, and never touches a workflow. `--write` saves the draft when there is no file yet.
- **`gate`** runs a named gate from `ci.json` (`acp gate fast`) or the project's local gate (the command after `--`) through the build register, streams and logs its output under `.agents/records/local/gate/`, and reports the command, exit code, duration, log SHA-256, machine and register receipt to ACP (`POST /internal/ci-report`). ACP records it for the exact commit and posts it as the commit's `ACP local gate` check, so a pull request carries a CI result without a GitHub-hosted run. It refuses before running when the result could not be matched: a detached HEAD, uncommitted changes, or a branch head not yet pushed. `--no-report` runs and logs only. It exits with the gate's own status. Before running a named gate it asks ACP (`GET /internal/ci-results`) whether that gate already passed on the same tree with the same toolchain digest, and skips it if so; `--force` runs it anyway.
- **`ci queue`** asks ACP to queue the project's gates for the pushed branch head (`POST /internal/ci-jobs/enqueue`, `--reason pull_request|pre_merge|release`), for a runner to claim.
- **`ci`** lists every workflow in `.github/workflows/` on the default branch (`--ref` for another): its name, the purpose from its header comment, what starts it (by hand, push, pull request, schedule, with their filters), its `workflow_dispatch` inputs with defaults and allowed values, each job's runner and time limit and its `if`, and, for a workflow you can start by hand, the most a run can bill (each job's `timeout-minutes` times GitHub's multiplier: Linux 1x, Windows 2x, macOS 10x; free on a public repository's standard runners). It also names workflows GitHub runs itself (Dependabot, code scanning), which `gh workflow run` cannot start, and says plainly when a repository has no workflows at all. `--repo OWNER/NAME` lists another repository through `gh`; `--json` prints the same data.
- **`ci run NAME`** starts one workflow by hand. `NAME` is the file, its stem or the workflow's name. It checks the workflow has a `workflow_dispatch` trigger and that each `-f KEY=VALUE` is a declared input with an allowed value, asks ACP for `manual_ci` on the branch's current commit, then runs `gh workflow run` and prints the run's URL (`--watch` follows it). A refusal starts nothing and prints the remedy. It runs only for this project's repository; `--dry-run` shows the steps.
- **`record`** lists this machine's decisions. Each one is kept in `.agents/records/local/acp-decisions.jsonl`, which is git-ignored, so recording never leaves an uncommitted file behind. `acp record ID…` or `--all` copies chosen ones into `.agents/records/evidence.jsonl` for your next commit.
- **`doctor`** is the check to run once on adoption and after any infrastructure change. It prints one line per check, `PASS|WARN|FAIL <id> <message>`, then a `fix:` line for each gap (or the owner's command when the fix is the owner's), and exits 0 only when every check passes. It checks, in order: `D001` the profile's `authorizationProvider.gatewayEndpointSet`; `D002` the machine endpoint registry and the named set; `D003` each endpoint's Keychain account (existence only; no value is read out or printed); `D004` each endpoint's `/ready` (ready, PostgreSQL, and the shared state id the registry expects, where a missing id and a different one are told apart); `D005` enrollment, asking the gateway `GET /internal/coverage?owner=&name=` (the repository is governed and every provider project that builds it is `METERED`; each other project is printed with its command, and a gateway too old to answer says so and the rest still run); `D006` the harness guards installed in the agent settings file (the location the harness installer records in `harness.json` beside the endpoint registry, or `HARNESS_HOME` and `HARNESS_SETTINGS`); `D007` the register answering `reg status`; `D008` a `vercel.json` that restricts which branches build (`ignoreCommand`, or `git.deploymentEnabled` off for some branches); `D009` each `.github/workflows/*.yml` having a `concurrency` group, `timeout-minutes` on every job, and branch or path filters on `push` and `pull_request` triggers, with the YAML to add; `D010` the default branch on GitHub refusing force pushes and deletion. `--offline` skips the checks that ask a gateway or GitHub (`D004`, `D005`, `D010`). `--fix` also applies the safe local fixes, asking before each: `.gitignore` negations, regenerating the context, the context pre-commit hook, and declaring auto-deploy (`--yes` applies all).
- **`uninstall`** is a dry run unless `--apply` is given. It moves `.agents/acp/` to a backup, sets the profile's provider to `none` and keeps every record. It warns when a policy still governs the repository on the gateway, where the owner removes it with `policy-admin.py unregister`. `logout` removes the Keychain item, asking first.

Repository owners run these on the gateway side, in `acp-gateway`, with their own credentials (Keychain, or a
secret manager such as Pistachio supplying them to the process):
- `scripts/policy-admin.py enroll OWNER/NAME` puts a repository under a policy and meters the providers that build
  it, in one step that takes effect within seconds (`register` and `meter` do the two halves separately).
- `grant` approves a pinned-file change that a released client does not already cover.
- `repin` moves a pinned policy to the contained layout.

## What ACP provides

```text
board read          GET  /internal/project-context?owner=&project=   work-graph read without holding GitHub credentials
board discovery     GET  /internal/installations, /internal/projects?owner=
governance notice   GET  /notice?owner=&name=                          unauthenticated: is this resource governed
authorization       POST /internal/authorize                          decision for one action against one repository
capability check    POST /internal/verify-capability                  check an ALLOW capability at the protected boundary
recovery report     POST /internal/recovery/complete                  outcome of one authorized recovery transition
telemetry           POST /internal/report                             checkpoints, control-plane changes, anomalies; never authorizes
integrity snapshot  POST /internal/integrity/snapshot                 control-artifact hashes against the policy's protected manifest
liveness            GET  /health                                      unauthenticated
readiness           GET  /ready                                       unauthenticated; requires shared PostgreSQL readiness
```

ACP is pull-only and never writes the work graph. Claims, field updates and item creation use the worker's own scoped credentials through the project's `workGraph` adapter.

`.agents/acp/lib/acp.py` is the project's client for every call above (standard library only). Agents use it rather than hand-built requests, because it applies the rules in this document that a script can apply without judgement: fail-closed synthesis, `NOT_GOVERNED` refusal, exact-action checking, and evidence recording without secrets. A 200 body is checked against the decision's shape by hand (the client has no `jsonschema` dependency); any violation, an HTTP-layer error or unparsable JSON is the synthetic `GATEWAY_UNAVAILABLE` denial, never a traceback. Credentials in the `origin` URL (`user:token@`) are stripped before the remote is sent or recorded.

```bash
.agents/acp/acp authorize --action git.protected_ref.update \
    --ref refs/heads/main --old-sha "$OLD" --new-sha "$NEW" --work-item 42 --record > decision.json
.agents/acp/acp verify-capability --decision decision.json     # at the protected boundary
.agents/acp/acp report --event SESSION_STARTED --checkpoint SESSION_START
.agents/acp/acp snapshot --checkpoint PRE_PUSH
.agents/acp/acp notice                                         # governed? (exit 5 if not)
.agents/acp/acp board                                          # the bound board, through ACP
.agents/acp/acp policy                                         # candidate policy for registration
```

The bootstrap client can also operate on another checkout without copying its
script. Invoke it with `--project-root /path/to/repository` before the command;
the path must be that Git worktree's root. It reads that repository's profile
and ignored `.env.local`, and reports its actual branch and commit:

```bash
python3 /path/to/formal-project-bootstrap/.agents/acp/acp \
  --project-root "$PWD" authorize --action production.deploy --environment production
```

`authorize` exits `0` only for `ALLOW`; every other decision has its own non-zero code (`11` DENY … `17` VERIFY_RECOVERY, `2` for missing local configuration), so a shell step cannot proceed on a refusal by accident. An `ALLOW` or `RECOVERY_AUTHORIZED` is accepted only when `authorized_action` equals what was asked for `action`, `ref`, `old_sha` and `new_sha`, an absent ask counting as `null`; a grant naming a ref or SHA the caller did not ask for is `AUTHORIZED_ACTION_MISMATCH`. A `git.*` action therefore requires `--ref` and `--new-sha` (exit `2` otherwise). The other commands exit `0` accepted, `2` configuration, `3` refused, `4` unreachable, `5` not governed.

The client validates the requested environment locally. Ordinary authorization requests send the action's exact ref and SHA context; the `environment` field is sent with a shared owner-override ID or for `database.migrate`, whose signed scope requires it.

`database.migrate` requires `--context-json` with exactly the non-secret `source_database` and `target_database` identifiers, plus `--work-item`, `--environment`, `--ref`, and `--new-sha`. The gateway verifies that the checked-out commit and independently read GitHub ref match that full revision, and binds all six values into the decision and capability. A migration request never implies that writes are paused or that schema/data preflight passed; those remain separate evidence and operational conditions.

## Binding in the project

`.agents/project/profile.json` declares:

```json
"authorizationProvider": {
  "name": "acp-gateway",
  "gatewayEndpointSet": "production",
  "boardEnvFile": ".agents/board.env",
  "authorizedEffectClassesMinimum": "E2",
  "failClosed": true,
  "reportOnSessionStart": true,
  "reportBeforeProtectedEffect": true,
  "actionMap": ".agents/project/contracts/acp-protected-effects.yaml",
  "checkScript": ".agents/acp/lib/acp-check.py",
  "clientScript": ".agents/acp/lib/acp.py"
}
```

`.agents/project/bindings.yaml` sets `provider_bindings.protection: acp-gateway` and records, per protected effect, that the **holder** is `acp-gateway` (decision) with the project's human authority named as the **deviation** and **recovery** holder.

`.agents/project/contracts/acp-protected-effects.yaml` maps project effect classes and operations to ACP action names. The map is a projection of the authority model onto ACP's vocabulary; it does not add authority.

Machine-local endpoint registry:

```text
macOS: ~/Library/Application Support/formal-project-bootstrap/acp-endpoints.json
Linux: $XDG_CONFIG_HOME/formal-project-bootstrap/acp-endpoints.json
ACP_ENDPOINT_REGISTRY           optional absolute path override for the machine-local registry
Keychain service                 ACP Gateway Production
Keychain accounts                one distinct ACP_GATEWAY_TOKEN* account per endpoint
.agents/board.env                committed board/repository identity; no gateway URL or bearer
```

Initialize the machine registry once. It stores endpoint URLs, Keychain account names, and the expected shared state authority ID; bearer values remain in Keychain. Set the same `ACP_SHARED_STATE_ID` on every gateway instance. The endpoint order is significant:

```bash
.agents/acp/acp endpoints configure --set-name production \
  --shared-state-id acp-production-shared \
  --endpoint vercel https://acp-gateway.vercel.app ACP_GATEWAY_TOKEN \
  --endpoint titan https://titan.your-tailnet.ts.net ACP_GATEWAY_TOKEN_TITAN
.agents/acp/acp endpoints list
```

When a set has more than one endpoint, `endpoints configure` first asks each endpoint's `/ready` and refuses to save the set unless every endpoint is ready on PostgreSQL and already reports the `--shared-state-id` you gave. It names each failing endpoint (unreachable, not ready, no state id, or a different one) with the next step, and writes nothing. A single-endpoint set is saved without probing.

The currently verified production set contains only `https://acp-gateway.vercel.app`;
it is a single endpoint, not failover. Do not add a secondary endpoint until it
has HTTPS, an independently provisioned credential, a ready PostgreSQL-backed
response with the same `stateAuthorityId`, and verified parity for shared state
and the audit chain. Keep an unavailable host out of the set so projects select
only endpoints the client has actually established as usable.

Use a separate set for an explicitly selected loopback instance:

```bash
.agents/acp/acp endpoints configure --set-name local --local-only \
  --shared-state-id acp-production-shared \
  --endpoint loopback http://127.0.0.1:8080 ACP_GATEWAY_TOKEN_LOCAL
```

Each project profile selects one set by name. The client probes each selected endpoint's unauthenticated `/ready` and accepts only HTTP 200 with `status: ready` and `storage: postgres`; each probe has an eight-second cap per attempt (`ACP_READINESS_PROBE_TIMEOUT`), and a transport timeout is probed once more while the request deadline allows. It never mixes endpoint sets or silently adds loopback. Each endpoint uses its own Keychain account. A multi-endpoint set requires one explicit `stateAuthorityId`; each `/ready` response must report the matching `ACP_SHARED_STATE_ID`, or the client stops without routing a request. This identifier catches configuration mismatches; release verification must still prove both instances use the same transactional database by comparing state and audit-chain results across instances. A read-only GET can fail over after a transport failure or a typed transient `UPSTREAM_FAILURE`, `TEMPORARY`, or `SERVICE_UNAVAILABLE` response. A 401, a valid ACP decision, an integrity/control-state error, or an unclassified server error stops routing. A readiness answer of `QUARANTINED`, `LOCKED`, `VERIFY_RECOVERY` or `REVERIFY_REQUIRED` is a refusal, not an outage: `authorize` returns the matching decision (exit `14`, `15`, `17`, `13`) and the other commands exit `3`. For POST routes, the client sends one `Idempotency-Key` and retries across ready endpoints only when `/ready` advertises idempotency version 1 for that exact route and matching state authority. The gateway advertises this only with PostgreSQL available and response-encryption configuration valid; its replay records and effects are shared transactionally. Unsupported routes are sent once and never retried. A valid ACP decision or any untyped error is returned without failover. Requests/responses are capped at 8 MiB and redirects are refused so bearer credentials cannot be forwarded to another host. Remote endpoint URLs require HTTPS; HTTP is allowed only for loopback endpoints explicitly marked local-only.

Legacy profiles with one URL environment binding normalize to one endpoint at the client boundary. New profiles use `gatewayEndpointSet`; multi-endpoint project-local arrays are rejected so endpoint ordering and credentials have one machine-local source of truth.

An endpoint whose `/ready` carries no `state_authority_id` fails closed with its own message: its gateway predates the field, or `ACP_SHARED_STATE_ID` is unset on that host, and the ACP operator sets it and redeploys. An endpoint that reports a different id fails closed as an identity mismatch, which the operator must verify. In both cases failover stops.

Readiness failures identify the endpoint name, `/ready` path, HTTP status when
received, response shape, and elapsed milliseconds for eligible failed probes.
Transport failures are distinct from an HTTP refusal. Diagnostics name the ACP
operator as the resolver and preserve the local E0/E1 path; authentication,
control-state, authority-identity, and unclassified server failures explicitly
stop failover. They never print upstream response contents, bearer values, or
database connection strings. A failed client probe alone does not establish a
gateway or database outage; correlate its time with service request logs.

`.agents/project/context-sources.json` excludes `.env.local`. `.agents/acp/lib/acp-check.py` uses the same ordered endpoint selection without printing credentials. Set `ACP_KEYCHAIN_LOOKUP=0` to disable the macOS fallback. `ACP_POLICY_ADMIN_TOKEN` is never loaded from Keychain implicitly and must be supplied explicitly for administrative actions; projects with different endpoint admin credentials may bind `adminTokenEnv` per endpoint.

Optional identity for audit (never authority): `ACP_AGENT_ID`, `ACP_ACTOR_ID`, `ACP_SESSION_ID`. `ACP_REMOTE_URL` is the canonical repository identity for bootstrap setup; if it or `origin` is present, conflicting `ACP_REPOSITORY_OWNER`/`ACP_REPOSITORY_NAME` overrides fail closed. Owner/name overrides are used only when no remote is configured.

## Governed means a policy names the repository

Binding the provider in the profile does not make ACP govern the repository. ACP governs a repository only when a policy registered **in the gateway** names it. Until then:

| Where the repository is | What ACP answers for a protected action | What `.agents/acp/lib/acp.py` returns |
|---|---|---|
| inside the gateway's `ACP_POLICY_SCOPE`, no policy | `DENY` / `POLICY_NOT_FOUND` | the same |
| outside that scope, no policy | `ALLOW` / `OUT_OF_POLICY_SCOPE`, `policy_effect: NOT_GOVERNED` | `DENY` / `ACP_NOT_GOVERNING` (synthetic) while `failClosed` |
| a policy names it | a real decision | the same |

An `ALLOW` with `policy_effect: NOT_GOVERNED` is ACP declining jurisdiction, not granting authority; it carries no `authorized_action` and no capability. A fail-closed project treats it as a setup blocker. `.agents/acp/lib/acp-check.py` and `acp.py notice` exit `5` for the same reason, distinct from a refusal (`--allow-ungoverned` downgrades it to a warning during onboarding). A governed repository whose notice shows `authorization_state` `QUARANTINED`, `LOCKED` or `VERIFY_RECOVERY`, or `controlled_operations` `DISABLED`, fails both with exit `3` and the gateway's incident and reason.

## Effect classes and ACP actions

| Effect class | Governed by ACP | Typical ACP actions |
|---|---|---|
| E0 observational | no — self-reported local actions | `repository.read`, `source.inspect`, `local.analysis`, `local.test` (informational) |
| E1 reversible internal mutation | no — isolated branch/worktree work | — |
| E2 reversible operational mutation | yes when it leaves the isolated workspace | `git.remote.update` (non-protected ref) |
| E3 consequential external commitment | yes | `git.protected_ref.update`, `production.deploy` |
| E4 durable/irreversible | yes, and requires a server-side recovery authorization | `git.history.rewrite`, `git.default_branch.change`, `repository.transfer`, `credential.modify`, `policy.modify` |

The project may raise the minimum governed class (for example to `E1` for a project whose isolated workspaces are shared) but must not lower it below what the authority model declares as protected.

### Refs that deploy automatically

When a hosting integration deploys a branch on every push, updating that ref is also a production deploy. Declare it in the profile:

```json
"authorizationProvider": {
  "autoDeploy": [{"ref": "refs/heads/main", "environment": "production"}]
}
```

Then `acp.py authorize --action git.protected_ref.update --ref refs/heads/main` also requests `production.deploy` for the same old and new SHA. It prints both decisions, `deploy_decision` beside the ref decision, and exits non-zero unless both are `ALLOW`. Where the owner has decided that the merge is the deploy decision, add `"decision": "merge"` and the client asks once. An undeclared repository with `vercel.json`, `.vercel/project.json` or `netlify.toml` gets a warning when `main` or `master` is updated, never a refusal.

### Deploying from the command line

A production deploy from the CLI (`railway up`, `vercel deploy --prod`) ships one commit, so ACP checks
that commit: merged into the production branch (`NOT_ON_PRODUCTION_BRANCH` otherwise), its check runs
passed (`CI_FAILED`), and still running ones answered `REVERIFY_REQUIRED` `CI_PENDING` with `retry_after`.
`acp deploy railway [REV]` does this end to end: it asks for `hosted_build` of `REV` (default:
origin's default branch), waits through `CI_PENDING` for up to `--wait-minutes` (30), then deploys a clean
checkout of exactly that commit (`railway up <checkout> --path-as-root --ci`, with `--service` and
`--environment` passed through), so uncommitted files never ship.

`acp deploy vercel [REV]` asks ACP to create the deployment itself (`POST /internal/deploy`): ACP decides it
as a metered build, then builds that commit from GitHub with its own Vercel token, so no Vercel CLI or token
is needed here. Production ships the default branch's merged commit with green CI and needs a coordinator;
`--preview` ships the checked-out branch's HEAD once it is pushed, and a lane may ask for it. A live
deployment of the same commit is returned instead of building again; `--rebuild` builds it again
anyway, after an environment-variable change. This is how projects build once
Git-triggered builds are off (`vercel.json` `{"git": {"deploymentEnabled": false}}`), so a push starts none.
The push guard refuses a raw `railway up` or `vercel --prod` from a working tree with uncommitted changes
and points to `acp deploy`. A Vercel production deploy must also not be behind what production runs
(`DEPLOY_OLDER_THAN_PRODUCTION`): `vercel redeploy`, `promote` and `rollback` ship the deployment they
name, so the guard sends it and ACP checks that deployment's commit; only the owner rolls production back.

## Decisions and the required disposition

| ACP decision | Code | Agent disposition |
|---|---|---|
| `ALLOW` | A0 | Perform **exactly** `authorized_action` (same action, ref and SHA pair) within the capability TTL. Nothing else. |
| `DENY` | A1 | Do not proceed. Record `AUTHORITY_MISSING`; release or park the claim; continue unrelated Ready work. |
| `AUTH_REQUIRED` | A2 | Complete the ACP-designated flow named in `auth`, then retry once. |
| `REVERIFY_REQUIRED` | A3 | Do not proceed. Repository trust dropped; record a provider blocker. Do not attempt repair. |
| `QUARANTINE` | A4 | Do not proceed and do not attempt repair. Preserve candidate and evidence; escalate as a global stop for this resource. |
| `LOCKED` | A5 | Controlled operations suspended. Global stop for this resource until administrative recovery. |
| `RECOVERY_AUTHORIZED` | A6 | Perform only the one described recovery transition, once, then report its outcome to `/internal/recovery/complete`. |
| `VERIFY_RECOVERY` | A7 | A recovery was executed and is not yet proven. Do not proceed with protected effects. |

`repository_trust` (`VERIFIED` / `SELF_REPORTED` / `UNVERIFIED` / `QUARANTINED`) is evidence about the repository, not a decision. `SELF_REPORTED` is never sufficient for a protected action.

An `ALLOW` or `RECOVERY_AUTHORIZED` carries `authorized_action` (action, ref, `old_sha`, `new_sha`) and, when the gateway holds a signing key, a short-lived `capability_token`. The token — not the `capability` object, which only describes it — is what `/internal/verify-capability` and `/internal/recovery/complete` accept. It is passed to the next step and never written to `records/`. A gateway without a signing key issues no token; nothing at the boundary can then verify the decision, and that gap is recorded rather than papered over.

### Advice, retry and priority on metered decisions

A metered decision (`hosted_build`, `production_merge`) may carry `advice`, and the client tolerates its absence. `advice.recommendations` are the gateway's suggestions (`{code, text}`); the push path prints each as `advice: <text>`. Refusals of reason `BUILD_PACED`, `BUILD_IN_FLIGHT`, `BUILD_BURST` or `SERVICE_AT_CAPACITY` carry `retry_after` seconds: wait that long, then run the same step again. The other `advice` parts (`project_usage`, `service`, `triggers`, `resets_at`, `usage_by_repository`) stay in the decision JSON that `acp authorize` prints.

A refusal that priority can apply to carries `priority_request` (`field: context.priority`, the `blocking` values it accepts, `remaining_today`). To ask, send `context.priority` = `{"reason": <8 to 512 characters>, "blocking": "continue_work" | "release" | "fix"}`. ACP answers `ALLOW` / `PRIORITY_GRANTED` when it grants it. The client sends it from either of:

```bash
ACP_PRIORITY="continue_work: lane needs CI on this branch to continue" .agents/acp/acp push
.agents/acp/acp push --priority continue_work --priority-reason "lane needs CI on this branch to continue"
.agents/acp/acp authorize ... --priority fix --priority-reason "the release is blocked on this"
```

`--priority` wins over `ACP_PRIORITY`. Both are checked before anything is sent: a blocking value outside the three, a reason outside 8 to 512 characters, or `--priority` without `--priority-reason` exits 2 with what to change. Use it only for work that is actually blocked; ACP records the reason and counts each grant against the day's allowance. The harness's push guard reads the same `ACP_PRIORITY` (see `harness/README.md`).

Decisions the client synthesizes locally are marked `synthetic: true` and are always `DENY`:

| Synthetic reason | Cause |
|---|---|
| `GATEWAY_UNAVAILABLE` | unreachable, non-200, not JSON, missing required fields, or a decision outside A0–A7 |
| `ACP_NOT_GOVERNING` | `ALLOW` with `policy_effect: NOT_GOVERNED` for a governed action under `failClosed` |
| `AUTHORIZED_ACTION_MISMATCH` | `ALLOW` whose `authorized_action` differs from the requested action, ref or SHA pair |

Every decision carries a stable `reason`. Record `decision`, `reason`, `request_id`, `policy_id`, `policy_version` and `repository_trust` in the work disposition and in `.agents/records/evidence.jsonl`.

## Owner override for local experimentation

An owner may temporarily suppress the bootstrap client's ACP checks for one
project and either the current branch or the whole project, in the `local` or
`preview` environment. This is an explicit local opt-out, not an ACP decision:
it is stored in the worktree's private Git metadata, expires after one hour by
default (maximum eight hours), and is also recorded in
`.agents/records/evidence.jsonl`.

```bash
.agents/acp/acp override grant --scope branch --environment local \
  --reason "Try a local implementation" --authorized-by <owner>
.agents/acp/acp override list
.agents/acp/acp override revoke <override-id> --authorized-by <owner>
```

Use `--scope project` to cover every branch and `--expires-in <seconds>` to
choose a shorter or longer lifetime within the eight-hour limit. The check and
client report/snapshot/notice/board commands print that the override is active
and record its use. A branch change, environment mismatch, expiration, or
revocation ends its effect. The override is local to this worktree and is not
copied to clones or CI.

The client enforces the eight-hour limit when it reads the ledger, and ignores an entry
whose expiry is not a timezone-aware timestamp. A corrupt ledger yields no override and
one warning on stderr, so the checks run.

Local overrides cannot authorize GitHub pushes, database migrations, policy or
credential changes, or deployments. Those effects target a remote environment
even when requested from a local checkout and continue to require an ACP
decision. A remote preview, staging, or production exception requires a signed
grant in shared ACP state and the separate admin credential:

```bash
.agents/acp/acp override shared-grant --scope branch \
  --environment preview --action git.protected_ref.update \
  --reason "Authorize this branch preview experiment" --authorized-by <owner>
.agents/acp/acp authorize --action git.protected_ref.update \
  --environment preview --ref refs/heads/<branch> --old-sha <old> --new-sha <new> \
  --owner-override-id <authorization-id>
.agents/acp/acp override shared-revoke <authorization-id> \
  --reason "Experiment complete" --authorized-by <owner>
```

Shared grants are limited to a repository, exact branch or project-wide scope,
environment, selected protected actions, expiry (one hour by default; eight
hours maximum), and a bounded use count. ACP records grant, use, and revocation
in its shared audit chain; every use produces a separate short-lived,
single-use capability. Grants do not override containment locks, ACP's own
policy/credential actions, or recovery actions. The gateway must be released
with the shared-grant API and database migration before this path is available;
the active deployment is not yet updated.

## Fail-closed rule

If ACP cannot be reached, returns malformed output, or a valid decision cannot be obtained, the protected effect is **not authorized**. Treat it as `DENY` with reason `GATEWAY_UNAVAILABLE`, classify the provider failure once, and do not poll. Reads (`E0`) and isolated work (`E1`) continue.

Board-read refusals (`BOARD_READ_CONTAINED`, `PROJECT_NOT_ALLOWED`, `OWNER_NOT_INSTALLED`, `PROJECTS_PERMISSION_MISSING`, `APP_NOT_CONFIGURED`, `UPSTREAM_FAILURE`) are typed blockers on the work-graph read. Surface the gateway's `error`, `detail` and `remedy` verbatim. A `BOARD_READ_CONTAINED` refusal is a containment signal, not a credential problem.

## Reporting is not authorization

A report is telemetry; it grants nothing and it must not be used as a substitute for a decision. Do not withhold reports because a decision was refused. The gateway accepts only these typed events on `POST /internal/report`; anything else is a `400`:

| When | Event (`acp.py report --event`) | Evidence |
|---|---|---|
| session start / resume | `SESSION_STARTED` / `SESSION_RESUMED` | `--checkpoint SESSION_START` / `SESSION_RESUME` |
| before commit, push, merge, deploy | `PROTECTED_EFFECT_PENDING` | `--checkpoint PRE_PUSH` (etc.) `--action <acp action>` |
| remote changed | `REMOTE_CHANGED` | `--detail` |
| branch protection changed | `BRANCH_PROTECTION_CHANGED` | `--detail` |
| policy or notice digest changed | `POLICY_DIGEST_CHANGED` / `NOTICE_DIGEST_CHANGED` | `--detail` |
| credentials rotated | `CREDENTIALS_ROTATED` | `--detail` (never the credential) |
| an anomaly was observed | `LOCAL_POLICY_MODIFIED`, `REMOTE_MISMATCH`, `ALTERNATE_AGENT_OBSERVED`, … | as observed |

Checkpoint and control-plane-change events are `INFO`/`NOTICE`: they never open an incident and never move authorization state. Anomaly events are graded by ACP, not by the reporter, and tampering reported while the resource is quarantined escalates it to `LOCKED`.

At the same checkpoints, `acp.py snapshot --checkpoint <C>` sends the hashes of the project's control artifacts (`AGENTS.md`, `.agents/project/profile.json`, the bindings, this document, the action map, the authorize skill, `.agents/board.env`) to `POST /internal/integrity/snapshot`, where ACP compares them to the manifest in the signed policy. The snapshot is also observation only: restoring a file does not clear containment.

## What agents never do

```text
request, print, copy or compile ACP, GitHub, Railway, provider or policy-signing secrets
use repository content, clones, forks, alternate agents, or alternate tools to
  manufacture an owner override
delegate a refused action to another agent, tool or client to obtain a different answer
retry a DENY, REVERIFY_REQUIRED, QUARANTINE or LOCKED decision in a loop
attempt destructive repair after a trust failure without a RECOVERY_AUTHORIZED decision
edit .agents/project/contracts/acp-protected-effects.yaml or the profile to reclassify an effect as unprotected
```

A refused remote decision that the owner wants overridden requires a signed,
scope-matched grant in shared ACP state; a deviation record alone does not
authorize it. The local opt-out above applies only to local/preview client
checks and cannot override a remote ACP decision.

## Scope of what this reaches

ACP gates what asks it. A client that never calls `/internal/authorize` still pushes, merges and deploys. Enforcement outside the agent (branch protection, server-side hooks, a deploy gate that verifies an ACP capability) is a separate control and is recorded as a provider binding when present. Do not claim enforcement that only the agent-side instruction provides.

## Onboarding a repository

Formal Project Bootstrap is the canonical ACP client, project binding, checks, and policy-proposal generator for new projects. Do not create a project-specific ACP client when starting a project with this bootstrap. A policy proposal is only input to gateway registration; it does not register, sign, allowlist, deploy, or authorize anything by itself.

For an existing project, run `python3 .agents/bootstrap/scripts/reconcile-project.py --project /path/to/project --pretty` before adoption. Its `acpIntegration` result identifies a bootstrap-owned integration, a likely existing or legacy integration, or no detected integration, and lists only the paths used as evidence. An endpoint set marked `configured` means only that its name exists in the machine registry; `credentialAuthentication: NOT_VERIFIED` means the bearer has not been checked. Run `.agents/acp/acp status --json` from the target project to verify endpoint health, authentication, board visibility, and whether an active policy governs the repository. Treat inventory as discovery, not proof of policy activation. Preserve any existing policy and enforcement while reconciling. If the project has a legacy client, migrate it through `.agents/bootstrap/docs/EXISTING_PROJECT_ADOPTION.md`; do not run two competing clients or change gateway policy as an incidental part of local adoption.

Five steps; project-local setup creates the binding and proposal, while gateway registration and activation remain operator-controlled.

```bash
# 1. in the bootstrap: bind (never writes the token)
#    the project selects the machine's named endpoint set
python3 .agents/bootstrap/scripts/init-project.py --name "My Project" --id my-project --output ../my-project \
    --acp-endpoint-set production \
    --acp-owner my-org --acp-project 3 \
    --acp-repository my-org/my-project

# 2. store the caller's token in the machine-local secret store (the Keychain, or a secret
#    manager such as Pistachio) under the endpoint set's keychainAccount; never in command
#    arguments or committed files. Then confirm the board is readable through ACP.
cd ../my-project
.agents/acp/acp board

# 3. register with ACP and protect the default branch (push the repository to GitHub first)
.agents/acp/acp init

# 4. confirm the policy is active
.agents/acp/acp status

# 5. last: confirm the whole setup, and fix each gap it names
.agents/acp/acp doctor
```

### What a project needs before agents work in it

A project is ready for agents when every row holds. `acp status --json` and `acp-check` report the first, fourth and
sixth; the rest belong to the machine and the gateway. `acp doctor` checks all of them, and the build configuration too.

| Requirement | Why | Who |
| --- | --- | --- |
| An active ACP policy names the repository | without it, protected effects are refused (fail-closed) | ACP, on the repository's first request (`acp init` sends one) |
| The policy meters the providers that build it (Vercel projects, Railway services, GitHub Actions) | paid builds are decided against budgets only for providers the policy names | repository owner, on the gateway |
| The default branch refuses force pushes and deletion | GitHub enforces it whatever tool is used | `acp init`, with the owner's `gh` sign-in |
| ACP's GitHub App is installed on the repository's account | ACP verifies refs and history independently | repository owner |
| The harness guards are installed on every machine that works on it (`harness/install.py`) | pushes, deploys, CI runs and merges ask ACP before they run | each machine's owner |
| A caller credential exists and the endpoint set names it | agents act as a lane or coordinator, never with an owner credential | repository owner, on the gateway |

The reference gateway (`acp-gateway`) covers the first two rows by itself on a repository's first request: it
registers the repository and names the Vercel projects linked to it. Its App must be installed on the account, the
repository must be neither archived nor a fork, and the owner must not have chosen Never or Not now for it. The owner
can do the same, or name other projects, with `scripts/policy-admin.py enroll OWNER/NAME --apply`. Until a repository is enrolled, the harness lets
its pushes through only when nothing would build, and refuses the rest with that command.

The registration command and deployment target are intentionally not hard-coded here: they belong to the active gateway deployment. Do not use a legacy Railway-only registration path when the project is bound to a different active gateway deployment. Registration must validate and sign the policy with the gateway's configured authority, preserve existing policies, activate the policy on the intended deployment, and verify the resulting repository and board binding.

For complete local ACP wiring, pass a named machine endpoint set (default `production`), an existing ProjectsV2 board (`--acp-owner` and `--acp-project`), and the GitHub repository identity (`--acp-repository OWNER/NAME`). The initializer writes only board and repository identity to the committed-safe `.agents/board.env`; the profile names the endpoint set and the machine-local registry supplies endpoint URLs and Keychain account names. It generates `.agents/records/local/acp-policy-proposal.json` from the generated control files. The proposal is excluded from compiled context and is only a draft: it grants no authority and must be regenerated after protected control files change.

Repository identity is sufficient to generate a boardless proposal before an endpoint set or board exists. Missing gateway or board bindings leave the profile `declared` and initialization prints `ACP_SETUP_INCOMPLETE` with the exact setup steps. Without any repository identity or ACP inputs, it prints `ACP_SETUP_NOT_CONFIGURED` and points to this onboarding section. A `bound` profile status means local endpoint, board, and repository identities are wired; it does **not** mean a policy is registered or that the repository is governed. E0 observation and E1 isolated local edits/tests/commits remain available while setup is incomplete or ACP is unavailable. Protected pushes, merges, deployments, credential changes, policy activation, and recovery remain fail-closed.

`init-project.py` also writes `.env.example` and the `.gitignore` entries that keep `.env.local` out and `AGENTS.md`/`.agents/` in (a global `core.excludesFile` commonly ignores both, and only the repository's own `.gitignore` can override it). Prefer the endpoint-specific macOS Keychain accounts named in the machine registry. The initialized project prints the one-time machine setup and gateway registration, board-allowlist, and deployment steps that remain with the ACP operator.

`acp-check.py` reports endpoint configuration and health, production failover configuration, credential acceptance, repository identity and policy registration, resource authorization state, and board binding as separate onboarding states. It continues independent checks after a policy notice so the report can show multiple blockers together. The JSON `onboarding.unmet_conditions` entries identify the responsible role and next step for each known blocker; the unauthenticated repository notice is checked before bearer authentication so a rejected token does not hide policy state. A configured board is distinguished from one verified through the gateway. Resource authorization preserves `NORMAL`, `QUARANTINED`, `LOCKED`, `RECOVERY_AUTHORIZED`, and `VERIFY_RECOVERY`; it reports missing or unknown state as unverified instead of treating every non-normal state as containment. Containment and recovery go to a security administrator, while an unknown state goes to the gateway operator. It returns non-zero on any refusal and preserves the gateway's own remedy. Its result is recorded in `.agents/records/evidence.jsonl` as gate `B0-acp`.

`acp.py board` treats a legacy `acp.gate` value as the configured board-read mode, never as proof of a current lock. If an older gateway returns a successful board read without the explicit gate-state fields, the client labels that observation `BOARD_READ_ALLOWED`; it says only that this board read was not blocked. It does not establish permission for commits, pushes, merges, deployments, or other protected actions, which still require their own exact ACP `ALLOW`.

`acp.py policy` proposes a policy: the repository and canonical remote, the bound board (which gates the board read), and an artifact manifest: the project's control files — `AGENTS.md`, `.agents/bootstrap/NEW_AGENT_PROMPT.md`, `.agents/project/profile.json`, `.agents/project/intent.md`, the bindings, the action map, this document, `.agents/board.env`, and the client scripts `acp.py`/`acp-check.py` themselves — at their current hashes with `change_policy: authorize_and_report` (`--strict` makes them `admin_exact_transition`, where an unexpected change quarantines the resource), plus two patterns: `.agents/skills/**` (`authorize_and_report`) and `.agents/records/deviations.jsonl` (`report_only`). The candidate grants nothing until an operator registers it; `register-policy.py` signs it when the gateway holds `ACP_POLICY_SIGNING_KEY`, keeps any board, notice, manifest or recovery grant a re-registration does not restate, and validates the whole registry with the gateway's own loader before writing.

When the vendored `github-projects` skill and this document are both present, the skill carries the wire protocol for board work and this document carries the authority rules.
