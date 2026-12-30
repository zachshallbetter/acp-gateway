# Metered actions

Some agent actions cost money or reach production: a push that starts a hosted
build, a production merge, a manual CI run, a heavy local build, an expensive
subagent. ACP decides each one against a signed budget and the provider's own
evidence, so routine work proceeds without asking the owner, and the owner is
asked only past a budget or for production.

Six actions are metered. Two of them involve `reg`, a machine-wide build
register that local agent sessions share:

| Action | Covers | Who may ask |
|---|---|---|
| `hosted_build` | a push, `vercel deploy` or `railway up` that starts a Vercel build, Railway deploy or GitHub Actions run | any caller; a production branch needs a coordinator |
| `production_merge` | a merge or promote that deploys production | coordinator or owner |
| `manual_ci` | `workflow_dispatch` or a rerun | any caller; a production branch needs a coordinator |
| `local_heavy_build` | a heavy build outside the `reg` build register | any caller, with a reason |
| `heavy_subagent` | an opus or fable subagent | any caller, with a reason; 6 at once per session |
| `build_admission` | a build taking a `reg` slot: attributed, not a duplicate, within its project's share | the register, on the requesting session's behalf |

A repository opts in by listing the first three in its policy's
`protected_actions` and naming its providers in `metered`
(`scripts/policy-admin.py meter`). For each request ACP:

1. verifies the repository through GitHub, as for any protected action;
2. reads provider evidence: which connected Vercel projects, Railway services
   and workflows this exact commit would build (`vercel.json` and the
   workflows are read at `new_sha`), and whether those workflows are bounded.
   A workflow builds when its `push` trigger runs for the branch, or, for a
   branch with an open pull request, when its `pull_request` or
   `pull_request_target` trigger runs for that PR's base branch (a push to an
   open PR is a `synchronize` event; a workflow that runs both ways is one build).
   Opening, reopening or marking ready a pull request (`trigger: pull_request`
   with `base_ref` and `pr_event`) builds the head's workflows whose
   `pull_request` types include that activity for the base. A workflow whose
   jobs all name `self-hosted` in `runs-on` uses no GitHub-hosted minutes and
   is not counted; any other `runs-on` (a hosted image, a runner group, an
   expression) is, except in a public repository, where GitHub's standard
   images (`ubuntu-*`, `macos-*`, `windows-*`) are free and not counted
   (larger runners, groups and expressions still are);
3. refuses a workflow with no `timeout-minutes` or no concurrency group
   (`WORKFLOW_UNBOUNDED`), naming the lines to add. A push's commit is not on GitHub yet, so its
   workflows are read at the branch, and there the same finding only advises
   (`WORKFLOW_UNBOUNDED_ON_BRANCH` in `advice.recommendations`, never a refusal): the push may be
   the fix. A merge is checked as it will land: a workflow or
   `vercel.json` the branch has not changed since it left the base (in what ACP checks) is read from the base, so a branch behind the
   base is not refused for limits the base already has, and one the base added or loosened is still checked. When
   both sides changed a workflow the result is not known before the merge, so the head's copy is checked;
   a production CLI deploy (`railway up`, or `vercel deploy` to the production branch) ships the
   commit it names in `new_sha`, so ACP refuses one that names none (`DEPLOY_COMMIT_REQUIRED`), one
   not merged into the first production branch (`NOT_ON_PRODUCTION_BRANCH`), and one whose check
   runs failed (`CI_FAILED`). A Vercel production CLI deploy must also not be behind what
   production runs: ACP compares it with each project's current production deployment and refuses
   one that is older or not built on top of it (`DEPLOY_OLDER_THAN_PRODUCTION`), or whose
   production commit it cannot read (`PRODUCTION_REVISION_UNREADABLE`; a project that has never had a live
   production deployment has none to compare and is not refused); only the owner's
   credential may roll production back. `vercel redeploy` and `vercel promote` ship the deployment
   they name, so the client sends it as `context.deployment` and ACP checks that deployment's
   commit, not the caller's checkout. While check runs are still going, or none has started though a
   workflow runs on pushes to that branch, it answers `REVERIFY_REQUIRED` `CI_PENDING` with
   `retry_after`. A commit with no check runs whose every such workflow has a path filter that
   skips all its changed files expects no CI, when it has one parent whose checks all passed: no
   run will start for it. A merge commit, one over 300 files, an unreadable filter or a parent
   without green checks still waits. `acp deploy` waits for that and deploys a clean checkout of the commit;
4. reads the live state of each service it would build on (Vercel: today's
   deployments and builds in flight across the team; Railway: today's
   deployments and the workspace usage limit), falling back to its own ledger
   for a service it cannot read;
5. paces builds of each provider project: one already running
   (`BUILD_IN_FLIGHT`), one less than `min_spacing_seconds` after the last
   (`BUILD_PACED`), a burst of `burst_builds` in `burst_minutes`
   (`BUILD_BURST`) or a service with `per_provider_concurrent` builds running
   (`SERVICE_AT_CAPACITY`) is answered `REVERIFY_REQUIRED` with `retry_after`
   seconds: commit locally, keep working, push once later. When something
   else refuses the push once pacing clears (a budget, or a production push
   by a caller that needs the coordinator or an owner grant), the paced answer
   names it (`after_wait`) and its `retry_after` runs to the budget reset, or
   is left out when no wait clears it, so waiting out the pacing never meets a
   second refusal unannounced. Pending CI on a deploy or a merge does the same;
6. counts the builds against today's budget (UTC) for each provider project
   (a Vercel project, a Railway project, or one repository's workflow: a path such as
   `.github/workflows/ci.yml` names a file in many repositories, so each repository's
   copy is budgeted and paced on its own) and against each service's ceiling, and records each allowed action once per project, keyed by its
   explicit fields (action, provider, repository, ref, commit, workflow, run,
   and the project when one push builds several projects of one provider);
7. answers `ALLOW` within budget, or `AUTH_REQUIRED` past it with the exact
   owner grant command. Every repository decision carries `advice`: each
   project's use today and recent pace, the services' state, what the push
   triggers, and recommendations such as batching pushes, waiting for a running
   build, turning off preview builds nobody opens, or not pushing one commit
   under two branches. Asking again for the same pushed commit is answered from
   the record and not counted twice, and a lane retrying its own granted push is
   answered the same way; a CLI deploy (`cli_deploy`, `railway_up`), a manual
   dispatch or a rerun starts a new run each time, so each invocation is counted.
   The same `context.tool_use_id` retried by the same caller within ten minutes
   counts once; reused by another caller or later, it is refused
   (`INVOCATION_REUSED`), since it would otherwise let later deploys through
   uncounted. A merge and the push of the same commit start the same builds, so
   whichever ACP hears of first counts them and the other is answered from that
   record. Pacing is checked before anything is spent: a deferred push takes no
   grant and no priority use, and neither a grant nor the coordinator's
   credential excuses a burst. A commit no provider builds is
   allowed and not counted (`NO_HOSTED_BUILD`); a CLI deploy to a provider the
   policy does not meter is refused (`PROVIDER_NOT_METERED`), and one whose metered project is linked to another repository is refused with `PROVIDER_NOT_CONNECTED`. What builds comes
   from the repository's evidence for the trigger, never from
   `context.provider`, and a CLI deploy counts as production whatever ref it
   claims.

## Default limits

Default limits, signed in `ACP_BUDGET_POLICY` (`scripts/policy-admin.py
budget-policy`). Each provider project's daily budget is 1.5 times its busiest
day of the last week, kept between `project_floor` 15 and `project_ceiling` 40
(`per_project_per_day` fixes one number instead). Service ceilings,
`per_provider_per_day`, compare with the provider's own count of today's
deployments where it can be read: Vercel 150, Railway 30, Actions 100; and at
most 4 Vercel builds in flight (`per_provider_concurrent`). Builds of one project
are spaced 120 seconds apart (`min_spacing_seconds`), and 5 in 30 minutes is a
burst (`burst_builds`, `burst_minutes`). 5 production merges per repository; 10
manual CI runs; 6 concurrent heavy subagents per session. The repository and
deployment-wide totals (`per_repo_per_day` 20, `per_day_total` 60) are reported
in `budget.usage` with `enforced: false`, never enforced: one project's builds
never refuse another's. A policy's `metered` block may set `hosted_build.per_day`
for each of its projects, `projects: {<project id>: {per_day}}` for one, and its
merge limit. `policy-admin.py meter OWNER/NAME --builds-per-day N --merges-per-day N`
sets the first and the last (0..500); `meter` and `enroll` keep a policy's budgets
when they rewrite its providers.

## Borrowing unused allowance

A Vercel or Railway project past its own daily budget borrows from what the
service's other projects on its own billing account left unused today, so a busy project keeps building
on a day the rest are quiet. Each project that built on the service in the last
week or today lends its budget minus the larger of what it used today and its
busiest day this week, so it keeps room for a typical day of its own; a
lender's budget is its account's. The pool is that sum, less every build
already borrowed on that account today. Ledger rows from before accounts were
recorded carry none, and lend only to builds that also have none. A borrowed build is
allowed as `BUDGET_BORROWED`, counted against the borrowing project and
recorded with that reason, and `budget.usage` shows the project's `borrowing`
(`borrowed_today`, `limit`, `pool`). One project borrows at most
`borrow_max_per_day` builds a day (default 40; `null` turns borrowing off).

Borrowing never passes a service ceiling, a burst, a saturated service or a
production requirement, and it is tried before priority, so a day with spare
allowance spends no priority uses. GitHub Actions builds never borrow: a
workflow path names a file many repositories share. `GET /internal/budget`
lists `borrowed_by_project` for each action.

## Billing accounts

Projects build and bill on different provider accounts: a client's Vercel team pays for its
own builds. A build's account is `vercel:<team id>`, taken from the team its policy names
(`metered.providers.vercel.team_id`, else `ACP_VERCEL_TEAM_ID`), or `railway:<workspace id>`,
taken from the Railway project. The signed budget policy's `accounts` map gives an account
its own limits:

```json
"accounts": {
  "vercel:team_aX65inqJNQNT8OE6eUzgWsGc": {
    "label": "SWAIA", "payer": "client", "credential": "ACP_VERCEL_TOKEN_SWAIA", "build_price_cents": 40,
    "hosted_build": {"per_provider_per_day": 150, "per_project_per_day": 150, "borrow_max_per_day": 40}
  }
}
```

- `hosted_build` may set `per_provider_per_day` and `per_provider_concurrent` (a number: the
  provider is the account's), `per_project_per_day`, `project_floor`, `project_ceiling` and
  `borrow_max_per_day`, each 0..1000 or `null` for unlimited. What it leaves out, and every
  account the map leaves out, takes the deployment's limits. Burst, spacing and priority stay
  deployment-wide; a repository's own `metered` budgets still win over its account's.
- The service ceiling counts one account: the provider's live count is already per team, and
  ACP's ledger fallback counts that account's rows. `budget.usage` names it
  (`service vercel account vercel:team_…`).
- Borrowing stays inside an account (see above): one payer's unused builds never fund another's.
- `credential` names the deployment setting (`ACP_VERCEL_TOKEN_<LABEL>`) ACP reads that Vercel
  team with. When it is unset, reads of that team fail closed and name the setting; they never
  fall back to `ACP_VERCEL_TOKEN`. `GET /internal/budget` lists `missing_credentials` by name.
  Railway accounts read with `ACP_RAILWAY_TOKEN`, because ACP reads a Railway project before it
  knows the workspace.
- `payer` (`owner` or `client`) and `label` are recorded and reported. Neither changes a decision.
- `build_price_cents` (0..100000, or left out) is the owner's price for one hosted build on the
  account, in US cents. It prices refused builds (see Refusals) and changes no decision. An
  account with `cpu_minute_micro_usd` prices refused ACP deploys from their bound instead; once
  every account carries a rate, `build_price_cents` is removed.
- `usd_cents_per_day`, `cpu_minute_micro_usd` and `post_build_minutes` turn on the dollar cap
  for a Vercel account (see Dollar cap). The cap needs all three.

Each counted ledger row records its account (migration 0015). Set accounts with
`scripts/policy-admin.py budget-policy --accounts accounts.json --apply`; what a flag leaves
out (`--limits`, `--accounts`) stays as stored.

## GitHub Actions minutes

A run count does not bound what Actions costs: one run can take a minute or an hour. An account
named `github_actions:<owner>` (the repository owner, in lower case) with `minutes_per_month`
budgets that owner's hosted runs by estimated minutes instead (#149):

```json
"github_actions:example-org": {"label": "Example", "payer": "owner", "minutes_per_month": 3000,
                               "minute_micro_usd": 6000}
```

- **Allowance.** `minutes_per_month` (0..10000000) is the most Linux-equivalent minutes the owner wants
  hosted runs to use in a UTC month. Any run is allowed while the month has room for it. One UTC day may
  use at most a third of the month (rounded up), so one bad day cannot use it all. Without an allowance, the owner's runs keep their run counts. `minute_micro_usd`, the price of
  one minute in millionths of a dollar, prices refused runs and changes no decision.
- **Estimate.** A run is estimated at the median of the workflow's last five finished runs (cancelled
  and skipped ones left out): each hosted job rounded up to a minute, times 10 on macOS and 2 on
  Windows. Jobs on self-hosted runners count nothing. A larger runner is counted at its system's
  standard rate. A workflow with no readable history is taken at its jobs' `timeout-minutes` (360 when
  unset) times the size of a literal matrix. Estimates are kept for six hours.
- **What counts.** Every trigger that starts a hosted run: a push, opening, reopening or readying a
  pull request, a merge, `workflow_dispatch` and a rerun. The sums are ACP's own ledger
  (migration 0019); runs nobody asked ACP about are not in it.
- **Refusal.** Past the month's allowance or the day's third the answer is `ACTIONS_MINUTES_REACHED` (AUTH_REQUIRED), with the
  month's Actions bill when GitHub lets ACP read it. It clears when that month or day ends (`resets_at`), or
  with an owner grant; priority does not waive it. The run count of a workflow budgeted in minutes is reported, not
  enforced; the service ceiling still applies.
- `GET /internal/budget` adds `actions_minutes` per account: used this month and the allowance, used today and
  the most one day may use.

## Dollar cap

Run counts limit throughput; they do not limit what a build costs. A Vercel account whose block
sets `usd_cents_per_day` also caps, in US cents per UTC day, what the builds ACP starts through
`POST /internal/deploy` may cost (#215). It covers that path only: pushes still build nothing
from git, and other triggers keep their run counts.

```json
"vercel:team_…": {"label": "Owner", "payer": "owner", "usd_cents_per_day": 500,
                  "cpu_minute_micro_usd": 3500, "post_build_minutes": 3}
```

- `cpu_minute_micro_usd` (0..10000000) is the owner's price of one build CPU minute, in
  millionths of a dollar, from the Vercel bill. `post_build_minutes` (0..120) is what Vercel
  bills after the build step, which no timeout covers. Both are signed with the budget policy.
- **Bound.** Before any decision, ACP bounds each build the deploy would start: the install and
  build commands' `timeout` wrappers plus `post_build_minutes`, times the cores of the project's
  last build, times the rate. The commit's `vercel.json` overrides the project's commands, as
  Vercel does. A command counts as bounded only as `timeout <N>[s|m|h] <one command>`, with no
  `&&`, `;`, pipes, `$` or backticks. A project not set to a fixed machine, with no recent
  fixed-machine build on record, or with a command no timeout bounds, is refused
  (`SPEND_UNBOUNDED`, DENY) before anything is counted or sent. Posture flags unwrapped
  commands first (`VERCEL_BUILD_UNBOUNDED`).
- **Reservation.** In the decision's transaction, under a lock on the account, ACP adds the
  account's day (open reservations at their bound, settled ones at what Vercel billed) and every
  new build's bound. Past the cap the request is refused (`SPEND_CAP_REACHED`, AUTH_REQUIRED)
  and the decision rolls back: nothing is counted or built. A fan-out is decided whole, so it
  never starts some of its builds.
- **Retries.** One reservation per account, project, commit, target, operation and rebuild
  flag. It is marked submitted before ACP calls Vercel. A create whose answer is lost stays
  submitted at its full bound and is never sent again: asking again looks for the deployment on
  Vercel (`DEPLOY_UNRECONCILED` until it appears). A create Vercel refuses outright (a 4xx other
  than 408 and 429) is released, and asking again is a new attempt.
- **Settlement.** Each deploy request first settles the account's finished builds from Vercel's
  `duration.cpuTimeForBilling`. A finished build Vercel reports no CPU minutes for is settled at
  its bound. A correction adds a settlement and keeps the earlier ones; the newest counts.
  Minutes, CPU minutes and micro-dollars are stored apart (migration 0018).
- **Grants.** `scripts/policy-admin.py spend-grant --account vercel:TEAM --repo OWNER/NAME
  --project PRJ --sha SHA --target preview|production --max-usd-cents N --reason TEXT --apply`
  lets one build past the cap: that account, project, commit and target, up to that amount,
  used once. A `SPEND_CAP_REACHED` refusal prints the command. The build still counts as spend.
- `GET /internal/budget` adds `spend` per account: the cap, `used_usd_cents` (rounded up),
  and how many reservations are open, settled, released and granted.

## Priority

A lane or coordinator that cannot continue without a push sends
`context.priority: {blocking: continue_work|release|fix, reason}`. ACP waives
spacing, a running build of the project and the project's own budget for it
(`PRIORITY_GRANTED`, counted and recorded as such) up to
`priority_per_project_per_day` 3 times a project a day. It never waives a burst,
a saturated service or a service ceiling, and the shared bearer cannot ask.
Refusals priority would clear carry `priority_request`. Priority is not spent
when nothing needed waiving.

## Coverage

`GET /internal/coverage` matches every live Vercel project in every team
the gateway's Vercel credential can read (`GET /v2/teams`), plus the teams policies
name, to the policies: `METERED`, `MISLINKED` (metered for one repository,
git-linked to another), `UNMETERED_GOVERNED`, `UNGOVERNED`, `UNLINKED` or
`MISSING` (a metered id the team no longer has), each with its remedy and one
`enroll` command per repository. `?owner=&name=` narrows it to one repository,
which is all a scoped caller may ask; the full audit is for the coordinator, the
owner or the admin credential. `teams` lists each team scanned with where it came from
(`credential`, `policy` or `default`) and whether it was read; a team that could not
be read, or a team list that could not be fetched, appears in `errors` with its
reason and is never skipped silently. `scripts/policy-admin.py coverage [OWNER/NAME]`
prints it, and `enroll` prints it for the repository it just enrolled.

## Production merges

A production merge's builds are counted once, as hosted builds, whether ACP hears
of them through the merge or the push, so for the coordinator and the owner the
daily merge count is awareness,
not a gate: past it a merge is allowed, counted and flagged `OVER_BUDGET_NOTED`
with the count in the answer and in `GET /internal/budget`, and the audit record
of every decision that crossed a limit carries `budget.exceeded` (`scope`, `used`, `limit`,
`kind`), so an `OVER_BUDGET_NOTED` can be attributed afterwards. Hosted builds and
manual CI stay enforced: when the builds a merge would start cross a project budget
or a service limit, the merge is refused for that limit (`BUDGET_EXCEEDED`,
`SERVICE_LIMIT_REACHED`) even past the merge count, and that limit is the one
reported in `budget.exceeded`.

## Owner grants

The owner is asked only past a budget or for production, through a grant:
`scripts/policy-admin.py budget-grant --action hosted_build --repo OWNER/NAME
--uses 1 --expires 2h --reason "…" --apply`. A grant is bounded in uses and
time and takes effect at once, without a deployment. Repeating the same grant
command within the same ten-minute window (UTC, starting on the hour's :00, :10, …)
answers with the grant it already issued, and how many uses it has left; a run in a
later window issues a new one, so two runs a minute apart across a window edge issue two. A grant names a repository ACP governs
or none at all (`REPOSITORY_NOT_GOVERNED` otherwise). Every refusal a grant would clear
carries `grant_request`: the grant's fields and the complete command that issues it, with
the request's own reason filled in. The command starts with `ACP_GRANT_COMMAND_PREFIX`,
by default `.venv/bin/python scripts/policy-admin.py`; a deployment sets it to the way its operator runs that script
(for example behind a secret runner, from a checkout path).

## Evidence outside the transaction

On PostgreSQL storage, `POST /internal/authorize` reads the
request body, then reads GitHub and provider evidence before its database transaction opens (a short
transaction of its own reads only the policy and the repository's trust record). The decision runs in
the request transaction and uses that evidence only for exactly the arguments it was read with, and
reads live otherwise; a failed prefetch leaves the live path. A slow provider therefore never holds
the instance's database connection.

## Failing closed

No budget policy, unreadable provider evidence, a provider
response that does not match the expected fields, an unknown action, an
ungoverned repository, or a deployment without the shared PostgreSQL ledger
(file storage) all refuse the paid build, each with a remedy. Local work is
never blocked outright: a refused heavy local build points at `reg build`, a
refused heavy subagent at sonnet or haiku.

## Refusals

`spend_ledger` records only what ACP allowed, and every budget counts it. A refused hosted build,
production merge or manual CI run goes to `refusal_ledger` instead (migration 0016), with the
provider projects the evidence said would build (`would_build`) and their billing accounts.
Nothing there is counted against a budget or blocks a retry after a grant.

- Recorded: every DENY, plus the budget refusals `BUDGET_EXCEEDED`, `SERVICE_LIMIT_REACHED`,
  `SERVICE_OVER_LIMIT`, `SPEND_CAP_REACHED` and `ACTIONS_MINUTES_REACHED`. Left out, because they wait or hand off rather than refuse: pacing, pending
  CI, unreadable evidence and `OWNER_REQUIRED`.
- One row per action, repository, commit (or ref), reason and day. Asking again for the same
  refused commit raises `attempts`.
- `GET /internal/budget` adds `refused`: today's refusals by reason, total attempts,
  `builds_avoided` by provider, and `later_allowed`. A build is avoided once per repository,
  commit and project, whatever the action or reason. A commit that a counted record shows was
  allowed after all (for example under a grant) is `later_allowed`, not avoided.
- Each recorded build carries `price_cents`: for an ACP deploy ACP bounded, on an account with
  `cpu_minute_micro_usd`, its bound; otherwise its account's `build_price_cents` at the time of
  the refusal, when the account sets one. Either is an estimate of cost avoided, never a saving. `refused.cost_avoided` sums those prices over the builds
  avoided (`usd_cents`) and counts the avoided builds recorded without a price
  (`unpriced_builds`). ACP never guesses a price: the figure is only as complete as the prices
  the owner set.

## Posture

`GET /internal/posture` lists every governed repository's Vercel,
Railway and Actions build behaviour, today's budget use, and the risky settings
ranked, each with the exact fix and who applies it. Billing, spend caps, build
machines and concurrency are the owner's to change; ACP reports them and changes
nothing. `POST /internal/posture/refresh` (owner or coordinator) re-reads the
providers, at most every 10 minutes per repository and three repositories per request (it answers
`remaining`; POST again for the next batch);
`scripts/posture-report.py --refresh` renders the page. A refresh runs in phases so no database
transaction is open while providers are read: a short transaction chooses the repositories that are
due (stalest first), the provider reads run with none open, and a second short transaction stores
what was read. Provider deployment
counts above what ACP authorized appear as `UNRECORDED_BUILDS`. A Vercel project's build
machine is judged by what its latest build actually ran on, not only by its setting. The
report script also compares the policies both production hosts hold and reports any
difference as `POLICY_DRIFT`. `scripts/policy-admin.py` stores every signed document once,
in the shared database, which every host reads.

## Provider reads

Provider reads go only to `api.github.com`, `api.vercel.com` and
`backboard.railway.com`, with an 8-second timeout, a 1 MiB response cap and no
redirects. Railway queries are fixed and never read variables.

## Client contract

### Request

`POST /internal/authorize` with `Authorization: Bearer <token>` (the caller's own token from
`ACP_CALLERS`, or the shared bearer) and `Content-Type: application/json`:

```json
{
  "action": "hosted_build",
  "agent_id": "lane-media",
  "session_id": "<Claude Code session id>",
  "actor_id": "github-user:<id>",
  "repository_claim": {"owner": "OWNER", "name": "NAME", "remote_url": "https://github.com/OWNER/NAME.git",
                       "head_sha": "<40 hex>"},
  "context": {"trigger": "push", "ref": "refs/heads/feature-x", "new_sha": "<40 hex>",
              "reason": "preview for the media upload change"},
  "principal": {"client_type": "fpb-harness", "client_version": "0.8.1"}
}
```

| Action | Required `context` | Optional |
|---|---|---|
| `hosted_build` | `trigger` (`push`, `cli_deploy`, `railway_up`, `pull_request`; `acp_deploy` only from `POST /internal/deploy`), `ref`, `new_sha`, `reason`; for `pull_request`, `base_ref` (the pull request's base, `refs/heads/...`) and `pr_event` (`opened` for `gh pr create`, `reopened`, `ready_for_review` for `gh pr ready`), with `ref` and `new_sha` naming the head | `ref` may be left out for `cli_deploy` and `railway_up`, which deploy the linked project from any checkout, detached included; `deployment` (a Vercel deployment id or URL) for a `cli_deploy` that redeploys or promotes an existing deployment, whose commit ACP checks instead of `new_sha`; a production `cli_deploy` older than or diverged from the project's current production deployment is refused (`DEPLOY_OLDER_THAN_PRODUCTION`) unless the owner asks; `railway_up`, and `cli_deploy` to a production branch, must name in `new_sha` a commit merged into the production branch whose check runs passed (`acp deploy` does this); `priority` `{blocking: continue_work\|release\|fix, reason}` when the agent cannot continue without this push |
| `production_merge` | `trigger` (`merge`, `promote`), `ref` (the production branch), `new_sha` (the pull request's head), `reason` | |
| `manual_ci` | `trigger` (`workflow_dispatch`, `rerun`), `workflow` (`.github/workflows/<file>.yml`), `ref`, `new_sha`, `reason`; `run_id` for a rerun | |
| `local_heavy_build` | `tool_use_id`, `machine_id`, `reason` | `repository_claim` |
| `heavy_subagent` | `tool_use_id`, `model` (opus or fable), `reason`, and top-level `session_id` | `repository_claim` |
| `build_admission` | `tool_use_id` (the register's ticket), `machine_id`, `reason`, `admission` (below) | `repository_claim`, top-level `session_id` |

`admission` is the register's facts at the moment of admission: `{contract, project, repo, label,
command, commit, cache (shared, private, not_cargo), attribution {session_id, host_session_id,
message_address, subagent, interactive}, running [{project, command, commit, session_id, receipt_id,
since}], queued_projects [...]}`. ACP evaluates four properties on them, each SATISFIED, VIOLATED or GRAY:
`attributable` (a session, or the owner at a terminal), `not_duplicate` (no build of the project running
the same command on the same commit; when either build's commit isn't given, the same command counts as a
duplicate), `within_project_share` (the project holds fewer slots than the contract allows while other
projects wait) and `shared_cache`. The contract maps them to a decision:

| Property state | Default contract | Decision |
|---|---|---|
| `not_duplicate` VIOLATED | `duplicates: refuse` | `DENY BUILD_DUPLICATE`, naming the running build and how to combine steps |
| `attributable` GRAY | `unattributed: refuse_unless_interactive` | `DENY BUILD_UNATTRIBUTED` |
| `shared_cache` VIOLATED | `private_cache: note` | recorded; `refuse` makes it `DENY BUILD_PRIVATE_CACHE` |
| `within_project_share` VIOLATED | `project_slots_while_others_wait: 1` | `REVERIFY_REQUIRED PROJECT_SHARE_EXCEEDED`: the register keeps it queued and asks again |
| otherwise | | `ALLOW BUILD_ADMITTED` |

The contract is the signed budget policy's optional `build_admission` block (`version`,
`project_slots_while_others_wait`, `duplicates`, `unattributed`, `private_cache`); a policy without
one uses the defaults above. Every answer carries `admission_state` and `admission_contract`, and
the audit event records the project, command and attribution.

`ref` is a full `refs/heads/...` name and `new_sha` a full commit id. `reason` is one sentence, 8 to
512 characters. The client does not decide which providers build: ACP reads that from the providers
at `new_sha`.

### Response

The standard decision envelope, plus:

| Field | When | Meaning |
|---|---|---|
| `remedy` | every refusal | The next step. Show it to the agent as written. |
| `responsible_role` | every refusal | Who can clear it: `requesting_agent`, `coordinator`, `owner` or `security_administrator` ([AUTHORIZATION.md](AUTHORIZATION.md#who-can-clear-a-refusal)). |
| `grant_request` | a refusal an owner grant would clear | `{action, repository, uses, expires, reason, command}`: `command` is complete and runnable as is, with the request's reason. Show it to the owner. |
| `builds` | repository actions | `[{provider, project, project_id, would_build, why}]` for each connected provider and workflow. |
| `budget` | repository actions | `{day, usage: [{scope, used, limit, limit_source?, source?, enforced?}], exceeded?}`. Scopes: `project <provider>/<name>` and `service <provider>` are enforced; the repository and deployment-wide totals carry `enforced: false`. The audit record of a decision that crossed a limit carries the same `budget.exceeded` (`scope`, `used`, `limit`, `kind`); decisions within budget carry no `budget` there. |
| `advice` | repository actions, allow and refusal | `{project_usage: [{provider, project, used_today, limit, limit_source, builds_last_30m, last_build_seconds_ago}], service: [{provider, source, ceiling, deployments_today, in_flight, lower_bound?}], triggers: [{provider, project, would_build, why}], recommendations: [{code, text, blocking: false}], resets_at}`; on a budget refusal also `usage_by_repository: [{repository, used}]`. Recommendation codes: `BATCH_PUSHES`, `BUDGET_USED_UP` (the project has used today's whole budget, so another build is over it), `NEAR_LIMIT` (within 80% of it), `WAIT_FOR_INFLIGHT`, `PREVIEW_BUILDS`, `SAME_COMMIT`, `MULTI_SERVICE`, `SERVICE_BUSY`, `WORKFLOW_UNBOUNDED_ON_BRANCH` (a workflow read at the branch lacks a timeout or concurrency group; advice only, the merge is refused until it is bounded), `CAPACITY_UNREAD` (a service's live activity could not be read, so its in-flight cap is not applied and its count is ACP's ledger; or `lower_bound` marks a count past what ACP reads in one pass). Show each `text` to the agent. Every recommendation carries `blocking: false`: what blocks is `decision`, `reason` and `after_wait`, never advice. |
| `retry_after` | `REVERIFY_REQUIRED` `BUILD_PACED`, `BUILD_IN_FLIGHT`, `BUILD_BURST`, `SERVICE_AT_CAPACITY`, `CI_PENDING`, `CI_EVIDENCE_UNAVAILABLE` | Seconds after which the same request can succeed, from everything ACP knows when it answers. Commit locally meanwhile. Left out when no wait clears the refusal (a missing provider credential, or `after_wait` `OWNER_REQUIRED`): only the owner or the coordinator can. When a budget waits behind (`after_wait`), it is the time until the budget resets. |
| `after_wait` | a `REVERIFY_REQUIRED` wait (pacing, a burst, a saturated service, pending CI on a deploy or a merge) when another refusal follows it | The refusal that follows once the wait clears: `BUDGET_EXCEEDED`, `SERVICE_LIMIT_REACHED`, `SERVICE_OVER_LIMIT`, or `OWNER_REQUIRED` (a production push or merge by a caller that needs the coordinator's credential or an owner grant; `grant_request` is set). ACP checks those only after the wait, so the `detail` and `remedy` name it, the remedy says waiting does not help, `resets_at` is set for a budget, and `priority_request` is offered only when priority waives both. Reading it takes no grant. |
| `provider_error` | `PROVIDER_EVIDENCE_UNAVAILABLE`, `PROVIDER_RESPONSE_DIVERGED` | `{provider, kind}`, plus `missing_setting` (`ACP_VERCEL_TOKEN`, `ACP_RAILWAY_TOKEN`) when the provider has no credential: the remedy says not to retry and names the setting the owner adds to the ACP deployment on every host. The first such refusal of a provider on a host each UTC day also emits one `PROVIDER_CREDENTIAL_MISSING` audit event (`WARNING`, `resource_id` `<provider>:<host>`, with `provider`, `missing_setting`, `host`) and sends it to `ACP_SECURITY_WEBHOOK_URL`; later refusals that day emit none. If the day's events cannot be counted, no event is emitted and the refusal is unchanged. |
| `merge` | a merge whose head is behind the branch | `{base, head, merge_base}`: the commits the checked result was worked out from. A `WORKFLOW_UNBOUNDED` refusal's `workflows` also say which side each file comes from, `merged_from: base\|head\|both`. Left out when the head already contains the branch, or GitHub could not compare them, and the head was checked. |
| `release` | a production CLI deploy refused for its commit | `{sha, branch, merged, ci_expected, checks: {total, pending, failed}}`: whether `new_sha` is on the production branch, and its check runs still going and failed, by name. |
| `retryable` | `false` on a refusal only the owner can clear: `ACTION_NOT_IN_POLICY`, `POLICY_NOT_FOUND`, `POLICY_INVALID`, `POLICY_INACTIVE`, `REPOSITORY_NOT_GOVERNED`, `METERED_ACTION_NOT_ENABLED` | Do not ask again; hand the `remedy` to the coordinator. |
| `owner_command` | `ACTION_NOT_IN_POLICY` | `policy-admin.py protect OWNER/NAME ACTION --apply` (it keeps the metered block), with the deployment's `ACP_GRANT_COMMAND_PREFIX`, and the signing key's reference in front, in the runner's scheme, when that prefix runs through Pistachio (or `latchkey`). ACP supports the action but the repository's policy omits it; only the owner can add it. |
| `priority_request` | a refusal priority would clear | `{field: "context.priority", blocking: [...], remaining_today, waives, example}`. `waives` lists exactly what priority clears for this request: `["pacing"]`, `["project_budget"]` or both, never a service limit, a burst, a saturated service or an owner requirement. The remedy names the same. |
| `resets_at` | budget refusals, and a wait whose `after_wait` is a budget | When today's budgets reset (00:00 UTC). |
| `authorized_action` | `ALLOW` | `{action, ref, new_sha, trigger, workflow?, run_id?, base_ref?, pr_event?}`. Proceed with exactly this. |
| `lease_id` | `heavy_subagent` `ALLOW` | Send it to `POST /internal/subagent/release` when the subagent stops. |
| `replayed` | a repeat of an allowed request | The earlier record stands; nothing was counted again. This includes a merge whose builds ACP already counted for the push of the same commit, and the reverse. |
| `caller_kind` | metered actions | `shared`, `lane`, `coordinator` or `owner`, as ACP identified the caller. |
| `notices` | any decision, when the client is on a pre-0.7 layout | `[{code: "CLIENT_LAYOUT_DEPRECATED", text, upgrade}]`, from `principal.client_type` `formal-project-bootstrap` and `client_version` below 0.7.0. Informational: the decision is unchanged. Show it once per run. |

### What the hook does

| Answer | Hook effect |
|---|---|
| `ALLOW` | Allow the tool call. For `heavy_subagent`, remember `lease_id` for the stop event. |
| `DENY`, `AUTH_REQUIRED`, `REVERIFY_REQUIRED`, `QUARANTINE`, `LOCKED` | Deny the tool call with `reason` and `remedy` in `permissionDecisionReason`, so the agent sees the way forward. |
| No answer (unreachable, timeout, non-JSON, 5xx) for `hosted_build`, `production_merge`, `manual_ci` | Deny: no paid build without a decision. Say that ACP was unreachable and that the work can be committed locally and pushed later. |
| No answer for `local_heavy_build` | Fall back to the local rule: run it through `reg build`. |
| No answer for `heavy_subagent` | Fall back to the local rule: light models only. |
| No answer for `build_admission`, or a reason outside the admission vocabulary | The register applies the same default contract itself and says so in its receipt (`decided_by: register`). |

On every answer the hook prints each `advice.recommendations[].text`; with `retry_after` it says when
to ask again, and with `priority_request` how to ask for priority (`ACP_PRIORITY="<blocking>: <reason>"`
in the bootstrap client).

A CLI deploy (`cli_deploy`, `railway_up`), a deployment ACP creates (`acp_deploy`), `workflow_dispatch` or `rerun` starts a new run each time, so each invocation is counted. `context.tool_use_id` names one tool call: the same caller may repeat it within ten minutes and it is counted once; another caller, or the same one later, gets `DENY INVOCATION_REUSED`: send the id of the actual tool call, or none. For `heavy_subagent` the same refusal answers an id whose lease was already released.

The hook never retries a refusal unchanged. A retry with the same commit after a grant, a budget
reset or a fixed workflow is the normal path, and is safe: allowed actions are recorded once.

A client's local hold switch and secrets guard stay local and owner-only. ACP does not replace them.

## Enabling metered actions on a deployment

1. **Use PostgreSQL storage.** The budget ledger lives in the shared database
   (`ACP_STORAGE_BACKEND=postgres`). On file storage every metered action is
   refused with `BUDGET_LEDGER_UNAVAILABLE`, pointing the client at a
   PostgreSQL host. Apply the migrations first (see
   [OPERATIONS.md](OPERATIONS.md#migrations)).
2. **Sign a budget policy.** `scripts/policy-admin.py budget-policy --apply`
   signs the default limits and stores them. Every `policy-admin.py` write is
   one signed document in the shared database, which every host loads within
   seconds (see [AUTHORIZATION.md](AUTHORIZATION.md#policy-configuration-and-signing)).
3. **Set provider credentials.** `ACP_VERCEL_TOKEN` (reaching every team that
   holds a metered project), `ACP_RAILWAY_TOKEN` and, optionally, a default
   `ACP_VERCEL_TEAM_ID`. The GitHub App needs read access to Actions and Checks
   for run counts; organization billing reads need the organization's
   Administration (read) permission. Personal-account Actions spend is not
   readable through an App, so the posture report lists it as unreadable.
4. **Meter repositories.** `scripts/policy-admin.py meter OWNER/NAME --vercel <project id>
   [--vercel-team <team id>] [--railway-project <id> --railway-service <id>] --apply`
   for each governed repository, or `enroll` to register and meter in one step
   (see [OPERATIONS.md](OPERATIONS.md#enrolling-a-repository)). `meter` replaces
   the providers with the ones named; to add only an action and keep the metered
   block, use `scripts/policy-admin.py protect OWNER/NAME ACTION --apply`. Dry
   runs print the changes, and `--apply` refuses when the signed content would
   not change.
5. **Issue caller credentials.** `scripts/policy-admin.py caller <id> --kind coordinator --repo OWNER/* --apply`
   for each coordinator, and `--kind lane` for each lane. Until then the shared
   bearer counts as a lane.
6. **Read the posture report.** `scripts/posture-report.py --refresh`, then fix
   the high findings.

## Builds on request

Projects keep Vercel's Git-triggered builds off (`vercel.json` `{"git": {"deploymentEnabled": false}}`), so a
push starts no build and ACP counts none. A build starts when ACP creates it: `POST /internal/deploy` (see
API.md) is decided as `hosted_build` with trigger `acp_deploy` and then creates the deployment through
Vercel's API with ACP's own token. Unlike `cli_deploy`, which ACP treats as production whatever ref it
claims, `acp_deploy` names the branch ACP itself deploys, so it is production only for a production branch:
a lane can ask for a preview, and production needs a coordinator and a merged commit with green CI.
`/internal/authorize` refuses `acp_deploy` (counting a deployment nothing creates would spend budget).

### Published releases

A project that publishes ready-built releases can ship one without a build (#258). It takes two requests, each with
its own decision on `production.deploy`:

1. `POST /internal/deploy/release` uploads the release. ACP reads it from GitHub and creates a production deployment
   with no production traffic. Test it at its own URL.
2. `POST /internal/deploy/promote` moves production traffic to that deployment. `rollback: true` moves it back to an
   earlier one.

It is off until the owner lists the project: `policy-admin.py meter OWNER/NAME --vercel PRJ --vercel-release PRJ
--apply` (`metered.providers.vercel.release_project_ids`, each also in `project_ids`). Turn it on only when every ACP
host runs a version with this feature: an older one refuses the whole policy. The policy must also list
`production.deploy`. Only the repository's coordinator or the owner may ask.

The GitHub release holds exactly one `manifest.json` and one `.tar.gz`, and is neither a draft nor a pre-release.
The manifest is `{"format": 1, "version", "commit", "files": {"<path>": "sha256:<hex>"}}`; other keys are the
project's own. `output/` holds what `vercel build --prod --standalone` wrote. ACP uploads nothing unless:

- the tag, `sha` and the manifest name the same commit, and the tag and manifest the same version;
- the manifest's sha256 is the `manifest_sha256` in the request;
- every file in the archive is in the manifest with that hash, and none is missing or extra;
- the commit is merged into the production branch and its CI passed. The commit the tag names needs at least one check
  run of its own. A commit status does not count, nor does a result on the pull request's head commit. Without hosted
  CI, run `acp gate <name> --force` on the production branch while that commit is its head.

Only files under `output/` go to Vercel; the archive may hold others, and the GitHub release may hold other files that
ACP ignores. ACP sends the `regions` of the commit's `vercel.json` with the deployment. The sure way is to name them in
each function's `.vc-config.json` (`"regions": ["pdx1"]`), which Vercel documents and the manifest then covers. A
promotion's answer gives the deployment's actual `regions`.

Limits: 64 MiB packed, 192 MiB unpacked, 5000 files, regular files only, and 10 uploads per project and UTC day.
Uploads do not count as hosted builds or against the dollar cap. Vercel still runs a short step to unpack each one,
which it may bill.

What this does not cover:

- ACP proves the files are the ones the release names, not that they were built from the commit. Anyone who can
  publish a release on the repository chooses its files. Signed releases would close that.
- Vercel fixes a deployment's environment variables when it creates it. A promotion or a rollback brings back the
  values from that moment.
- Neither request touches a database. Check that the older version still works with the current schema before rolling
  back.

ACP records each deployment it uploads (`release_deployments`), and a forward promotion needs that record. A rollback
needs none: it only brings back a deployment that production already ran, including one Vercel built from GitHub.

### Preview-only projects

A policy may also bind preview-only projects (`metered.providers.vercel.preview_project_ids`, at most five,
none also in `project_ids`; `policy-admin.py meter … --vercel-preview PRJ`), such as a protected rehearsal
copy of a site (#228). A deploy that names no `project` builds only `project_ids`; a preview-only project
builds only for a preview that names it, and a production request naming it is refused
(`PREVIEW_ONLY_PROJECT`). An unlinked project builds from the governed repository; a project linked to
another repository is refused (`PROJECT_LINK_MISMATCH`).

Vercel makes a project's first deployment a production one unless the request names a custom environment
(#226; tested 2026-12-12: the deployment lands in the custom environment, the project gets no production alias,
and the next request with no target is a real Preview). So the first preview of a project with no deployment is
built in the project's one custom environment, which the owner creates with the variables that build needs; a
project with none or several is refused before anything is decided or counted (`PREVIEW_WOULD_BE_PRODUCTION`).
Vercel runs the Ignored Build Step for these deployments too: an `ignoreCommand` (or project setting) that
always exits 0 cancels every one, so ACP refuses it first (`BUILD_ALWAYS_IGNORED`). `git.deploymentEnabled: false`
alone stops Git-triggered builds.
Every deployment Vercel returns is then checked against the approved project and environment (`target` null is
Preview; a custom-environment deployment reports `target: production` and is known by its `customEnvironment`);
one that differs is answered `DEPLOY_OUT_OF_SCOPE`, is never reported as the deployment, is not
retried, and under a dollar cap stays held against the day until Vercel bills it.
