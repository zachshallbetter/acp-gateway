# Operating a gateway

How to run ACP, deploy your own instance, enroll repositories, migrate the
database and release a new version. Settings are listed in
[CONFIGURATION.md](CONFIGURATION.md).

## Running it

```bash
docker build -t acp-gateway .
docker run -p 8080:8080 \
  -e ACP_GATEWAY_TOKEN=... \
  -e ACP_GITHUB_APP_ID=... \
  -e ACP_GITHUB_PRIVATE_KEY="$(cat path/to/private-key.pem)" \
  -e ACP_PROJECT_ALLOWLIST='<owner>:*' \
  acp-gateway
```

Or run `python3 gateway.py` directly with the same environment. `api/index.py`
and `vercel.json` run the same handler on Vercel.

Deploy the gateway as its own service. Do not attach it to a project that also
hosts a webhook receiver or the product services whose boards it reads.

## Self-hosting

These steps run your own gateway for your own repositories, independent of any
other deployment. `.env.example` lists the variables in this order.

1. **Create a GitHub App** from [`github-app/manifest.json`](../github-app/manifest.json),
   as described in [GITHUB_APP.md](GITHUB_APP.md#creating-it-from-the-manifest),
   under your own account or organization. Install it on the repositories ACP
   should govern, then set `ACP_GITHUB_APP_ID` and `ACP_GITHUB_PRIVATE_KEY`.
2. **Generate the secrets**: `ACP_GATEWAY_TOKEN`, `ACP_POLICY_SIGNING_KEY` and
   `ACP_POLICY_ADMIN_TOKEN`, each from
   `python3 -c "import secrets; print(secrets.token_urlsafe(32))"`. Keep the
   signing key and the admin token with the operator; agents get only the
   gateway token, or a scoped caller token (step 6).
3. **Write and sign the first policy** with the signing key in the environment:
   `python3 scripts/register-policy.py --owner OWNER --name NAME --local policy.json --apply`.
   Point `ACP_POLICY_FILE` at that file, or set `ACP_POLICY` to its contents,
   and set `ACP_POLICY_SCOPE` to your owners (or `*`).
4. **Choose storage.** File mode needs `ACP_SECURITY_STATE_FILE`,
   `ACP_TRUST_STATE_FILE` and `ACP_AUDIT_HASH_CHAIN=1`. PostgreSQL, required
   for metered actions and for more than one host, needs
   `ACP_STORAGE_BACKEND=postgres`, `ACP_DATABASE_URL`, `ACP_AUDIT_HASH_CHAIN=1`
   and `ACP_POLICY_SIGNING_KEY`, and refuses to start without them; apply the
   migrations first (see [Migrations](#migrations)).
5. **Start it** with `ACP_REQUIRE_PRODUCTION_CONTROLS=1`, so a missing control
   stops startup instead of running ungoverned. The gateway warns at boot when
   no signing key is set. Check `GET /health` and `GET /ready`.
6. **Issue scoped caller tokens** for agents:
   `.venv/bin/python scripts/policy-admin.py caller lane-a --kind lane --repo OWNER/NAME --token-file lane-a.token --apply`.
   `--token-file` writes the new token to a new 0600 file; without it the token
   goes to the macOS Keychain.
7. **Point the operator scripts at your gateway**: `ACP_GATEWAY_HOSTS`
   (comma-separated hostnames the scripts may send tokens to), `ACP_GATEWAY_URL`,
   and optionally `ACP_RAILWAY_URL` (a second host to compare policies with) and
   `ACP_KEYCHAIN_SERVICE`. The scripts read credentials from the environment
   first, then the macOS Keychain. Set `ACP_GRANT_COMMAND_PREFIX` on the
   deployment to how your operator runs `scripts/policy-admin.py`, so refusals
   give agents a command that works.

Metered actions also need a signed budget policy and read-only provider tokens;
see [METERED_ACTIONS.md](METERED_ACTIONS.md#enabling-metered-actions-on-a-deployment).

## Upgrading

Deploy a release tag rather than `main`. [CHANGELOG.md](../CHANGELOG.md) says what each one changes and which
migrations it adds.

1. Read every entry between the release `GET /ready` reports and the one you want.
2. Back up the database.
3. Check out the tag (`git fetch --tags && git checkout v<version>`) and install its dependencies
   (`uv sync --frozen`, or build the container image).
4. Apply its migrations (see [Migrations](#migrations)). Additive ones leave the running release serving.
5. Deploy it, then check that `GET /ready` answers `ready` and names the new `release`.

To go back, deploy the earlier tag. It keeps working while every newer migration is additive.

## Production hardening

`python3 scripts/validate-deployment.py --url "$ACP_GATEWAY_URL"` checks a
deployment read-only and prints only sanitized status fields. Add
`--require-security` once production signing keys, durable state and audit
storage are enabled. Set `ACP_REQUIRE_PRODUCTION_CONTROLS=1` on a host only
after those settings and durable storage are in place; the gateway then refuses
to start if any control is missing. The staged transition, and
`scripts/harden-railway.py`, which performs it for a Railway host (read-only
unless given `--apply --confirm-production`), are described in
[PRODUCTION_HARDENING.md](PRODUCTION_HARDENING.md).

## Enrolling a repository

A repository is governed once ACP holds a signed policy naming it, and metered
once that policy names the providers that build it. Until then a protected
action is refused with `POLICY_NOT_FOUND` inside `ACP_POLICY_SCOPE`, and
answered `ALLOW` / `OUT_OF_POLICY_SCOPE` (`policy_effect: NOT_GOVERNED`)
outside it.

ACP enrolls a repository by itself the first time an agent asks it to authorize
anything there, when all of these hold: the ACP GitHub App is installed on the
repository's owner, GitHub reports the repository as neither archived nor a
fork, and the owner has not chosen Never or Not now for it
([enrollment offers](#enrollment-offers)). The repository does not need the
bootstrap's ACP client. It stores version 1 of the same policy `enroll` writes: the
default protected actions plus `hosted_build`, `manual_ci` and
`production_merge`, the default branch as the production branch, and the Vercel
projects git-linked to the repository. The policy is signed with the
deployment's key and written as the next version of the policy document by
`acp-auto-enroll`, with a `POLICY_AUTO_ENROLLED` event. Automatic enrollment
never changes a stored policy. A repository that doesn't qualify, or whose
GitHub or Vercel reads fail, stays ungoverned: the `POLICY_NOT_FOUND` detail
says why, and ACP doesn't look at it again for ten minutes. Set
`ACP_AUTO_ENROLL=0` to turn it off.

The operator can also enroll repositories with one command:

```bash
.venv/bin/python scripts/policy-admin.py enroll OWNER/NAME [OWNER/NAME ...]           # dry run
.venv/bin/python scripts/policy-admin.py enroll OWNER/NAME [OWNER/NAME ...] --apply
```

It needs `ACP_POLICY_SIGNING_KEY`, `ACP_POLICY_ADMIN_TOKEN` and
`ACP_GATEWAY_TOKEN` in the environment (or the macOS Keychain); run it through a
secret runner so they stay out of the shell. When a credential is missing,
`policy-admin.py` prints the full command for the subcommand you ran, with your
checkout's paths; `ACP_GRANT_COMMAND_PREFIX`, when set, replaces the runner in
it.

`enroll` registers each repository that isn't governed yet (default protected
actions, no pinned artifacts), turns on the metered actions, and names the
Vercel projects linked to the repository on GitHub, across every team the
signed-in Vercel account belongs to. A site deployed from the CLI has no GitHub
link: name its project (and a Railway service) explicitly, one repository at a
time, with `--vercel PRJ --vercel-team TEAM` and
`--railway-project ID --railway-service ID`. All repositories go into one signed
version of the policy document, which every host loads within seconds.

Every write command is a dry run until `--apply`, prints the protected-action
and provider changes it would make, and refuses `--apply` when the signed
content would not change (storing it would only add a version that invalidates
decisions made under the current one). Other subcommands:

| Command | Does |
|---|---|
| `policy-admin.py protect OWNER/NAME ACTION` | Adds one protected action (for example `database.migrate`) and keeps the metered block as it is. |
| `policy-admin.py meter OWNER/NAME …` | Replaces the providers with the ones named, so its dry run shows what it would drop. A `meter` command ACP prints in a refusal already names everything the policy meters now. Keeps the policy's daily budgets; `--builds-per-day N` and `--merges-per-day N` set them. `--vercel-preview PRJ` binds a preview-only project beside the `--vercel` ones: `POST /internal/deploy` builds it only for a preview that names it in `project`, never for production. `--vercel-release PRJ` lets ACP also upload a published release to one of the `--vercel` projects and promote it ([METERED_ACTIONS.md](METERED_ACTIONS.md#published-releases)). |
| `policy-admin.py require-ci OWNER/NAME --gate G …` | Requires passing CI before a production merge; see [CI.md](CI.md#required-ci-before-a-production-merge). |
| `policy-admin.py recover OWNER/NAME ACTION` | Allows one repository transfer, default-branch change or history rewrite; see [AUTHORIZATION.md](AUTHORIZATION.md#recovery-is-separate-from-containment). |
| `policy-admin.py grant OWNER/NAME --checkout DIR` | Authorizes a commit's changes to pinned files; see [INTEGRITY.md](INTEGRITY.md#moving-the-baseline). |
| `policy-admin.py exempt OWNER/NAME [--undo]` | Records that a repository doesn't need ACP, or ends that; see [below](#repositories-that-dont-need-acp). |
| `policy-admin.py caller ID --kind …` | Issues a lane, coordinator or runner credential. |
| `policy-admin.py budget-policy`, `budget-grant` | Signs the deployment-wide limits and billing accounts (`--limits`, `--accounts`; what a flag leaves out stays as stored); lets one action through past a budget. See [METERED_ACTIONS.md](METERED_ACTIONS.md#billing-accounts). |
| `policy-admin.py coverage [OWNER/NAME]` | Lists live Vercel projects and whether a policy meters them. |

`scripts/register-policy.py --local FILE` builds, signs and validates a policy
in a local file, for review or for a deployment on file storage.

What else a repository needs:

| Requirement | Where |
| --- | --- |
| ACP's GitHub App installed on the repository's account | `GET /internal/app-probe?owner=OWNER`; see [GITHUB_APP.md](GITHUB_APP.md) |
| A client that asks ACP before pushes, deploys, CI runs and merges | see [CLIENTS.md](CLIENTS.md) |
| A caller credential for its agents (`coordinator` or `lane`) | `policy-admin.py caller`, kept in a secret store, never in a repository file |
| A board binding, if the project reads a board through ACP | the `boards` field of its policy; see [BOARDS.md](BOARDS.md#binding-a-board-to-a-resource) |


## Repositories that don't need ACP

- **Someone else's repository, or a fork.** Nothing to set up. ACP never enrolls a fork,
  or a repository whose owner has not installed the App. The bootstrap's push guard lets
  the work through when it can't cost this account anything
  (its `harness/README.md` has the rules).
- **One of your own.** Choose Never in ACP Console, or run
  `policy-admin.py exempt OWNER/NAME --apply`. ACP stops enrolling it and stops deciding
  its git work. It still refuses to authorize paid builds, deploys and other protected
  actions there. Ask again, or `--undo --apply`, ends the exemption.

An exemption never overrides a policy: `unregister` the repository first. Only the
administrative credential can set or end one, and each change emits `ENROLLMENT_DECIDED`.

## Enrollment offers

`GET /internal/enrollment` (admin; ACP Console's Repositories screen) lists every
repository the GitHub App's installations can see, archived repositories and forks
left out, each with a state:

| State | Means | The owner can |
|---|---|---|
| `GOVERNED` | A policy names it. | — |
| `CARRIES_CLIENT` | It has `.agents/acp/VERSION`; ACP enrolls it on its first request. | Add: enroll now |
| `NOT_SET_UP` | No ACP client. ACP still enrolls it on its first request. | Add, Not now, Never |
| `ADOPTING` | A runner is preparing the bootstrap pull request. | — |
| `PR_OPEN` | The pull request is open; merging it makes the repository `CARRIES_CLIENT`. | — |
| `ADOPT_FAILED` | `detail` says why. | Add: try again |
| `SNOOZED` / `DECLINED` | The owner chose Not now (7 days) or Never; ACP does not enroll it by itself. Never also [exempts it](#repositories-that-dont-need-acp). | Ask again, Add |

The first time ACP lists a repository no policy governs it records it and emits
`REPOSITORY_DISCOVERED`, which goes to `ACP_SECURITY_WEBHOOK_URL` and the event feed;
the very first listing records what already exists without announcing each one.
GitHub is read before the request's database transaction, and a list is reused
for 60 seconds unless `?refresh=1`.

`POST /internal/enrollment {repository, decision}` (admin) takes `add`, `later`,
`never` or `ask`. Add on a repository without the client queues an adoption:

1. A runner (`policy-admin.py caller NAME --kind runner`, covering the repository)
   claims it with `POST /internal/enrollment/claim {}` and gets the repository, its
   default branch, `base_sha`, the newest recorded bootstrap release
   (`client_releases.json`) and `init_args`. The lease is 20 minutes; a lost lease
   requeues it, and a third loss fails it.
2. The runner checks out `base_sha`, fetches and verifies that release, runs
   `python3 <release>/.agents/bootstrap/scripts/init-project.py <init_args> --output <checkout>`
   and sends every file the installer added or changed to
   `POST /internal/enrollment/result {repository, base_sha, bootstrap_version, files}`
   (`files`: up to 400 `{path, mode, content_base64}`, 4 MB in all), or
   `{repository, failed}` with why it couldn't.
3. ACP commits the files on top of `base_sha` to `acp/bootstrap` with the App's own
   token (moving the branch an earlier attempt left) and opens its pull request, or
   reuses the open one, and emits `ADOPTION_PR_OPENED` (`pull_request: {number, url}`, as in the list). The runner never holds a
   write credential. Paths are repository-relative, never absolute, never `..`, never
   inside `.git`.

This needs the App's `contents` and `pull_requests` write permissions
([GITHUB_APP.md](GITHUB_APP.md)); until an installation accepts them, Add fails with
`ADOPT_FAILED` naming it.

## Migrations

`migrations/NNNN_name.sql` are applied in order by `scripts/migrate-db.py` under
an ACP `database.migrate` ALLOW, and each one is recorded in
`schema_migrations` with its checksum. Run it with
`ACP_DATABASE_MIGRATION_URL` set; `--check` reports without writing and reads
`ACP_DATABASE_READ_URL` instead when it is set, so a read-only role can check.

One resolver (`db_migrations.classify`) decides what a database's history means
for a release, and runtime readiness, `migrate-db.py --check` and the production
build guard all use it:

- **current**: every migration the release ships is applied, unchanged. Newer
  migrations are allowed only if every one is recorded as additive
  (`ahead_additive_versions`).
- **pending**: some of the release's migrations are missing. The production
  build refuses.
- **conflict**: a checksum differs, the history has a gap, or a newer migration
  is not additive. The running release refuses its database and the build
  refuses.

A migration that only adds (new tables, new columns with defaults, new indexes)
starts with the line `-- acp-migration: additive`, and that claim is reviewed
with the SQL. Applying one leaves the running release serving, so the order is:
migrate, then deploy, with ACP up throughout. A migration without the marker
needs lockstep (migrate, then promote straight away, with 503s in between), and
should be split into expand and contract steps instead.

## Releasing

`scripts/release.py` releases a reviewed pull request to both production hosts,
Vercel and Railway, in one safe order. Run it from a clean checkout of the pull
request branch, pushed, at the commit to release, with `ACP_GATEWAY_TOKEN` and
`ACP_DATABASE_READ_URL` in the environment (a secret runner keeps them out of
the shell and the logs):

```bash
python3 scripts/release.py --work-item OWNER/NAME#N --dry-run
python3 scripts/release.py --work-item OWNER/NAME#N
```

The hosts it releases to come from the `ACP_RELEASE_*` settings
(`ACP_RELEASE_VERCEL_PROJECT`, `ACP_RELEASE_VERCEL_TEAM`,
`ACP_RELEASE_VERCEL_URL`, `ACP_RELEASE_RAILWAY_PROJECT`,
`ACP_RELEASE_RAILWAY_SERVICE`, `ACP_RELEASE_RAILWAY_ENVIRONMENT`,
`ACP_RELEASE_RAILWAY_URL`, `ACP_RELEASE_DATABASE_ID` and
`ACP_RELEASE_REPOSITORY`); the defaults are this repository's own hosts.
`ACP_DATABASE_READ_URL` should be a read-only role, so a release can check
migrations without being able to change budgets, grants or containment. A
release with pending migrations stops before changing anything and names the
command to rerun with `ACP_DATABASE_MIGRATION_URL` added.

1. **Plan.** It checks that the checkout is clean, that HEAD is the published
   branch tip, and that `main` can fast-forward to it. Nothing is merged yet.
2. **Migration check.** It reads the production database's migration state. A
   release with pending migrations and no `ACP_DATABASE_MIGRATION_URL` stops
   here. `--dry-run` ends after this step.
3. **Hold.** It refuses while the machine is on hold: a `HOLD` file in the
   harness directory (`HARNESS_HOME`, default `~/.claude/hooks`; a machine with
   no such directory has no hold). Its pushes and deploys run in subprocesses
   that local agent guards cannot see, so it checks the hold itself.
4. **Migrate.** If migrations are pending, it asks ACP for an exact
   `database.migrate`, applies them and checks again. It applies only
   migrations marked additive; anything else stops the release with the fix.
5. **Merge.** It fast-forwards `main` under an exact `git.protected_ref.update`
   decided by ACP. Vercel builds nothing from git (`vercel.json`
   `git.deploymentEnabled` false), so the merge starts no build.
6. **Railway's decision.** It asks ACP for a `hosted_build` with trigger
   `railway_up`, scoped to the production ref and that SHA, before either host is
   deployed: a refusal leaves both on the previous release. The decision must name
   the configured Railway project. When ACP says when to ask again, cannot read
   Railway, or does not answer, it waits and asks again, up to `--timeout`.
7. **Vercel.** It asks ACP for the production build of that SHA
   (`POST /internal/deploy`, with the coordinator credential, `--deploy-account`),
   then waits for it to be READY and the alias to point at it.
8. **Railway.** It confirms that decision (the same request, so ACP does not count
   it twice), uploads `git archive` of that revision
   to the configured service and environment, and waits for SUCCESS on the
   deployment ID returned by that upload. If the upload outcome is unknown,
   inspect the provider before retrying.
9. **Verify.** It checks `/health` and `/ready` on both hosts, that both run the
   `VERSION` in `gateway.py`, and that both report the same `state_authority_id`, asking again twice, ten seconds apart,
   while a host warms up.

A failure stops the release where it is and says what state each host is in.
Before the merge it records the deployment each host runs; a stop after the
merge also prints how to return both to it (`vercel rollback <deployment> --scope <team>`
and the Railway deployment to redeploy), next to fixing forward. A failed Vercel
build leaves the alias on the previous deployment and Railway untouched; fix
forward with a new release. Rerunning after the merge resumes: when `main`
already holds HEAD, the merge is skipped and the Vercel check, Railway deploy
and health checks run again. `--dry-run` runs the plan and the migration check and
changes nothing. `--skip-railway` releases to Vercel only.

**Numbering a release.** The change that warrants one raises `VERSION` in `gateway.py` and `version` in
`pyproject.toml` (then `uv lock`), and adds the entry at the top of `CHANGELOG.md`; a test keeps them equal. Once
both hosts are verified, the owner tags that commit (`git tag -s v<version>`), pushes the tag and publishes the
entry as the GitHub release.

`scripts/ff-merge.py --work-item OWNER/NAME#N [--rev REV]` is the merge step on its own,
for any governed repository whose `main` ACP guards: it refuses a revision that
is not published or not a fast-forward, asks ACP for the exact update, and
pushes it at once, never with `--force`. `--post-check` posts ACP's authorization check on the
commit first, for a branch that [requires it](CONTAINMENT.md#requiring-a-capability-on-github).
