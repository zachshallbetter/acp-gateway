# Changelog

Each release is a signed tag, `v<version>`, and `GET /health` and `GET /ready` report the one a host runs. Versions
follow [Semantic Versioning](https://semver.org). Before 1.0 a minor release may change behavior, and its entry says
what to do. To move between releases, see [Upgrading](docs/OPERATIONS.md#upgrading).

## 0.3.0

### Added

- **Every refusal says who can clear it.** `responsible_role` is `requesting_agent`, `coordinator`, `owner` or
  `security_administrator`, on every endpoint that returns a decision. Nothing else about a decision changes, and
  clients can ignore the field. See [Who can clear a refusal](docs/AUTHORIZATION.md#who-can-clear-a-refusal).

### Fixed

- Answers to a finished, failed or unverified recovery now carry a `remedy`, as every other refusal does.
- The documentation lists all the reason codes a refusal can carry; 15 were missing.

## 0.2.1

### Fixed

- **Merges are checked as they will land.** A branch behind `main` is no longer refused with `WORKFLOW_UNBOUNDED` for
  limits `main` already has, and a workflow only `main` has is now checked too. Clients send nothing new.

## 0.2.0

The first numbered release since 0.1.0. In between, the hosted gateway ran straight from `main`, so this entry covers
all of that work: the move to Vercel and PostgreSQL, metered actions, internal CI and enrollment.

**Upgrading from 0.1.0:** PostgreSQL deployments apply migrations 0001 to 0021. File storage still works on one host,
without metered actions.

### Added

- **Hosting.** The gateway runs on Vercel or as a container, with shared state in PostgreSQL, a checked migration runner
  and signed policy documents stored in the database.
- **Metered actions.** Paid builds, production merges and manual CI are decided against signed budgets, by project,
  repository and billing account. Refusals say what would clear them, and owners can issue one-use grants. GitHub
  Actions is budgeted by estimated minutes, per day and per month.
- **Deployments.** ACP starts Vercel builds on request, can cap what they may cost per day, holds a production
  deployment until it is approved, and can deploy a published release without building it.
- **Internal CI.** Runners claim queued gates and report results by tree, with redacted logs. A production merge can
  require CI on the merged tree, and results are posted to GitHub as checks.
- **Enrollment.** A repository the GitHub App can see is enrolled on its first request. The owner can instead exempt one
  that doesn't need ACP.
- **Clients.** Decisions say when a bootstrap client is out of date, and the owner can set a minimum version for
  protected updates and merges.
- **Callers.** Lanes, coordinators and runners each get their own token, limited to named repositories.
- **DNS and database changes** are authorized for one exact target at a time.
- **Release reporting.** `/health` and `/ready` name the running release, and `scripts/release.py` checks that every
  host runs the one it deployed.

### Changed

- Builds are counted from the repository's own configuration, not from what a caller says it will build.
- GitHub and provider reads happen outside database transactions, and a conflict with another request is retried.
- A signed document older than the one in force is refused.

### Fixed

- Deploys on an account with a dollar cap failed on PostgreSQL.
- `meter` commands printed in refusals left out providers the policy already had, so running one would have dropped them.

## 0.1.0

The first tagged version: signed policies, repository verification through a GitHub App, containment and recovery, and
read-only GitHub Projects boards, hosted on Railway.
