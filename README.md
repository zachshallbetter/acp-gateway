# ACP gateway

**ACP (Agent Control Plane) is a policy decision service for AI coding agents.**
Before an agent pushes to a protected branch, rewrites history, starts a paid
build or deploys to production, it asks ACP. ACP checks the request against a
signed policy and against its own evidence from GitHub and the build providers,
then answers with one decision. The policy never leaves the server, and nothing
in the agent's workspace can change it.

ACP also lets agents read GitHub Projects boards without holding a GitHub
credential.

## Why

Coding agents work with real credentials, in repositories they can edit, taking
instructions from content they read. Rules kept in the workspace (an
`AGENTS.md`, a hook, a settings file) can be deleted or rewritten by the same
agent they constrain. ACP keeps the rules outside the workspace:

- **The policy lives on the server, signed.** An agent receives a decision, not
  rules it could reinterpret. Deleting every control file in a checkout removes
  evidence, not policy.
- **Claims are evidence; authority comes from verification.** What an agent says
  about a repository grants nothing. ACP confirms the repository, remote, refs
  and protected files through GitHub itself.
- **Missing evidence means no.** If GitHub, a provider or ACP's own state is
  unavailable, protected actions fail closed. Local work continues.
- **Containment only tightens on its own.** A serious violation quarantines or
  locks the repository, and only an authenticated administrator can authorize
  the one exact step back.
- **Paid work runs on a budget.** Hosted builds, production merges and manual
  CI runs are counted against signed daily budgets and paced, so routine pushes
  need no approval and a runaway loop cannot spend unbounded money.
- **Every decision is audited**, in a log that can be hash-chained so editing
  history is detectable.

## How it works

```
 agent / hook                                 ACP
 ───────────                                  ───
 POST /internal/authorize  ───────────►  authenticate the caller
   action, repository claim,             load the signed policy
   ref and SHAs                          verify the claim through GitHub
                                         read provider evidence and budgets
                                         check containment state
                                         decide, and audit the decision
                           ◄───────────  ALLOW (exactly this action) or a refusal
                                         with a reason and a remedy
```

| Decision | Code | Meaning |
|---|---|---|
| `ALLOW` | `A0` | Proceed with exactly the authorized action, ref and SHA pair. |
| `DENY` | `A1` | Do not proceed. |
| `AUTH_REQUIRED` | `A2` | Complete the named authentication or owner grant, then ask again. |
| `REVERIFY_REQUIRED` | `A3` | Required evidence is unavailable, stale or incomplete. |
| `QUARANTINE` | `A4` | Containment. Do not proceed and do not attempt repair. |
| `LOCKED` | `A5` | Controlled operations are suspended until administrative recovery. |
| `RECOVERY_AUTHORIZED` | `A6` | One exact recovery step is authorized, once. |
| `VERIFY_RECOVERY` | `A7` | A recovery ran and ACP has not yet confirmed it. |

Every refusal carries a stable `reason` and a `remedy`: the next step the agent
can take itself, or the one owner action that unblocks it.

## What's in it

| Area | What ACP does | Reference |
|---|---|---|
| Authorization | Decides protected actions (ref updates, history rewrites, remote changes, deploys) against signed policies and independent verification | [AUTHORIZATION.md](docs/AUTHORIZATION.md) |
| Metered actions | Counts and paces hosted builds, production merges, manual CI and heavy local work against budgets, with owner grants past them | [METERED_ACTIONS.md](docs/METERED_ACTIONS.md) |
| Containment | Quarantine, lockout and single-use recovery, with capabilities revoked when state changes | [CONTAINMENT.md](docs/CONTAINMENT.md) |
| Workspace integrity | Compares the protected files an agent reports against the signed manifest | [INTEGRITY.md](docs/INTEGRITY.md) |
| Telemetry | Typed events, incidents, operator reports, webhooks and a hash-chained audit log | [TELEMETRY.md](docs/TELEMETRY.md) |
| CI without hosted runners | Records local and internal-runner gate results per tree, posts check runs, and can require them before a merge | [CI.md](docs/CI.md) |
| Board reads | Serves GitHub Projects boards to agents through a GitHub App the agents never hold | [BOARDS.md](docs/BOARDS.md) |

## What it does not do

- **It is not in the push path.** ACP decides; it does not proxy git. A client
  that never asks can still push with the credentials it holds. Enforcement
  comes from a cooperating client, or from a check outside the agent. On GitHub, a
  branch can [require ACP's authorization check](docs/CONTAINMENT.md#requiring-a-capability-on-github);
  deploys have no such gate yet.
- **It never repairs.** Containment freezes protected actions; it never
  force-pushes, deletes or rewrites anything to "fix" a violation.
- **It does not change provider settings.** Billing, spend caps and build
  machines stay the owner's; ACP reports risky settings and the fix.
- **It does not write to boards** or receive webhooks. Board access is read-only
  and pull-only.

## Quick start

Requires Python 3.12.

```bash
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
ACP_GATEWAY_TOKEN=dev-token .venv/bin/python gateway.py
```

The gateway listens on port 8080. In another shell, ask for a decision:

```bash
curl -sS -H "Authorization: Bearer dev-token" -H 'Content-Type: application/json' \
  -d '{"agent_id":"demo","action":"git.protected_ref.update",
       "repository_claim":{"owner":"example-org","name":"example-repo",
                           "remote_url":"https://github.com/example-org/example-repo.git"},
       "context":{"ref":"refs/heads/main","old_sha":"abc123","new_sha":"def456"}}' \
  http://127.0.0.1:8080/internal/authorize
```

With no policy registered, the repository is in scope but ungoverned, so the
protected action fails closed:

```json
{"decision": "DENY", "code": "A1", "reason": "POLICY_NOT_FOUND",
 "policy_effect": "FAIL_CLOSED_FOR_PROTECTED_ACTIONS", "repository_trust": "UNVERIFIED",
 "detail": "No active ACP policy governs this repository, so protected actions are refused.",
 "remedy": "Keep the work local or on a branch. The owner registers the repository with .venv/bin/python scripts/policy-admin.py register OWNER/NAME --apply.",
 "…": "…"}
```

A local action such as `local.test` is allowed (`ALLOW`, `NOT_PROTECTED_ACTION`).
To govern a real repository, create the GitHub App, sign a policy and choose
storage as described in [Self-hosting](docs/OPERATIONS.md#self-hosting).

## Using it from an agent

An agent, or the hook that runs before its tool calls, asks ACP before each
protected action, proceeds only on `ALLOW`, and treats an unreachable gateway as
a refusal. [CLIENTS.md](docs/CLIENTS.md) covers the contract, how to read a
refusal, the integrity checkpoints and the short instruction an agent needs.
Every route is listed in [API.md](docs/API.md).

## Deploying

ACP runs as a container (`Dockerfile`) or on Vercel (`api/index.py`,
`vercel.json`). One host can use file storage; metered actions and multiple
hosts need PostgreSQL. [OPERATIONS.md](docs/OPERATIONS.md) covers self-hosting,
enrolling repositories, migrations and releases;
[CONFIGURATION.md](docs/CONFIGURATION.md) lists every setting;
[GITHUB_APP.md](docs/GITHUB_APP.md) covers the GitHub App and its permissions;
[PRODUCTION_HARDENING.md](docs/PRODUCTION_HARDENING.md) is the fail-closed
production profile. [CHANGELOG.md](CHANGELOG.md) lists each release.

## Repository layout

| Path | What it is |
|---|---|
| `gateway.py` | The HTTP service: authentication, policy decisions, containment, capabilities, audit |
| `metering.py` | Decisions for metered actions: budgets, pacing, grants, the deploy gate |
| `providers.py` | Evidence from GitHub, Vercel and Railway, and the Vercel deployments ACP makes |
| `releases.py` | Checks a published release package before ACP deploys it |
| `posture.py` | The fleet posture report and its findings |
| `postgres_store.py`, `db_migrations.py`, `migrations/` | Shared PostgreSQL state and its versioned migrations |
| `api/index.py`, `vercel.json` | The Vercel adapter; `Dockerfile` is the container host |
| `scripts/` | Operator tools: policy administration, releases, migrations, posture |
| `github-app/` | The GitHub App definition |
| `client_releases.json` | Digests of released bootstrap client files, accepted without a grant |
| `docs/` | Reference documentation |
| `test_*.py` | The test suite |

## Development

The tests mock GitHub, Vercel and Railway, so they need no network or
credentials:

```bash
for t in test_gateway.py test_gateway_access.py test_gateway_owners.py test_gateway_policy.py \
         test_gateway_lockout.py test_gateway_telemetry.py test_gateway_integrity.py \
         test_gateway_board_gate.py test_register_policy.py test_github_app.py \
         test_vercel_adapter.py test_gateway_metering.py test_providers.py \
         test_release_scripts.py test_policy_admin.py test_gateway_ci_reports.py \
         test_gateway_ci_logs.py test_gateway_deploy.py test_gateway_spend.py test_releases.py; do
  .venv/bin/python "$t" || break
done
```

`test_db_migrations.py` checks migration histories without a database. The
PostgreSQL checks (`test_postgres_store.py`, `test_migrate_db.py`,
`test_vercel_build.py`) run only with `ACP_TEST_DATABASE_URL` set to a
disposable loopback database whose name ends in `_test`; see
[CONTRIBUTING.md](CONTRIBUTING.md).

## Security

ACP decides what agents may do, so a flaw in it matters. Report
vulnerabilities privately as described in [SECURITY.md](SECURITY.md), never in a
public issue.

## License

MIT; see [LICENSE](LICENSE). Contributions are welcome under the same license;
see [CONTRIBUTING.md](CONTRIBUTING.md). To cite the project, use
[CITATION.cff](CITATION.cff).

DNS staging supports exact Vercel team/domain scopes and one-use record grants; see [authorization](docs/AUTHORIZATION.md#scoped-dns-staging). Run `.venv/bin/python test_dns_authorization.py` with the development checks.
