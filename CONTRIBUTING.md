# Contributing to acp-gateway

Thanks for your interest. ACP is a policy decision service, so a change is judged on whether every
decision it can produce stays correct, not only on whether the happy path works.

## Setup

Python 3.12 with the pinned dependencies:

```sh
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
```

Run the gateway locally as the README's quick start and [docs/OPERATIONS.md](docs/OPERATIONS.md)
describe, with dummy tokens and a scratch policy file. Never use real credentials in development.

## Tests

Run every file listed in the README's "Development" section, for example:

```sh
.venv/bin/python test_gateway.py
.venv/bin/python test_gateway_metering.py
.venv/bin/python test_providers.py
```

They mock GitHub, Vercel and Railway; no network or real credentials are needed. The PostgreSQL
checks (`test_postgres_store.py`, `test_migrate_db.py`, `test_vercel_build.py`) need
`ACP_TEST_DATABASE_URL` pointing at a loopback database whose name ends in `_test`:

```sh
ACP_TEST_DATABASE_URL=postgresql://127.0.0.1:5432/acp_runtime_test .venv/bin/python test_postgres_store.py
```

Create a disposable, empty database first. The check applies this release's migrations, exercises
rollback, concurrent capability consumption, the metered-action ledger, grants and subagent leases
(including two requests racing for the last budget slot, of which exactly one commits), reconnects to
persisted containment and audit state, and temporarily removes schema history to prove readiness fails
closed. It refuses non-loopback and non-test targets, and it does not prove production failover or
backup recovery.

To report a result to ACP as the "ACP local gate" check, run the `fast` command from
`.agents/project/ci.json` through `.agents/acp/acp gate -- sh -c '<command>'`, including its
`uv sync --frozen --quiet` step: the gate runs in a clean checkout with no `.venv`. Run it from the agent
session that needs it (the build register reads `CLAUDE_CODE_SESSION_ID`, or `REG_SESSION_ID` when a
secret runner drops it). ACP keeps the first result for a tree and never overwrites it, so a run that
fails for setup reasons stands until the next commit.

## Conventions

- **Conventional commits:** `feat(metering): ...`, `fix(providers): ...`, `docs: ...`.
- **Fail closed.** Missing or unreadable evidence is never permission; an unknown value is an error.
- **Reason codes are a contract.** A new refusal gets a reason code and a remedy the agent can act on,
  and the reason-code list in docs/AUTHORIZATION.md and docs/METERED_ACTIONS.md change with it.
- **One canonical resolver per concept.** Extend the existing helper rather than adding a parallel one.
- **Migrations are additive** and marked `-- acp-migration: additive`; anything else is a separate,
  reviewed release step.
- **Documentation follows behavior:** the README and docs/ change in the same pull request as the code.

## Pull requests

Open one against `main` using the template. Keep each pull request to one change, with the tests that
show it. Security issues go through [SECURITY.md](SECURITY.md), never a public pull request or issue.
