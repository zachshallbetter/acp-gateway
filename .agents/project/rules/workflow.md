# Workflow

How changes to ACP are made, checked, merged and released. [README.md](../../../README.md) (Development),
[CONTRIBUTING.md](../../../CONTRIBUTING.md) and [docs/OPERATIONS.md](../../../docs/OPERATIONS.md) (Releasing) are the
authority for each step; this file puts them in order and records what the owner's machine needs.

## Authorship

The repository owner is the only author. No `Co-Authored-By` trailers, no "Generated with" lines, and no mention of
assistants or agents in commits, pull requests, docs or release notes.

## Changes

1. Make each change in its own worktree under `~/Projects/_worktrees/acp-gateway/<short-name>`, on a branch cut from
   current `origin/main`. Rebase onto `main`; never merge `main` into a branch.
2. Keep the diff to the change. Update `docs/API.md`, `docs/METERED_ACTIONS.md` and `docs/OPERATIONS.md` in the same
   change when behaviour they describe moves.
3. A new migration is `migrations/NNNN_name.sql` with the next free number, additive unless the release plan says
   otherwise (docs/OPERATIONS.md, Migrations). Bump the migration pins in `test_migrate_db.py`,
   `test_postgres_store.py` and `test_vercel_build.py`.

## Checks

The local run is the check of record; this repository has no hosted CI. The gates are declared in
[`.agents/project/ci.json`](../ci.json).

- On the owner's machine every build, test and server runs through the register:
  `~/Projects/_worktrees/.register/reg build --label <name> -- <command>`. Never run a service from a shared folder,
  and never `pkill`.
- `fast`: every `test_*.py` except the three PostgreSQL suites, with the repository's `.venv`.
- `db`: `test_postgres_store.py`, `test_migrate_db.py` and `test_vercel_build.py` against a throwaway cluster
  (`initdb`, a register port, `createdb <name>_test`, `ACP_TEST_DATABASE_URL`). On macOS start `postgres` with
  `LC_ALL` and `LANG` set to `en_US.UTF-8`, or it refuses to start ("postmaster became multithreaded"). Stop it and
  delete the cluster afterwards.

## Secrets

Secrets live in Pistachio, never in files or output. `.env.local` holds `pistachio://` references only.

- Commands that need the gateway token run under `pistachio run` with `.env.local` loaded.
- Owner-only items are passed as files, never inline: `VERCEL_TOKEN` from `acp-gateway/development/VERCEL_TOKEN`,
  `ACP_DATABASE_MIGRATION_URL` from `acp-gateway/development/ACP_DATABASE_MIGRATION_URL`, read inside the command
  with `"$(cat "$FILE")"`.
- Never write an env file, print a value, or put one in a URL or log.

## Merge

Pull requests are reviewed, then merged by fast-forward under an ACP decision:

```bash
scripts/ff-merge.py --work-item zachshallbetter/acp-gateway#N
```

Run it from the worktree with the branch pushed and on current `main`. It refuses a revision that is not published
or not a fast-forward, and never forces. Nothing builds on merge (`vercel.json` `git.deploymentEnabled` false).

## Release

From a clean checkout of `main` at the merged commit, with the gateway token and `VERCEL_TOKEN` supplied as above:

```bash
python3 scripts/release.py --work-item zachshallbetter/acp-gateway#N --branch main
```

It checks migrations, asks ACP for the production build, deploys the same commit to Railway and verifies both
hosts. Pending migrations stop it with the command to rerun; supply `ACP_DATABASE_MIGRATION_URL` to apply them.
Rerunning after the merge resumes. A release is a production change: run it only when the owner asked for one.

## After

Comment on and close the work item with the commit and the release's deployment ids. Once `git status` is clean
and nothing is unpushed, remove the worktree with `git worktree remove` (never `--force`) and delete the branch.
