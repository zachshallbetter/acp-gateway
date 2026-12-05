-- acp-migration: additive
-- Refused metered actions and the builds each would have started (#205). spend_ledger records only what ACP
-- allowed, and every budget counts it, so refusals live here: nothing in this table is counted against a
-- budget or blocks a retry. One row per action, repository, commit (or ref), reason and day; an agent asking
-- again for the same refused commit raises `attempts` instead of adding builds that could only run once.
CREATE TABLE IF NOT EXISTS refusal_ledger (
    record_key text PRIMARY KEY CHECK (record_key ~ '^[0-9a-f]{64}$'),
    action text NOT NULL CHECK (action IN ('hosted_build', 'production_merge', 'manual_ci')),
    decision text NOT NULL CHECK (decision IN ('DENY', 'AUTH_REQUIRED')),
    reason_code text NOT NULL CHECK (reason_code ~ '^[A-Z][A-Z_]{2,63}$'),
    resource_owner text NOT NULL,
    resource_name text NOT NULL,
    ref text,
    sha text CHECK (sha IS NULL OR sha ~ '^[0-9a-f]{40}([0-9a-f]{24})?$'),
    trigger text,
    caller_kind text NOT NULL CHECK (caller_kind IN ('shared', 'lane', 'coordinator', 'owner')),
    caller_id text NOT NULL,
    -- [{provider, project_id, project, account}]: the builds the provider evidence said would run.
    builds jsonb NOT NULL CHECK (jsonb_typeof(builds) = 'array'),
    attempts integer NOT NULL CHECK (attempts > 0),
    budget_day date NOT NULL,
    first_request_id text NOT NULL,
    created_at timestamptz NOT NULL,
    last_at timestamptz NOT NULL CHECK (last_at >= created_at)
);
CREATE INDEX IF NOT EXISTS refusal_ledger_day ON refusal_ledger (budget_day, created_at);
CREATE INDEX IF NOT EXISTS refusal_ledger_commit ON refusal_ledger (resource_owner, resource_name, sha);
