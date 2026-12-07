-- acp-migration: additive
-- The dollar cap on Vercel builds ACP starts (#215). A reservation holds one build's bound (CPU minutes times the
-- account's price) against its account's day before ACP asks Vercel to build; a settlement records what Vercel
-- billed. Rows are never deleted: a provider correction adds a settlement, and the newest one counts. Minutes,
-- CPU minutes and micro-dollars stay in separate columns. Run counts in spend_ledger are unchanged.
CREATE TABLE IF NOT EXISTS spend_grants (
    grant_id text PRIMARY KEY CHECK (grant_id ~ '^sg-[0-9a-f]{16}$'),
    account text NOT NULL CHECK (account ~ '^vercel:[A-Za-z0-9_-]{1,64}$'),
    project_id text NOT NULL CHECK (length(project_id) BETWEEN 1 AND 128),
    resource_owner text NOT NULL,
    resource_name text NOT NULL,
    sha text NOT NULL CHECK (sha ~ '^[0-9a-f]{40}([0-9a-f]{24})?$'),
    target text NOT NULL CHECK (target IN ('preview', 'production')),
    max_micro_usd bigint NOT NULL CHECK (max_micro_usd > 0),
    -- The reservation that used it. A grant is used once.
    used_by text CHECK (used_by IS NULL OR used_by ~ '^[0-9a-f]{64}$'),
    issued_at timestamptz NOT NULL,
    expires_at timestamptz NOT NULL CHECK (expires_at > issued_at),
    issued_by text NOT NULL,
    reason text NOT NULL CHECK (length(reason) BETWEEN 8 AND 512)
);
CREATE TABLE IF NOT EXISTS spend_reservations (
    reservation_key text PRIMARY KEY CHECK (reservation_key ~ '^[0-9a-f]{64}$'),
    account text NOT NULL CHECK (account ~ '^vercel:[A-Za-z0-9_-]{1,64}$'),
    project_id text NOT NULL CHECK (length(project_id) BETWEEN 1 AND 128),
    resource_owner text NOT NULL,
    resource_name text NOT NULL,
    sha text NOT NULL CHECK (sha ~ '^[0-9a-f]{40}([0-9a-f]{24})?$'),
    target text NOT NULL CHECK (target IN ('preview', 'production')),
    operation text NOT NULL CHECK (operation IN ('acp_deploy')),
    rebuild boolean NOT NULL,
    request_id text NOT NULL,
    caller_id text NOT NULL,
    state text NOT NULL CHECK (state IN ('reserved', 'submitted', 'settled', 'released')),
    bound_minutes integer NOT NULL CHECK (bound_minutes > 0),
    bound_vcpus integer NOT NULL CHECK (bound_vcpus > 0),
    bound_cpu_minutes integer NOT NULL CHECK (bound_cpu_minutes > 0),
    rate_micro_usd integer NOT NULL CHECK (rate_micro_usd >= 0),
    bound_micro_usd bigint NOT NULL CHECK (bound_micro_usd >= 0),
    grant_id text REFERENCES spend_grants (grant_id),
    deployment_id text CHECK (deployment_id IS NULL OR length(deployment_id) BETWEEN 1 AND 128),
    budget_day date NOT NULL,
    created_at timestamptz NOT NULL,
    updated_at timestamptz NOT NULL CHECK (updated_at >= created_at),
    CHECK (bound_cpu_minutes = bound_minutes * bound_vcpus),
    CHECK (bound_micro_usd = bound_cpu_minutes::bigint * rate_micro_usd)
);
CREATE INDEX IF NOT EXISTS spend_reservations_account_day ON spend_reservations (account, budget_day);
CREATE INDEX IF NOT EXISTS spend_reservations_open ON spend_reservations (account, state, created_at);
CREATE TABLE IF NOT EXISTS spend_settlements (
    settlement_id bigserial PRIMARY KEY,
    reservation_key text NOT NULL REFERENCES spend_reservations (reservation_key),
    -- vercel: Vercel's billed CPU minutes. bound: Vercel reported none for a finished build, so the bound is held.
    source text NOT NULL CHECK (source IN ('vercel', 'bound')),
    billable_minutes integer CHECK (billable_minutes IS NULL OR billable_minutes >= 0),
    cpu_minutes integer NOT NULL CHECK (cpu_minutes >= 0),
    micro_usd bigint NOT NULL CHECK (micro_usd >= 0),
    recorded_at timestamptz NOT NULL
);
CREATE INDEX IF NOT EXISTS spend_settlements_reservation ON spend_settlements (reservation_key, settlement_id);
