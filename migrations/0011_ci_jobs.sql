-- acp-migration: additive
-- ACP's CI job queue (#158): a gate from a project's .agents/project/ci.json, queued for an exact commit when a pull
-- request opens or updates (or before a merge). An internal runner claims a job with a lease, runs it and reports
-- through POST /internal/ci-report with the job id. One row per repository, commit and gate, so a repeated enqueue
-- is idempotent; a newer commit on the same ref cancels the older one's queued jobs. No running release touches it.
CREATE TABLE ci_jobs (
    job_id text PRIMARY KEY CHECK (job_id ~ '^[0-9a-f]{64}$'),
    resource_owner text NOT NULL,
    resource_name text NOT NULL,
    ref text NOT NULL CHECK (ref LIKE 'refs/heads/%'),
    sha text NOT NULL CHECK (sha ~ '^[0-9a-f]{40}([0-9a-f]{24})?$'),
    tree_sha text NOT NULL CHECK (tree_sha ~ '^[0-9a-f]{40}([0-9a-f]{24})?$'),
    gate_name text NOT NULL CHECK (gate_name ~ '^[a-z0-9][a-z0-9_-]{0,39}$'),
    command text NOT NULL CHECK (length(command) BETWEEN 1 AND 512),
    runner text NOT NULL CHECK (runner IN ('linux', 'macos', 'gpu')),
    requires jsonb NOT NULL DEFAULT '[]'::jsonb CHECK (jsonb_typeof(requires) = 'array'),
    timeout_minutes integer NOT NULL CHECK (timeout_minutes BETWEEN 1 AND 360),
    toolchain_digest text CHECK (toolchain_digest IS NULL OR toolchain_digest ~ '^[0-9a-f]{64}$'),
    reason text NOT NULL CHECK (reason IN ('pull_request', 'pre_merge', 'release')),
    state text NOT NULL CHECK (state IN ('queued', 'claimed', 'done', 'cancelled', 'failed')),
    attempts integer NOT NULL DEFAULT 0 CHECK (attempts BETWEEN 0 AND 3),
    claimed_by text,
    lease_until timestamptz,
    outcome text,
    created_at timestamptz NOT NULL,
    updated_at timestamptz NOT NULL
);

CREATE INDEX ci_jobs_queue_idx ON ci_jobs (state, runner, created_at);
CREATE INDEX ci_jobs_ref_idx ON ci_jobs (resource_owner, resource_name, ref, state);
