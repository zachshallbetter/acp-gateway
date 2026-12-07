-- acp-migration: additive
-- Repositories the ACP GitHub App can see that no policy governs, and what the owner chose for each. ACP lists them
-- for the owner (GET /internal/enrollment); Add queues an adoption that an internal runner prepares and ACP opens as
-- a pull request installing the bootstrap; Not now snoozes; Never stops ACP asking. One row per repository. No
-- running release touches it.
CREATE TABLE IF NOT EXISTS enrollment_repositories (
    resource_owner text NOT NULL CHECK (resource_owner = lower(resource_owner)),
    resource_name text NOT NULL CHECK (resource_name = lower(resource_name)),
    repository text NOT NULL CHECK (lower(repository) = resource_owner || '/' || resource_name),
    default_branch text NOT NULL CHECK (length(default_branch) BETWEEN 1 AND 255),
    first_seen timestamptz NOT NULL,
    decision text NOT NULL DEFAULT 'none' CHECK (decision IN ('none', 'later', 'never')),
    snoozed_until timestamptz,
    adopt_state text CHECK (adopt_state IS NULL OR adopt_state IN ('queued', 'claimed', 'failed', 'pr_open')),
    adopt_detail text CHECK (adopt_detail IS NULL OR length(adopt_detail) <= 400),
    claimed_by text,
    lease_until timestamptz,
    attempts integer NOT NULL DEFAULT 0 CHECK (attempts BETWEEN 0 AND 3),
    pr_number integer CHECK (pr_number IS NULL OR pr_number > 0),
    pr_url text CHECK (pr_url IS NULL OR pr_url LIKE 'https://github.com/%'),
    updated_at timestamptz NOT NULL,
    PRIMARY KEY (resource_owner, resource_name)
);
CREATE INDEX IF NOT EXISTS enrollment_repositories_adopt ON enrollment_repositories (adopt_state, updated_at);
