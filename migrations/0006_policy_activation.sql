CREATE TABLE console_platform_roles (
    github_user_id bigint NOT NULL CHECK (github_user_id > 0),
    github_login text NOT NULL CHECK (github_login <> ''),
    role text NOT NULL CHECK (role IN ('acp_operator')),
    granted_by_user_id bigint NOT NULL CHECK (granted_by_user_id > 0),
    granted_by_login text NOT NULL CHECK (granted_by_login <> ''),
    created_at timestamptz NOT NULL,
    revoked_at timestamptz,
    revoked_by_user_id bigint,
    revoked_by_login text,
    PRIMARY KEY (github_user_id, role),
    CHECK ((revoked_at IS NULL) = (revoked_by_user_id IS NULL)),
    CHECK ((revoked_at IS NULL) = (revoked_by_login IS NULL)),
    CHECK (revoked_by_user_id IS NULL OR revoked_by_user_id > 0),
    CHECK (revoked_by_login IS NULL OR revoked_by_login <> '')
);

CREATE TABLE policy_versions (
    owner text NOT NULL CHECK (owner <> ''),
    repository text NOT NULL CHECK (repository <> ''),
    policy_id text NOT NULL CHECK (policy_id <> ''),
    policy_version integer NOT NULL CHECK (policy_version > 0),
    digest char(64) NOT NULL CHECK (digest ~ '^[0-9a-f]{64}$'),
    policy_body jsonb NOT NULL CHECK (jsonb_typeof(policy_body) = 'object'),
    baseline_digest char(64) NOT NULL CHECK (baseline_digest ~ '^[0-9a-f]{64}$'),
    source_pull_number integer NOT NULL CHECK (source_pull_number > 0),
    source_merge_sha char(40) NOT NULL CHECK (source_merge_sha ~ '^[0-9a-f]{40}$'),
    source_path text NOT NULL CHECK (source_path LIKE 'policy-proposals/%.json'),
    activated_by_user_id bigint NOT NULL CHECK (activated_by_user_id > 0),
    activated_by_login text NOT NULL CHECK (activated_by_login <> ''),
    receipt jsonb NOT NULL CHECK (jsonb_typeof(receipt) = 'object'),
    receipt_signature char(64) NOT NULL CHECK (receipt_signature ~ '^[0-9a-f]{64}$'),
    activated_at timestamptz NOT NULL,
    PRIMARY KEY (owner, repository, policy_id, policy_version),
    UNIQUE (owner, repository, digest),
    UNIQUE (owner, repository, source_pull_number, source_path, digest)
);

CREATE INDEX policy_versions_active_lookup_idx
    ON policy_versions (owner, repository, policy_id, policy_version DESC);

CREATE FUNCTION reject_policy_version_mutation() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'policy versions are immutable';
END;
$$;

CREATE TRIGGER policy_versions_immutable
BEFORE UPDATE OR DELETE ON policy_versions
FOR EACH ROW EXECUTE FUNCTION reject_policy_version_mutation();
