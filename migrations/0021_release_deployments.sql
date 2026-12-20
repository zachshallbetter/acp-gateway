-- acp-migration: additive
-- The Vercel deployments ACP made from a published release (#258). Each took no production traffic when it was made.
-- Moving traffic forward to a deployment needs its row here, so ACP promotes only files it checked itself. Vercel's
-- own metadata cannot show that: anyone with a Vercel token can write it. Append-only. No running release reads or
-- writes this table.
CREATE TABLE release_deployments (
    deployment_id text PRIMARY KEY CHECK (deployment_id ~ '^dpl_[A-Za-z0-9]{1,64}$'),
    project_id text NOT NULL CHECK (length(project_id) BETWEEN 1 AND 100),
    resource_owner text NOT NULL CHECK (length(resource_owner) BETWEEN 1 AND 100),
    resource_name text NOT NULL CHECK (length(resource_name) BETWEEN 1 AND 100),
    tag text NOT NULL CHECK (length(tag) BETWEEN 1 AND 64),
    sha text NOT NULL CHECK (sha ~ '^([0-9a-f]{40}|[0-9a-f]{64})$'),
    manifest_sha256 text NOT NULL CHECK (manifest_sha256 ~ '^[0-9a-f]{64}$'),
    archive_sha256 text NOT NULL CHECK (archive_sha256 ~ '^[0-9a-f]{64}$'),
    request_id text NOT NULL CHECK (length(request_id) BETWEEN 1 AND 64),
    caller_kind text NOT NULL CHECK (caller_kind IN ('coordinator', 'owner')),
    caller_id text NOT NULL CHECK (length(caller_id) BETWEEN 1 AND 128),
    created_at timestamptz NOT NULL
);

CREATE INDEX release_deployments_project_idx ON release_deployments (project_id, created_at DESC);

CREATE FUNCTION release_deployments_append_only() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'release_deployments is append-only';
END;
$$;

CREATE TRIGGER release_deployments_append_only
    BEFORE UPDATE OR DELETE ON release_deployments
    FOR EACH ROW EXECUTE FUNCTION release_deployments_append_only();

CREATE TRIGGER release_deployments_no_truncate
    BEFORE TRUNCATE ON release_deployments
    FOR EACH STATEMENT EXECUTE FUNCTION release_deployments_append_only();
