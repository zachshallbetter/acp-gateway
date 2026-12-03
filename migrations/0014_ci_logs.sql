-- acp-migration: additive
-- Where each CI result's log is kept (#160). A runner or reporter uploads the log through ACP; ACP checks it against
-- the result's log_sha256, redacts anything shaped like a credential, and stores it in a private Vercel Blob store
-- that deletes it after the retention (30 days). One row per result, written once: ci_reports stays append-only and
-- this table is too. expires_at is when the store deletes the blob; a read after it reports the log as expired.
-- No running release reads or writes this table.
CREATE TABLE ci_logs (
    record_key text PRIMARY KEY REFERENCES ci_reports (record_key),
    resource_owner text NOT NULL CHECK (length(resource_owner) BETWEEN 1 AND 100),
    resource_name text NOT NULL CHECK (length(resource_name) BETWEEN 1 AND 100),
    url text NOT NULL CHECK (url ~ '^https://[a-z0-9]+\.private\.blob\.vercel-storage\.com/' AND length(url) <= 512),
    stored_sha256 text NOT NULL CHECK (stored_sha256 ~ '^[0-9a-f]{64}$'),
    stored_bytes integer NOT NULL CHECK (stored_bytes >= 0),
    raw_bytes integer NOT NULL CHECK (raw_bytes >= 0),
    redactions integer NOT NULL CHECK (redactions >= 0),
    uploaded_at timestamptz NOT NULL,
    expires_at timestamptz NOT NULL CHECK (expires_at > uploaded_at)
);

CREATE INDEX ci_logs_repository_idx ON ci_logs (resource_owner, resource_name, uploaded_at);

CREATE FUNCTION ci_logs_append_only() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'ci_logs is append-only';
END;
$$;

CREATE TRIGGER ci_logs_append_only
    BEFORE UPDATE OR DELETE ON ci_logs
    FOR EACH ROW EXECUTE FUNCTION ci_logs_append_only();

CREATE TRIGGER ci_logs_no_truncate
    BEFORE TRUNCATE ON ci_logs
    FOR EACH STATEMENT EXECUTE FUNCTION ci_logs_append_only();
