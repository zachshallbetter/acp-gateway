-- acp-migration: additive
-- A CI failure the runner caused can be set aside by the owner or the repository's coordinator (#256). ci_reports
-- stays append-only, so the failure keeps its row and this table records who set it aside, when and why. A row here
-- never counts as a pass: it only lets the gate's next result be recorded, under its own key. Append-only, one row
-- per result, and only for a result that failed. No running release reads or writes this table.
CREATE TABLE ci_result_set_asides (
    record_key text PRIMARY KEY REFERENCES ci_reports (record_key),
    resource_owner text NOT NULL CHECK (length(resource_owner) BETWEEN 1 AND 100),
    resource_name text NOT NULL CHECK (length(resource_name) BETWEEN 1 AND 100),
    reason text NOT NULL CHECK (length(reason) BETWEEN 10 AND 500),
    caller_kind text NOT NULL CHECK (caller_kind IN ('coordinator', 'owner')),
    caller_id text NOT NULL CHECK (length(caller_id) BETWEEN 1 AND 128),
    created_at timestamptz NOT NULL
);

CREATE INDEX ci_result_set_asides_repository_idx ON ci_result_set_asides (resource_owner, resource_name);

CREATE FUNCTION ci_result_set_asides_failures_only() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM ci_reports WHERE record_key = NEW.record_key AND exit_code <> 0
                   AND resource_owner = NEW.resource_owner AND resource_name = NEW.resource_name) THEN
        RAISE EXCEPTION 'only a failed result of the same repository can be set aside';
    END IF;
    RETURN NEW;
END;
$$;

CREATE TRIGGER ci_result_set_asides_failures_only
    BEFORE INSERT ON ci_result_set_asides
    FOR EACH ROW EXECUTE FUNCTION ci_result_set_asides_failures_only();

CREATE FUNCTION ci_result_set_asides_append_only() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'ci_result_set_asides is append-only';
END;
$$;

CREATE TRIGGER ci_result_set_asides_append_only
    BEFORE UPDATE OR DELETE ON ci_result_set_asides
    FOR EACH ROW EXECUTE FUNCTION ci_result_set_asides_append_only();

CREATE TRIGGER ci_result_set_asides_no_truncate
    BEFORE TRUNCATE ON ci_result_set_asides
    FOR EACH STATEMENT EXECUTE FUNCTION ci_result_set_asides_append_only();
