-- acp-migration: additive
-- Local gate results reported for an exact commit (#150). ACP verifies the caller's scope and that the commit
-- is the branch head; it cannot verify the run itself, so each row records who reported it. Append-only: the
-- one change allowed is recording, once, the check run ACP posted for the row. No running release reads or
-- writes this table, so it is unaffected.
CREATE TABLE ci_reports (
    record_key text PRIMARY KEY CHECK (record_key ~ '^[0-9a-f]{64}$'),
    resource_owner text NOT NULL CHECK (length(resource_owner) BETWEEN 1 AND 100),
    resource_name text NOT NULL CHECK (length(resource_name) BETWEEN 1 AND 100),
    ref text NOT NULL CHECK (ref LIKE 'refs/heads/%' AND length(ref) <= 256),
    sha text NOT NULL CHECK (sha ~ '^[0-9a-f]{40}([0-9a-f]{24})?$'),
    command text NOT NULL CHECK (length(command) BETWEEN 1 AND 512),
    exit_code integer NOT NULL CHECK (exit_code BETWEEN 0 AND 255),
    duration_seconds double precision NOT NULL CHECK (duration_seconds >= 0 AND duration_seconds <= 86400),
    log_sha256 text NOT NULL CHECK (log_sha256 ~ '^[0-9a-f]{64}$'),
    machine_id text NOT NULL CHECK (length(machine_id) BETWEEN 1 AND 128),
    receipt_id text CHECK (receipt_id IS NULL OR length(receipt_id) BETWEEN 1 AND 128),
    caller_kind text NOT NULL CHECK (caller_kind IN ('lane', 'coordinator', 'owner')),
    caller_id text NOT NULL CHECK (length(caller_id) BETWEEN 1 AND 128),
    check_run_id bigint CHECK (check_run_id IS NULL OR check_run_id > 0),
    created_at timestamptz NOT NULL
);

CREATE INDEX ci_reports_commit_idx ON ci_reports (resource_owner, resource_name, sha);

CREATE FUNCTION ci_reports_append_only() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP = 'UPDATE' AND OLD.check_run_id IS NULL AND NEW.check_run_id IS NOT NULL
            AND ROW(NEW.record_key, NEW.resource_owner, NEW.resource_name, NEW.ref, NEW.sha, NEW.command,
                    NEW.exit_code, NEW.duration_seconds, NEW.log_sha256, NEW.machine_id, NEW.receipt_id,
                    NEW.caller_kind, NEW.caller_id, NEW.created_at)
                IS NOT DISTINCT FROM
                ROW(OLD.record_key, OLD.resource_owner, OLD.resource_name, OLD.ref, OLD.sha, OLD.command,
                    OLD.exit_code, OLD.duration_seconds, OLD.log_sha256, OLD.machine_id, OLD.receipt_id,
                    OLD.caller_kind, OLD.caller_id, OLD.created_at) THEN
        RETURN NEW;
    END IF;
    RAISE EXCEPTION 'ci_reports is append-only: only an unset check_run_id may be recorded';
END;
$$;

CREATE TRIGGER ci_reports_append_only
    BEFORE UPDATE OR DELETE ON ci_reports
    FOR EACH ROW EXECUTE FUNCTION ci_reports_append_only();

CREATE FUNCTION ci_reports_no_truncate() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'ci_reports is append-only';
END;
$$;

CREATE TRIGGER ci_reports_no_truncate
    BEFORE TRUNCATE ON ci_reports
    FOR EACH STATEMENT EXECUTE FUNCTION ci_reports_no_truncate();
