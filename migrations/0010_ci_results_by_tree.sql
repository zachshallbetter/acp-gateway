-- acp-migration: additive
-- CI results keyed by what was tested, not where (#163): a pass is identified by the commit's tree, the gate's name
-- and a digest of the declared toolchain, so a squash merge or a rebase with the same tree reuses it and a toolchain
-- change does not. A result is reported by an agent (`acp gate`) or run by an internal runner for a queued job (#158).
-- Existing rows (none in production when this shipped) keep their keys and leave the new columns empty. The
-- append-only trigger is rebuilt so the new columns are protected like the rest.
ALTER TABLE ci_reports
    ADD COLUMN tree_sha text CHECK (tree_sha IS NULL OR tree_sha ~ '^[0-9a-f]{40}([0-9a-f]{24})?$'),
    ADD COLUMN gate_name text CHECK (gate_name IS NULL OR gate_name ~ '^[a-z0-9][a-z0-9_-]{0,39}$'),
    ADD COLUMN toolchain_digest text CHECK (toolchain_digest IS NULL OR toolchain_digest ~ '^[0-9a-f]{64}$'),
    ADD COLUMN source text NOT NULL DEFAULT 'reported' CHECK (source IN ('reported', 'run')),
    ADD COLUMN job_id text CHECK (job_id IS NULL OR length(job_id) BETWEEN 1 AND 64);

CREATE INDEX ci_reports_tree_idx ON ci_reports (resource_owner, resource_name, tree_sha, gate_name);

CREATE OR REPLACE FUNCTION ci_reports_append_only() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP = 'UPDATE' AND OLD.check_run_id IS NULL AND NEW.check_run_id IS NOT NULL
            AND ROW(NEW.record_key, NEW.resource_owner, NEW.resource_name, NEW.ref, NEW.sha, NEW.command,
                    NEW.exit_code, NEW.duration_seconds, NEW.log_sha256, NEW.machine_id, NEW.receipt_id,
                    NEW.caller_kind, NEW.caller_id, NEW.created_at, NEW.tree_sha, NEW.gate_name,
                    NEW.toolchain_digest, NEW.source, NEW.job_id)
                IS NOT DISTINCT FROM
                ROW(OLD.record_key, OLD.resource_owner, OLD.resource_name, OLD.ref, OLD.sha, OLD.command,
                    OLD.exit_code, OLD.duration_seconds, OLD.log_sha256, OLD.machine_id, OLD.receipt_id,
                    OLD.caller_kind, OLD.caller_id, OLD.created_at, OLD.tree_sha, OLD.gate_name,
                    OLD.toolchain_digest, OLD.source, OLD.job_id) THEN
        RETURN NEW;
    END IF;
    RAISE EXCEPTION 'ci_reports is append-only: only an unset check_run_id may be recorded';
END;
$$;
