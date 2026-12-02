-- acp-migration: additive
-- An internal runner reports the result of a job it claimed (#158), so ci_reports accepts caller_kind 'runner'.
-- 0009 allowed only lanes, coordinators and the owner, which rolled back every runner's report. Widening the
-- check keeps every existing row valid.
ALTER TABLE ci_reports DROP CONSTRAINT ci_reports_caller_kind_check;
ALTER TABLE ci_reports ADD CONSTRAINT ci_reports_caller_kind_check
    CHECK (caller_kind IN ('lane', 'coordinator', 'owner', 'runner'));
