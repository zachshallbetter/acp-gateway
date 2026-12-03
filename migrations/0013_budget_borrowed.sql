-- acp-migration: additive
-- A Vercel or Railway build past its project's own budget may borrow allowance the service's other
-- projects left unused today, and is recorded as BUDGET_BORROWED so borrowing is counted and capped.
-- Older releases never insert it, so every existing row and insert still satisfies the widened check.
ALTER TABLE spend_ledger
    DROP CONSTRAINT spend_ledger_reason_code_check,
    ADD CONSTRAINT spend_ledger_reason_code_check CHECK (reason_code IN (
        'WITHIN_BUDGET', 'GRANT_APPLIED', 'NO_HOSTED_BUILD', 'PRIORITY_GRANTED', 'BUDGET_BORROWED'
    ));
