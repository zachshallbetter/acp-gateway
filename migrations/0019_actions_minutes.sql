-- acp-migration: additive
-- GitHub Actions runs are budgeted by estimated minutes (#149). A counted run on an account with a minutes
-- allowance records that account ("github_actions:<owner>") and its estimate, in Linux-equivalent minutes.
-- Older rows and older releases leave the estimate NULL, and a NULL row adds nothing to a day's minutes.
ALTER TABLE spend_ledger
    ADD COLUMN IF NOT EXISTS estimated_minutes INTEGER CHECK (estimated_minutes IS NULL OR estimated_minutes >= 0),
    DROP CONSTRAINT spend_ledger_account_check,
    ADD CONSTRAINT spend_ledger_account_check CHECK (
        account IS NULL OR account ~ '^(vercel|railway|github_actions):[A-Za-z0-9_-]{1,64}$');
