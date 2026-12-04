-- acp-migration: additive
-- The billing account a counted build bills to ("vercel:<team id>" or "railway:<workspace id>"), so a
-- project borrows unused allowance only from projects on its own account. Older rows and older
-- releases leave it NULL; a NULL row lends only to builds that also record no account.
ALTER TABLE spend_ledger ADD COLUMN IF NOT EXISTS account TEXT
    CHECK (account IS NULL OR account ~ '^(vercel|railway):[A-Za-z0-9_-]{1,64}$');
CREATE INDEX IF NOT EXISTS spend_ledger_provider_account_day ON spend_ledger (provider, account, budget_day);
