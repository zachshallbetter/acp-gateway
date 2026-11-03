CREATE TABLE owner_override_grants (
    authorization_id text PRIMARY KEY,
    idempotency_key char(64) NOT NULL UNIQUE CHECK (idempotency_key ~ '^[0-9a-f]{64}$'),
    resource_owner text NOT NULL,
    resource_name text NOT NULL,
    canonical_remote text NOT NULL,
    ref_pattern text NOT NULL,
    environment text NOT NULL CHECK (environment IN ('preview', 'staging', 'production')),
    actions text[] NOT NULL CHECK (cardinality(actions) > 0 AND array_position(actions, '') IS NULL),
    max_uses integer NOT NULL CHECK (max_uses > 0 AND max_uses <= 100),
    uses integer NOT NULL DEFAULT 0 CHECK (uses >= 0 AND uses <= max_uses),
    authorized_by text NOT NULL,
    reason text NOT NULL,
    grant_signature char(64) NOT NULL CHECK (grant_signature ~ '^[0-9a-f]{64}$'),
    created_at timestamptz NOT NULL,
    expires_at timestamptz NOT NULL,
    revoked_at timestamptz,
    CHECK (expires_at > created_at)
);

CREATE INDEX owner_override_grants_scope_idx
    ON owner_override_grants (resource_owner, resource_name, environment, expires_at)
    WHERE revoked_at IS NULL;
