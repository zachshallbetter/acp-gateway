CREATE TABLE console_oauth_attempts (
    state_hash char(64) PRIMARY KEY CHECK (state_hash ~ '^[0-9a-f]{64}$'),
    browser_binding_hash char(64) NOT NULL CHECK (browser_binding_hash ~ '^[0-9a-f]{64}$'),
    code_verifier_ciphertext bytea NOT NULL
        CHECK (octet_length(code_verifier_ciphertext) BETWEEN 29 AND 512),
    created_at timestamptz NOT NULL,
    expires_at timestamptz NOT NULL,
    CHECK (expires_at > created_at)
);

CREATE INDEX console_oauth_attempt_expiry_idx ON console_oauth_attempts (expires_at);

CREATE TABLE console_sessions (
    session_id_hash char(64) PRIMARY KEY CHECK (session_id_hash ~ '^[0-9a-f]{64}$'),
    github_user_id bigint NOT NULL CHECK (github_user_id > 0),
    github_login text NOT NULL CHECK (github_login <> ''),
    access_token_ciphertext bytea NOT NULL
        CHECK (octet_length(access_token_ciphertext) BETWEEN 29 AND 4096),
    refresh_token_ciphertext bytea NOT NULL
        CHECK (octet_length(refresh_token_ciphertext) BETWEEN 29 AND 4096),
    access_token_expires_at timestamptz NOT NULL,
    refresh_token_expires_at timestamptz NOT NULL,
    created_at timestamptz NOT NULL,
    expires_at timestamptz NOT NULL,
    CHECK (expires_at > created_at),
    CHECK (refresh_token_expires_at > created_at)
);

CREATE INDEX console_session_expiry_idx ON console_sessions (expires_at);
CREATE INDEX console_session_user_idx ON console_sessions (github_user_id, expires_at);
