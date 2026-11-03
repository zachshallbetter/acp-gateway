CREATE TABLE policy_activation_requests (
    owner text NOT NULL CHECK (owner <> ''),
    repository text NOT NULL CHECK (repository <> ''),
    request_id text NOT NULL CHECK (request_id ~ '^[A-Za-z0-9._:-]{16,128}$'),
    request_digest char(64) NOT NULL CHECK (request_digest ~ '^[0-9a-f]{64}$'),
    policy_id text NOT NULL CHECK (policy_id <> ''),
    policy_version integer NOT NULL CHECK (policy_version > 0),
    receipt jsonb NOT NULL CHECK (jsonb_typeof(receipt) = 'object'),
    created_at timestamptz NOT NULL,
    PRIMARY KEY (owner, repository, request_id)
);

CREATE INDEX policy_activation_requests_created_idx
    ON policy_activation_requests (created_at);
