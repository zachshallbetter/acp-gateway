CREATE TABLE console_project_roles (
    repository_id bigint NOT NULL CHECK (repository_id > 0),
    repository_owner text NOT NULL CHECK (repository_owner <> ''),
    repository_name text NOT NULL CHECK (repository_name <> ''),
    github_user_id bigint NOT NULL CHECK (github_user_id > 0),
    github_login text NOT NULL CHECK (github_login <> ''),
    role text NOT NULL CHECK (role IN (
        'project_owner', 'project_policy_maintainer', 'exception_approver', 'audit_reader'
    )),
    granted_by_user_id bigint NOT NULL CHECK (granted_by_user_id > 0),
    granted_by_login text NOT NULL CHECK (granted_by_login <> ''),
    created_at timestamptz NOT NULL,
    revoked_at timestamptz,
    revoked_by_user_id bigint,
    revoked_by_login text,
    PRIMARY KEY (repository_id, github_user_id, role),
    CHECK ((revoked_at IS NULL) = (revoked_by_user_id IS NULL)),
    CHECK ((revoked_at IS NULL) = (revoked_by_login IS NULL)),
    CHECK (revoked_by_user_id IS NULL OR revoked_by_user_id > 0),
    CHECK (revoked_by_login IS NULL OR revoked_by_login <> '')
);

CREATE INDEX console_project_roles_user_idx
    ON console_project_roles (github_user_id, repository_id)
    WHERE revoked_at IS NULL;

CREATE INDEX console_project_roles_repository_idx
    ON console_project_roles (repository_id, role, github_user_id)
    WHERE revoked_at IS NULL;
