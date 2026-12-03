-- 0089_add_project_webhooks_and_scim_tokens.up.sql
--
-- A project's webhook subscriptions and its SCIM token become its own
-- (ADR-0027), in two control-plane tables keyed by project:
--   - project_webhook_subscriptions: one row per endpoint a project registered.
--     secret_enc is the subscription's signing secret sealed with
--     GATEWAY_PROJECT_SECRETS_KEY to the project and the subscription id, so a
--     row copied to another project or id does not open. event_types is the
--     filter, empty for every type.
--   - project_scim_tokens: at most one per project, holding only the SHA-256
--     digest of the token its identity provider presents.
--
-- Like the project data tables they have row-level security, forced, on
-- app.current_project_id (migration 0016): a query sees and writes only the
-- rows of the project its connection is bound to, on top of every query
-- naming its project. Deleting a project deletes its rows.
--
-- What GATEWAY_WEBHOOK_SUBSCRIPTIONS and GATEWAY_SCIM_BEARER_TOKEN held is
-- moved into these tables by a boot step recorded in upgrade_steps (0088),
-- not here: SQL cannot see the server's environment.
--
-- Locks: CREATE TABLE on new tables; lock_timeout bounds the wait for the
-- projects table the foreign keys reference.
SET LOCAL lock_timeout = '10s';

CREATE TABLE IF NOT EXISTS project_webhook_subscriptions (
    project_id       TEXT   NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    id               TEXT   COLLATE "C" NOT NULL,
    url              TEXT   NOT NULL,
    event_types      TEXT[] NOT NULL DEFAULT '{}',
    secret_enc       TEXT   NOT NULL CONSTRAINT project_webhook_subscriptions_secret_check CHECK (secret_enc <> ''),
    created_at_ms    BIGINT NOT NULL,
    secret_set_at_ms BIGINT NOT NULL,
    PRIMARY KEY (project_id, id)
);

CREATE TABLE IF NOT EXISTS project_scim_tokens (
    project_id    TEXT   PRIMARY KEY REFERENCES projects(id) ON DELETE CASCADE,
    token_sha256  BYTEA  NOT NULL CONSTRAINT project_scim_tokens_digest_check CHECK (octet_length(token_sha256) = 32),
    set_at_ms     BIGINT NOT NULL
);

ALTER TABLE project_webhook_subscriptions ENABLE ROW LEVEL SECURITY;
ALTER TABLE project_webhook_subscriptions FORCE ROW LEVEL SECURITY;
CREATE POLICY project_webhook_subscriptions_project_isolation ON project_webhook_subscriptions
    USING (project_id = current_setting('app.current_project_id', true));

ALTER TABLE project_scim_tokens ENABLE ROW LEVEL SECURITY;
ALTER TABLE project_scim_tokens FORCE ROW LEVEL SECURITY;
CREATE POLICY project_scim_tokens_project_isolation ON project_scim_tokens
    USING (project_id = current_setting('app.current_project_id', true));
