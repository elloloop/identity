-- 0089_add_native_product_claims.up.sql
--
-- Which project holds each native product selector. A native client names the
-- product it signs in for, and the selector routes the sign-in to a project.
-- It used to be one server-wide setting, GATEWAY_NATIVE_OAUTH_PRODUCT_PROJECTS;
-- it is now a claim in the control plane, which only the operator makes.
--
-- The primary key makes a selector one project's, however many replicas claim
-- it together. Selectors are stored lower-cased and never empty.
--
-- Like the other control-plane tables it has no row-level security: it holds
-- no project's data, and the sign-in that reads it does not yet know its
-- project. A new table takes no lock on an existing one.
SET LOCAL lock_timeout = '10s';

CREATE TABLE IF NOT EXISTS native_product_claims (
    product        TEXT   PRIMARY KEY CHECK (product <> '' AND product = lower(product)),
    project_id     TEXT   NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    claimed_at_ms  BIGINT NOT NULL
);

CREATE INDEX IF NOT EXISTS native_product_claims_project_idx
    ON native_product_claims (project_id);
