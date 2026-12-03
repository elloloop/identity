-- 0089_add_project_webhooks_and_scim_tokens.down.sql
--
-- Drops every project's webhook subscriptions and SCIM token. Identity
-- providers and subscribers are refused until they are set again, and the
-- boot steps that imported them from the environment stay recorded in
-- upgrade_steps, so they do not run again on their own: delete their rows
-- (webhook_subscriptions_from_environment, scim_token_from_environment) to
-- import once more.
SET LOCAL lock_timeout = '10s';

DROP TABLE IF EXISTS project_scim_tokens;
DROP TABLE IF EXISTS project_webhook_subscriptions;
