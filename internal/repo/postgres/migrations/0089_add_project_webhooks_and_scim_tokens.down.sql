-- 0089_add_project_webhooks_and_scim_tokens.down.sql
--
-- Drops every project's webhook subscriptions and SCIM token, and the
-- records that the environment's were imported, so upgrading again imports
-- GATEWAY_WEBHOOK_SUBSCRIPTIONS and GATEWAY_SCIM_BEARER_TOKEN afresh.
-- Identity providers and subscribers are refused until they are set again.
SET LOCAL lock_timeout = '10s';

DROP TABLE IF EXISTS project_scim_tokens;
DROP TABLE IF EXISTS project_webhook_subscriptions;
DELETE FROM upgrade_steps WHERE name IN ('webhook_subscriptions_from_environment', 'scim_token_from_environment');
