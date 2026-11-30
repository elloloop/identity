-- 0085_add_oidc_provider.down.sql
--
-- Drops the OpenID Connect provider's store with every row: registered
-- clients, pending and issued authorizations, and consents. Access tokens
-- already issued stop working, since userinfo reads them from these rows.
-- Export what an audit needs first. The delegation settings list goes back
-- to 0082's, without oidc_provider.
SET LOCAL lock_timeout = '10s';

DROP TABLE IF EXISTS oidc_consents;
DROP TABLE IF EXISTS oidc_authorizations;
DROP TABLE IF EXISTS oidc_clients;

CREATE OR REPLACE FUNCTION non_human_identity_delegation_authority_settings(config JSONB) RETURNS JSONB LANGUAGE sql IMMUTABLE AS $$
 SELECT CASE WHEN jsonb_typeof(config) <> 'object' THEN config ELSE
  CASE WHEN jsonb_typeof(config->'products') = 'object' THEN jsonb_set(config, '{products}', COALESCE(
   (SELECT jsonb_object_agg(key, CASE WHEN jsonb_typeof(value) = 'object' THEN value - 'branding' ELSE value END) FROM jsonb_each(config->'products')),
   '{}'::jsonb)) ELSE config END
  - ARRAY['accounts','anonymous','branding','console','cors','email_delivery','guardian','non_human_identities','phone','tenants']
 END
$$;
