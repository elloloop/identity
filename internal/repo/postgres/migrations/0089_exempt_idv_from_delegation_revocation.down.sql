-- 0089_exempt_idv_from_delegation_revocation.down.sql
--
-- Restores the list as 0085 wrote it: a change to idv revokes the project's
-- delegated grants again.
SET LOCAL lock_timeout = '10s';

CREATE OR REPLACE FUNCTION non_human_identity_delegation_authority_settings(config JSONB) RETURNS JSONB LANGUAGE sql IMMUTABLE AS $$
 SELECT CASE WHEN jsonb_typeof(config) <> 'object' THEN config ELSE
  CASE WHEN jsonb_typeof(config->'products') = 'object' THEN jsonb_set(config, '{products}', COALESCE(
   (SELECT jsonb_object_agg(key, CASE WHEN jsonb_typeof(value) = 'object' THEN value - 'branding' ELSE value END) FROM jsonb_each(config->'products')),
   '{}'::jsonb)) ELSE config END
  - ARRAY['accounts','anonymous','branding','console','cors','email_delivery','guardian','non_human_identities','oidc_provider','phone','tenants']
 END
$$;
