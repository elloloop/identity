-- 0076_exempt_console_from_agent_revocation.down.sql
--
-- Restores 0071's agent_authority_settings, under which a change to the
-- console section revokes the project's agent machines and agent
-- authorizations like any key 0071 does not name. Nothing is revoked by the
-- down migration itself.
CREATE OR REPLACE FUNCTION agent_authority_settings(config JSONB) RETURNS JSONB LANGUAGE sql IMMUTABLE AS $$
 SELECT CASE WHEN jsonb_typeof(config) <> 'object' THEN config ELSE
  CASE WHEN jsonb_typeof(config->'products') = 'object' THEN jsonb_set(config, '{products}', COALESCE(
   (SELECT jsonb_object_agg(key, CASE WHEN jsonb_typeof(value) = 'object' THEN value - 'branding' ELSE value END) FROM jsonb_each(config->'products')),
   '{}'::jsonb)) ELSE config END
  - ARRAY['accounts','anonymous','branding','cors','email_delivery','guardian','phone','tenants']
 END
$$;
