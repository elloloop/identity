-- 0076_exempt_console_from_agent_revocation.up.sql
--
-- config_json gains a console section (ADR-0023): what the project console
-- lets project owners do. It is read from the developer project's config
-- alone, and only by the console: whether an owner may create a project, be
-- appointed, edit a section or act on a project's users. No agent owner's
-- admission reads it, and no account's sign-in does, so a change to it
-- leaves the project's agent machines and agent authorizations standing.
--
-- 0071 keeps every key it does not name, so until this file console revoked
-- on every change. agent_authority_settings is redefined with console among
-- the settings agent authority does not depend on; nothing else about 0071
-- changes. The function's signature is the same, so it is replaced in place
-- and the trigger that calls it through agent_authority_changes is left
-- alone: no table is locked.
CREATE OR REPLACE FUNCTION agent_authority_settings(config JSONB) RETURNS JSONB LANGUAGE sql IMMUTABLE AS $$
 SELECT CASE WHEN jsonb_typeof(config) <> 'object' THEN config ELSE
  CASE WHEN jsonb_typeof(config->'products') = 'object' THEN jsonb_set(config, '{products}', COALESCE(
   (SELECT jsonb_object_agg(key, CASE WHEN jsonb_typeof(value) = 'object' THEN value - 'branding' ELSE value END) FROM jsonb_each(config->'products')),
   '{}'::jsonb)) ELSE config END
  - ARRAY['accounts','anonymous','branding','console','cors','email_delivery','guardian','phone','tenants']
 END
$$;
