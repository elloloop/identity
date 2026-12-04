-- 0092_exempt_policy_settings_from_delegation_revocation.up.sql
--
-- The project's sessions, lifetimes and cooldowns settings sections (per-project
-- sign-in lifetimes, link and code lifetimes, and message cooldowns) join the
-- sections whose change does not revoke delegated non-human identity grants
-- (ADR-0016): delegation admission never reads them, and the end of a
-- delegation is stored when it is approved, so a longer session lifetime
-- cannot extend it and a shorter one only ends it sooner. A section not on that
-- list revokes every grant of the project when it changes, so the list in
-- non_human_identity_delegation_authority_settings, last written by 0091, is
-- replaced with 'cooldowns', 'lifetimes' and 'sessions' added. The function is
-- replaced whole, so the list keeps every exemption the migrations before this
-- one wrote.
--
-- A change to login.source alone is ignored too. The source only names where a
-- login value the project leaves unset comes from, which delegation admission
-- never reads, and the host-default adoption step writes it into every existing
-- project: counting it would revoke every active grant on the first boot. The
-- login section otherwise still revokes, like products' branding, only the key
-- is set aside; a login object left empty compares as an absent one.
--
-- Locks: CREATE OR REPLACE FUNCTION only. lock_timeout bounds the wait for the
-- catalog lock. On a timeout, or any failure, the file rolls back and version
-- 92 is left dirty: `identity migrate force 91`, then `identity migrate` again.
SET LOCAL lock_timeout = '10s';

CREATE OR REPLACE FUNCTION non_human_identity_delegation_authority_settings(config JSONB) RETURNS JSONB LANGUAGE sql IMMUTABLE AS $$
 SELECT CASE WHEN jsonb_typeof(config) <> 'object' THEN config ELSE
  (SELECT CASE WHEN jsonb_typeof(p->'login') = 'object' THEN
    CASE WHEN (p->'login') - 'source' = '{}'::jsonb THEN p - 'login' ELSE jsonb_set(p, '{login}', (p->'login') - 'source') END
   ELSE p END
   - ARRAY['accounts','anonymous','branding','console','cooldowns','cors','email_delivery','guardian','idv','invitations','lifetimes','managed_help','non_human_identities','oidc_provider','phone','rate_limits','retention','return_urls','sessions','tenants']
   FROM (SELECT CASE WHEN jsonb_typeof(config->'products') = 'object' THEN jsonb_set(config, '{products}', COALESCE(
    (SELECT jsonb_object_agg(key, CASE WHEN jsonb_typeof(value) = 'object' THEN value - 'branding' ELSE value END) FROM jsonb_each(config->'products')),
    '{}'::jsonb)) ELSE config END AS p) products)
 END
$$;
