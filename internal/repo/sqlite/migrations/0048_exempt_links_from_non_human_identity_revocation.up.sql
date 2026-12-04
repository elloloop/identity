-- 0048_exempt_links_from_non_human_identity_revocation.up.sql (sqlite)
--
-- SQLite mirror of postgres 0097. The project's new links settings section
-- joins the sections whose change does not revoke delegated non-human
-- identity grants (ADR-0016): delegation admission never reads the addresses
-- an email or QR code points at. A section not on the list revokes every
-- grant of the project when it changes, so the trigger last written by 0047
-- is replaced with '$.links' added to its lists, which keep every earlier
-- exemption and setting login.source aside.
DROP TRIGGER non_human_identity_delegation_project_policy;
CREATE TRIGGER non_human_identity_delegation_project_policy AFTER UPDATE OF config_json,status ON projects
WHEN json_array_length((SELECT json_group_array(key) FROM (
  SELECT 'status' AS key WHERE OLD.status IS NOT NEW.status
  UNION ALL
  SELECT 'config_json' WHERE NOT (json_type(OLD.config_json)='object' AND json_type(NEW.config_json)='object') AND OLD.config_json IS NOT NEW.config_json
  UNION ALL
  SELECT key FROM (
   SELECT key, type, value FROM json_each((SELECT CASE WHEN json_extract(s.c,'$.login')='{}' THEN json_remove(s.c,'$.login') ELSE s.c END FROM (SELECT json_remove(json_remove(CASE WHEN json_type(OLD.config_json,'$.products')='object' THEN json_set(OLD.config_json,'$.products',(SELECT json_group_object(key,CASE type WHEN 'object' THEN json_remove(value,'$.branding') ELSE value END) FROM json_each(OLD.config_json,'$.products'))) ELSE OLD.config_json END,'$.login.source'),'$.accounts','$.anonymous','$.branding','$.console','$.cooldowns','$.cors','$.email_delivery','$.guardian','$.idv','$.invitations','$.lifetimes','$.links','$.managed_help','$.non_human_identities','$.oidc_provider','$.phone','$.rate_limits','$.retention','$.return_urls','$.saml_idp','$.sessions','$.tenants') AS c) s))
   UNION ALL
   SELECT key, type, value FROM json_each((SELECT CASE WHEN json_extract(s.c,'$.login')='{}' THEN json_remove(s.c,'$.login') ELSE s.c END FROM (SELECT json_remove(json_remove(CASE WHEN json_type(NEW.config_json,'$.products')='object' THEN json_set(NEW.config_json,'$.products',(SELECT json_group_object(key,CASE type WHEN 'object' THEN json_remove(value,'$.branding') ELSE value END) FROM json_each(NEW.config_json,'$.products'))) ELSE NEW.config_json END,'$.login.source'),'$.accounts','$.anonymous','$.branding','$.console','$.cooldowns','$.cors','$.email_delivery','$.guardian','$.idv','$.invitations','$.lifetimes','$.links','$.managed_help','$.non_human_identities','$.oidc_provider','$.phone','$.rate_limits','$.retention','$.return_urls','$.saml_idp','$.sessions','$.tenants') AS c) s))
  ) WHERE json_type(OLD.config_json)='object' AND json_type(NEW.config_json)='object' GROUP BY key HAVING count(*) = 1 OR count(DISTINCT type) > 1 OR count(DISTINCT value) > 1
 ))) > 0
BEGIN
 INSERT INTO audit_events(id,project_id,event_type,actor,target,success,details,occurred_at_ms)
  SELECT lower(hex(randomblob(16))), OLD.id, revoked.event_type, 'system:non_human_identity_delegation_authority', revoked.id, 1,
   json_object('cause','project_settings','owner_id',revoked.owner_id,'changed',json((SELECT json_group_array(key ORDER BY ord, key) FROM (
    SELECT 0 AS ord, 'status' AS key WHERE OLD.status IS NOT NEW.status
    UNION ALL
    SELECT 1, 'config_json' WHERE NOT (json_type(OLD.config_json)='object' AND json_type(NEW.config_json)='object') AND OLD.config_json IS NOT NEW.config_json
    UNION ALL
    SELECT 1, key FROM (
     SELECT key, type, value FROM json_each((SELECT CASE WHEN json_extract(s.c,'$.login')='{}' THEN json_remove(s.c,'$.login') ELSE s.c END FROM (SELECT json_remove(json_remove(CASE WHEN json_type(OLD.config_json,'$.products')='object' THEN json_set(OLD.config_json,'$.products',(SELECT json_group_object(key,CASE type WHEN 'object' THEN json_remove(value,'$.branding') ELSE value END) FROM json_each(OLD.config_json,'$.products'))) ELSE OLD.config_json END,'$.login.source'),'$.accounts','$.anonymous','$.branding','$.console','$.cooldowns','$.cors','$.email_delivery','$.guardian','$.idv','$.invitations','$.lifetimes','$.links','$.managed_help','$.non_human_identities','$.oidc_provider','$.phone','$.rate_limits','$.retention','$.return_urls','$.saml_idp','$.sessions','$.tenants') AS c) s))
     UNION ALL
     SELECT key, type, value FROM json_each((SELECT CASE WHEN json_extract(s.c,'$.login')='{}' THEN json_remove(s.c,'$.login') ELSE s.c END FROM (SELECT json_remove(json_remove(CASE WHEN json_type(NEW.config_json,'$.products')='object' THEN json_set(NEW.config_json,'$.products',(SELECT json_group_object(key,CASE type WHEN 'object' THEN json_remove(value,'$.branding') ELSE value END) FROM json_each(NEW.config_json,'$.products'))) ELSE NEW.config_json END,'$.login.source'),'$.accounts','$.anonymous','$.branding','$.console','$.cooldowns','$.cors','$.email_delivery','$.guardian','$.idv','$.invitations','$.lifetimes','$.links','$.managed_help','$.non_human_identities','$.oidc_provider','$.phone','$.rate_limits','$.retention','$.return_urls','$.saml_idp','$.sessions','$.tenants') AS c) s))
    ) WHERE json_type(OLD.config_json)='object' AND json_type(NEW.config_json)='object' GROUP BY key HAVING count(*) = 1 OR count(DISTINCT type) > 1 OR count(DISTINCT value) > 1
   )))),
   MAX(1,CAST((julianday('now')-2440587.5)*86400000 AS INTEGER))
  FROM (
   SELECT 'non_human_identity_delegation_revoked' AS event_type, a.owner_id, a.id FROM non_human_identity_authorizations a WHERE a.project_id=OLD.id AND a.revoked_at_ms=0
    AND a.owner_id<>''
  ) revoked;
 UPDATE non_human_identity_authorizations SET revoked_at_ms=MAX(1,CAST((julianday('now')-2440587.5)*86400000 AS INTEGER)),revision=revision+1 WHERE project_id=OLD.id AND revoked_at_ms=0;
END;
