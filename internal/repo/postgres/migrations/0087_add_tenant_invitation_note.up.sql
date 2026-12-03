-- 0087_add_tenant_invitation_note.up.sql
--
-- note is the line an inviter wrote for the invitee. The service validates it
-- before it is stored (plain text, one line, bounded), and the invitation
-- email and GetTenantInvitation show it, escaped, labelled as the inviter's
-- own words. Every invitation that exists gets '', which is "no note", and a
-- managed account's set-up link never carries one.
--
-- The column is added with a constant default, which PostgreSQL stores in the
-- catalog without rewriting the table. The ALTER takes an ACCESS EXCLUSIVE
-- lock on tenant_invitations that lasts for the file, a catalog change only;
-- lock_timeout bounds the wait to acquire it, as in 0084.
SET LOCAL lock_timeout = '10s';

ALTER TABLE tenant_invitations ADD COLUMN note TEXT NOT NULL DEFAULT '';
