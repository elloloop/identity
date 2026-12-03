-- 0087_add_tenant_invitation_note.down.sql
--
-- Drops the column. Only the notes themselves are lost; no other column reads
-- them.
SET LOCAL lock_timeout = '10s';

ALTER TABLE tenant_invitations DROP COLUMN note;
