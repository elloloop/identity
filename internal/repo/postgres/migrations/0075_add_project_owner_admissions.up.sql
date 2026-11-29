-- 0075_add_project_owner_admissions.up.sql
--
-- An operator may make someone the owner of a project they did not create
-- (ADR-0023). Two of the ways wait on the person, and this table holds the
-- appointment until they act:
--   - invitation: an account invitation of the developer project was mailed
--     to the address. user_id is the developer account it sets up and
--     invitation_id the user_invitations row whose link redeems it; it stops
--     being redeemable at expires_at_ms.
--   - verified_email: a claim. The first developer account that proves the
--     address takes it. It names no account and does not expire.
-- Redeeming either deletes the row and inserts the project_members row in one
-- transaction, so an appointment is spent exactly once.
--
-- Like project_members it is a governance table with no row-level security
-- (0016): a claim is found by its address across projects, which no single
-- project's scope could serve. Its rows go with the project or the account
-- they name. One appointment per project, method and address: appointing
-- again replaces it. The claim index serves the lookup every console call
-- makes for its caller's address; the user index serves redeeming an
-- account's invitations and the cascade when an account is deleted; the
-- invitation index serves the check AcceptInvitation makes.
--
-- Locks: CREATE TABLE with REFERENCES takes SHARE ROW EXCLUSIVE on projects
-- and users while it adds the foreign-key triggers, blocking writes to them,
-- not reads, for as long as the catalog change takes. lock_timeout bounds
-- the wait to acquire them, as in 0072. On a timeout the file rolls back and
-- version 75 is left dirty: `identity migrate force` to the version applied
-- before it, then `identity migrate` again.
SET LOCAL lock_timeout = '10s';

CREATE TABLE IF NOT EXISTS project_owner_admissions (
    id             TEXT   PRIMARY KEY,
    project_id     TEXT   NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    method         TEXT   NOT NULL CHECK (method IN ('invitation','verified_email')),
    email          TEXT   NOT NULL CHECK (email <> ''),
    user_id        TEXT   REFERENCES users(id) ON DELETE CASCADE,
    invitation_id  TEXT   NOT NULL DEFAULT '',
    expires_at_ms  BIGINT NOT NULL DEFAULT 0,
    created_at_ms  BIGINT NOT NULL,
    CHECK ((method = 'invitation') = (user_id IS NOT NULL)),
    CHECK ((method = 'invitation') = (invitation_id <> '')),
    CHECK ((method = 'invitation') = (expires_at_ms > 0))
);
CREATE UNIQUE INDEX IF NOT EXISTS project_owner_admissions_address_idx
    ON project_owner_admissions (project_id, method, lower(email));
CREATE INDEX IF NOT EXISTS project_owner_admissions_claim_idx
    ON project_owner_admissions (lower(email)) WHERE method = 'verified_email';
CREATE INDEX IF NOT EXISTS project_owner_admissions_user_idx
    ON project_owner_admissions (user_id) WHERE user_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS project_owner_admissions_invitation_idx
    ON project_owner_admissions (invitation_id) WHERE invitation_id <> '';
