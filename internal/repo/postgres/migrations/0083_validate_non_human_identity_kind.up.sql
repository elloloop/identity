-- 0083_validate_non_human_identity_kind.up.sql
--
-- Finishes what 0082 started on users.kind: builds the partial index the
-- default human-only directory count reads, and validates the three checks
-- 0082 added NOT VALID.
--
-- The index is the one 0038 built for the account list, dropped by 0082,
-- under its new name and with the new value in its predicate, which a
-- predicate cannot be altered to carry. Keeping the count index-only is the
-- reason it exists: kind is otherwise a heap filter on the directory index
-- that excludes anonymous accounts. The build takes SHARE on users, which
-- blocks writes for its duration, and runs here, apart from 0082's ACCESS
-- EXCLUSIVE locks, so that those are not held through it. CREATE INDEX
-- CONCURRENTLY cannot run in a migration's transaction.
--
-- VALIDATE CONSTRAINT scans users under SHARE UPDATE EXCLUSIVE, which does
-- not block reads or writes. 0038 never validated its three checks, so the
-- first scan of every row against them happens here. The checks have been
-- enforced for every write since they were added, and 0082 labelled a row
-- non-human only where it had an owner, so no row can fail them; a failure
-- means the table was edited by hand, and the file rolls back and leaves
-- version 83 dirty: `identity migrate force 82`, repair the rows named in the
-- error, then `identity migrate` again.
SET LOCAL lock_timeout = '10s';

CREATE INDEX users_project_created_id_human_idx
    ON users (project_id, created_at_ms, id)
    WHERE NOT is_anonymous AND kind <> 'non_human';

ALTER TABLE users VALIDATE CONSTRAINT users_kind_check;
ALTER TABLE users VALIDATE CONSTRAINT users_non_human_identity_owner_check;
ALTER TABLE users VALIDATE CONSTRAINT users_non_human_identity_pending_owner_check;
