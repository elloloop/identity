-- 0099_add_audit_event_request_ids.up.sql
--
-- An audit event records the trace and request id of the request that caused
-- it, so an audit row leads to that request's log lines and trace. Both are
-- empty for an event written outside a request, and for every event written
-- before this migration.
--
-- The columns are added with a constant default, which PostgreSQL stores
-- without rewriting the table; the default stays, since a writer that knows
-- no id leaves the column out.
--
-- Locks: ACCESS EXCLUSIVE on audit_events for the transaction, held only for
-- the catalog change. On a timeout the file rolls back and version 99 is left
-- dirty: `identity migrate force 98`, then `identity migrate` again.
SET LOCAL lock_timeout = '10s';

ALTER TABLE audit_events
    ADD COLUMN trace_id TEXT NOT NULL DEFAULT '',
    ADD COLUMN request_id TEXT NOT NULL DEFAULT '';
