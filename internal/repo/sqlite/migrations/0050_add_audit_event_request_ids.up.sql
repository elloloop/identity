-- 0050_add_audit_event_request_ids.up.sql
--
-- An audit event records the trace and request id of the request that caused
-- it, so an audit row leads to that request's log lines and trace. Both are
-- empty for an event written outside a request, and for every event written
-- before this migration.
ALTER TABLE audit_events ADD COLUMN trace_id TEXT NOT NULL DEFAULT '';
ALTER TABLE audit_events ADD COLUMN request_id TEXT NOT NULL DEFAULT '';
