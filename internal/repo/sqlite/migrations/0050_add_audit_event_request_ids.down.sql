-- 0050_add_audit_event_request_ids.down.sql
ALTER TABLE audit_events DROP COLUMN request_id;
ALTER TABLE audit_events DROP COLUMN trace_id;
