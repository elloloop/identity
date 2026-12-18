-- 0099_add_audit_event_request_ids.down.sql
SET LOCAL lock_timeout = '10s';

ALTER TABLE audit_events
    DROP COLUMN request_id,
    DROP COLUMN trace_id;
