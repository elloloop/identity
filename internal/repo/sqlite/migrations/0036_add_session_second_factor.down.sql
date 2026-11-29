-- 0036_add_session_second_factor.down.sql
ALTER TABLE sessions
    DROP COLUMN second_factor;
