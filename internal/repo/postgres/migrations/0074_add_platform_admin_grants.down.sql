-- 0074_add_platform_admin_grants.down.sql
--
-- Restores the empty platform_admins table of 0013 and drops the grants. No
-- account is a platform admin after a rollback; the operator acts with the
-- admin secret alone, as before.
SET LOCAL lock_timeout = '10s';

DROP TABLE IF EXISTS platform_admin_grants;

CREATE TABLE IF NOT EXISTS platform_admins (
    id               TEXT PRIMARY KEY,
    email            TEXT NOT NULL,
    password_hash    TEXT NOT NULL DEFAULT '',
    totp_required    BOOLEAN NOT NULL DEFAULT FALSE,
    status           TEXT NOT NULL DEFAULT 'active'
                        CHECK (status IN ('active','suspended')),
    created_at_ms    BIGINT NOT NULL,
    last_login_at_ms BIGINT NOT NULL DEFAULT 0
);
CREATE UNIQUE INDEX IF NOT EXISTS platform_admins_email_uidx
    ON platform_admins (lower(email));
CREATE INDEX IF NOT EXISTS platform_admins_status_idx
    ON platform_admins (status);
