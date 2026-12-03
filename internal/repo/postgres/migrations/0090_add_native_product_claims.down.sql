-- 0090_add_native_product_claims.down.sql
--
-- Drops the claims. A server that has the table routes native sign-ins by
-- them; one that does not routes by project id alone, so a product selector
-- stops resolving until it is claimed again.
SET LOCAL lock_timeout = '10s';

DROP TABLE IF EXISTS native_product_claims;
