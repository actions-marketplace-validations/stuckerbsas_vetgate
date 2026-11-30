-- FIXTURE-RULES: MIGRATION_DESTRUCTIVE
-- statements that delete data (low, escalated by the hook when just added)
CREATE TABLE orders (id uuid PRIMARY KEY, note text);
ALTER TABLE orders DROP COLUMN note; -- EXPECT: MIGRATION_DESTRUCTIVE
DROP TABLE legacy_orders; -- EXPECT: MIGRATION_DESTRUCTIVE
TRUNCATE TABLE audit_log; -- EXPECT: MIGRATION_DESTRUCTIVE
DELETE FROM sessions; -- EXPECT: MIGRATION_DESTRUCTIVE
ALTER TABLE orders ALTER COLUMN id TYPE bigint USING 0; -- EXPECT: MIGRATION_DESTRUCTIVE
-- safe: re-create script and scoped delete
DROP TABLE IF EXISTS orders;
DELETE FROM sessions WHERE expires_at < now();
SELECT 'DROP TABLE users' AS text;
