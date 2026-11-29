-- Context for postgres_fixture.sql: a later migration that fixes tables created there.
BEGIN;
ALTER TABLE pg_audit ADD CONSTRAINT pk_pg_audit PRIMARY KEY (event_id);
CREATE INDEX IF NOT EXISTS ix_pg_invoices_org ON pg_invoices (organization_id);
CREATE INDEX IF NOT EXISTS ix_pg_invoices_project ON pg_invoices USING btree (project_id);
ALTER TABLE pg_invoices ENABLE ROW LEVEL SECURITY;
ALTER TABLE pg_invoices FORCE ROW LEVEL SECURITY;
COMMIT;
