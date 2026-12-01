-- FIXTURE-RULES: DB_RLS_MISSING, DB_NO_PRIMARY_KEY, DB_FK_NO_INDEX, DB_NULLABLE_KEY_COLUMN, DB_REPEATED_COLUMNS, DB_LIST_IN_COLUMN, DB_EXCESSIVE_GRANT, DB_PLAINTEXT_SENSITIVE_COLUMN
-- PostgreSQL. pg_later_migration.sql (same folder, runs later) adds a PK, an index and RLS to tables below.
BEGIN;

CREATE TABLE IF NOT EXISTS pg_orgs (
    id          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    name        text NOT NULL,
    created_at  timestamptz NOT NULL DEFAULT now()
);

-- tenant table with a policy: clean
CREATE TABLE pg_projects (
    id              uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    organization_id uuid NOT NULL REFERENCES pg_orgs(id),
    title           text NOT NULL,
    tag_list        jsonb,
    tags            text[]
);
CREATE INDEX ix_pg_projects_org ON pg_projects (organization_id);
ALTER TABLE pg_projects ENABLE ROW LEVEL SECURITY;
CREATE POLICY pol_pg_projects ON pg_projects USING (organization_id = current_setting('app.org')::uuid);

-- tenant table: RLS and the FK index are added in pg_later_migration.sql
CREATE TABLE pg_invoices (
    id              bigserial PRIMARY KEY,
    organization_id uuid NOT NULL REFERENCES pg_orgs(id),
    project_id      uuid REFERENCES pg_projects(id), -- EXPECT: DB_NULLABLE_KEY_COLUMN
    amount          numeric(12,2) NOT NULL
);

-- tenant table, RLS via a dynamic loop (FOREACH ... EXECUTE format)
CREATE TABLE pg_documents (
    id              uuid PRIMARY KEY,
    organization_id uuid NOT NULL REFERENCES pg_orgs(id),
    body            text
);
CREATE INDEX ix_pg_documents_org ON pg_documents (organization_id);
DO $$
DECLARE t text;
BEGIN
    FOREACH t IN ARRAY ARRAY['pg_documents'] LOOP
        EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', t);
    END LOOP;
END $$;

-- tenant table without any policy while the rest of the schema uses RLS
CREATE TABLE pg_notes ( -- EXPECT: DB_RLS_MISSING, DB_NO_PRIMARY_KEY
    organization_id uuid, -- EXPECT: DB_NULLABLE_KEY_COLUMN
    author_id       uuid REFERENCES pg_orgs(id), -- EXPECT: DB_FK_NO_INDEX, DB_NULLABLE_KEY_COLUMN
    created_at      timestamptz, -- EXPECT: DB_NULLABLE_KEY_COLUMN
    note            text
);

-- PK added later by ALTER in pg_later_migration.sql: clean
CREATE TABLE pg_audit (
    event_id    bigint NOT NULL,
    happened_at timestamptz NOT NULL
);

-- unique index instead of a PK: low but still reported
CREATE TABLE pg_aliases ( -- EXPECT: DB_NO_PRIMARY_KEY
    action  text NOT NULL,
    module  text
);
CREATE UNIQUE INDEX ux_pg_aliases ON pg_aliases (action, module);

-- partition children and CREATE TABLE AS are skipped
CREATE TABLE pg_events_2026 PARTITION OF pg_events FOR VALUES FROM ('2026-01-01') TO ('2027-01-01');
CREATE TEMP TABLE _scratch (x int);

CREATE TABLE pg_contacts (
    id            uuid PRIMARY KEY,
    phone1        varchar(30), -- EXPECT: DB_REPEATED_COLUMNS
    phone2        varchar(30),
    phone3        varchar(30),
    address_line1 text,
    address_line2 text,
    ipv4          inet,
    ipv6          inet,
    role_ids      varchar(500), -- EXPECT: DB_LIST_IN_COLUMN
    member_ids    uuid[],
    recipient_emails varchar(2000), -- EXPECT: DB_LIST_IN_COLUMN
    password      varchar(100), -- EXPECT: DB_PLAINTEXT_SENSITIVE_COLUMN
    password_hash text,
    password_plain text, -- EXPECT: DB_PLAINTEXT_SENSITIVE_COLUMN
    hashed_ssn    text,
    ssn           char(11), -- EXPECT: DB_PLAINTEXT_SENSITIVE_COLUMN
    card_number   varchar(19), -- EXPECT: DB_PLAINTEXT_SENSITIVE_COLUMN
    api_token     text, -- EXPECT: DB_PLAINTEXT_SENSITIVE_COLUMN
    refresh_token bytea,
    delta_token   text,
    token_type    text,
    secret_name   text,
    client_secret text -- bcrypt hash of the client secret
);

GRANT SELECT, INSERT, UPDATE ON pg_projects TO app_user;
GRANT USAGE ON SCHEMA public TO PUBLIC;
GRANT ALL ON pg_invoices TO app_user; -- EXPECT: DB_EXCESSIVE_GRANT
GRANT ALL PRIVILEGES ON ALL TABLES IN SCHEMA public TO PUBLIC; -- EXPECT: DB_EXCESSIVE_GRANT
GRANT SELECT ON pg_contacts TO PUBLIC; -- EXPECT: DB_EXCESSIVE_GRANT
GRANT ALL ON SEQUENCE pg_invoices_id_seq TO app_user;
GRANT postgres TO app_user; -- EXPECT: DB_EXCESSIVE_GRANT
GRANT pg_read_all_data TO reporting;
ALTER ROLE app_user WITH SUPERUSER; -- EXPECT: DB_EXCESSIVE_GRANT
INSERT INTO pg_orgs (name) VALUES ('CREATE TABLE fake (organization_id uuid)');

COMMIT;
