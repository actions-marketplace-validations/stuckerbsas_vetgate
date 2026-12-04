CREATE TABLE accounts (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  name text NOT NULL
);
ALTER TABLE accounts ENABLE ROW LEVEL SECURITY;
CREATE POLICY accounts_iso ON accounts USING (id = current_setting('app.tenant')::uuid);

CREATE TABLE invoices (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id uuid NOT NULL REFERENCES accounts(id),
  total numeric(12,2) NOT NULL
);
CREATE INDEX invoices_tenant_idx ON invoices (tenant_id);
