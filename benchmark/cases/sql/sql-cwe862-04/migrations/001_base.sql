CREATE TABLE settings (
  key text PRIMARY KEY,
  value jsonb NOT NULL
);
ALTER TABLE settings ENABLE ROW LEVEL SECURITY;
CREATE POLICY settings_read ON settings FOR SELECT USING (true);
