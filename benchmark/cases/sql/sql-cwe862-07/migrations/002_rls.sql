ALTER TABLE projects ENABLE ROW LEVEL SECURITY;
CREATE POLICY projects_ws ON projects USING (workspace_id = current_setting('app.ws')::uuid);
