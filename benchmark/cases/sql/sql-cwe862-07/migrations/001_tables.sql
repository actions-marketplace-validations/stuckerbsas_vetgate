CREATE TABLE projects (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  workspace_id uuid NOT NULL,
  name text NOT NULL
);
CREATE INDEX projects_ws_idx ON projects (workspace_id);
