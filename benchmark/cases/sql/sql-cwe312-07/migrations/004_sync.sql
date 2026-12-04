CREATE TABLE sync_state (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  delta_token text,
  page_token text,
  token_type text,
  secret_name text NOT NULL
);
