CREATE TABLE saved_cards (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id uuid NOT NULL,
  card_number bytea NOT NULL,
  hashed_cvv text NOT NULL,
  ssn_encrypted bytea
);
