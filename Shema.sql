-- AFRO-FX schema (Postgres 13+). Ana iya gudanar da shi sau da yawa ba tare da matsala ba.

CREATE TABLE IF NOT EXISTS users (
  id            TEXT PRIMARY KEY,
  email         TEXT,
  password_hash TEXT,
  created_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);
-- Domin databases da aka ƙirƙira da tsofaffin sigogi
ALTER TABLE users ADD COLUMN IF NOT EXISTS email TEXT;
ALTER TABLE users ADD COLUMN IF NOT EXISTS password_hash TEXT;
CREATE UNIQUE INDEX IF NOT EXISTS users_email_key ON users (email);

CREATE TABLE IF NOT EXISTS balances (
  user_id      TEXT   NOT NULL REFERENCES users(id),
  currency     TEXT   NOT NULL CHECK (currency IN ('NGN','XOF','GHS','ZAR','KES')),
  amount_minor BIGINT NOT NULL CHECK (amount_minor >= 0),
  PRIMARY KEY (user_id, currency)
);

-- Ledger: append-only
CREATE TABLE IF NOT EXISTS ledger (
  seq             BIGSERIAL PRIMARY KEY,
  id              UUID        NOT NULL DEFAULT gen_random_uuid() UNIQUE,
  user_id         TEXT        NOT NULL REFERENCES users(id),
  type            TEXT        NOT NULL CHECK (type IN ('INIT','SWAP')),
  from_currency   TEXT        CHECK (from_currency IS NULL OR from_currency IN ('NGN','XOF','GHS','ZAR','KES')),
  to_currency     TEXT        CHECK (to_currency IS NULL OR to_currency IN ('NGN','XOF','GHS','ZAR','KES')),
  sent_minor      BIGINT      CHECK (sent_minor IS NULL OR sent_minor >= 0),
  fee_minor       BIGINT      CHECK (fee_minor IS NULL OR fee_minor >= 0),
  received_minor  BIGINT      CHECK (received_minor IS NULL OR received_minor >= 0),
  rate_source     TEXT,
  idempotency_key TEXT,
  note            TEXT,
  created_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS ledger_user_seq_idx ON ledger (user_id, seq DESC);

CREATE OR REPLACE FUNCTION ledger_block_mutation() RETURNS trigger AS $$
BEGIN
  RAISE EXCEPTION 'ledger append-only ne: ba a gyara ko share';
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS ledger_no_update_delete ON ledger;
CREATE TRIGGER ledger_no_update_delete
  BEFORE UPDATE OR DELETE ON ledger
  FOR EACH ROW EXECUTE FUNCTION ledger_block_mutation();

CREATE TABLE IF NOT EXISTS idempotency_keys (
  user_id    TEXT        NOT NULL REFERENCES users(id),
  key        TEXT        NOT NULL,
  body_hash  TEXT        NOT NULL,
  status     INT         NOT NULL DEFAULT 0,
  payload    JSONB,
  expires_at TIMESTAMPTZ NOT NULL,
  PRIMARY KEY (user_id, key)
);
CREATE INDEX IF NOT EXISTS idempotency_expires_idx ON idempotency_keys (expires_at);

CREATE TABLE IF NOT EXISTS refresh_tokens (
  id             UUID        PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id        TEXT        NOT NULL REFERENCES users(id),
  token_hash     TEXT        NOT NULL UNIQUE,
  expires_at     TIMESTAMPTZ NOT NULL,
  revoked_at     TIMESTAMPTZ,
  replaced_by_id UUID,
  created_at     TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS refresh_tokens_user_active_idx
  ON refresh_tokens (user_id, expires_at) WHERE revoked_at IS NULL;
