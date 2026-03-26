-- migrations/002_recovery_and_families.sql

-- Recovery codes
CREATE TABLE recovery_codes (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  code_hash TEXT NOT NULL UNIQUE,
  used_at TIMESTAMPTZ,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX idx_recovery_codes_user_id ON recovery_codes(user_id);

-- Encrypted recovery contact (optional, client-side encrypted)
ALTER TABLE users ADD COLUMN encrypted_recovery_contact BYTEA;
ALTER TABLE users ADD COLUMN recovery_contact_nonce BYTEA;

-- Refresh token families
ALTER TABLE refresh_tokens ADD COLUMN family_id UUID NOT NULL DEFAULT gen_random_uuid();

CREATE TABLE used_refresh_tokens (
  token_hash TEXT PRIMARY KEY,
  family_id UUID NOT NULL,
  used_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX idx_used_refresh_tokens_family_id ON used_refresh_tokens(family_id);
