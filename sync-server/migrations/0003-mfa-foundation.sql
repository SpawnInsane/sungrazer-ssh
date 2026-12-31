-- Existing deployments: add the Phase 1 MFA foundation tables. Kept in parity
-- with the MFA section of schema.sql; safe to apply more than once.
CREATE TABLE IF NOT EXISTS mfa_factors (
  id TEXT PRIMARY KEY,
  account_id TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'pending',
  secret_ciphertext TEXT NOT NULL,
  email_verified INTEGER NOT NULL DEFAULT 0,
  expires_at INTEGER,
  created_at INTEGER NOT NULL,
  confirmed_at INTEGER,
  last_used_step INTEGER,
  version INTEGER NOT NULL DEFAULT 0,
  recovery_batch_id TEXT
);

CREATE TABLE IF NOT EXISTS mfa_email_challenges (
  token_hash TEXT PRIMARY KEY,
  factor_id TEXT NOT NULL,
  account_id TEXT NOT NULL,
  expires_at INTEGER NOT NULL,
  created_at INTEGER NOT NULL,
  used INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS mfa_recovery_codes (
  code_hash TEXT PRIMARY KEY,
  factor_id TEXT NOT NULL,
  account_id TEXT NOT NULL,
  batch_id TEXT NOT NULL,
  used INTEGER NOT NULL DEFAULT 0,
  created_at INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_mfa_factors_account ON mfa_factors(account_id);
CREATE UNIQUE INDEX IF NOT EXISTS idx_mfa_factors_active_account ON mfa_factors(account_id) WHERE status = 'active';
CREATE INDEX IF NOT EXISTS idx_mfa_email_challenges_factor ON mfa_email_challenges(factor_id);
CREATE INDEX IF NOT EXISTS idx_mfa_recovery_codes_factor ON mfa_recovery_codes(factor_id, batch_id);
