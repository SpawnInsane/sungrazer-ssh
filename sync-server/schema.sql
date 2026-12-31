CREATE TABLE IF NOT EXISTS accounts (
  id TEXT PRIMARY KEY,
  key_hash TEXT NOT NULL UNIQUE,
  status TEXT NOT NULL DEFAULT 'inactive',
  email TEXT,
  created_at TEXT NOT NULL DEFAULT (datetime('now')),
  key_generation INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS documents (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  account_id TEXT NOT NULL,
  body TEXT NOT NULL,
  etag TEXT NOT NULL,
  created_at TEXT NOT NULL DEFAULT (datetime('now')),
  UNIQUE(account_id)
);

CREATE TABLE IF NOT EXISTS checkout_sessions (
  id TEXT PRIMARY KEY,
  account_id TEXT NOT NULL,
  account_key TEXT NOT NULL,
  claim_token_hash TEXT,
  status TEXT NOT NULL DEFAULT 'pending',
  claimed INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS stripe_subscriptions (
  id TEXT PRIMARY KEY,
  account_id TEXT NOT NULL,
  customer_id TEXT,
  status TEXT NOT NULL DEFAULT 'active',
  created_at TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS recovery_tokens (
  token_hash TEXT PRIMARY KEY,
  account_id TEXT NOT NULL,
  expires_at INTEGER NOT NULL,
  created_at INTEGER NOT NULL,
  used INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS rate_limits (
  key TEXT PRIMARY KEY,
  window_start INTEGER NOT NULL,
  count INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_recovery_tokens_account ON recovery_tokens(account_id);
CREATE INDEX IF NOT EXISTS idx_accounts_email ON accounts(email);

-- Phase 1 MFA foundation: encrypted TOTP secrets, email ownership challenges,
-- and single-use recovery codes. Only hashes/sealed values are stored.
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

-- Phase 2 device authorization: short-lived login challenges and revocable
-- per-device credentials. Only SHA-256 hashes of challenge and device tokens
-- are stored, bound to the account key generation that issued them.
CREATE TABLE IF NOT EXISTS device_login_challenges (
  token_hash TEXT PRIMARY KEY,
  account_id TEXT NOT NULL,
  key_generation INTEGER NOT NULL DEFAULT 0,
  expires_at INTEGER NOT NULL,
  created_at INTEGER NOT NULL,
  used INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS authorized_devices (
  id TEXT PRIMARY KEY,
  account_id TEXT NOT NULL,
  token_hash TEXT NOT NULL UNIQUE,
  name TEXT NOT NULL,
  key_generation INTEGER NOT NULL DEFAULT 0,
  created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL,
  last_used_at INTEGER,
  revoked_at INTEGER,
  revoked_reason TEXT
);

CREATE INDEX IF NOT EXISTS idx_device_login_challenges_account ON device_login_challenges(account_id);
CREATE INDEX IF NOT EXISTS idx_authorized_devices_account ON authorized_devices(account_id);

-- Phase 5 security activity: account-scoped transitions shown to hosted MFA
-- devices. Only a fixed event type and UTC epoch-millisecond timestamp are
-- stored (no free text, IDs, IPs, emails, location, device names or secrets).
-- Rows are bounded to the latest 50 per account and 30 days, and pruned by the
-- Worker's scheduled cleanup even for inactive accounts.
CREATE TABLE IF NOT EXISTS account_activity (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  account_id TEXT NOT NULL,
  type TEXT NOT NULL,
  created_at INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_account_activity_account ON account_activity(account_id, created_at DESC, id DESC);
CREATE INDEX IF NOT EXISTS idx_account_activity_created ON account_activity(created_at);
