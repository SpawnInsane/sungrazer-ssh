-- Existing deployments: add Phase 2 device authorization. Adds the account key
-- generation to accounts plus single-use login challenges and revocable device
-- credentials. Kept in parity with the device section of schema.sql. Apply once
-- after 0003 (SQLite has no ADD COLUMN IF NOT EXISTS).
ALTER TABLE accounts ADD COLUMN key_generation INTEGER NOT NULL DEFAULT 0;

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
