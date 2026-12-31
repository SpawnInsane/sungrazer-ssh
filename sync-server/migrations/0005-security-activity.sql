-- Existing deployments: add Phase 5 security activity. Additive only; kept in
-- parity with the account_activity section of schema.sql. Safe to apply more
-- than once. Only a fixed event type and UTC epoch-millisecond timestamp are
-- stored per account; rows are bounded to the latest 50 per account and 30
-- days, and pruned by the Worker's scheduled cleanup even for inactive accounts.
CREATE TABLE IF NOT EXISTS account_activity (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  account_id TEXT NOT NULL,
  type TEXT NOT NULL,
  created_at INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_account_activity_account ON account_activity(account_id, created_at DESC, id DESC);
CREATE INDEX IF NOT EXISTS idx_account_activity_created ON account_activity(created_at);
