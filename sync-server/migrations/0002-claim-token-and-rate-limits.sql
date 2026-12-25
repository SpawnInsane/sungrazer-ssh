-- Existing deployments: add the per-session claim token hash and the durable
-- rate-limit table introduced for recovery and claim hardening.
ALTER TABLE checkout_sessions ADD COLUMN claim_token_hash TEXT;
CREATE TABLE IF NOT EXISTS rate_limits (
  key TEXT PRIMARY KEY,
  window_start INTEGER NOT NULL,
  count INTEGER NOT NULL
);
