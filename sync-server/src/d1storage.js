import { computeEtag, TERMINAL_CLEANUP_GRACE_MS } from './util.js';
import {
  ACTIVITY_MAX_EVENTS,
  ACTIVITY_RETENTION_MS,
  normalizeActivityTypes
} from './activity.js';

function mapAccount(row) {
  if (!row) return null;
  return {
    id: row.id,
    keyHash: row.key_hash,
    status: row.status,
    email: row.email || null,
    keyGeneration: Number(row.key_generation || 0)
  };
}

function mapCheckoutSession(row) {
  if (!row) return null;
  return {
    id: row.id,
    accountId: row.account_id,
    accountKey: row.account_key,
    claimTokenHash: row.claim_token_hash || null,
    status: row.status,
    claimed: row.claimed
  };
}

function mapStripeSubscription(row) {
  if (!row) return null;
  return {
    id: row.id,
    accountId: row.account_id,
    customerId: row.customer_id,
    status: row.status
  };
}

function mapMfaFactor(row) {
  if (!row) return null;
  return {
    id: row.id,
    accountId: row.account_id,
    status: row.status,
    secretCiphertext: row.secret_ciphertext,
    emailVerified: Boolean(row.email_verified),
    expiresAt: row.expires_at === null || row.expires_at === undefined ? null : Number(row.expires_at),
    createdAt: Number(row.created_at),
    confirmedAt: row.confirmed_at === null || row.confirmed_at === undefined ? null : Number(row.confirmed_at),
    lastUsedStep: row.last_used_step === null || row.last_used_step === undefined
      ? null
      : Number(row.last_used_step),
    version: Number(row.version),
    recoveryBatchId: row.recovery_batch_id || null
  };
}

function mapDeviceChallenge(row) {
  if (!row) return null;
  return {
    tokenHash: row.token_hash,
    accountId: row.account_id,
    keyGeneration: Number(row.key_generation || 0),
    expiresAt: Number(row.expires_at),
    createdAt: Number(row.created_at),
    used: Boolean(row.used)
  };
}

function mapDevice(row) {
  if (!row) return null;
  return {
    id: row.id,
    accountId: row.account_id,
    tokenHash: row.token_hash,
    name: row.name,
    keyGeneration: Number(row.key_generation || 0),
    createdAt: Number(row.created_at),
    expiresAt: Number(row.expires_at),
    lastUsedAt: row.last_used_at === null || row.last_used_at === undefined
      ? null
      : Number(row.last_used_at),
    revokedAt: row.revoked_at === null || row.revoked_at === undefined
      ? null
      : Number(row.revoked_at),
    revokedReason: row.revoked_reason || null
  };
}

export function createD1Storage(db) {
  return {
    async findAccountByKeyHash(keyHash) {
      const row = await db.prepare('SELECT * FROM accounts WHERE key_hash = ?1').bind(keyHash).first();
      return mapAccount(row);
    },
    async findAccountById(id) {
      const row = await db.prepare('SELECT * FROM accounts WHERE id = ?1').bind(id).first();
      return mapAccount(row);
    },
    async createAccount(account) {
      await db
        .prepare('INSERT INTO accounts (id, key_hash, status, email) VALUES (?1, ?2, ?3, ?4)')
        .bind(account.id, account.keyHash, account.status, account.email || null)
        .run();
      return account;
    },
    async updateAccount(id, patch) {
      const existing = await this.findAccountById(id);
      if (!existing) return null;
      const columns = [];
      const values = [];
      const fieldMap = { keyHash: 'key_hash', status: 'status', email: 'email', keyGeneration: 'key_generation' };
      for (const [field, column] of Object.entries(fieldMap)) {
        if (patch && Object.prototype.hasOwnProperty.call(patch, field)) {
          columns.push(`${column} = ?${values.length + 1}`);
          values.push(field === 'email' ? patch.email || null : patch[field]);
        }
      }
      // Only touch columns present in the patch: a Stripe webhook updating
      // status must never overwrite a concurrent key rotation (or vice versa).
      if (columns.length) {
        values.push(id);
        await db
          .prepare(`UPDATE accounts SET ${columns.join(', ')} WHERE id = ?${values.length}`)
          .bind(...values)
          .run();
      }
      const next = Object.assign({}, existing, patch);
      if (next.email === undefined) next.email = existing.email;
      return next;
    },
    async getDocument(accountId) {
      const row = await db
        .prepare('SELECT body, etag FROM documents WHERE account_id = ?1')
        .bind(accountId)
        .first();
      return row ? { body: row.body, etag: row.etag } : null;
    },
    async putDocument(accountId, body, condition = null) {
      const etag = computeEtag(body);
      if (condition && condition.createOnly) {
        const result = await db
          .prepare(
            'INSERT INTO documents (account_id, body, etag) VALUES (?1, ?2, ?3) ' +
              'ON CONFLICT(account_id) DO NOTHING'
          )
          .bind(accountId, body, etag)
          .run();
        const changes = result && result.meta ? result.meta.changes : 0;
        return changes === 1 ? { body, etag } : null;
      }
      if (condition && condition.ifMatch !== undefined) {
        const result = await db
          .prepare('UPDATE documents SET body = ?2, etag = ?3 WHERE account_id = ?1 AND etag = ?4')
          .bind(accountId, body, etag, condition.ifMatch)
          .run();
        const changes = result && result.meta ? result.meta.changes : 0;
        return changes === 1 ? { body, etag } : null;
      }
      await db
        .prepare(
          'INSERT INTO documents (account_id, body, etag) VALUES (?1, ?2, ?3) ' +
            'ON CONFLICT(account_id) DO UPDATE SET body = ?2, etag = ?3'
        )
        .bind(accountId, body, etag)
        .run();
      return { body, etag };
    },
    async findCheckoutSession(id) {
      const row = await db
        .prepare('SELECT * FROM checkout_sessions WHERE id = ?1')
        .bind(id)
        .first();
      return mapCheckoutSession(row);
    },
    async createCheckoutSession(session) {
      await db
        .prepare(
          'INSERT INTO checkout_sessions (id, account_id, account_key, claim_token_hash, status, claimed) VALUES (?1, ?2, ?3, ?4, ?5, ?6)'
        )
        .bind(
          session.id,
          session.accountId,
          session.accountKey,
          session.claimTokenHash || null,
          session.status || 'pending',
          session.claimed || 0
        )
        .run();
      return session;
    },
    async updateCheckoutSession(id, patch) {
      const session = await this.findCheckoutSession(id);
      if (!session) return null;
      const columns = [];
      const values = [];
      const fieldMap = { status: 'status', claimed: 'claimed', accountKey: 'account_key', claimTokenHash: 'claim_token_hash' };
      for (const [field, column] of Object.entries(fieldMap)) {
        if (patch && Object.prototype.hasOwnProperty.call(patch, field)) {
          columns.push(`${column} = ?${values.length + 1}`);
          values.push(
            field === 'accountKey'
              ? patch.accountKey || ''
              : field === 'claimed'
                ? patch.claimed ? 1 : 0
                : field === 'claimTokenHash'
                  ? patch.claimTokenHash || null
                  : patch[field]
          );
        }
      }
      if (columns.length) {
        values.push(id);
        await db
          .prepare(`UPDATE checkout_sessions SET ${columns.join(', ')} WHERE id = ?${values.length}`)
          .bind(...values)
          .run();
      }
      return Object.assign({}, session, patch);
    },
    async consumeCheckoutSession(id, claimTokenHash) {
      // One statement claims the session and returns its key; the claim token
      // hash must match so a bare session id can never consume another buyer's
      // key. A retry after a lost response can still consume a row that was
      // claimed but not cleared.
      const expectedHash = claimTokenHash || '';
      const row = await db
        .prepare(
          "UPDATE checkout_sessions SET claimed = 1 " +
            "WHERE id = ?1 AND claimed = 0 AND status = 'completed' AND claim_token_hash = ?2 " +
            "RETURNING id, account_id, account_key"
        )
        .bind(id, expectedHash)
        .first();
      if (!row) {
        // Recover a claim whose key was left behind by a crash before clearing.
        // The conditional UPDATE is a compare-and-swap on the exact leftover key:
        // the first caller clears it and sees one changed row, while concurrent
        // retries match nothing and must not receive the key again.
        const pending = await db
          .prepare(
            "SELECT id, account_id, account_key FROM checkout_sessions " +
              "WHERE id = ?1 AND claimed = 1 AND status = 'completed' AND account_key != '' " +
              "AND claim_token_hash = ?2"
          )
          .bind(id, expectedHash)
          .first();
        if (!pending) return null;
        const cleared = await db
          .prepare(
            "UPDATE checkout_sessions SET account_key = '' " +
              "WHERE id = ?1 AND claimed = 1 AND status = 'completed' AND account_key = ?2 " +
              "AND claim_token_hash = ?3"
          )
          .bind(id, pending.account_key, expectedHash)
          .run();
        const changes = cleared && cleared.meta ? cleared.meta.changes : 0;
        if (changes !== 1) return null;
        return { id: pending.id, accountId: pending.account_id, accountKey: pending.account_key };
      }
      await db
        .prepare("UPDATE checkout_sessions SET account_key = '' WHERE id = ?1 AND account_key = ?2")
        .bind(id, row.account_key)
        .run();
      return { id: row.id, accountId: row.account_id, accountKey: row.account_key };
    },
    async findStripeSubscription(id) {
      const row = await db
        .prepare('SELECT * FROM stripe_subscriptions WHERE id = ?1')
        .bind(id)
        .first();
      return mapStripeSubscription(row);
    },
    async createStripeSubscription(sub) {
      await db
        .prepare(
          'INSERT INTO stripe_subscriptions (id, account_id, customer_id, status) VALUES (?1, ?2, ?3, ?4)'
        )
        .bind(sub.id, sub.accountId, sub.customerId || null, sub.status || 'active')
        .run();
      return sub;
    },
    async updateStripeSubscription(id, patch) {
      const sub = await this.findStripeSubscription(id);
      if (!sub) return null;
      const columns = [];
      const values = [];
      const fieldMap = { accountId: 'account_id', customerId: 'customer_id', status: 'status' };
      for (const [field, column] of Object.entries(fieldMap)) {
        if (patch && Object.prototype.hasOwnProperty.call(patch, field)) {
          columns.push(`${column} = ?${values.length + 1}`);
          values.push(field === 'customerId' ? patch.customerId || null : field === 'status' ? patch.status || 'active' : patch[field]);
        }
      }
      if (columns.length) {
        values.push(id);
        await db
          .prepare(`UPDATE stripe_subscriptions SET ${columns.join(', ')} WHERE id = ?${values.length}`)
          .bind(...values)
          .run();
      }
      return Object.assign({}, sub, patch);
    },
    async findStripeCustomerId(accountId) {
      const row = await db
        .prepare(
          'SELECT customer_id AS customerId FROM stripe_subscriptions WHERE account_id = ?1 AND customer_id IS NOT NULL ORDER BY created_at DESC LIMIT 1'
        )
        .bind(accountId)
        .first();
      return row ? row.customerId : null;
    },
    async findAccountByEmail(email) {
      const wanted = String(email).trim();
      if (!wanted) return null;
      const row = await db
        .prepare(
          "SELECT * FROM accounts WHERE email IS NOT NULL AND lower(email) = lower(?1) " +
            "ORDER BY CASE WHEN status = 'active' THEN 0 ELSE 1 END, created_at DESC LIMIT 1"
        )
        .bind(wanted)
        .first();
      return mapAccount(row);
    },
    async createRecoveryToken(token) {
      await db
        .prepare(
          'INSERT INTO recovery_tokens (token_hash, account_id, expires_at, created_at, used) VALUES (?1, ?2, ?3, ?4, 0)'
        )
        .bind(token.tokenHash, token.accountId, token.expiresAt, token.createdAt)
        .run();
      return token;
    },
    async findLatestRecoveryToken(accountId) {
      const row = await db
        .prepare(
          'SELECT token_hash, account_id, expires_at, created_at, used FROM recovery_tokens WHERE account_id = ?1 AND used = 0 ORDER BY created_at DESC, rowid DESC LIMIT 1'
        )
        .bind(accountId)
        .first();
      return row
        ? {
            tokenHash: row.token_hash,
            accountId: row.account_id,
            expiresAt: row.expires_at,
            createdAt: row.created_at,
            used: row.used,
          }
        : null;
    },
    async findLatestRecoveryTokenAny(accountId) {
      const row = await db
        .prepare(
          'SELECT token_hash, account_id, expires_at, created_at, used FROM recovery_tokens WHERE account_id = ?1 ORDER BY created_at DESC, rowid DESC LIMIT 1'
        )
        .bind(accountId)
        .first();
      return row
        ? {
            tokenHash: row.token_hash,
            accountId: row.account_id,
            expiresAt: row.expires_at,
            createdAt: row.created_at,
            used: row.used,
          }
        : null;
    },
    async findRecoveryToken(tokenHash) {
      const row = await db
        .prepare(
          'SELECT token_hash, account_id, expires_at, created_at, used FROM recovery_tokens WHERE token_hash = ?1'
        )
        .bind(tokenHash)
        .first();
      return row
        ? {
            tokenHash: row.token_hash,
            accountId: row.account_id,
            expiresAt: Number(row.expires_at),
            createdAt: Number(row.created_at),
            used: Boolean(row.used)
          }
        : null;
    },
    async consumeRecoveryToken(tokenHash, now) {
      const row = await db
        .prepare(
          "UPDATE recovery_tokens SET used = 1 WHERE token_hash = ?1 AND used = 0 AND expires_at > ?2 " +
            "AND EXISTS (SELECT 1 FROM accounts WHERE accounts.id = recovery_tokens.account_id AND accounts.status = 'active') " +
            'RETURNING account_id'
        )
        .bind(tokenHash, now)
        .first();
      return row ? row.account_id : null;
    },
    async invalidateRecoveryTokens(accountId) {
      await db
        .prepare('UPDATE recovery_tokens SET used = 1 WHERE account_id = ?1 AND used = 0')
        .bind(accountId)
        .run();
    },
    async allowRequest(key, now, windowMs, max) {
      const cutoff = now - windowMs;
      const row = await db
        .prepare(
          'INSERT INTO rate_limits (key, window_start, count) VALUES (?1, ?2, 1) ' +
            'ON CONFLICT(key) DO UPDATE SET ' +
            'count = CASE WHEN rate_limits.window_start <= ?3 THEN 1 ELSE rate_limits.count + 1 END, ' +
            'window_start = CASE WHEN rate_limits.window_start <= ?3 THEN ?2 ELSE rate_limits.window_start END ' +
            'RETURNING count'
        )
        .bind(key, now, cutoff)
        .first();
      return Boolean(row && row.count <= max);
    },
    async createMfaEnrollment(factor, challenge) {
      await db
        .prepare("UPDATE mfa_factors SET status = 'superseded' WHERE account_id = ?1 AND status = 'pending'")
        .bind(factor.accountId)
        .run();
      await db
        .prepare(
          'INSERT INTO mfa_factors (id, account_id, status, secret_ciphertext, email_verified, expires_at, created_at, confirmed_at, last_used_step, version, recovery_batch_id) ' +
            'VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)'
        )
        .bind(
          factor.id,
          factor.accountId,
          factor.status,
          factor.secretCiphertext,
          factor.emailVerified ? 1 : 0,
          factor.expiresAt,
          factor.createdAt,
          factor.confirmedAt,
          factor.lastUsedStep,
          factor.version,
          factor.recoveryBatchId
        )
        .run();
      await db
        .prepare(
          'INSERT INTO mfa_email_challenges (token_hash, factor_id, account_id, expires_at, created_at, used) ' +
            'VALUES (?1, ?2, ?3, ?4, ?5, 0)'
        )
        .bind(
          challenge.tokenHash,
          challenge.factorId,
          challenge.accountId,
          challenge.expiresAt,
          challenge.createdAt
        )
        .run();
      return factor;
    },
    async findMfaFactorById(id) {
      const row = await db.prepare('SELECT * FROM mfa_factors WHERE id = ?1').bind(id).first();
      return mapMfaFactor(row);
    },
    async findLatestMfaFactor(accountId) {
      const row = await db
        .prepare(
          'SELECT * FROM mfa_factors WHERE account_id = ?1 ' +
            "ORDER BY CASE status WHEN 'active' THEN 0 WHEN 'pending' THEN 1 ELSE 2 END, created_at DESC, rowid DESC LIMIT 1"
        )
        .bind(accountId)
        .first();
      return mapMfaFactor(row);
    },
    async findActiveMfaFactor(accountId) {
      const row = await db
        .prepare("SELECT * FROM mfa_factors WHERE account_id = ?1 AND status = 'active' LIMIT 1")
        .bind(accountId)
        .first();
      return mapMfaFactor(row);
    },
    async verifyMfaEmailChallenge(tokenHash, factorId, accountId, now) {
      const row = await db
        .prepare(
          'UPDATE mfa_email_challenges SET used = 1 ' +
            'WHERE token_hash = ?1 AND factor_id = ?2 AND account_id = ?3 AND used = 0 AND expires_at > ?4 ' +
            "AND EXISTS (SELECT 1 FROM mfa_factors WHERE id = ?2 AND account_id = ?3 AND status = 'pending' AND expires_at > ?4) " +
            'RETURNING factor_id, account_id, expires_at'
        )
        .bind(tokenHash, factorId, accountId, now)
        .first();
      if (!row) return null;
      return {
        factorId: row.factor_id,
        accountId: row.account_id,
        expiresAt: Number(row.expires_at)
      };
    },
    async markMfaEmailVerified(factorId, accountId, now) {
      const row = await db
        .prepare(
          'UPDATE mfa_factors SET email_verified = 1, version = version + 1 ' +
            "WHERE id = ?1 AND account_id = ?2 AND status = 'pending' AND expires_at > ?3 RETURNING *"
        )
        .bind(factorId, accountId, now)
        .first();
      return mapMfaFactor(row);
    },
    async deleteMfaEnrollment(factorId, accountId) {
      await db
        .prepare('DELETE FROM mfa_email_challenges WHERE factor_id = ?1 AND account_id = ?2')
        .bind(factorId, accountId)
        .run();
      await db
        .prepare("DELETE FROM mfa_factors WHERE id = ?1 AND account_id = ?2 AND status = 'pending'")
        .bind(factorId, accountId)
        .run();
    },
    async activateMfaFactorWithRecoveryCodes(params) {
      const { factorId, accountId, expectedVersion, now, step, recoveryBatchId, recoveryCodeHashes } = params;
      const cleanup = async () => {
        try {
          await db
            .prepare('DELETE FROM mfa_recovery_codes WHERE batch_id = ?1')
            .bind(recoveryBatchId)
            .run();
        } catch {
          // Best effort cleanup; orphaned codes stay unusable without an active batch.
        }
      };
      try {
        for (const codeHash of recoveryCodeHashes) {
          await db
            .prepare(
              'INSERT INTO mfa_recovery_codes (code_hash, factor_id, account_id, batch_id, used, created_at) ' +
                'VALUES (?1, ?2, ?3, ?4, 0, ?5)'
            )
            .bind(codeHash, factorId, accountId, recoveryBatchId, now)
            .run();
        }
        const row = await db
          .prepare(
            "UPDATE mfa_factors SET status = 'active', confirmed_at = ?1, last_used_step = ?2, " +
              'recovery_batch_id = ?3, version = version + 1 ' +
              "WHERE id = ?4 AND account_id = ?5 AND status = 'pending' AND email_verified = 1 AND expires_at > ?1 AND version = ?6 " +
              "AND NOT EXISTS (SELECT 1 FROM mfa_factors f2 WHERE f2.account_id = ?5 AND f2.status = 'active') " +
              'RETURNING *'
          )
          .bind(now, step, recoveryBatchId, factorId, accountId, expectedVersion)
          .first();
        if (!row) {
          await cleanup();
          return null;
        }
        return mapMfaFactor(row);
      } catch {
        await cleanup();
        return null;
      }
    },
    async consumeMfaTotpStep(factorId, accountId, expectedVersion, step) {
      const row = await db
        .prepare(
          'UPDATE mfa_factors SET last_used_step = ?1, version = version + 1 ' +
            "WHERE id = ?2 AND account_id = ?3 AND status = 'active' AND version = ?4 " +
            'AND (last_used_step IS NULL OR last_used_step < ?1) RETURNING *'
        )
        .bind(step, factorId, accountId, expectedVersion)
        .first();
      return mapMfaFactor(row);
    },
    async consumeMfaRecoveryCode(codeHash, accountId) {
      const consumed = await db
        .prepare(
          'UPDATE mfa_recovery_codes SET used = 1 ' +
            'WHERE code_hash = ?1 AND account_id = ?2 AND used = 0 ' +
            'AND EXISTS (SELECT 1 FROM mfa_factors WHERE mfa_factors.id = mfa_recovery_codes.factor_id ' +
            "AND mfa_factors.account_id = ?2 AND mfa_factors.status = 'active' " +
            'AND mfa_factors.recovery_batch_id = mfa_recovery_codes.batch_id) ' +
            'RETURNING factor_id'
        )
        .bind(codeHash, accountId)
        .first();
      if (!consumed) return null;
      const row = await db
        .prepare(
          "UPDATE mfa_factors SET version = version + 1 WHERE id = ?1 AND account_id = ?2 AND status = 'active' RETURNING *"
        )
        .bind(consumed.factor_id, accountId)
        .first();
      return mapMfaFactor(row);
    },
    async replaceMfaRecoveryCodes(params) {
      const { factorId, accountId, expectedVersion, batchId, codeHashes, now } = params;
      // Switch the active batch first so every old code stops working even if
      // insertion below is interrupted; compare-and-swap on the version keeps
      // concurrent regenerations from both reporting success.
      const row = await db
        .prepare(
          "UPDATE mfa_factors SET recovery_batch_id = ?1, version = version + 1 " +
            "WHERE id = ?2 AND account_id = ?3 AND status = 'active' AND version = ?4 RETURNING *"
        )
        .bind(batchId, factorId, accountId, expectedVersion)
        .first();
      if (!row) return null;
      await db
        .prepare('DELETE FROM mfa_recovery_codes WHERE account_id = ?1 AND factor_id = ?2')
        .bind(accountId, factorId)
        .run();
      for (const codeHash of codeHashes) {
        await db
          .prepare(
            'INSERT INTO mfa_recovery_codes (code_hash, factor_id, account_id, batch_id, used, created_at) ' +
              'VALUES (?1, ?2, ?3, ?4, 0, ?5)'
          )
          .bind(codeHash, factorId, accountId, batchId, now)
          .run();
      }
      return mapMfaFactor(row);
    },
    async disableMfa(accountId, now) {
      // Marking the active factor disabled is the atomic gate: only one
      // concurrent disable can transition it, and verification fails closed
      // immediately afterwards.
      const active = await db
        .prepare(
          "UPDATE mfa_factors SET status = 'disabled', version = version + 1 " +
            "WHERE account_id = ?1 AND status = 'active' RETURNING id"
        )
        .bind(accountId)
        .first();
      if (!active) return false;
      await db
        .prepare(
          "UPDATE mfa_factors SET status = 'disabled', version = version + 1 WHERE account_id = ?1 AND status = 'pending'"
        )
        .bind(accountId)
        .run();
      await db
        .prepare('UPDATE mfa_email_challenges SET used = 1 WHERE account_id = ?1 AND used = 0')
        .bind(accountId)
        .run();
      await db
        .prepare('UPDATE mfa_recovery_codes SET used = 1 WHERE account_id = ?1 AND used = 0')
        .bind(accountId)
        .run();
      await db
        .prepare('UPDATE recovery_tokens SET used = 1 WHERE account_id = ?1 AND used = 0')
        .bind(accountId)
        .run();
      await db
        .prepare(
          'UPDATE authorized_devices SET revoked_at = ?1, revoked_reason = ?2 WHERE account_id = ?3 AND revoked_at IS NULL'
        )
        .bind(now, 'mfa_disabled', accountId)
        .run();
      await db
        .prepare('UPDATE device_login_challenges SET used = 1 WHERE account_id = ?1 AND used = 0')
        .bind(accountId)
        .run();
      return true;
    },
    async rotateAccountKey(id, keyHash, now, reason = 'reset') {
      const row = await db
        .prepare(
          'UPDATE accounts SET key_hash = ?1, key_generation = key_generation + 1 WHERE id = ?2 RETURNING *'
        )
        .bind(keyHash, id)
        .first();
      if (!row) return null;
      await db
        .prepare(
          "UPDATE mfa_factors SET status = 'superseded' WHERE account_id = ?1 AND status = 'pending'"
        )
        .bind(id)
        .run();
      await db
        .prepare('UPDATE mfa_email_challenges SET used = 1 WHERE account_id = ?1 AND used = 0')
        .bind(id)
        .run();
      await this.invalidateRecoveryTokens(id);
      await db
        .prepare(
          'UPDATE authorized_devices SET revoked_at = ?1, revoked_reason = ?2 WHERE account_id = ?3 AND revoked_at IS NULL'
        )
        .bind(now, reason, id)
        .run();
      await db
        .prepare('UPDATE device_login_challenges SET used = 1 WHERE account_id = ?1 AND used = 0')
        .bind(id)
        .run();
      return mapAccount(row);
    },
    async createDeviceChallenge(challenge) {
      await db
        .prepare(
          'INSERT INTO device_login_challenges (token_hash, account_id, key_generation, expires_at, created_at, used) ' +
            'VALUES (?1, ?2, ?3, ?4, ?5, 0)'
        )
        .bind(
          challenge.tokenHash,
          challenge.accountId,
          challenge.keyGeneration,
          challenge.expiresAt,
          challenge.createdAt
        )
        .run();
      return challenge;
    },
    async countActiveDeviceChallenges(accountId, now) {
      const row = await db
        .prepare(
          'SELECT COUNT(*) AS count FROM device_login_challenges WHERE account_id = ?1 AND used = 0 AND expires_at > ?2'
        )
        .bind(accountId, now)
        .first();
      return row ? Number(row.count) : 0;
    },
    async findDeviceChallenge(tokenHash) {
      const row = await db
        .prepare('SELECT * FROM device_login_challenges WHERE token_hash = ?1')
        .bind(tokenHash)
        .first();
      return mapDeviceChallenge(row);
    },
    async consumeDeviceChallenge(tokenHash, accountId, keyGeneration, now) {
      const row = await db
        .prepare(
          'UPDATE device_login_challenges SET used = 1 ' +
            'WHERE token_hash = ?1 AND account_id = ?2 AND key_generation = ?3 AND used = 0 AND expires_at > ?4 ' +
            'RETURNING *'
        )
        .bind(tokenHash, accountId, keyGeneration, now)
        .first();
      return mapDeviceChallenge(row);
    },
    async invalidateDeviceChallenges(accountId) {
      await db
        .prepare('UPDATE device_login_challenges SET used = 1 WHERE account_id = ?1 AND used = 0')
        .bind(accountId)
        .run();
    },
    async createDevice(device) {
      await db
        .prepare(
          'INSERT INTO authorized_devices (id, account_id, token_hash, name, key_generation, created_at, expires_at, last_used_at, revoked_at, revoked_reason) ' +
            'VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)'
        )
        .bind(
          device.id,
          device.accountId,
          device.tokenHash,
          device.name,
          device.keyGeneration,
          device.createdAt,
          device.expiresAt,
          device.lastUsedAt ?? null,
          device.revokedAt ?? null,
          device.revokedReason ?? null
        )
        .run();
      return device;
    },
    async findDeviceByTokenHash(tokenHash) {
      const row = await db
        .prepare('SELECT * FROM authorized_devices WHERE token_hash = ?1')
        .bind(tokenHash)
        .first();
      return mapDevice(row);
    },
    async listDevices(accountId, now) {
      const rows = await db
        .prepare(
          'SELECT * FROM authorized_devices WHERE account_id = ?1 AND revoked_at IS NULL AND expires_at > ?2 ' +
            'ORDER BY created_at DESC, rowid DESC'
        )
        .bind(accountId, now)
        .all();
      return (rows.results || rows || []).map(mapDevice);
    },
    async countActiveDevices(accountId, now) {
      const row = await db
        .prepare(
          'SELECT COUNT(*) AS count FROM authorized_devices WHERE account_id = ?1 AND revoked_at IS NULL AND expires_at > ?2'
        )
        .bind(accountId, now)
        .first();
      return row ? Number(row.count) : 0;
    },
    async revokeDevice(id, accountId, now, reason = 'revoked') {
      const row = await db
        .prepare(
          'UPDATE authorized_devices SET revoked_at = ?1, revoked_reason = ?2 ' +
            'WHERE id = ?3 AND account_id = ?4 AND revoked_at IS NULL RETURNING *'
        )
        .bind(now, reason, id, accountId)
        .first();
      return mapDevice(row);
    },
    async revokeAllDevices(accountId, now, reason = 'reset') {
      await db
        .prepare(
          'UPDATE authorized_devices SET revoked_at = ?1, revoked_reason = ?2 WHERE account_id = ?3 AND revoked_at IS NULL'
        )
        .bind(now, reason, accountId)
        .run();
    },
    async revokeOtherDevices(accountId, currentDeviceId, now, reason = 'revoked') {
      const result = await db
        .prepare(
          'UPDATE authorized_devices SET revoked_at = ?1, revoked_reason = ?2 ' +
            'WHERE account_id = ?3 AND id != ?4 AND revoked_at IS NULL'
        )
        .bind(now, reason, accountId, currentDeviceId)
        .run();
      return result && result.meta ? Number(result.meta.changes) : 0;
    },
    async touchDevice(id, accountId, now) {
      const row = await db
        .prepare(
          'UPDATE authorized_devices SET last_used_at = ?1 WHERE id = ?2 AND account_id = ?3 AND revoked_at IS NULL RETURNING *'
        )
        .bind(now, id, accountId)
        .first();
      return mapDevice(row);
    },
    async recordActivity(accountId, types, now) {
      const normalized = normalizeActivityTypes(types);
      if (!accountId || !normalized.length) return [];
      for (const type of normalized) {
        await db
          .prepare('INSERT INTO account_activity (account_id, type, created_at) VALUES (?1, ?2, ?3)')
          .bind(accountId, type, now)
          .run();
      }
      const cutoff = now - ACTIVITY_RETENTION_MS;
      await db
        .prepare(
          'DELETE FROM account_activity WHERE account_id = ?1 AND (' +
            'created_at < ?2 OR id NOT IN (' +
            'SELECT id FROM account_activity WHERE account_id = ?1 ' +
            'ORDER BY created_at DESC, id DESC LIMIT ?3))'
        )
        .bind(accountId, cutoff, ACTIVITY_MAX_EVENTS)
        .run();
      return normalized.map((type) => ({ type, createdAt: now }));
    },
    async listActivity(accountId, now) {
      const cutoff = now - ACTIVITY_RETENTION_MS;
      const rows = await db
        .prepare(
          'SELECT type, created_at FROM account_activity ' +
            'WHERE account_id = ?1 AND created_at >= ?2 ' +
            'ORDER BY created_at DESC, id DESC LIMIT ?3'
        )
        .bind(accountId, cutoff, ACTIVITY_MAX_EVENTS)
        .all();
      return (rows.results || rows || []).map((row) => ({
        type: row.type,
        createdAt: Number(row.created_at)
      }));
    },
    async pruneActivity(now) {
      const cutoff = now - ACTIVITY_RETENTION_MS;
      const expired = await db
        .prepare('DELETE FROM account_activity WHERE created_at < ?1')
        .bind(cutoff)
        .run();
      const trimmed = await db
        .prepare(
          'DELETE FROM account_activity WHERE id IN (' +
            'SELECT id FROM (SELECT id, ROW_NUMBER() OVER (' +
            'PARTITION BY account_id ORDER BY created_at DESC, id DESC' +
            ') AS rn FROM account_activity) WHERE rn > ?1)'
        )
        .bind(ACTIVITY_MAX_EVENTS)
        .run();
      const expiredChanges = expired && expired.meta ? Number(expired.meta.changes) : 0;
      const trimmedChanges = trimmed && trimmed.meta ? Number(trimmed.meta.changes) : 0;
      return expiredChanges + trimmedChanges;
    },
    async pruneExpired(now) {
      // Terminal device/MFA rows are removed only after 24 hours, measured
      // from the row's terminal timestamp where one exists. Used rows without
      // a dedicated used_at (challenges, reset tokens, recovery codes) use
      // created_at as the conservative available timestamp, so the grace
      // period is at least 24 hours. Active factors, current-batch unused
      // recovery codes, unrevoked/unexpired devices and unexpired unused
      // challenges/tokens are never matched.
      const cutoff = now - TERMINAL_CLEANUP_GRACE_MS;
      const run = async (sql, ...params) => {
        const result = await db.prepare(sql).bind(...params).run();
        return result && result.meta ? Number(result.meta.changes) : 0;
      };

      const devices = await run(
        'DELETE FROM authorized_devices ' +
          'WHERE (revoked_at IS NOT NULL AND revoked_at <= ?1) OR expires_at <= ?1',
        cutoff
      );
      const deviceChallenges = await run(
        'DELETE FROM device_login_challenges ' +
          'WHERE expires_at <= ?1 OR (used = 1 AND created_at <= ?1)',
        cutoff
      );
      const emailChallenges = await run(
        'DELETE FROM mfa_email_challenges ' +
          'WHERE expires_at <= ?1 OR (used = 1 AND created_at <= ?1)',
        cutoff
      );
      const recoveryTokens = await run(
        'DELETE FROM recovery_tokens ' +
          'WHERE expires_at <= ?1 OR (used = 1 AND created_at <= ?1)',
        cutoff
      );
      const recoveryCodes = await run(
        'DELETE FROM mfa_recovery_codes ' +
          'WHERE created_at <= ?1 AND (used = 1 OR NOT EXISTS (' +
          'SELECT 1 FROM mfa_factors f WHERE f.id = mfa_recovery_codes.factor_id ' +
          'AND f.account_id = mfa_recovery_codes.account_id ' +
          "AND f.status = 'active' AND f.recovery_batch_id = mfa_recovery_codes.batch_id))",
        cutoff
      );
      const mfaFactors = await run(
        "DELETE FROM mfa_factors WHERE status != 'active' AND (" +
          "(status = 'pending' AND expires_at IS NOT NULL AND expires_at <= ?1) OR " +
          "(status IN ('superseded', 'disabled') AND " +
          'COALESCE(expires_at, confirmed_at, created_at) <= ?1))',
        cutoff
      );

      return {
        devices,
        deviceChallenges,
        emailChallenges,
        recoveryCodes,
        mfaFactors,
        recoveryTokens
      };
    }
  };
}
