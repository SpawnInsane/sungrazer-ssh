import { computeEtag, TERMINAL_CLEANUP_GRACE_MS } from './util.js';
import {
  ACTIVITY_MAX_EVENTS,
  ACTIVITY_RETENTION_MS,
  normalizeActivityTypes
} from './activity.js';

export class InMemoryStorage {
  constructor() {
    this.accounts = new Map(); // id -> account
    this.documents = new Map(); // accountId -> { body, etag }
    this.checkoutSessions = new Map(); // id -> session
    this.stripeSubscriptions = new Map(); // id -> subscription
    this.recoveryTokens = new Map(); // tokenHash -> token
    this.rateLimits = new Map(); // key -> { windowStart, count }
    this.mfaFactors = new Map(); // factor id -> factor
    this.mfaEmailChallenges = new Map(); // tokenHash -> challenge
    this.mfaRecoveryCodes = new Map(); // codeHash -> recovery code
    this.deviceChallenges = new Map(); // tokenHash -> login challenge
    this.devices = new Map(); // device id -> authorized device
    this.activityEvents = []; // { id, accountId, type, createdAt }
    this.activitySeq = 0;
  }

  async findAccountByKeyHash(keyHash) {
    for (const account of this.accounts.values()) {
      if (account.keyHash === keyHash) return account;
    }
    return null;
  }

  async findAccountById(id) {
    return this.accounts.get(id) || null;
  }

  async createAccount(account) {
    if (this.accounts.has(account.id)) {
      throw new Error('account already exists');
    }
    this.accounts.set(account.id, account);
    return account;
  }

  async updateAccount(id, patch) {
    const account = this.accounts.get(id);
    if (!account) return null;
    Object.assign(account, patch);
    return account;
  }

  async getDocument(accountId) {
    return this.documents.get(accountId) || null;
  }

  async putDocument(accountId, body, condition = null) {
    // Optional compare-and-swap precondition: { ifMatch: etag } updates only
    // when the stored etag still matches; { createOnly: true } inserts only
    // when no document exists. Returns null when the condition fails.
    const existing = this.documents.get(accountId);
    if (condition && condition.createOnly && existing) return null;
    if (condition && condition.ifMatch !== undefined) {
      if (!existing || existing.etag !== condition.ifMatch) return null;
    }
    const etag = computeEtag(body);
    this.documents.set(accountId, { body, etag });
    return { body, etag };
  }

  async findCheckoutSession(id) {
    return this.checkoutSessions.get(id) || null;
  }

  async createCheckoutSession(session) {
    if (this.checkoutSessions.has(session.id)) {
      throw new Error('checkout session already exists');
    }
    this.checkoutSessions.set(session.id, session);
    return session;
  }

  async updateCheckoutSession(id, patch) {
    const session = this.checkoutSessions.get(id);
    if (!session) return null;
    Object.assign(session, patch);
    return session;
  }

  async consumeCheckoutSession(id, claimTokenHash) {
    // Atomic consume: only the first caller with the matching claim token
    // receives the one-time account key.
    const session = this.checkoutSessions.get(id);
    const expectedHash = claimTokenHash || '';
    if (
      !session ||
      session.status !== 'completed' ||
      session.claimed ||
      session.claimTokenHash !== expectedHash
    ) {
      return null;
    }
    const accountKey = session.accountKey;
    session.claimed = 1;
    session.accountKey = '';
    return { id: session.id, accountId: session.accountId, accountKey };
  }

  async findStripeSubscription(id) {
    return this.stripeSubscriptions.get(id) || null;
  }

  async createStripeSubscription(sub) {
    if (this.stripeSubscriptions.has(sub.id)) {
      throw new Error('stripe subscription already exists');
    }
    this.stripeSubscriptions.set(sub.id, sub);
    return sub;
  }

  async updateStripeSubscription(id, patch) {
    const sub = this.stripeSubscriptions.get(id);
    if (!sub) return null;
    Object.assign(sub, patch);
    return sub;
  }

  async findStripeCustomerId(accountId) {
    let customerId = null;
    for (const sub of this.stripeSubscriptions.values()) {
      if (sub.accountId === accountId && sub.customerId) customerId = sub.customerId;
    }
    return customerId;
  }

  async findAccountByEmail(email) {
    const wanted = String(email).trim().toLowerCase();
    if (!wanted) return null;
    const matches = [...this.accounts.values()].filter(
      (account) => account.email && String(account.email).trim().toLowerCase() === wanted
    );
    if (!matches.length) return null;
    return matches.find((account) => account.status === 'active') || matches[matches.length - 1];
  }

  async createRecoveryToken(token) {
    if (this.recoveryTokens.has(token.tokenHash)) {
      throw new Error('recovery token already exists');
    }
    this.recoveryTokens.set(token.tokenHash, token);
    return token;
  }

  async findLatestRecoveryToken(accountId) {
    let latest = null;
    for (const token of this.recoveryTokens.values()) {
      if (
        token.accountId === accountId &&
        !token.used &&
        (!latest || token.createdAt >= latest.createdAt)
      ) {
        latest = token;
      }
    }
    return latest;
  }

  async findLatestRecoveryTokenAny(accountId) {
    // Newest token regardless of used state; used for cooldown enforcement so
    // consuming or invalidating a token does not reopen the cooldown window.
    let latest = null;
    for (const token of this.recoveryTokens.values()) {
      if (token.accountId === accountId && (!latest || token.createdAt >= latest.createdAt)) {
        latest = token;
      }
    }
    return latest;
  }

  async findRecoveryToken(tokenHash) {
    const token = this.recoveryTokens.get(tokenHash);
    if (!token) return null;
    return {
      tokenHash: token.tokenHash,
      accountId: token.accountId,
      expiresAt: token.expiresAt,
      createdAt: token.createdAt,
      used: Boolean(token.used)
    };
  }

  async consumeRecoveryToken(tokenHash, now) {
    const token = this.recoveryTokens.get(tokenHash);
    if (!token || token.used || token.expiresAt <= now) return null;
    const account = this.accounts.get(token.accountId);
    if (!account || account.status !== 'active') return null;
    token.used = 1;
    return token.accountId;
  }

  async invalidateRecoveryTokens(accountId) {
    for (const token of this.recoveryTokens.values()) {
      if (token.accountId === accountId) token.used = 1;
    }
  }

  async allowRequest(key, now, windowMs, max) {
    const entry = this.rateLimits.get(key);
    if (!entry || now - entry.windowStart >= windowMs) {
      this.rateLimits.set(key, { windowStart: now, count: 1 });
      return true;
    }
    if (entry.count >= max) return false;
    entry.count += 1;
    return true;
  }

  async createMfaEnrollment(factor, challenge) {
    for (const existing of this.mfaFactors.values()) {
      if (existing.accountId === factor.accountId && existing.status === 'pending') {
        existing.status = 'superseded';
      }
    }
    this.mfaFactors.set(factor.id, factor);
    this.mfaEmailChallenges.set(challenge.tokenHash, challenge);
    return { ...factor };
  }

  async findMfaFactorById(id) {
    const factor = this.mfaFactors.get(id);
    return factor ? { ...factor } : null;
  }

  async findLatestMfaFactor(accountId) {
    let latest = null;
    for (const factor of this.mfaFactors.values()) {
      if (factor.accountId !== accountId) continue;
      if (!latest) {
        latest = factor;
        continue;
      }
      const rank = (value) => (value.status === 'active' ? 0 : value.status === 'pending' ? 1 : 2);
      const better = rank(factor) < rank(latest)
        || (rank(factor) === rank(latest) && factor.createdAt > latest.createdAt);
      if (better) latest = factor;
    }
    return latest ? { ...latest } : null;
  }

  async findActiveMfaFactor(accountId) {
    for (const factor of this.mfaFactors.values()) {
      if (factor.accountId === accountId && factor.status === 'active') return { ...factor };
    }
    return null;
  }

  async verifyMfaEmailChallenge(tokenHash, factorId, accountId, now) {
    const challenge = this.mfaEmailChallenges.get(tokenHash);
    if (
      !challenge ||
      challenge.used ||
      challenge.factorId !== factorId ||
      challenge.accountId !== accountId ||
      challenge.expiresAt <= now
    ) {
      return null;
    }
    const factor = this.mfaFactors.get(factorId);
    if (
      !factor ||
      factor.accountId !== accountId ||
      factor.status !== 'pending' ||
      !(factor.expiresAt > now)
    ) {
      return null;
    }
    challenge.used = true;
    return { factorId: challenge.factorId, accountId: challenge.accountId, expiresAt: challenge.expiresAt };
  }

  async markMfaEmailVerified(factorId, accountId, now) {
    const factor = this.mfaFactors.get(factorId);
    if (
      !factor ||
      factor.accountId !== accountId ||
      factor.status !== 'pending' ||
      !(factor.expiresAt > now)
    ) {
      return null;
    }
    factor.emailVerified = true;
    factor.version += 1;
    return { ...factor };
  }

  async deleteMfaEnrollment(factorId, accountId) {
    for (const [tokenHash, challenge] of this.mfaEmailChallenges.entries()) {
      if (challenge.factorId === factorId && challenge.accountId === accountId) {
        this.mfaEmailChallenges.delete(tokenHash);
      }
    }
    const factor = this.mfaFactors.get(factorId);
    if (factor && factor.accountId === accountId && factor.status === 'pending') {
      this.mfaFactors.delete(factorId);
    }
  }

  async activateMfaFactorWithRecoveryCodes(params) {
    const { factorId, accountId, expectedVersion, now, step, recoveryBatchId, recoveryCodeHashes } = params;
    const factor = this.mfaFactors.get(factorId);
    if (
      !factor ||
      factor.accountId !== accountId ||
      factor.status !== 'pending' ||
      !factor.emailVerified ||
      !(factor.expiresAt > now) ||
      factor.version !== expectedVersion
    ) {
      return null;
    }
    for (const other of this.mfaFactors.values()) {
      if (other.accountId === accountId && other.status === 'active' && other.id !== factorId) return null;
    }
    for (const codeHash of recoveryCodeHashes) {
      if (this.mfaRecoveryCodes.has(codeHash)) return null;
    }
    for (const codeHash of recoveryCodeHashes) {
      this.mfaRecoveryCodes.set(codeHash, {
        codeHash,
        factorId,
        accountId,
        batchId: recoveryBatchId,
        used: false,
        createdAt: now
      });
    }
    factor.status = 'active';
    factor.confirmedAt = now;
    factor.lastUsedStep = step;
    factor.recoveryBatchId = recoveryBatchId;
    factor.version += 1;
    return { ...factor };
  }

  async consumeMfaTotpStep(factorId, accountId, expectedVersion, step) {
    const factor = this.mfaFactors.get(factorId);
    if (
      !factor ||
      factor.accountId !== accountId ||
      factor.status !== 'active' ||
      factor.version !== expectedVersion ||
      !(factor.lastUsedStep === null || factor.lastUsedStep === undefined || factor.lastUsedStep < step)
    ) {
      return null;
    }
    factor.lastUsedStep = step;
    factor.version += 1;
    return { ...factor };
  }

  async consumeMfaRecoveryCode(codeHash, accountId) {
    const code = this.mfaRecoveryCodes.get(codeHash);
    if (!code || code.accountId !== accountId || code.used) return null;
    const factor = this.mfaFactors.get(code.factorId);
    if (
      !factor ||
      factor.accountId !== accountId ||
      factor.status !== 'active' ||
      factor.recoveryBatchId !== code.batchId
    ) {
      return null;
    }
    code.used = true;
    factor.version += 1;
    return { ...factor };
  }

  async replaceMfaRecoveryCodes(params) {
    const { factorId, accountId, expectedVersion, batchId, codeHashes, now } = params;
    const factor = this.mfaFactors.get(factorId);
    if (
      !factor ||
      factor.accountId !== accountId ||
      factor.status !== 'active' ||
      factor.version !== expectedVersion
    ) {
      return null;
    }
    const newHashes = new Set(codeHashes);
    if (newHashes.size !== codeHashes.length) return null;
    for (const codeHash of codeHashes) {
      const existingCode = this.mfaRecoveryCodes.get(codeHash);
      if (
        existingCode &&
        !(existingCode.accountId === accountId && existingCode.factorId === factorId)
      ) {
        return null;
      }
    }
    for (const [codeHash, code] of this.mfaRecoveryCodes.entries()) {
      if (code.accountId === accountId && code.factorId === factorId) {
        this.mfaRecoveryCodes.delete(codeHash);
      }
    }
    for (const codeHash of codeHashes) {
      this.mfaRecoveryCodes.set(codeHash, {
        codeHash,
        factorId,
        accountId,
        batchId,
        used: false,
        createdAt: now
      });
    }
    factor.recoveryBatchId = batchId;
    factor.version += 1;
    return { ...factor };
  }

  // Disable MFA for an account and invalidate every credential and pending
  // challenge tied to it. Returns false when no active factor exists.
  async disableMfa(accountId, now) {
    let active = null;
    for (const factor of this.mfaFactors.values()) {
      if (factor.accountId === accountId && factor.status === 'active') active = factor;
    }
    if (!active) return false;
    for (const factor of this.mfaFactors.values()) {
      if (factor.accountId !== accountId) continue;
      if (factor.status === 'active' || factor.status === 'pending') {
        factor.status = 'disabled';
        factor.version += 1;
      }
    }
    for (const challenge of this.mfaEmailChallenges.values()) {
      if (challenge.accountId === accountId) challenge.used = true;
    }
    for (const code of this.mfaRecoveryCodes.values()) {
      if (code.accountId === accountId) code.used = true;
    }
    for (const token of this.recoveryTokens.values()) {
      if (token.accountId === accountId) token.used = 1;
    }
    await this.revokeAllDevices(accountId, now, 'mfa_disabled');
    await this.invalidateDeviceChallenges(accountId);
    return true;
  }

  // Rotate the account key and invalidate every outstanding device credential,
  // login challenge and recovery token issued under the previous key, plus any
  // pending MFA enrollment (its secret and emailed challenge).
  async rotateAccountKey(id, keyHash, now, reason = 'reset') {
    const account = this.accounts.get(id);
    if (!account) return null;
    const generation = Number.isInteger(account.keyGeneration) && account.keyGeneration >= 0
      ? account.keyGeneration
      : 0;
    account.keyHash = keyHash;
    account.keyGeneration = generation + 1;
    for (const factor of this.mfaFactors.values()) {
      if (factor.accountId === id && factor.status === 'pending') {
        factor.status = 'superseded';
      }
    }
    for (const challenge of this.mfaEmailChallenges.values()) {
      if (challenge.accountId === id) challenge.used = true;
    }
    await this.invalidateRecoveryTokens(id);
    await this.revokeAllDevices(id, now, reason);
    await this.invalidateDeviceChallenges(id);
    return { ...account };
  }

  async createDeviceChallenge(challenge) {
    if (this.deviceChallenges.has(challenge.tokenHash)) {
      throw new Error('device challenge already exists');
    }
    const stored = { ...challenge, used: false };
    this.deviceChallenges.set(stored.tokenHash, stored);
    return { ...stored };
  }

  async countActiveDeviceChallenges(accountId, now) {
    let count = 0;
    for (const challenge of this.deviceChallenges.values()) {
      if (challenge.accountId === accountId && !challenge.used && challenge.expiresAt > now) {
        count += 1;
      }
    }
    return count;
  }

  async findDeviceChallenge(tokenHash) {
    const challenge = this.deviceChallenges.get(tokenHash);
    return challenge ? { ...challenge, used: Boolean(challenge.used) } : null;
  }

  async consumeDeviceChallenge(tokenHash, accountId, keyGeneration, now) {
    const challenge = this.deviceChallenges.get(tokenHash);
    if (
      !challenge ||
      challenge.used ||
      challenge.accountId !== accountId ||
      challenge.keyGeneration !== keyGeneration ||
      !(challenge.expiresAt > now)
    ) {
      return null;
    }
    challenge.used = true;
    return { ...challenge, used: true };
  }

  async invalidateDeviceChallenges(accountId) {
    for (const challenge of this.deviceChallenges.values()) {
      if (challenge.accountId === accountId) challenge.used = true;
    }
  }

  async createDevice(device) {
    if (this.devices.has(device.id)) throw new Error('device already exists');
    for (const existing of this.devices.values()) {
      if (existing.tokenHash === device.tokenHash) throw new Error('device token already exists');
    }
    const stored = {
      ...device,
      lastUsedAt: device.lastUsedAt ?? null,
      revokedAt: device.revokedAt ?? null,
      revokedReason: device.revokedReason ?? null
    };
    this.devices.set(stored.id, stored);
    return { ...stored };
  }

  async findDeviceByTokenHash(tokenHash) {
    for (const device of this.devices.values()) {
      if (device.tokenHash === tokenHash) return { ...device };
    }
    return null;
  }

  async listDevices(accountId, now) {
    const rows = [];
    for (const device of this.devices.values()) {
      if (
        device.accountId === accountId &&
        (device.revokedAt === null || device.revokedAt === undefined) &&
        device.expiresAt > now
      ) {
        rows.push({ ...device });
      }
    }
    rows.sort((a, b) => b.createdAt - a.createdAt);
    return rows;
  }

  async countActiveDevices(accountId, now) {
    let count = 0;
    for (const device of this.devices.values()) {
      if (device.accountId !== accountId) continue;
      if (device.revokedAt !== null && device.revokedAt !== undefined) continue;
      if (!(device.expiresAt > now)) continue;
      count += 1;
    }
    return count;
  }

  async revokeDevice(id, accountId, now, reason = 'revoked') {
    const device = this.devices.get(id);
    if (!device || device.accountId !== accountId) return null;
    if (device.revokedAt !== null && device.revokedAt !== undefined) return null;
    device.revokedAt = now;
    device.revokedReason = reason;
    return { ...device };
  }

  async revokeAllDevices(accountId, now, reason = 'reset') {
    for (const device of this.devices.values()) {
      if (device.accountId !== accountId) continue;
      if (device.revokedAt !== null && device.revokedAt !== undefined) continue;
      device.revokedAt = now;
      device.revokedReason = reason;
    }
  }

  async revokeOtherDevices(accountId, currentDeviceId, now, reason = 'revoked') {
    let count = 0;
    for (const device of this.devices.values()) {
      if (device.accountId !== accountId) continue;
      if (device.id === currentDeviceId) continue;
      if (device.revokedAt !== null && device.revokedAt !== undefined) continue;
      device.revokedAt = now;
      device.revokedReason = reason;
      count += 1;
    }
    return count;
  }

  async touchDevice(id, accountId, now) {
    const device = this.devices.get(id);
    if (!device || device.accountId !== accountId) return null;
    if (device.revokedAt !== null && device.revokedAt !== undefined) return null;
    device.lastUsedAt = now;
    return { ...device };
  }

  #pruneAccountActivity(accountId, now) {
    const cutoff = now - ACTIVITY_RETENTION_MS;
    const newest = this.activityEvents
      .filter((event) => event.accountId === accountId && event.createdAt >= cutoff)
      .sort((a, b) => b.createdAt - a.createdAt || b.id - a.id)
      .slice(0, ACTIVITY_MAX_EVENTS);
    const keep = new Set(newest.map((event) => event.id));
    this.activityEvents = this.activityEvents.filter(
      (event) => event.accountId !== accountId || keep.has(event.id)
    );
  }

  async recordActivity(accountId, types, now) {
    const normalized = normalizeActivityTypes(types);
    if (!accountId || !normalized.length) return [];
    const added = normalized.map((type) => {
      this.activitySeq += 1;
      return { id: this.activitySeq, accountId, type, createdAt: now };
    });
    this.activityEvents.push(...added);
    this.#pruneAccountActivity(accountId, now);
    return normalized.map((type) => ({ type, createdAt: now }));
  }

  async listActivity(accountId, now) {
    const cutoff = now - ACTIVITY_RETENTION_MS;
    return this.activityEvents
      .filter(
        (event) => event.accountId === accountId && event.createdAt >= cutoff
      )
      .sort((a, b) => b.createdAt - a.createdAt || b.id - a.id)
      .slice(0, ACTIVITY_MAX_EVENTS)
      .map((event) => ({ type: event.type, createdAt: event.createdAt }));
  }

  async pruneActivity(now) {
    const cutoff = now - ACTIVITY_RETENTION_MS;
    const before = this.activityEvents.length;
    const byAccount = new Map();
    for (const event of this.activityEvents) {
      if (event.createdAt < cutoff) continue;
      if (!byAccount.has(event.accountId)) byAccount.set(event.accountId, []);
      byAccount.get(event.accountId).push(event);
    }
    const kept = [];
    for (const events of byAccount.values()) {
      events.sort((a, b) => b.createdAt - a.createdAt || b.id - a.id);
      kept.push(...events.slice(0, ACTIVITY_MAX_EVENTS));
    }
    this.activityEvents = kept;
    return before - kept.length;
  }

  // Daily cleanup for terminal device/MFA rows. Rows that are still usable
  // (active factors, unrevoked/unexpired devices, unused unexpired tokens and
  // challenges, and current-batch unused recovery codes) are never removed.
  // See D1 storage for the timestamp rules; both backends must match.
  async pruneExpired(now) {
    const cutoff = now - TERMINAL_CLEANUP_GRACE_MS;
    const counts = {
      devices: 0,
      deviceChallenges: 0,
      emailChallenges: 0,
      recoveryCodes: 0,
      mfaFactors: 0,
      recoveryTokens: 0
    };

    for (const [id, device] of this.devices.entries()) {
      const revoked = device.revokedAt !== null && device.revokedAt !== undefined;
      if ((revoked && device.revokedAt <= cutoff) || device.expiresAt <= cutoff) {
        this.devices.delete(id);
        counts.devices += 1;
      }
    }

    const staleChallenge = (challenge) =>
      challenge.expiresAt <= cutoff || (Boolean(challenge.used) && challenge.createdAt <= cutoff);
    for (const [tokenHash, challenge] of this.deviceChallenges.entries()) {
      if (staleChallenge(challenge)) {
        this.deviceChallenges.delete(tokenHash);
        counts.deviceChallenges += 1;
      }
    }
    for (const [tokenHash, challenge] of this.mfaEmailChallenges.entries()) {
      if (staleChallenge(challenge)) {
        this.mfaEmailChallenges.delete(tokenHash);
        counts.emailChallenges += 1;
      }
    }
    for (const [tokenHash, token] of this.recoveryTokens.entries()) {
      if (staleChallenge(token)) {
        this.recoveryTokens.delete(tokenHash);
        counts.recoveryTokens += 1;
      }
    }

    for (const [codeHash, code] of this.mfaRecoveryCodes.entries()) {
      const factor = this.mfaFactors.get(code.factorId);
      const valid =
        factor &&
        factor.accountId === code.accountId &&
        factor.status === 'active' &&
        factor.recoveryBatchId === code.batchId;
      if (code.createdAt <= cutoff && (Boolean(code.used) || !valid)) {
        this.mfaRecoveryCodes.delete(codeHash);
        counts.recoveryCodes += 1;
      }
    }

    for (const [id, factor] of this.mfaFactors.entries()) {
      if (factor.status === 'active') continue;
      let stale = false;
      if (factor.status === 'pending') {
        stale = factor.expiresAt !== null && factor.expiresAt !== undefined && factor.expiresAt <= cutoff;
      } else if (factor.status === 'superseded' || factor.status === 'disabled') {
        const terminalAt = factor.expiresAt ?? factor.confirmedAt ?? factor.createdAt;
        stale = terminalAt !== null && terminalAt !== undefined && terminalAt <= cutoff;
      }
      if (stale) {
        this.mfaFactors.delete(id);
        counts.mfaFactors += 1;
      }
    }

    return counts;
  }
}
