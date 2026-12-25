import { computeEtag } from './util.js';

export class InMemoryStorage {
  constructor() {
    this.accounts = new Map(); // id -> account
    this.documents = new Map(); // accountId -> { body, etag }
    this.checkoutSessions = new Map(); // id -> session
    this.stripeSubscriptions = new Map(); // id -> subscription
    this.recoveryTokens = new Map(); // tokenHash -> token
    this.rateLimits = new Map(); // key -> { windowStart, count }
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
}
