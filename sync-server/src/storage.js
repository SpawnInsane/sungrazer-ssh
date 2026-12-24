import { computeEtag } from './util.js';

export class InMemoryStorage {
  constructor() {
    this.accounts = new Map(); // id -> account
    this.documents = new Map(); // accountId -> { body, etag }
    this.checkoutSessions = new Map(); // id -> session
    this.stripeSubscriptions = new Map(); // id -> subscription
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

  async putDocument(accountId, body) {
    // store or replace the document for this account, computing a new etag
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
}
