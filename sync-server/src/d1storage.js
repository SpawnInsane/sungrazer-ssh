import { computeEtag } from './util.js';

export function createD1Storage(db) {
  return {
    async findAccountByKeyHash(keyHash) {
      return db.prepare('SELECT * FROM accounts WHERE key_hash = ?1').bind(keyHash).first() || null;
    },
    async findAccountById(id) {
      return db.prepare('SELECT * FROM accounts WHERE id = ?1').bind(id).first() || null;
    },
    async createAccount(account) {
      await db
        .prepare('INSERT INTO accounts (id, key_hash, status, email) VALUES (?1, ?2, ?3, ?4)')
        .bind(account.id, account.keyHash, account.status, account.email || null)
        .run();
      return account;
    },
    async updateAccount(id, patch) {
      const account = await this.findAccountById(id);
      if (!account) return null;
      const next = Object.assign({}, account, patch);
      await db
        .prepare('UPDATE accounts SET key_hash = ?1, status = ?2, email = ?3 WHERE id = ?4')
        .bind(next.keyHash, next.status, next.email || null, id)
        .run();
      return next;
    },
    async getDocument(accountId) {
      const row = await db
        .prepare('SELECT body, etag FROM documents WHERE account_id = ?1')
        .bind(accountId)
        .first();
      return row ? { body: row.body, etag: row.etag } : null;
    },
    async putDocument(accountId, body) {
      const etag = computeEtag(body);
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
      return db
        .prepare('SELECT * FROM checkout_sessions WHERE id = ?1')
        .bind(id)
        .first() || null;
    },
    async createCheckoutSession(session) {
      await db
        .prepare(
          'INSERT INTO checkout_sessions (id, account_id, account_key, status, claimed) VALUES (?1, ?2, ?3, ?4, ?5)'
        )
        .bind(session.id, session.accountId, session.accountKey, session.status || 'pending', session.claimed || 0)
        .run();
      return session;
    },
    async updateCheckoutSession(id, patch) {
      const session = await this.findCheckoutSession(id);
      if (!session) return null;
      const next = Object.assign({}, session, patch);
      await db
        .prepare(
          'UPDATE checkout_sessions SET status = ?1, claimed = ?2, account_key = ?3 WHERE id = ?4'
        )
        .bind(next.status, next.claimed || 0, next.accountKey || '', id)
        .run();
      return next;
    },
    async findStripeSubscription(id) {
      return db
        .prepare('SELECT * FROM stripe_subscriptions WHERE id = ?1')
        .bind(id)
        .first() || null;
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
      const next = Object.assign({}, sub, patch);
      await db
        .prepare(
          'UPDATE stripe_subscriptions SET account_id = ?1, customer_id = ?2, status = ?3 WHERE id = ?4'
        )
        .bind(next.accountId, next.customerId || null, next.status || 'active', id)
        .run();
      return next;
    }
  };
}
