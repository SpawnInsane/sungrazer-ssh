import { test } from 'node:test';
import assert from 'node:assert';
import { readFileSync } from 'node:fs';
import { DatabaseSync } from 'node:sqlite';
import { createWorker } from '../src/index.js';
import workerDefault from '../src/index.js';
import { InMemoryStorage } from '../src/storage.js';
import { createD1Storage } from '../src/d1storage.js';
import { sha256hex, hmacHex, publicBaseUrl } from '../src/util.js';

// create a test env – overrides default PUBLIC_URL; tests supply the rest they need
function createEnv(overrides = {}) {
  return {
    PUBLIC_URL: 'https://example.com',
    ...overrides
  };
}

// Minimal D1-shaped adapter over Node's built-in SQLite so storage tests can
// exercise the real SQL in d1storage.js against the production schema.
function createSqliteD1() {
  const db = new DatabaseSync(':memory:');
  db.exec(readFileSync(new URL('../schema.sql', import.meta.url), 'utf8'));
  return {
    prepare(sql) {
      const statement = db.prepare(sql);
      return {
        bind(...params) {
          return {
            async first() {
              return statement.get(...params) ?? null;
            },
            async run() {
              const result = statement.run(...params);
              return { meta: { changes: Number(result.changes) } };
            }
          };
        }
      };
    }
  };
}

test('GET /health returns 200 ok', async () => {
  const env = createEnv({ PUBLIC_URL: 'https://example.com' });
  const storage = new InMemoryStorage();
  const worker = createWorker({ env, storage });
  const res = await worker(new Request('https://example.com/health'));
  assert.equal(res.status, 200);
  assert.equal(await res.text(), 'ok');
});

test('GET /v1/doc without auth returns 401', async () => {
  const env = createEnv({ PUBLIC_URL: 'https://example.com' });
  const storage = new InMemoryStorage();
  const worker = createWorker({ env, storage });
  const res = await worker(new Request('https://example.com/v1/doc'));
  assert.equal(res.status, 401);
});

test('GET /v1/doc with invalid key returns 401', async () => {
  const env = createEnv({ PUBLIC_URL: 'https://example.com' });
  const storage = new InMemoryStorage();
  const worker = createWorker({ env, storage });
  const res = await worker(new Request('https://example.com/v1/doc', {
    headers: { Authorization: 'Bearer garbage' }
  }));
  assert.equal(res.status, 401);
});

test('POST /v1/admin/accounts creates account with correct token', async () => {
  const env = createEnv({
    PUBLIC_URL: 'https://example.com',
    ADMIN_TOKEN: 'test_admin_secret'
  });
  const storage = new InMemoryStorage();
  const worker = createWorker({ env, storage });
  const res = await worker(new Request('https://example.com/v1/admin/accounts', {
    method: 'POST',
    headers: { 'Authorization': 'Bearer test_admin_secret', 'Content-Type': 'application/json' },
    body: JSON.stringify({ email: 'test@example.com', status: 'active' })
  }));
  assert.equal(res.status, 201);
  const data = await res.json();
  assert.ok(data.accountId);
  assert.ok(data.accountKey);
  assert.equal(data.status, 'active');
  const account = await storage.findAccountById(data.accountId);
  assert.ok(account);
  assert.equal(account.keyHash, sha256hex(data.accountKey));
});

test('POST /v1/admin/accounts with wrong token returns 401', async () => {
  const env = createEnv({
    PUBLIC_URL: 'https://example.com',
    ADMIN_TOKEN: 'test_admin_secret'
  });
  const storage = new InMemoryStorage();
  const worker = createWorker({ env, storage });
  const res = await worker(new Request('https://example.com/v1/admin/accounts', {
    method: 'POST',
    headers: { 'Authorization': 'Bearer wrong' },
    body: JSON.stringify({ status: 'active' })
  }));
  assert.equal(res.status, 401);
});

test('POST /v1/admin/accounts without ADMIN_TOKEN env returns 404', async () => {
  const env = createEnv({ PUBLIC_URL: 'https://example.com' }); // no ADMIN_TOKEN
  const storage = new InMemoryStorage();
  const worker = createWorker({ env, storage });
  const res = await worker(new Request('https://example.com/v1/admin/accounts', {
    method: 'POST',
    headers: { 'Authorization': 'Bearer somekey' },
    body: JSON.stringify({ status: 'active' })
  }));
  assert.equal(res.status, 404, `expected 404 but got ${res.status}`);
});

test('GET /v1/doc with subscription inactive returns 402', async () => {
  const env = createEnv({ PUBLIC_URL: 'https://example.com' });
  const storage = new InMemoryStorage();
  const worker = createWorker({ env, storage });
  await storage.createAccount({
    id: 'acct_inactive',
    keyHash: sha256hex('somekey'),
    status: 'inactive',
    email: null
  });
  const res = await worker(new Request('https://example.com/v1/doc', {
    headers: { Authorization: 'Bearer somekey' }
  }));
  assert.equal(res.status, 402);
});

test('PUT /v1/doc with If-None-Match creates document; GET returns it with ETag', async () => {
  const env = createEnv({ PUBLIC_URL: 'https://example.com' });
  const storage = new InMemoryStorage();
  const worker = createWorker({ env, storage });
  await storage.createAccount({
    id: 'acct_doc1',
    keyHash: sha256hex('somekey'),
    status: 'active',
    email: null
  });
  // No document yet: GET -> 404
  let res = await worker(new Request('https://example.com/v1/doc', {
    headers: { Authorization: 'Bearer somekey' }
  }));
  assert.equal(res.status, 404);

  // PUT with If-None-Match: *
  const body = JSON.stringify({ foo: 'bar' });
  res = await worker(new Request('https://example.com/v1/doc', {
    method: 'PUT',
    headers: {
      'Authorization': 'Bearer somekey',
      'Content-Type': 'application/json',
      'If-None-Match': '*'
    },
    body
  }));
  assert.equal(res.status, 204);
  const etag = res.headers.get('ETag');
  assert.ok(etag, 'ETag header should be present');

  // GET returns document and same etag
  res = await worker(new Request('https://example.com/v1/doc', {
    headers: { Authorization: 'Bearer somekey' }
  }));
  assert.equal(res.status, 200);
  assert.equal(res.headers.get('ETag'), etag);
  const text = await res.text();
  const parsed = JSON.parse(text);
  assert.equal(parsed.foo, 'bar');
});

test('PUT /v1/doc with correct If-Match updates document and new etag differs', async () => {
  const env = createEnv({ PUBLIC_URL: 'https://example.com' });
  const storage = new InMemoryStorage();
  const worker = createWorker({ env, storage });
  await storage.createAccount({
    id: 'acct_doc2',
    keyHash: sha256hex('somekey'),
    status: 'active',
    email: null
  });
  // Create initial doc
  await worker(new Request('https://example.com/v1/doc', {
    method: 'PUT',
    headers: {
      'Authorization': 'Bearer somekey',
      'Content-Type': 'application/json',
      'If-None-Match': '*'
    },
    body: JSON.stringify({ version: 1 })
  }));
  // Get current etag
  const res = await worker(new Request('https://example.com/v1/doc', {
    headers: { Authorization: 'Bearer somekey' }
  }));
  const oldEtag = res.headers.get('ETag');
  assert.ok(oldEtag);
  // Update with matching If-Match
  const newBody = JSON.stringify({ version: 2 });
  const res2 = await worker(new Request('https://example.com/v1/doc', {
    method: 'PUT',
    headers: {
      'Authorization': 'Bearer somekey',
      'Content-Type': 'application/json',
      'If-Match': oldEtag
    },
    body: newBody
  }));
  assert.equal(res2.status, 204);
  // GET and check new etag and content
  const res3 = await worker(new Request('https://example.com/v1/doc', {
    headers: { Authorization: 'Bearer somekey' }
  }));
  const newEtag = res3.headers.get('ETag');
  assert.ok(newEtag !== oldEtag, 'ETag should change when body changes');
  const parsed = JSON.parse(await res3.text());
  assert.equal(parsed.version, 2);
});

test('PUT /v1/doc with wrong If-Match returns 412 and leaves doc unchanged', async () => {
  const env = createEnv({ PUBLIC_URL: 'https://example.com' });
  const storage = new InMemoryStorage();
  const worker = createWorker({ env, storage });
  await storage.createAccount({
    id: 'acct_doc3',
    keyHash: sha256hex('somekey'),
    status: 'active',
    email: null
  });
  // Create initial doc
  await worker(new Request('https://example.com/v1/doc', {
    method: 'PUT',
    headers: {
      'Authorization': 'Bearer somekey',
      'Content-Type': 'application/json',
      'If-None-Match': '*'
    },
    body: JSON.stringify({ v: 1 })
  }));
  // Get current etag
  const res = await worker(new Request('https://example.com/v1/doc', {
    headers: { Authorization: 'Bearer somekey' }
  }));
  const correctEtag = res.headers.get('ETag');
  // Attempt update with wrong etag
  const res2 = await worker(new Request('https://example.com/v1/doc', {
    method: 'PUT',
    headers: {
      'Authorization': 'Bearer somekey',
      'Content-Type': 'application/json',
      'If-Match': '"wrong"'
    },
    body: JSON.stringify({ v: 2 })
  }));
  assert.equal(res2.status, 412);
  // Doc unchanged
  const res3 = await worker(new Request('https://example.com/v1/doc', {
    headers: { Authorization: 'Bearer somekey' }
  }));
  const text = await res3.text();
  const parsed = JSON.parse(text);
  assert.equal(parsed.v, 1);
});

test('PUT /v1/doc with If-None-Match * when doc exists returns 409', async () => {
  const env = createEnv({ PUBLIC_URL: 'https://example.com' });
  const storage = new InMemoryStorage();
  const worker = createWorker({ env, storage });
  await storage.createAccount({
    id: 'acct_doc4',
    keyHash: sha256hex('somekey'),
    status: 'active',
    email: null
  });
  // Create doc first
  await worker(new Request('https://example.com/v1/doc', {
    method: 'PUT',
    headers: {
      'Authorization': 'Bearer somekey',
      'Content-Type': 'application/json',
      'If-None-Match': '*'
    },
    body: JSON.stringify({ a: 1 })
  }));
  // Now try If-None-Match * again
  const res = await worker(new Request('https://example.com/v1/doc', {
    method: 'PUT',
    headers: {
      'Authorization': 'Bearer somekey',
      'Content-Type': 'application/json',
      'If-None-Match': '*'
    },
    body: JSON.stringify({ b: 2 })
  }));
  assert.equal(res.status, 409);
});

test('concurrent PUTs with the same If-Match keep one winner and reject the stale write', async () => {
  const env = createEnv({ PUBLIC_URL: 'https://example.com' });
  const storage = new InMemoryStorage();
  const worker = createWorker({ env, storage });
  await storage.createAccount({
    id: 'acct_cas',
    keyHash: sha256hex('somekey'),
    status: 'active',
    email: null
  });
  const put = (headers, body) => worker(new Request('https://example.com/v1/doc', {
    method: 'PUT',
    headers: { Authorization: 'Bearer somekey', 'Content-Type': 'application/json', ...headers },
    body
  }));
  assert.equal((await put({ 'If-None-Match': '*' }, JSON.stringify({ version: 1 }))).status, 204);
  const etag = (await storage.getDocument('acct_cas')).etag;
  const [first, second] = await Promise.all([
    put({ 'If-Match': etag }, JSON.stringify({ version: 2, writer: 'a' })),
    put({ 'If-Match': etag }, JSON.stringify({ version: 2, writer: 'b' }))
  ]);
  assert.deepEqual([first.status, second.status].sort(), [204, 412]);
  const winner = first.status === 204 ? { version: 2, writer: 'a' } : { version: 2, writer: 'b' };
  assert.deepEqual(JSON.parse((await storage.getDocument('acct_cas')).body), winner);
});

test('concurrent create-only PUTs keep one winner and reject the other with 409', async () => {
  const env = createEnv({ PUBLIC_URL: 'https://example.com' });
  const storage = new InMemoryStorage();
  const worker = createWorker({ env, storage });
  await storage.createAccount({
    id: 'acct_create_cas',
    keyHash: sha256hex('somekey'),
    status: 'active',
    email: null
  });
  const put = (body) => worker(new Request('https://example.com/v1/doc', {
    method: 'PUT',
    headers: { Authorization: 'Bearer somekey', 'Content-Type': 'application/json', 'If-None-Match': '*' },
    body
  }));
  const [first, second] = await Promise.all([put(JSON.stringify({ who: 'a' })), put(JSON.stringify({ who: 'b' }))]);
  assert.deepEqual([first.status, second.status].sort(), [204, 409]);
  const winner = first.status === 204 ? { who: 'a' } : { who: 'b' };
  assert.deepEqual(JSON.parse((await storage.getDocument('acct_create_cas')).body), winner);
});

test('D1 updateAccount writes only the patched columns', async () => {
  const statements = [];
  const row = { id: 'acct_patch', key_hash: 'old-hash', status: 'active', email: 'buyer@example.com' };
  const db = {
    prepare(sql) {
      const entry = { sql, params: [] };
      statements.push(entry);
      return {
        bind(...params) {
          entry.params = params;
          return {
            async first() {
              return row;
            },
            async run() {
              return { meta: { changes: 1 } };
            }
          };
        }
      };
    }
  };
  const storage = createD1Storage(db);
  const updated = await storage.updateAccount('acct_patch', { status: 'inactive' });
  assert.equal(updated.status, 'inactive');
  assert.equal(updated.keyHash, 'old-hash');
  assert.equal(updated.email, 'buyer@example.com');
  const update = statements.find((entry) => entry.sql.startsWith('UPDATE accounts'));
  assert.ok(update, 'an UPDATE ran');
  assert.match(update.sql, /status = \?1/);
  assert.equal(update.sql.includes('key_hash'), false, 'status-only patch must not rewrite key_hash');
  assert.equal(update.sql.includes('email'), false, 'status-only patch must not rewrite email');
  assert.deepEqual(update.params, ['inactive', 'acct_patch']);

  statements.length = 0;
  await storage.updateAccount('acct_patch', { keyHash: 'new-hash' });
  const keyUpdate = statements.find((entry) => entry.sql.startsWith('UPDATE accounts'));
  assert.match(keyUpdate.sql, /key_hash = \?1/);
  assert.equal(keyUpdate.sql.includes('status'), false);
  assert.deepEqual(keyUpdate.params, ['new-hash', 'acct_patch']);
});

test('PUT /v1/doc with If-Match when no doc exists returns 404', async () => {
  const env = createEnv({ PUBLIC_URL: 'https://example.com' });
  const storage = new InMemoryStorage();
  const worker = createWorker({ env, storage });
  await storage.createAccount({
    id: 'acct_doc5',
    keyHash: sha256hex('somekey'),
    status: 'active',
    email: null
  });
  const res = await worker(new Request('https://example.com/v1/doc', {
    method: 'PUT',
    headers: {
      'Authorization': 'Bearer somekey',
      'Content-Type': 'application/json',
      'If-Match': '"someetag"'
    },
    body: JSON.stringify({ x: 1 })
  }));
  assert.equal(res.status, 404);
});

test('PUT /v1/doc without precondition returns 400', async () => {
  const env = createEnv({ PUBLIC_URL: 'https://example.com' });
  const storage = new InMemoryStorage();
  const worker = createWorker({ env, storage });
  await storage.createAccount({
    id: 'acct_doc6',
    keyHash: sha256hex('somekey'),
    status: 'active',
    email: null
  });
  const res = await worker(new Request('https://example.com/v1/doc', {
    method: 'PUT',
    headers: {
      'Authorization': 'Bearer somekey',
      'Content-Type': 'application/json'
    },
    body: JSON.stringify({ ok: true })
  }));
  assert.equal(res.status, 400);
});

test('PUT /v1/doc with body > 1 MiB returns 413', async () => {
  const env = createEnv({ PUBLIC_URL: 'https://example.com' });
  const storage = new InMemoryStorage();
  const worker = createWorker({ env, storage });
  await storage.createAccount({
    id: 'acct_doc7',
    keyHash: sha256hex('somekey'),
    status: 'active',
    email: null
  });
  const bigBody = 'a'.repeat(1048577); // 1,048,577 bytes > 1 MiB
  const res = await worker(new Request('https://example.com/v1/doc', {
    method: 'PUT',
    headers: {
      'Authorization': 'Bearer somekey',
      'Content-Type': 'application/json'
    },
    body: bigBody
  }));
  assert.equal(res.status, 413);
});

test('PUT /v1/doc with invalid JSON returns 400', async () => {
  const env = createEnv({ PUBLIC_URL: 'https://example.com' });
  const storage = new InMemoryStorage();
  const worker = createWorker({ env, storage });
  await storage.createAccount({
    id: 'acct_doc8',
    keyHash: sha256hex('somekey'),
    status: 'active',
    email: null
  });
  const res = await worker(new Request('https://example.com/v1/doc', {
    method: 'PUT',
    headers: {
      'Authorization': 'Bearer somekey',
      'Content-Type': 'application/json',
      'If-None-Match': '*'
    },
    body: 'not json at all'
  }));
  assert.equal(res.status, 400);
});

test('PUT /v1/doc with Content-Type not application/json returns 400', async () => {
  const env = createEnv({ PUBLIC_URL: 'https://example.com' });
  const storage = new InMemoryStorage();
  const worker = createWorker({ env, storage });
  await storage.createAccount({
    id: 'acct_doc9',
    keyHash: sha256hex('somekey'),
    status: 'active',
    email: null
  });
  const res = await worker(new Request('https://example.com/v1/doc', {
    method: 'PUT',
    headers: {
      'Authorization': 'Bearer somekey',
      'Content-Type': 'text/plain'
    },
    body: JSON.stringify({ ok: true })
  }));
  assert.equal(res.status, 400);
});

test('Stripe webhook with valid signature for unknown event returns 200', async () => {
  const env = createEnv({
    PUBLIC_URL: 'https://example.com',
    STRIPE_WEBHOOK_SECRET: 'whsec_test_123'
  });
  const storage = new InMemoryStorage();
  const worker = createWorker({ env, storage });
  const payload = { type: 'ping', data: { object: {} } };
  const timestamp = Math.floor(Date.now() / 1000);
  const body = JSON.stringify(payload);
  const sig = hmacHex(env.STRIPE_WEBHOOK_SECRET, `${timestamp}.${body}`);
  const sigHeader = `t=${timestamp},v1=${sig}`;
  const res = await worker(new Request('https://example.com/v1/stripe/webhook', {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      'Stripe-Signature': sigHeader
    },
    body
  }));
  assert.equal(res.status, 200, `expected 200 but got ${res.status}`);
});

test('Stripe webhook with invalid signature returns 401', async () => {
  const env = createEnv({
    PUBLIC_URL: 'https://example.com',
    STRIPE_WEBHOOK_SECRET: 'whsec_test_123'
  });
  const storage = new InMemoryStorage();
  const worker = createWorker({ env, storage });
  const payload = { type: 'ping', data: { object: {} } };
  const timestamp = Math.floor(Date.now() / 1000);
  const body = JSON.stringify(payload);
  const sigHeader = `t=${timestamp},v1=bad_signature`;
  const res = await worker(new Request('https://example.com/v1/stripe/webhook', {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      'Stripe-Signature': sigHeader
    },
    body
  }));
  assert.equal(res.status, 401, `expected 401 but got ${res.status}`);
});

test('Stripe webhook with stale timestamp returns 400', async () => {
  const env = createEnv({
    PUBLIC_URL: 'https://example.com',
    STRIPE_WEBHOOK_SECRET: 'whsec_test_123'
  });
  const storage = new InMemoryStorage();
  const worker = createWorker({ env, storage });
  const payload = { type: 'ping', data: { object: {} } };
  const oldTimestamp = Math.floor(Date.now() / 1000) - 6 * 60;
  const body = JSON.stringify(payload);
  const sig = hmacHex(env.STRIPE_WEBHOOK_SECRET, `${oldTimestamp}.${body}`);
  const sigHeader = `t=${oldTimestamp},v1=${sig}`;
  const res = await worker(new Request('https://example.com/v1/stripe/webhook', {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      'Stripe-Signature': sigHeader
    },
    body
  }));
  assert.equal(res.status, 400, `expected 400 but got ${res.status}`);
});

test('Stripe webhook with future timestamp beyond tolerance returns 400', async () => {
  const env = createEnv({
    PUBLIC_URL: 'https://example.com',
    STRIPE_WEBHOOK_SECRET: 'whsec_test_123'
  });
  const storage = new InMemoryStorage();
  const worker = createWorker({ env, storage });
  const payload = { type: 'ping', data: { object: {} } };
  const futureTimestamp = Math.floor(Date.now() / 1000) + 6 * 60;
  const body = JSON.stringify(payload);
  const sig = hmacHex(env.STRIPE_WEBHOOK_SECRET, `${futureTimestamp}.${body}`);
  const sigHeader = `t=${futureTimestamp},v1=${sig}`;
  const res = await worker(new Request('https://example.com/v1/stripe/webhook', {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      'Stripe-Signature': sigHeader
    },
    body
  }));
  assert.equal(res.status, 400, `expected 400 but got ${res.status}`);
});

test('GET /v1/claim returns accountKey for unclaimed completed session, then 404 on second call', async () => {
  const env = createEnv({ PUBLIC_URL: 'https://example.com' });
  const storage = new InMemoryStorage();
  const worker = createWorker({ env, storage });
  await storage.createAccount({
    id: 'acct_claim',
    keyHash: sha256hex('my_super_secret_key'),
    status: 'active',
    email: 'buyer@example.com'
  });
  await storage.createCheckoutSession({
    id: 'cs_claim_1',
    accountId: 'acct_claim',
    accountKey: 'my_super_secret_key',
    claimTokenHash: sha256hex('claim-token-1'),
    status: 'completed',
    claimed: 0
  });
  const unauthorized = await worker(new Request('https://example.com/v1/claim?session_id=cs_claim_1'));
  assert.equal(unauthorized.status, 404, 'a session id alone cannot claim the key');
  const wrong = await worker(new Request('https://example.com/v1/claim?session_id=cs_claim_1&token=wrong'));
  assert.equal(wrong.status, 404);
  const res = await worker(new Request('https://example.com/v1/claim?session_id=cs_claim_1&token=claim-token-1'));
  assert.equal(res.status, 200);
  const data = await res.json();
  assert.equal(data.accountKey, 'my_super_secret_key');
  // Claiming must not mutate account status or key hash.
  const account = await storage.findAccountById('acct_claim');
  assert.equal(account.status, 'active');
  assert.equal(account.keyHash, sha256hex('my_super_secret_key'));
  // The session should now be marked claimed and stop holding the raw key
  const session = await storage.findCheckoutSession('cs_claim_1');
  assert.equal(session.claimed, 1);
  assert.equal(session.accountKey, '', 'the plaintext key is cleared after the first claim');
  const res2 = await worker(new Request('https://example.com/v1/claim?session_id=cs_claim_1&token=claim-token-1'));
  assert.equal(res2.status, 404, `expected 404 but got ${res2.status}`);
});

test('GET /v1/claim does not reactivate an inactive account or invent missing ones', async () => {
  const env = createEnv({ PUBLIC_URL: 'https://example.com' });
  const storage = new InMemoryStorage();
  const worker = createWorker({ env, storage });
  await storage.createAccount({
    id: 'acct_inactive',
    keyHash: sha256hex('inactive-key'),
    status: 'inactive',
    email: null
  });
  await storage.createCheckoutSession({
    id: 'cs_claim_inactive',
    accountId: 'acct_inactive',
    accountKey: 'inactive-key',
    claimTokenHash: sha256hex('inactive-token'),
    status: 'completed',
    claimed: 0
  });
  const res = await worker(new Request('https://example.com/v1/claim?session_id=cs_claim_inactive&token=inactive-token'));
  assert.equal(res.status, 404);
  const account = await storage.findAccountById('acct_inactive');
  assert.equal(account.status, 'inactive', 'claiming leaves the account inactive');
  assert.equal((await storage.findCheckoutSession('cs_claim_inactive')).claimed, 0);

  await storage.createCheckoutSession({
    id: 'cs_claim_missing',
    accountId: 'acct_missing',
    accountKey: 'missing-key',
    claimTokenHash: sha256hex('missing-token'),
    status: 'completed',
    claimed: 0
  });
  const missing = await worker(new Request('https://example.com/v1/claim?session_id=cs_claim_missing&token=missing-token'));
  assert.equal(missing.status, 409);
  assert.equal(await storage.findAccountById('acct_missing'), null, 'claiming does not create an account');
});

test('GET /v1/claim rejects a stale session key after a reset without consuming the session', async () => {
  const env = createEnv({ PUBLIC_URL: 'https://example.com' });
  const storage = new InMemoryStorage();
  const worker = createWorker({ env, storage });
  await storage.createAccount({
    id: 'acct_stale_claim',
    keyHash: sha256hex('new-key-after-reset'),
    status: 'active',
    email: 'buyer@example.com'
  });
  await storage.createCheckoutSession({
    id: 'cs_claim_stale',
    accountId: 'acct_stale_claim',
    accountKey: 'old-key-before-reset',
    claimTokenHash: sha256hex('stale-token'),
    status: 'completed',
    claimed: 0
  });
  const res = await worker(new Request('https://example.com/v1/claim?session_id=cs_claim_stale&token=stale-token'));
  assert.equal(res.status, 404);
  const session = await storage.findCheckoutSession('cs_claim_stale');
  assert.equal(session.claimed, 0, 'a stale claim must not consume the session');
  assert.equal(session.accountKey, 'old-key-before-reset', 'the session key is left intact');
});

test('GET /v1/claim is a single atomic consume under concurrent requests', async () => {
  const env = createEnv({ PUBLIC_URL: 'https://example.com' });
  const storage = new InMemoryStorage();
  const worker = createWorker({ env, storage });
  await storage.createAccount({
    id: 'acct_race',
    keyHash: sha256hex('race-key'),
    status: 'active',
    email: null
  });
  await storage.createCheckoutSession({
    id: 'cs_claim_race',
    accountId: 'acct_race',
    accountKey: 'race-key',
    claimTokenHash: sha256hex('race-token'),
    status: 'completed',
    claimed: 0
  });
  const responses = await Promise.all([
    worker(new Request('https://example.com/v1/claim?session_id=cs_claim_race&token=race-token')),
    worker(new Request('https://example.com/v1/claim?session_id=cs_claim_race&token=race-token'))
  ]);
  const statuses = responses.map((response) => response.status).sort();
  assert.deepEqual(statuses, [200, 404]);
  const ok = responses.find((response) => response.status === 200);
  assert.equal((await ok.json()).accountKey, 'race-key');
});

test('POST /v1/checkout starts a monthly subscription session with an unclaimed key', async () => {
  const env = createEnv({
    PUBLIC_URL: 'https://example.com',
    STRIPE_PRICE_ID: 'price_5_month'
  });
  const storage = new InMemoryStorage();
  let seenParams = null;
  const stripe = {
    checkout: {
      sessions: {
        create: async (params) => {
          seenParams = params;
          return { id: 'cs_test_1', url: 'https://checkout.stripe.com/c/pay/cs_test_1' };
        }
      }
    }
  };
  const worker = createWorker({ env, storage, stripe });
  const res = await worker(new Request('https://example.com/v1/checkout', { method: 'POST' }));
  assert.equal(res.status, 200);
  const data = await res.json();
  assert.equal(data.sessionId, 'cs_test_1');
  assert.equal(data.url, 'https://checkout.stripe.com/c/pay/cs_test_1');
  assert.equal(seenParams.mode, 'subscription');
  assert.equal(seenParams.line_items[0].price, 'price_5_month');
  assert.equal(seenParams.branding_settings.display_name, 'Sungrazer Sync');
  assert.equal(seenParams.branding_settings.background_color, '#070c14');
  assert.equal(seenParams.branding_settings.button_color, '#6be6b7');
  assert.equal(seenParams.branding_settings.font_family, 'inter');
  assert.equal(seenParams.success_url, 'https://example.com/claim.html?session_id={CHECKOUT_SESSION_ID}');
  assert.equal(seenParams.cancel_url, 'https://example.com');
  assert.ok(seenParams.metadata.accountId);
  const session = await storage.findCheckoutSession('cs_test_1');
  assert.equal(session.status, 'pending');
  assert.equal(session.accountId, seenParams.metadata.accountId);
  assert.ok(session.accountKey);
  assert.equal(session.claimTokenHash, undefined, 'the claim token is issued when the webhook completes');
});

test('POST /v1/checkout supports the marketing site origin and rejects other origins', async () => {
  const env = createEnv({
    PUBLIC_URL: 'https://sync.sungrazer.dev',
    STRIPE_PRICE_ID: 'price_5_month'
  });
  const storage = new InMemoryStorage();
  let checkoutCount = 0;
  const stripe = {
    checkout: {
      sessions: {
        create: async () => {
          checkoutCount += 1;
          const id = `cs_cors_${checkoutCount}`;
          return { id, url: `https://checkout.stripe.com/c/pay/${id}` };
        }
      }
    }
  };
  const worker = createWorker({ env, storage, stripe });

  const preflight = await worker(
    new Request('https://sync.sungrazer.dev/v1/checkout', {
      method: 'OPTIONS',
      headers: {
        Origin: 'https://sungrazer.dev',
        'Access-Control-Request-Method': 'POST',
        'Access-Control-Request-Headers': 'content-type'
      }
    })
  );
  assert.equal(preflight.status, 204);
  assert.equal(preflight.headers.get('Access-Control-Allow-Origin'), 'https://sungrazer.dev');
  assert.ok(preflight.headers.get('Access-Control-Allow-Methods').includes('POST'));

  const allowed = await worker(
    new Request('https://sync.sungrazer.dev/v1/checkout', {
      method: 'POST',
      headers: { Origin: 'https://sungrazer.dev' }
    })
  );
  assert.equal(allowed.status, 200);
  assert.equal(allowed.headers.get('Access-Control-Allow-Origin'), 'https://sungrazer.dev');
  assert.ok((await allowed.json()).url.startsWith('https://checkout.stripe.com/'));

  const disallowed = await worker(
    new Request('https://sync.sungrazer.dev/v1/checkout', {
      method: 'POST',
      headers: { Origin: 'https://evil.example' }
    })
  );
  assert.equal(disallowed.headers.get('Access-Control-Allow-Origin'), null);

  const preview = await worker(
    new Request('https://sync.sungrazer.dev/v1/checkout', {
      method: 'POST',
      headers: { Origin: 'https://feat-sync-transports.sungrazer-site.pages.dev' }
    })
  );
  assert.equal(preview.headers.get('Access-Control-Allow-Origin'), 'https://feat-sync-transports.sungrazer-site.pages.dev');
});

test('POST /v1/checkout rejects a Stripe session without a Checkout URL', async () => {
  const env = createEnv({
    PUBLIC_URL: 'https://sync.sungrazer.dev',
    STRIPE_PRICE_ID: 'price_5_month'
  });
  const storage = new InMemoryStorage();
  const stripe = {
    checkout: {
      sessions: {
        create: async () => ({ id: 'cs_no_url' })
      }
    }
  };
  const worker = createWorker({ env, storage, stripe });
  const res = await worker(new Request('https://sync.sungrazer.dev/v1/checkout', { method: 'POST' }));
  assert.equal(res.status, 502);
  assert.equal(await storage.findCheckoutSession('cs_no_url'), null);
});

test('customer.subscription.updated maps the Stripe status to account access', async () => {
  const env = createEnv({
    PUBLIC_URL: 'https://example.com',
    STRIPE_WEBHOOK_SECRET: 'whsec_test_123'
  });
  const storage = new InMemoryStorage();
  const worker = createWorker({ env, storage });
  await storage.createAccount({
    id: 'acct_sub',
    keyHash: sha256hex('key-sub'),
    status: 'active',
    email: null
  });
  await storage.createStripeSubscription({
    id: 'sub_1',
    accountId: 'acct_sub',
    customerId: 'cus_1',
    status: 'active'
  });
  const send = async (status) => {
    const payload = {
      type: 'customer.subscription.updated',
      data: { object: { id: 'sub_1', status } }
    };
    const timestamp = Math.floor(Date.now() / 1000);
    const body = JSON.stringify(payload);
    const sig = hmacHex(env.STRIPE_WEBHOOK_SECRET, `${timestamp}.${body}`);
    return worker(new Request('https://example.com/v1/stripe/webhook', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'Stripe-Signature': `t=${timestamp},v1=${sig}` },
      body
    }));
  };
  let res = await send('past_due');
  assert.equal(res.status, 200);
  assert.equal((await storage.findAccountById('acct_sub')).status, 'inactive');
  res = await send('active');
  assert.equal(res.status, 200);
  assert.equal((await storage.findAccountById('acct_sub')).status, 'active');
});

test('webhook replay and out-of-order events cannot reactivate a cancelled subscription', async () => {
  const env = createEnv({
    PUBLIC_URL: 'https://example.com',
    STRIPE_WEBHOOK_SECRET: 'whsec_test_123'
  });
  const storage = new InMemoryStorage();
  const email = { async send() {} };
  const worker = createWorker({ env, storage, email });
  const send = async (payload) => {
    const timestamp = Math.floor(Date.now() / 1000);
    const body = JSON.stringify(payload);
    const sig = hmacHex(env.STRIPE_WEBHOOK_SECRET, `${timestamp}.${body}`);
    return worker(new Request('https://example.com/v1/stripe/webhook', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'Stripe-Signature': `t=${timestamp},v1=${sig}` },
      body
    }));
  };
  const checkoutCompleted = () => ({
    type: 'checkout.session.completed',
    data: {
      object: {
        id: 'cs_replay',
        subscription: 'sub_replay',
        customer: 'cus_replay',
        customer_details: { email: 'buyer@example.com' }
      }
    }
  });
  await storage.createCheckoutSession({
    id: 'cs_replay',
    accountId: 'acct_replay',
    accountKey: 'replay-key',
    status: 'pending',
    claimed: 0
  });

  // First delivery activates the account and subscription.
  assert.equal((await send(checkoutCompleted())).status, 200);
  assert.equal((await storage.findAccountById('acct_replay')).status, 'active');
  assert.equal((await storage.findStripeSubscription('sub_replay')).status, 'active');
  assert.equal((await storage.findCheckoutSession('cs_replay')).status, 'completed');

  // Duplicate completed event is a no-op.
  assert.equal((await send(checkoutCompleted())).status, 200);
  assert.equal((await storage.findAccountById('acct_replay')).status, 'active');

  // Cancellation is terminal.
  assert.equal((await send({
    type: 'customer.subscription.deleted',
    data: { object: { id: 'sub_replay' } }
  })).status, 200);
  assert.equal((await storage.findAccountById('acct_replay')).status, 'inactive');
  assert.equal((await storage.findStripeSubscription('sub_replay')).status, 'canceled');

  // Replay of an old active update and a replayed checkout event must not revive it.
  assert.equal((await send({
    type: 'customer.subscription.updated',
    data: { object: { id: 'sub_replay', status: 'active' } }
  })).status, 200);
  assert.equal((await storage.findAccountById('acct_replay')).status, 'inactive');
  assert.equal((await storage.findStripeSubscription('sub_replay')).status, 'canceled');
  // Simulate a partially processed session whose completed flag was never set.
  await storage.updateCheckoutSession('cs_replay', { status: 'pending' });
  assert.equal((await send(checkoutCompleted())).status, 200);
  assert.equal((await storage.findAccountById('acct_replay')).status, 'inactive');
  assert.equal((await storage.findStripeSubscription('sub_replay')).status, 'canceled');
  assert.equal((await storage.findCheckoutSession('cs_replay')).status, 'completed');
});

test('a partially processed checkout completes idempotently', async () => {
  const env = createEnv({
    PUBLIC_URL: 'https://example.com',
    STRIPE_WEBHOOK_SECRET: 'whsec_test_123'
  });
  const storage = new InMemoryStorage();
  const email = { async send() {} };
  const worker = createWorker({ env, storage, email });
  await storage.createCheckoutSession({
    id: 'cs_partial',
    accountId: 'acct_partial',
    accountKey: 'partial-key',
    status: 'pending',
    claimed: 0
  });
  await storage.createAccount({
    id: 'acct_partial',
    keyHash: sha256hex('partial-key'),
    status: 'active',
    email: 'buyer@example.com'
  });
  await storage.createStripeSubscription({
    id: 'sub_partial',
    accountId: 'acct_partial',
    customerId: 'cus_partial',
    status: 'active'
  });
  const payload = {
    type: 'checkout.session.completed',
    data: { object: { id: 'cs_partial', subscription: 'sub_partial', customer: 'cus_partial' } }
  };
  const timestamp = Math.floor(Date.now() / 1000);
  const body = JSON.stringify(payload);
  const sig = hmacHex(env.STRIPE_WEBHOOK_SECRET, `${timestamp}.${body}`);
  const res = await worker(new Request('https://example.com/v1/stripe/webhook', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'Stripe-Signature': `t=${timestamp},v1=${sig}` },
    body
  }));
  assert.equal(res.status, 200);
  assert.equal((await storage.findCheckoutSession('cs_partial')).status, 'completed');
  assert.equal((await storage.findAccountById('acct_partial')).status, 'active');
  assert.equal((await storage.findStripeSubscription('sub_partial')).status, 'active');
});

test('GET /claim.html returns HTML page', async () => {
  const env = createEnv({ PUBLIC_URL: 'https://example.com' });
  const storage = new InMemoryStorage();
  const worker = createWorker({ env, storage });
  const res = await worker(new Request('https://example.com/claim.html'));
  assert.equal(res.status, 200);
  assert.equal(res.headers.get('Content-Type'), 'text/html; charset=utf-8');
  const html = await res.text();
  assert.ok(html.includes('Claim your sync account key'), 'HTML should contain claim heading');
  assert.ok(html.includes('$5/month only to cover'), 'HTML should disclose the relay cost');
  assert.ok(html.includes('free'), 'HTML should mention the free options');
  assert.ok(html.includes('/recover.html'), 'HTML should link to account recovery');
});

test('GET /recover.html and /reset.html return the recovery pages', async () => {
  const env = createEnv({ PUBLIC_URL: 'https://example.com' });
  const storage = new InMemoryStorage();
  const worker = createWorker({ env, storage });
  const recover = await worker(new Request('https://example.com/recover.html'));
  assert.equal(recover.status, 200);
  const recoverHtml = await recover.text();
  assert.ok(recoverHtml.includes('Recover your Sungrazer Sync account key'));
  assert.ok(recoverHtml.includes('free'), 'recovery page should mention the free options');
  const reset = await worker(new Request('https://example.com/reset.html'));
  assert.equal(reset.status, 200);
  const resetHtml = await reset.text();
  assert.ok(resetHtml.includes('Reset your Sungrazer Sync account key'));
  assert.ok(resetHtml.includes('Settings'), 'reset page explains where to paste the key');
});

test('recover emails a one-time link and reset replaces the account key', async () => {
  const env = createEnv({
    PUBLIC_URL: 'https://example.com',
    RECOVERY_TOKEN_TTL_MINUTES: '10'
  });
  const storage = new InMemoryStorage();
  const sent = [];
  const email = {
    async send(message) {
      sent.push(message);
    }
  };
  const worker = createWorker({ env, storage, email });
  await storage.createAccount({
    id: 'acct_recover',
    keyHash: sha256hex('old-account-key'),
    status: 'active',
    email: 'buyer@example.com'
  });

  const recover = await worker(new Request('https://example.com/v1/account/recover', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ email: ' BUYER@example.com ' })
  }));
  assert.equal(recover.status, 200);
  const recoverData = await recover.json();
  assert.equal(recoverData.ok, true);
  assert.ok(recoverData.message.includes('If an account exists'));
  assert.equal(sent.length, 1);
  assert.equal(sent[0].to, 'buyer@example.com');
  assert.ok(sent[0].subject.includes('Reset your Sungrazer Sync account key'));
  assert.ok(sent[0].html.includes('Sungrazer Sync'), 'brand appears in the HTML email');
  assert.ok(sent[0].html.includes('#6be6b7'), 'brand accent colour is used');
  assert.ok(sent[0].html.includes('Generate a new account key'), 'HTML email has the branded button');
  assert.ok(sent[0].html.includes('https://sungrazer.dev/#sync'), 'HTML email links the pricing disclosure');
  const linkLine = sent[0].text
    .split('\n')
    .find((line) => line.startsWith('https://example.com/reset.html?token='));
  assert.ok(linkLine, 'email should carry the reset link');
  const token = new URL(linkLine).searchParams.get('token');
  assert.ok(token && token.length >= 40);
  const tokenHash = sha256hex(token);
  assert.equal(storage.recoveryTokens.has(token), false, 'only the token hash is stored');
  const storedToken = await storage.findLatestRecoveryToken('acct_recover');
  assert.equal(storedToken.tokenHash, tokenHash);
  assert.equal(storedToken.expiresAt - storedToken.createdAt, 10 * 60 * 1000);

  const reset = await worker(new Request('https://example.com/v1/account/reset', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ token })
  }));
  assert.equal(reset.status, 200);
  const resetData = await reset.json();
  assert.ok(resetData.accountKey && resetData.accountKey.length >= 40);
  assert.notEqual(resetData.accountKey, 'old-account-key');
  assert.equal(await storage.findAccountByKeyHash(sha256hex('old-account-key')), null);
  assert.ok(await storage.findAccountByKeyHash(sha256hex(resetData.accountKey)));

  // The new key opens the document endpoint and the old one is rejected.
  const oldAuth = await worker(new Request('https://example.com/v1/doc', {
    headers: { Authorization: 'Bearer old-account-key' }
  }));
  assert.equal(oldAuth.status, 401);
  const newAuth = await worker(new Request('https://example.com/v1/doc', {
    headers: { Authorization: 'Bearer ' + resetData.accountKey }
  }));
  assert.equal(newAuth.status, 404, 'authenticated, with no document yet');

  // The link works once.
  const again = await worker(new Request('https://example.com/v1/account/reset', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ token })
  }));
  assert.equal(again.status, 400);
});

test('recover answers generically, ignores unknown emails and cools down', async () => {
  const env = createEnv({ PUBLIC_URL: 'https://example.com' });
  const storage = new InMemoryStorage();
  const sent = [];
  const email = {
    async send(message) {
      sent.push(message);
    }
  };
  const worker = createWorker({ env, storage, email });
  await storage.createAccount({
    id: 'acct_cool',
    keyHash: sha256hex('key-cool'),
    status: 'active',
    email: 'cool@example.com'
  });

  const unknown = await worker(new Request('https://example.com/v1/account/recover', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ email: 'nobody@example.com' })
  }));
  assert.equal(unknown.status, 200);
  const unknownData = await unknown.json();
  assert.ok(unknownData.message.includes('If an account exists'));
  assert.equal(sent.length, 0);

  const invalid = await worker(new Request('https://example.com/v1/account/recover', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ email: 'not-an-email' })
  }));
  assert.equal(invalid.status, 400);

  const first = await worker(new Request('https://example.com/v1/account/recover', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ email: 'cool@example.com' })
  }));
  assert.equal(first.status, 200);
  assert.equal(sent.length, 1);
  const second = await worker(new Request('https://example.com/v1/account/recover', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ email: 'cool@example.com' })
  }));
  assert.equal(second.status, 200);
  assert.equal(sent.length, 1, 'a second request inside the cooldown sends no email');
});

test('recover cooldown still applies after the previous token was used', async () => {
  const env = createEnv({ PUBLIC_URL: 'https://example.com' });
  const storage = new InMemoryStorage();
  const sent = [];
  const email = {
    async send(message) {
      sent.push(message);
    }
  };
  const worker = createWorker({ env, storage, email });
  await storage.createAccount({
    id: 'acct_used_cool',
    keyHash: sha256hex('used-cool-key'),
    status: 'active',
    email: 'used-cool@example.com'
  });
  const recover = () => worker(new Request('https://example.com/v1/account/recover', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ email: 'used-cool@example.com' })
  }));
  assert.equal((await recover()).status, 200);
  assert.equal(sent.length, 1);
  const linkLine = sent[0].text
    .split('\n')
    .find((line) => line.startsWith('https://example.com/reset.html?token='));
  const token = new URL(linkLine).searchParams.get('token');
  const reset = await worker(new Request('https://example.com/v1/account/reset', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ token })
  }));
  assert.equal(reset.status, 200, 'the recovery token is consumed by the reset');
  assert.equal((await recover()).status, 200);
  assert.equal(sent.length, 1, 'a used token still arms the cooldown');
});

test('latest recovery token lookup keeps newest recording order within one second', async () => {
  const storage = new InMemoryStorage();
  const createdAt = 1_700_000_000_000;
  await storage.createRecoveryToken({
    tokenHash: 'older-hash',
    accountId: 'acct_same_second',
    expiresAt: createdAt + 60000,
    createdAt
  });
  await storage.createRecoveryToken({
    tokenHash: 'newer-used-hash',
    accountId: 'acct_same_second',
    expiresAt: createdAt + 60000,
    createdAt
  });
  storage.recoveryTokens.get('newer-used-hash').used = 1;
  const newestUnused = await storage.findLatestRecoveryToken('acct_same_second');
  assert.equal(newestUnused.tokenHash, 'older-hash', 'newest unused selection skips used tokens');
  const newestAny = await storage.findLatestRecoveryTokenAny('acct_same_second');
  assert.equal(newestAny.tokenHash, 'newer-used-hash', 'cooldown lookup returns the newest token regardless of used');
});

test('recover throttles requests per IP', async () => {
  const env = createEnv({ PUBLIC_URL: 'https://example.com', RECOVERY_IP_LIMIT: '2' });
  const storage = new InMemoryStorage();
  const sent = [];
  const email = { async send(message) { sent.push(message); } };
  const worker = createWorker({ env, storage, email });
  for (const [id, address] of [['a', 'a@example.com'], ['b', 'b@example.com'], ['c', 'c@example.com']]) {
    await storage.createAccount({
      id: `acct_ip_${id}`,
      keyHash: sha256hex(`key-${id}`),
      status: 'active',
      email: address
    });
  }
  for (const address of ['a@example.com', 'b@example.com', 'c@example.com']) {
    const res = await worker(new Request('https://example.com/v1/account/recover', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'CF-Connecting-IP': '203.0.113.9' },
      body: JSON.stringify({ email: address })
    }));
    assert.equal(res.status, 200);
    assert.ok((await res.json()).message.includes('If an account exists'));
  }
  assert.equal(sent.length, 2, 'the third request from the same IP is silently dropped');
});

test('recover throttles requests per account and does not mint while a link is live', async () => {
  const env = createEnv({ PUBLIC_URL: 'https://example.com', RECOVERY_ACCOUNT_LIMIT: '2' });
  const storage = new InMemoryStorage();
  const sent = [];
  const email = { async send(message) { sent.push(message); } };
  const worker = createWorker({ env, storage, email });
  await storage.createAccount({
    id: 'acct_account_limit',
    keyHash: sha256hex('account-limit-key'),
    status: 'active',
    email: 'limit@example.com'
  });
  const request = () => worker(new Request('https://example.com/v1/account/recover', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'CF-Connecting-IP': '203.0.113.10' },
    body: JSON.stringify({ email: 'limit@example.com' })
  }));
  const expireToken = () => {
    for (const token of storage.recoveryTokens.values()) {
      token.used = 1;
      token.expiresAt = 0;
      token.createdAt = Date.now() - 600000;
    }
  };
  assert.equal((await request()).status, 200);
  assert.equal(sent.length, 1);
  // While the first link is still live, asking again neither mints nor mails.
  assert.equal((await request()).status, 200);
  assert.equal(sent.length, 1, 'a live link is not replaced');
  expireToken();
  assert.equal((await request()).status, 200);
  assert.equal(sent.length, 2);
  expireToken();
  assert.equal((await request()).status, 200);
  assert.equal(sent.length, 2, 'the per-account window limit blocks the third send');
});

test('recover stays generic when the email provider fails', async () => {
  const env = createEnv({ PUBLIC_URL: 'https://example.com' });
  const storage = new InMemoryStorage();
  const email = {
    async send() {
      throw new Error('Resend responded 500');
    }
  };
  const worker = createWorker({ env, storage, email });
  await storage.createAccount({
    id: 'acct_fail',
    keyHash: sha256hex('key-fail'),
    status: 'active',
    email: 'fail@example.com'
  });
  const res = await worker(new Request('https://example.com/v1/account/recover', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ email: 'fail@example.com' })
  }));
  assert.equal(res.status, 200);
  const data = await res.json();
  assert.ok(data.message.includes('If an account exists'));
});

test('reset rejects expired, unknown and missing tokens', async () => {
  const env = createEnv({ PUBLIC_URL: 'https://example.com' });
  const storage = new InMemoryStorage();
  const worker = createWorker({ env, storage });
  await storage.createAccount({
    id: 'acct_expired',
    keyHash: sha256hex('key-expired'),
    status: 'active',
    email: 'expired@example.com'
  });
  await storage.createRecoveryToken({
    tokenHash: sha256hex('expired-token'),
    accountId: 'acct_expired',
    expiresAt: Date.now() - 1000,
    createdAt: Date.now() - 60 * 60 * 1000,
    used: 0
  });
  const expired = await worker(new Request('https://example.com/v1/account/reset', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ token: 'expired-token' })
  }));
  assert.equal(expired.status, 400);
  const unknown = await worker(new Request('https://example.com/v1/account/reset', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ token: 'never-issued' })
  }));
  assert.equal(unknown.status, 400);
  const missing = await worker(new Request('https://example.com/v1/account/reset', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({})
  }));
  assert.equal(missing.status, 400);
});

test('a completed checkout stores the buyer email for recovery', async () => {
  const env = createEnv({
    PUBLIC_URL: 'https://example.com',
    STRIPE_WEBHOOK_SECRET: 'whsec_test_123'
  });
  const storage = new InMemoryStorage();
  const sent = [];
  const email = {
    async send(message) {
      sent.push(message);
    }
  };
  const worker = createWorker({ env, storage, email });
  await storage.createCheckoutSession({
    id: 'cs_email_1',
    accountId: 'acct_email',
    accountKey: 'purchased-account-key',
    status: 'pending',
    claimed: 0
  });
  const payload = {
    type: 'checkout.session.completed',
    data: {
      object: {
        id: 'cs_email_1',
        subscription: 'sub_email',
        customer: 'cus_email',
        customer_details: { email: 'stripe-buyer@example.com' }
      }
    }
  };
  const timestamp = Math.floor(Date.now() / 1000);
  const body = JSON.stringify(payload);
  const sig = hmacHex(env.STRIPE_WEBHOOK_SECRET, `${timestamp}.${body}`);
  const webhook = await worker(new Request('https://example.com/v1/stripe/webhook', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'Stripe-Signature': `t=${timestamp},v1=${sig}` },
    body
  }));
  assert.equal(webhook.status, 200);
  const account = await storage.findAccountById('acct_email');
  assert.equal(account.status, 'active');
  assert.equal(account.email, 'stripe-buyer@example.com');
  assert.equal(sent.length, 1, 'the completed checkout emails the claim link');
  assert.equal(sent[0].to, 'stripe-buyer@example.com');
  assert.ok(sent[0].subject.includes('account key is ready'));
  const claimLine = sent[0].text
    .split('\n')
    .find((line) => line.startsWith('https://example.com/claim.html?session_id=cs_email_1'));
  assert.ok(claimLine, 'claim email carries the one-time link');
  const claimToken = new URL(claimLine).searchParams.get('token');
  assert.ok(claimToken);
  const session = await storage.findCheckoutSession('cs_email_1');
  assert.equal(session.claimTokenHash, sha256hex(claimToken), 'only the claim token hash is stored');
  assert.equal(session.claimTokenHash === claimToken, false);

  const recover = await worker(new Request('https://example.com/v1/account/recover', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ email: 'stripe-buyer@example.com' })
  }));
  assert.equal(recover.status, 200);
  assert.equal(sent.length, 2);
  assert.equal(sent[1].to, 'stripe-buyer@example.com');
  assert.ok(sent[1].subject.includes('Reset your Sungrazer Sync account key'));

  const claim = await worker(new Request(
    `https://example.com/v1/claim?session_id=cs_email_1&token=${encodeURIComponent(claimToken)}`
  ));
  assert.equal(claim.status, 200);
  assert.equal((await claim.json()).accountKey, 'purchased-account-key');
});

test('GET /billing.html returns the billing portal page and the claim page links to it', async () => {
  const env = createEnv({ PUBLIC_URL: 'https://example.com' });
  const storage = new InMemoryStorage();
  const worker = createWorker({ env, storage });
  const res = await worker(new Request('https://billing.sungrazer.dev/billing.html'));
  assert.equal(res.status, 200);
  assert.equal(res.headers.get('Content-Type'), 'text/html; charset=utf-8');
  const html = await res.text();
  assert.ok(html.includes('Billing for Sungrazer Sync'));
  assert.ok(html.includes('Account key'));
  assert.ok(html.includes('/recover.html'));
  assert.ok(html.includes('https://sungrazer.dev/#sync'));
  assert.ok(html.includes('https://billing.stripe.com/p/login/eVqdR9gGU7g1gVn0sH1Jm00'));
  const claim = await worker(new Request('https://example.com/claim.html'));
  const claimHtml = await claim.text();
  assert.ok(claimHtml.includes('/billing.html'));
  assert.ok(claimHtml.includes('https://billing.stripe.com/p/login/eVqdR9gGU7g1gVn0sH1Jm00'));
});

test('POST /v1/billing/portal opens a Stripe portal session for the account key', async () => {
  const env = createEnv({
    PUBLIC_URL: 'https://sync.sungrazer.dev',
    STRIPE_PORTAL_CONFIGURATION_ID: 'bpc_test_123'
  });
  const storage = new InMemoryStorage();
  let seenParams = null;
  const stripe = {
    billingPortal: {
      sessions: {
        create: async (params) => {
          seenParams = params;
          return { id: 'bps_1', url: 'https://billing.stripe.com/p/session/bps_1' };
        }
      }
    }
  };
  const worker = createWorker({ env, storage, stripe });
  await storage.createAccount({
    id: 'acct_billing',
    keyHash: sha256hex('billing-key'),
    status: 'inactive',
    email: 'billing@example.com'
  });
  await storage.createStripeSubscription({
    id: 'sub_billing',
    accountId: 'acct_billing',
    customerId: 'cus_billing',
    status: 'canceled'
  });

  const res = await worker(
    new Request('https://billing.sungrazer.dev/v1/billing/portal', {
      method: 'POST',
      headers: { Authorization: 'Bearer billing-key' }
    })
  );
  assert.equal(res.status, 200);
  const data = await res.json();
  assert.equal(data.url, 'https://billing.stripe.com/p/session/bps_1');
  assert.equal(seenParams.customer, 'cus_billing');
  assert.equal(seenParams.return_url, 'https://billing.sungrazer.dev/billing.html');
  assert.equal(seenParams.configuration, 'bpc_test_123');
});

test('POST /v1/billing/portal rejects bad keys, accounts without Stripe billing and Stripe errors', async () => {
  const env = createEnv({ PUBLIC_URL: 'https://sync.sungrazer.dev' });
  const storage = new InMemoryStorage();
  let stripeError = false;
  const stripe = {
    billingPortal: {
      sessions: {
        create: async () => {
          if (stripeError) throw new Error('Stripe API error: 400');
          return { url: 'https://billing.stripe.com/p/session/ok' };
        }
      }
    }
  };
  const worker = createWorker({ env, storage, stripe });
  await storage.createAccount({
    id: 'acct_comp',
    keyHash: sha256hex('comp-key'),
    status: 'active',
    email: null
  });

  const missing = await worker(new Request('https://billing.sungrazer.dev/v1/billing/portal', { method: 'POST' }));
  assert.equal(missing.status, 401);
  const badKey = await worker(
    new Request('https://billing.sungrazer.dev/v1/billing/portal', {
      method: 'POST',
      headers: { Authorization: 'Bearer wrong-key' }
    })
  );
  assert.equal(badKey.status, 401);
  const noCustomer = await worker(
    new Request('https://billing.sungrazer.dev/v1/billing/portal', {
      method: 'POST',
      headers: { Authorization: 'Bearer comp-key' }
    })
  );
  assert.equal(noCustomer.status, 404);
  const wrongMethod = await worker(
    new Request('https://billing.sungrazer.dev/v1/billing/portal', {
      headers: { Authorization: 'Bearer comp-key' }
    })
  );
  assert.equal(wrongMethod.status, 405);

  await storage.createStripeSubscription({
    id: 'sub_comp',
    accountId: 'acct_comp',
    customerId: 'cus_comp',
    status: 'active'
  });
  stripeError = true;
  const failed = await worker(
    new Request('https://billing.sungrazer.dev/v1/billing/portal', {
      method: 'POST',
      headers: { Authorization: 'Bearer comp-key' }
    })
  );
  assert.equal(failed.status, 502);
  const noConfig = await worker(
    new Request('https://billing.sungrazer.dev/v1/billing/portal', {
      method: 'POST',
      headers: { Authorization: 'Bearer comp-key' }
    })
  );
  assert.equal(noConfig.status, 502);
});

test('D1 consumeCheckoutSession requires the matching claim token hash, including crash recovery', async () => {
  const storage = createD1Storage(createSqliteD1());
  const tokenHash = sha256hex('right-token');
  await storage.createCheckoutSession({
    id: 'cs_d1_token',
    accountId: 'acct_d1',
    accountKey: 'secret-key',
    claimTokenHash: tokenHash,
    status: 'completed',
    claimed: 0
  });

  assert.equal(await storage.consumeCheckoutSession('cs_d1_token', ''), null, 'missing token is rejected');
  assert.equal(await storage.consumeCheckoutSession('cs_d1_token', sha256hex('wrong-token')), null);
  let session = await storage.findCheckoutSession('cs_d1_token');
  assert.equal(session.claimed, 0);
  assert.equal(session.accountKey, 'secret-key');

  const consumed = await storage.consumeCheckoutSession('cs_d1_token', tokenHash);
  assert.equal(consumed.accountKey, 'secret-key');
  assert.equal(await storage.consumeCheckoutSession('cs_d1_token', tokenHash), null);
  session = await storage.findCheckoutSession('cs_d1_token');
  assert.equal(session.claimed, 1);
  assert.equal(session.accountKey, '');

  // Simulate a crash after claiming but before the key column was cleared.
  await storage.createCheckoutSession({
    id: 'cs_d1_crash',
    accountId: 'acct_d1',
    accountKey: 'leftover-key',
    claimTokenHash: tokenHash,
    status: 'completed',
    claimed: 1
  });
  assert.equal(await storage.consumeCheckoutSession('cs_d1_crash', sha256hex('wrong-token')), null);
  assert.equal((await storage.findCheckoutSession('cs_d1_crash')).accountKey, 'leftover-key');
  const recovered = await storage.consumeCheckoutSession('cs_d1_crash', tokenHash);
  assert.equal(recovered.accountKey, 'leftover-key');
  assert.equal(await storage.consumeCheckoutSession('cs_d1_crash', tokenHash), null);
});

test('D1 consumeCheckoutSession recovery returns a leftover key to exactly one concurrent caller', async () => {
  const storage = createD1Storage(createSqliteD1());
  const tokenHash = sha256hex('race-recovery-token');
  await storage.createCheckoutSession({
    id: 'cs_d1_recovery_race',
    accountId: 'acct_d1',
    accountKey: 'leftover-race-key',
    claimTokenHash: tokenHash,
    status: 'completed',
    claimed: 1
  });

  const results = await Promise.all([
    storage.consumeCheckoutSession('cs_d1_recovery_race', tokenHash),
    storage.consumeCheckoutSession('cs_d1_recovery_race', tokenHash),
    storage.consumeCheckoutSession('cs_d1_recovery_race', tokenHash)
  ]);
  const winners = results.filter(Boolean);
  assert.equal(winners.length, 1, 'exactly one caller receives the recovered key');
  assert.equal(winners[0].accountKey, 'leftover-race-key');
  const session = await storage.findCheckoutSession('cs_d1_recovery_race');
  assert.equal(session.accountKey, '', 'the leftover key is cleared after recovery');
});

test('InMemory consumeCheckoutSession rejects a mismatched claim token hash', async () => {
  const storage = new InMemoryStorage();
  await storage.createCheckoutSession({
    id: 'cs_mem_token',
    accountId: 'acct_mem',
    accountKey: 'mem-key',
    claimTokenHash: sha256hex('right-token'),
    status: 'completed',
    claimed: 0
  });
  assert.equal(await storage.consumeCheckoutSession('cs_mem_token', sha256hex('wrong-token')), null);
  const session = await storage.findCheckoutSession('cs_mem_token');
  assert.equal(session.claimed, 0);
  assert.equal(session.accountKey, 'mem-key');
  assert.equal((await storage.consumeCheckoutSession('cs_mem_token', sha256hex('right-token'))).accountKey, 'mem-key');
});

test('findLatestRecoveryToken ignores used tokens and prefers the newest same-second token', async () => {
  for (const storage of [new InMemoryStorage(), createD1Storage(createSqliteD1())]) {
    const label = storage instanceof InMemoryStorage ? 'in-memory' : 'D1';
    await storage.createRecoveryToken({
      tokenHash: 'hash-used',
      accountId: 'acct_tokens',
      expiresAt: 999999,
      createdAt: 1000,
      used: 1
    });
    await storage.createRecoveryToken({
      tokenHash: 'hash-newer-unused',
      accountId: 'acct_tokens',
      expiresAt: 999999,
      createdAt: 1000,
      used: 0
    });
    await storage.createRecoveryToken({
      tokenHash: 'hash-older-unused',
      accountId: 'acct_tokens',
      expiresAt: 999999,
      createdAt: 900,
      used: 0
    });
    const latest = await storage.findLatestRecoveryToken('acct_tokens');
    assert.equal(latest && latest.tokenHash, 'hash-newer-unused', `${label}: newest unused token wins`);
    await storage.invalidateRecoveryTokens('acct_tokens');
    assert.equal(await storage.findLatestRecoveryToken('acct_tokens'), null, `${label}: used tokens are excluded`);
  }
});

test('allowRequest resets exactly at the window boundary and enforces max consistently', async () => {
  for (const storage of [new InMemoryStorage(), createD1Storage(createSqliteD1())]) {
    const label = storage instanceof InMemoryStorage ? 'in-memory' : 'D1';
    assert.equal(await storage.allowRequest('limit:max2', 0, 1000, 2), true, label);
    assert.equal(await storage.allowRequest('limit:max2', 999, 1000, 2), true, label);
    assert.equal(await storage.allowRequest('limit:max2', 999, 1000, 2), false, `${label}: third call in window blocked`);
    assert.equal(await storage.allowRequest('limit:max2', 1000, 1000, 2), true, `${label}: exact boundary starts a new window`);
    assert.equal(await storage.allowRequest('limit:max2', 1000, 1000, 2), true, label);
    assert.equal(await storage.allowRequest('limit:max2', 1000, 1000, 2), false, label);
  }
});

test('reset leaves the recovery token unconsumed for an inactive account', async () => {
  const env = createEnv({ PUBLIC_URL: 'https://example.com' });
  const storage = new InMemoryStorage();
  const worker = createWorker({ env, storage });
  await storage.createAccount({
    id: 'acct_reset_inactive',
    keyHash: sha256hex('inactive-old-key'),
    status: 'inactive',
    email: 'inactive@example.com'
  });
  const token = 'inactive-recovery-token';
  const tokenHash = sha256hex(token);
  await storage.createRecoveryToken({
    tokenHash,
    accountId: 'acct_reset_inactive',
    expiresAt: Date.now() + 60000,
    createdAt: Date.now(),
    used: 0
  });

  const blocked = await worker(new Request('https://example.com/v1/account/reset', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ token })
  }));
  assert.equal(blocked.status, 400);
  assert.equal(storage.recoveryTokens.get(tokenHash).used, 0, 'inactive account must not burn the token');

  await storage.updateAccount('acct_reset_inactive', { status: 'active' });
  const ok = await worker(new Request('https://example.com/v1/account/reset', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ token })
  }));
  assert.equal(ok.status, 200);
  const data = await ok.json();
  assert.ok(await storage.findAccountByKeyHash(sha256hex(data.accountKey)));
});

test('D1 consumeRecoveryToken only consumes for an active account', async () => {
  const storage = createD1Storage(createSqliteD1());
  await storage.createAccount({
    id: 'acct_d1_recovery',
    keyHash: sha256hex('old-key'),
    status: 'inactive',
    email: 'd1@example.com'
  });
  await storage.createRecoveryToken({
    tokenHash: sha256hex('d1-token'),
    accountId: 'acct_d1_recovery',
    expiresAt: Date.now() + 60000,
    createdAt: Date.now(),
    used: 0
  });
  assert.equal(await storage.consumeRecoveryToken(sha256hex('d1-token'), Date.now()), null);
  assert.equal((await storage.findLatestRecoveryToken('acct_d1_recovery')).used, 0);
  await storage.updateAccount('acct_d1_recovery', { status: 'active' });
  assert.equal(await storage.consumeRecoveryToken(sha256hex('d1-token'), Date.now()), 'acct_d1_recovery');
  assert.equal(await storage.findLatestRecoveryToken('acct_d1_recovery'), null);
});

test('concurrent reset requests rotate the key exactly once', async () => {
  const env = createEnv({ PUBLIC_URL: 'https://example.com' });
  const storage = new InMemoryStorage();
  const worker = createWorker({ env, storage });
  await storage.createAccount({
    id: 'acct_reset_race',
    keyHash: sha256hex('before-race'),
    status: 'active',
    email: 'race@example.com'
  });
  const token = 'race-reset-token';
  await storage.createRecoveryToken({
    tokenHash: sha256hex(token),
    accountId: 'acct_reset_race',
    expiresAt: Date.now() + 60000,
    createdAt: Date.now(),
    used: 0
  });
  const responses = await Promise.all([
    worker(new Request('https://example.com/v1/account/reset', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ token })
    })),
    worker(new Request('https://example.com/v1/account/reset', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ token })
    }))
  ]);
  const statuses = responses.map((res) => res.status).sort();
  assert.deepEqual(statuses, [200, 400]);
  const winner = responses.find((res) => res.status === 200);
  const { accountKey } = await winner.json();
  const account = await storage.findAccountById('acct_reset_race');
  assert.equal(account.keyHash, sha256hex(accountKey));
  assert.equal(await storage.findAccountByKeyHash(sha256hex('before-race')), null);
});

test('claim returns 404 instead of a stale key after a recovery reset rotated keyHash', async () => {
  const env = createEnv({ PUBLIC_URL: 'https://example.com' });
  const storage = new InMemoryStorage();
  const worker = createWorker({ env, storage });
  await storage.createAccount({
    id: 'acct_stale_claim',
    keyHash: sha256hex('rotated-key'),
    status: 'active',
    email: 'stale@example.com'
  });
  await storage.createCheckoutSession({
    id: 'cs_stale_claim',
    accountId: 'acct_stale_claim',
    accountKey: 'pre-reset-key',
    claimTokenHash: sha256hex('stale-token'),
    status: 'completed',
    claimed: 0
  });
  const res = await worker(new Request('https://example.com/v1/claim?session_id=cs_stale_claim&token=stale-token'));
  assert.equal(res.status, 404);
  const body = await res.json();
  assert.equal(body.accountKey, undefined, 'stale key is never returned');
});

test('a failed claim email leaves the checkout retryable instead of losing the claim link', async () => {
  const env = createEnv({
    PUBLIC_URL: 'https://example.com',
    STRIPE_WEBHOOK_SECRET: 'whsec_test_123'
  });
  const storage = new InMemoryStorage();
  const sent = [];
  let failNext = true;
  const email = {
    async send(message) {
      if (failNext) {
        failNext = false;
        throw new Error('Resend responded 503');
      }
      sent.push(message);
    }
  };
  const worker = createWorker({ env, storage, email });
  await storage.createCheckoutSession({
    id: 'cs_retry_mail',
    accountId: 'acct_retry_mail',
    accountKey: 'retry-mail-key',
    status: 'pending',
    claimed: 0
  });
  const payload = {
    type: 'checkout.session.completed',
    data: {
      object: {
        id: 'cs_retry_mail',
        subscription: 'sub_retry_mail',
        customer: 'cus_retry_mail',
        customer_details: { email: 'retry@example.com' }
      }
    }
  };
  const timestamp = Math.floor(Date.now() / 1000);
  const body = JSON.stringify(payload);
  const sig = hmacHex(env.STRIPE_WEBHOOK_SECRET, `${timestamp}.${body}`);
  const deliver = () => worker(new Request('https://example.com/v1/stripe/webhook', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'Stripe-Signature': `t=${timestamp},v1=${sig}` },
    body
  }));

  // First delivery: the email fails, so the webhook returns a retryable error
  // and the session is not marked completed.
  const first = await deliver();
  assert.equal(first.status, 500);
  assert.equal((await storage.findCheckoutSession('cs_retry_mail')).status, 'pending');
  assert.equal(sent.length, 0);

  // Stripe redelivers: a fresh token is emailed and the session completes.
  const retry = await deliver();
  assert.equal(retry.status, 200);
  assert.equal(sent.length, 1);
  const claimLine = sent[0].text
    .split('\n')
    .find((line) => line.startsWith('https://example.com/claim.html?session_id=cs_retry_mail'));
  assert.ok(claimLine, 'retry sends a fresh claim link');
  const token = new URL(claimLine).searchParams.get('token');
  const session = await storage.findCheckoutSession('cs_retry_mail');
  assert.equal(session.status, 'completed');
  assert.equal(session.claimTokenHash, sha256hex(token));
});

test('publicBaseUrl trims trailing slashes in linear time', () => {
  assert.equal(publicBaseUrl('https://example.com'), 'https://example.com');
  assert.equal(publicBaseUrl('https://example.com/'), 'https://example.com');
  assert.equal(publicBaseUrl('https://example.com///'), 'https://example.com');
  assert.equal(publicBaseUrl(''), 'https://sync.sungrazer.dev');
  assert.equal(publicBaseUrl(undefined), 'https://sync.sungrazer.dev');
  assert.equal(publicBaseUrl('/'.repeat(60000)), '');
  assert.equal(publicBaseUrl('https://example.com' + '/'.repeat(60000)), 'https://example.com');

  // A long run of slashes followed by a non-slash is the quadratic case for
  // the old /\/+$/ regular expression. There are no trailing slashes to
  // remove, so the input must come back unchanged, and quickly.
  const worstCase = '/'.repeat(60000) + 'x';
  const started = performance.now();
  assert.equal(publicBaseUrl(worstCase), worstCase);
  const elapsed = performance.now() - started;
  assert.ok(elapsed < 500, `trimming took ${elapsed.toFixed(1)}ms, expected linear time`);
});

test('recover link trims many trailing slashes from PUBLIC_URL', { timeout: 1000 }, async () => {
  const env = createEnv({
    PUBLIC_URL: 'https://example.com' + '/'.repeat(60000),
    RECOVERY_TOKEN_TTL_MINUTES: '10'
  });
  const storage = new InMemoryStorage();
  const sent = [];
  const email = {
    async send(message) {
      sent.push(message);
    }
  };
  const worker = createWorker({ env, storage, email });
  await storage.createAccount({
    id: 'acct_slash',
    keyHash: sha256hex('account-key'),
    status: 'active',
    email: 'buyer@example.com'
  });

  const recover = await worker(new Request('https://example.com/v1/account/recover', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ email: 'buyer@example.com' })
  }));
  assert.equal(recover.status, 200);
  assert.equal(sent.length, 1);
  const linkLine = sent[0].text
    .split('\n')
    .find((line) => line.startsWith('https://example.com/reset.html?token='));
  assert.ok(linkLine, 'reset link should not repeat trailing slashes');
  assert.equal(linkLine.includes('///'), false);
});

test('plain HTTP requests are redirected to HTTPS before credentials are processed', async () => {
  const env = createEnv({ PUBLIC_URL: 'https://sync.sungrazer.dev' });
  const storage = new InMemoryStorage();
  let stripeCalls = 0;
  let emailCalls = 0;
  const stripe = {
    billingPortal: {
      sessions: {
        create: async () => {
          stripeCalls++;
          return { url: 'https://billing.stripe.com/p/session/ok' };
        }
      }
    }
  };
  const email = {
    async send() {
      emailCalls++;
    }
  };
  const worker = createWorker({ env, storage, stripe, email });
  await storage.createAccount({
    id: 'acct_plain_http',
    keyHash: sha256hex('plain-key'),
    status: 'active',
    email: 'buyer@example.com'
  });
  await storage.createStripeSubscription({
    id: 'sub_plain_http',
    accountId: 'acct_plain_http',
    customerId: 'cus_plain_http',
    status: 'active'
  });

  const cases = [
    [
      'http://sync.sungrazer.dev/v1/doc?x=1',
      'GET',
      { Authorization: 'Bearer plain-key' },
      null,
      'https://sync.sungrazer.dev/v1/doc?x=1'
    ],
    [
      'http://sync.sungrazer.dev/v1/account/recover',
      'POST',
      { 'Content-Type': 'application/json' },
      JSON.stringify({ email: 'buyer@example.com' }),
      'https://sync.sungrazer.dev/v1/account/recover'
    ],
    [
      'http://billing.sungrazer.dev/v1/billing/portal',
      'POST',
      { Authorization: 'Bearer plain-key' },
      null,
      'https://billing.sungrazer.dev/v1/billing/portal'
    ],
    [
      'http://billing.sungrazer.dev/billing.html',
      'GET',
      {},
      null,
      'https://billing.sungrazer.dev/billing.html'
    ],
    [
      'http://sync.sungrazer.dev/health',
      'GET',
      {},
      null,
      'https://sync.sungrazer.dev/health'
    ],
    [
      'http://sync.sungrazer.dev/v1/checkout',
      'OPTIONS',
      {},
      null,
      'https://sync.sungrazer.dev/v1/checkout'
    ],
    [
      'http://sync.sungrazer.dev/v1/checkout',
      'POST',
      {},
      null,
      'https://sync.sungrazer.dev/v1/checkout'
    ],
    [
      'http://sync.sungrazer.dev/v1/stripe/webhook',
      'POST',
      {},
      null,
      'https://sync.sungrazer.dev/v1/stripe/webhook'
    ],
    [
      'http://sync.sungrazer.dev/v1/claim?session_id=cs_live_probe',
      'GET',
      {},
      null,
      'https://sync.sungrazer.dev/v1/claim?session_id=cs_live_probe'
    ],
    [
      'http://sync.sungrazer.dev/v1/account/reset',
      'POST',
      { 'Content-Type': 'application/json' },
      JSON.stringify({ token: 'probe-token' }),
      'https://sync.sungrazer.dev/v1/account/reset'
    ],
    [
      'http://sync.sungrazer.dev/v1/admin/accounts',
      'POST',
      {},
      null,
      'https://sync.sungrazer.dev/v1/admin/accounts'
    ],
    [
      'http://sync.sungrazer.dev/claim.html?session_id=cs_live_probe',
      'GET',
      {},
      null,
      'https://sync.sungrazer.dev/claim.html?session_id=cs_live_probe'
    ],
    [
      'http://sync.sungrazer.dev/recover.html',
      'GET',
      {},
      null,
      'https://sync.sungrazer.dev/recover.html'
    ],
    [
      'http://sync.sungrazer.dev/reset.html?token=probe',
      'GET',
      {},
      null,
      'https://sync.sungrazer.dev/reset.html?token=probe'
    ]
  ];
  for (const [url, method, headers, body, location] of cases) {
    const res = await worker(new Request(url, { method, headers, body }));
    assert.equal(res.status, 308, url);
    assert.equal(res.headers.get('Location'), location, url);
    assert.equal(res.headers.get('Strict-Transport-Security'), 'max-age=31536000; includeSubDomains');
    assert.equal(await res.text(), '');
  }
  assert.equal(stripeCalls, 0);
  assert.equal(emailCalls, 0);
});

test('HTTPS responses carry Strict-Transport-Security on every route', async () => {
  const env = createEnv({ PUBLIC_URL: 'https://sync.sungrazer.dev' });
  const storage = new InMemoryStorage();
  const worker = createWorker({ env, storage });
  const requests = [
    new Request('https://sync.sungrazer.dev/health'),
    new Request('https://sync.sungrazer.dev/v1/doc'),
    new Request('https://billing.sungrazer.dev/billing.html'),
    new Request('https://sync.sungrazer.dev/not-found'),
    new Request('https://sync.sungrazer.dev/v1/checkout', { method: 'OPTIONS' })
  ];
  for (const request of requests) {
    const res = await worker(request);
    assert.equal(res.headers.get('Strict-Transport-Security'), 'max-age=31536000; includeSubDomains', request.url);
  }
});

test('default fetch redirects plain HTTP before the DB binding check and adds HSTS', async () => {
  const redirect = await workerDefault.fetch(
    new Request('http://sync.sungrazer.dev/v1/doc?x=1'),
    {},
    {}
  );
  assert.equal(redirect.status, 308);
  assert.equal(redirect.headers.get('Location'), 'https://sync.sungrazer.dev/v1/doc?x=1');
  assert.equal(redirect.headers.get('Strict-Transport-Security'), 'max-age=31536000; includeSubDomains');

  const missingDb = await workerDefault.fetch(
    new Request('https://sync.sungrazer.dev/health'),
    {},
    {}
  );
  assert.equal(missingDb.status, 500);
  assert.equal(missingDb.headers.get('Strict-Transport-Security'), 'max-age=31536000; includeSubDomains');
});

test('worker answers an unexpected route error with 500 and HSTS', async () => {
  const env = createEnv({ PUBLIC_URL: 'https://sync.sungrazer.dev' });
  const storage = new InMemoryStorage();
  storage.findAccountByKeyHash = async () => {
    throw new Error('storage unavailable');
  };
  const worker = createWorker({ env, storage });
  const res = await worker(new Request('https://sync.sungrazer.dev/v1/doc', {
    headers: { Authorization: 'Bearer account-key' }
  }));
  assert.equal(res.status, 500);
  assert.equal(res.headers.get('Strict-Transport-Security'), 'max-age=31536000; includeSubDomains');
  assert.deepEqual(await res.json(), { error: 'internal error' });
});
