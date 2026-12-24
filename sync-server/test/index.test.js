import { test } from 'node:test';
import assert from 'node:assert';
import { createWorker } from '../src/index.js';
import { InMemoryStorage } from '../src/storage.js';
import { sha256hex, hmacHex } from '../src/util.js';

// create a test env – overrides default PUBLIC_URL; tests supply the rest they need
function createEnv(overrides = {}) {
  return {
    PUBLIC_URL: 'https://example.com',
    ...overrides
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

test('GET /v1/claim returns accountKey for unclaimed completed session, then 404 on second call', async () => {
  const env = createEnv({ PUBLIC_URL: 'https://example.com' });
  const storage = new InMemoryStorage();
  const worker = createWorker({ env, storage });
  await storage.createCheckoutSession({
    id: 'cs_claim_1',
    accountId: 'acct_claim',
    accountKey: 'my_super_secret_key',
    status: 'completed',
    claimed: 0
  });
  const res = await worker(new Request('https://example.com/v1/claim?session_id=cs_claim_1'));
  assert.equal(res.status, 200);
  const data = await res.json();
  assert.equal(data.accountKey, 'my_super_secret_key');
  // The session should now be marked claimed and stop holding the raw key
  const session = await storage.findCheckoutSession('cs_claim_1');
  assert.equal(session.claimed, 1);
  assert.equal(session.accountKey, '', 'the plaintext key is cleared after the first claim');
  const res2 = await worker(new Request('https://example.com/v1/claim?session_id=cs_claim_1'));
  assert.equal(res2.status, 404, `expected 404 but got ${res2.status}`);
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
          return { id: 'cs_test_1' };
        }
      }
    }
  };
  const worker = createWorker({ env, storage, stripe });
  const res = await worker(new Request('https://example.com/v1/checkout', { method: 'POST' }));
  assert.equal(res.status, 200);
  const data = await res.json();
  assert.equal(data.sessionId, 'cs_test_1');
  assert.equal(seenParams.mode, 'subscription');
  assert.equal(seenParams.line_items[0].price, 'price_5_month');
  assert.equal(seenParams.success_url, 'https://example.com/claim.html?session_id={CHECKOUT_SESSION_ID}');
  assert.equal(seenParams.cancel_url, 'https://example.com');
  assert.ok(seenParams.metadata.accountId);
  const session = await storage.findCheckoutSession('cs_test_1');
  assert.equal(session.status, 'pending');
  assert.equal(session.accountId, seenParams.metadata.accountId);
  assert.ok(session.accountKey);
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
});
