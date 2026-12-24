import { sha256hex, secureEqual, hmacHex } from './util.js';
import { InMemoryStorage } from './storage.js';
import { createStripeClient } from './stripe.js';
import { createD1Storage } from './d1storage.js';

const MAX_BODY_SIZE = 1024 * 1024; // 1 MiB

const CLAIM_HTML = `<!doctype html>
<html>
<head>
  <meta charset="utf-8">
  <title>Claim your sync account key</title>
</head>
<body>
  <h1>Claim your sync account key</h1>
  <p>Sungrazer Sync costs $5/month only to cover the cost of running this relay server. The cloud-folder and WebDAV sync options in the Sungrazer SSH app are free and do the same end-to-end encrypted sync.</p>
  <p id="status">Loading...</p>
  <pre id="key"></pre>
  <script>
    (async () => {
      const params = new URLSearchParams(location.search);
      const sessionId = params.get('session_id');
      const status = document.getElementById('status');
      const key = document.getElementById('key');
      if (!sessionId) {
        status.textContent = 'Missing session_id';
        return;
      }
      try {
        const res = await fetch('/v1/claim?session_id=' + encodeURIComponent(sessionId));
        if (res.ok) {
          const data = await res.json();
          key.textContent = data.accountKey || '';
          status.textContent = 'Your account key (save it now, it is shown only once):';
        } else {
          status.textContent = 'Claim failed: ' + res.status;
        }
      } catch (err) {
        status.textContent = 'Claim failed: ' + err.message;
      }
    })();
  </script>
</body>
</html>`;

function generateAccountKey() {
  const bytes = new Uint8Array(32);
  crypto.getRandomValues(bytes);
  let binary = '';
  for (let i = 0; i < bytes.length; i++) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function etagMatches(expected, current) {
  let e = String(expected).trim();
  if (e.startsWith('"') && e.endsWith('"') && e.length >= 2) e = e.slice(1, -1);
  let c = String(current).trim();
  if (c.startsWith('"') && c.endsWith('"') && c.length >= 2) c = c.slice(1, -1);
  return e === c;
}

export function createWorker(config = {}) {
  const {
    env = {},
    storage = new InMemoryStorage(),
    stripe = createStripeClient(env)
  } = config;

  const jsonResponse = (status, obj, headers = {}) =>
    new Response(JSON.stringify(obj), {
      status,
      headers: { 'Content-Type': 'application/json', ...headers }
    });

  const textResponse = (status, text, headers = {}) =>
    new Response(text, {
      status,
      headers: { 'Content-Type': 'text/plain', ...headers }
    });

  const htmlResponse = (status, html, headers = {}) =>
    new Response(html, {
      status,
      headers: { 'Content-Type': 'text/html; charset=utf-8', ...headers }
    });

  async function authenticateAccount(request) {
    const auth = request.headers.get('Authorization');
    if (!auth || !auth.startsWith('Bearer ')) return { error: 'unauthorized' };
    const token = auth.slice(7).trim();
    if (!token) return { error: 'unauthorized' };
    const keyHash = sha256hex(token);
    const account = await storage.findAccountByKeyHash(keyHash);
    if (!account) return { error: 'unauthorized' };
    return { account };
  }

  async function readBody(request) {
    const data = await request.arrayBuffer();
    return { data, size: data.byteLength };
  }

  async function handleDoc(request) {
    const auth = await authenticateAccount(request);
    if (auth.error) return jsonResponse(401, { error: 'unauthorized' });
    const account = auth.account;
    if (account.status !== 'active') {
      return jsonResponse(402, { error: 'subscription not active' });
    }

    if (request.method === 'GET') {
      const doc = await storage.getDocument(account.id);
      if (!doc) return jsonResponse(404, { error: 'not found' });
      return new Response(doc.body, {
        status: 200,
        headers: { 'Content-Type': 'application/json', ETag: doc.etag }
      });
    }

    if (request.method === 'PUT') {
      return handlePutDoc(request, account);
    }

    return jsonResponse(405, { error: 'method not allowed' });
  }

  async function handlePutDoc(request, account) {
    const ct = request.headers.get('Content-Type');
    if (!ct || !ct.toLowerCase().includes('application/json')) {
      return jsonResponse(400, { error: 'content-type must be application/json' });
    }

    const { data, size } = await readBody(request);
    if (size > MAX_BODY_SIZE) {
      return jsonResponse(413, { error: 'payload too large' });
    }
    const text = new TextDecoder().decode(data);
    try {
      JSON.parse(text);
    } catch {
      return jsonResponse(400, { error: 'invalid JSON' });
    }

    const hasIfMatch = request.headers.has('If-Match');
    const hasIfNoneMatch = request.headers.has('If-None-Match');
    if (hasIfMatch && hasIfNoneMatch) {
      return jsonResponse(400, { error: 'conflicting preconditions' });
    }

    const doc = await storage.getDocument(account.id);
    if (hasIfMatch) {
      if (!doc) return jsonResponse(404, { error: 'no document' });
      if (!etagMatches(request.headers.get('If-Match'), doc.etag)) {
        return jsonResponse(412, { error: 'etag mismatch' });
      }
    } else if (hasIfNoneMatch) {
      if (request.headers.get('If-None-Match').trim() !== '*') {
        return jsonResponse(400, { error: 'If-None-Match must be *' });
      }
      if (doc) return jsonResponse(409, { error: 'document already exists' });
    } else {
      return jsonResponse(400, { error: 'missing precondition' });
    }

    const result = await storage.putDocument(account.id, text);
    return new Response(null, { status: 204, headers: { ETag: result.etag } });
  }

  async function handleAdminAccounts(request) {
    if (!env.ADMIN_TOKEN) return jsonResponse(404, { error: 'not found' });
    if (request.method !== 'POST') return jsonResponse(405, { error: 'method not allowed' });

    const auth = request.headers.get('Authorization');
    if (!auth || !auth.startsWith('Bearer ')) {
      return jsonResponse(401, { error: 'unauthorized' });
    }
    const token = auth.slice(7).trim();
    if (!token || !secureEqual(token, env.ADMIN_TOKEN)) {
      return jsonResponse(401, { error: 'unauthorized' });
    }

    let body;
    try {
      body = await request.json();
    } catch {
      return jsonResponse(400, { error: 'invalid JSON' });
    }
    if (typeof body !== 'object' || body === null || Array.isArray(body)) {
      return jsonResponse(400, { error: 'invalid body' });
    }

    let email = body.email;
    let status = body.status;
    if (email !== undefined && email !== null && typeof email !== 'string') {
      return jsonResponse(400, { error: 'email must be a string' });
    }
    if (status === undefined || status === null) status = 'inactive';
    if (status !== 'active' && status !== 'inactive') {
      return jsonResponse(400, { error: 'status must be active or inactive' });
    }
    if (email === undefined) email = null;

    const accountId = crypto.randomUUID();
    const accountKey = generateAccountKey();
    const keyHash = sha256hex(accountKey);
    await storage.createAccount({ id: accountId, keyHash, status, email });
    return jsonResponse(201, { accountId, accountKey, status });
  }

  async function handleCheckout(request) {
    if (request.method !== 'POST') return jsonResponse(405, { error: 'method not allowed' });
    if (!env.STRIPE_PRICE_ID || !env.PUBLIC_URL) {
      return jsonResponse(500, { error: 'missing configuration' });
    }

    const accountId = crypto.randomUUID();
    const accountKey = generateAccountKey();
    const params = {
      mode: 'subscription',
      line_items: [{ price: env.STRIPE_PRICE_ID, quantity: 1 }],
      success_url: `${env.PUBLIC_URL}/claim.html?session_id={CHECKOUT_SESSION_ID}`,
      cancel_url: env.PUBLIC_URL,
      metadata: { accountId }
    };

    let session;
    try {
      session = await stripe.checkout.sessions.create(params);
    } catch {
      return jsonResponse(502, { error: 'stripe error' });
    }
    if (!session || !session.id) {
      return jsonResponse(502, { error: 'stripe error' });
    }

    await storage.createCheckoutSession({
      id: session.id,
      accountId,
      accountKey,
      status: 'pending',
      claimed: 0
    });
    return jsonResponse(200, { sessionId: session.id });
  }

  async function verifyWebhookSignature(request, secret) {
    const sigHeader = request.headers.get('Stripe-Signature');
    if (!sigHeader) return { error: 'missing signature', status: 401 };

    let timestamp = null;
    let signature = null;
    for (const part of sigHeader.split(',')) {
      const idx = part.indexOf('=');
      if (idx === -1) continue;
      const key = part.slice(0, idx).trim();
      const value = part.slice(idx + 1).trim();
      if (key === 't') timestamp = value;
      else if (key === 'v1') signature = value;
    }
    if (!timestamp || !signature) {
      return { error: 'invalid signature header', status: 401 };
    }

    const ts = parseInt(timestamp, 10);
    if (Number.isNaN(ts)) return { error: 'invalid timestamp', status: 400 };
    const now = Math.floor(Date.now() / 1000);
    if (now - ts > 5 * 60) {
      return { error: 'timestamp too old', status: 400 };
    }

    const rawBody = new TextDecoder().decode(await request.arrayBuffer());
    const expected = hmacHex(secret, `${timestamp}.${rawBody}`);
    if (!secureEqual(expected, signature)) {
      return { error: 'signature mismatch', status: 401 };
    }
    return { body: rawBody };
  }

  async function handleCheckoutSessionCompleted(event) {
    const obj = event.data && event.data.object;
    if (!obj || !obj.id) return;
    const sessionRec = await storage.findCheckoutSession(obj.id);
    if (!sessionRec) return;

    let account = await storage.findAccountById(sessionRec.accountId);
    if (!account) {
      const keyHash = sha256hex(sessionRec.accountKey);
      account = {
        id: sessionRec.accountId,
        keyHash,
        status: 'active',
        email: null
      };
      await storage.createAccount(account);
    } else {
      await storage.updateAccount(account.id, { status: 'active' });
    }

    if (obj.subscription) {
      const existing = await storage.findStripeSubscription(obj.subscription);
      if (!existing) {
        await storage.createStripeSubscription({
          id: obj.subscription,
          accountId: sessionRec.accountId,
          customerId: obj.customer || null,
          status: 'active'
        });
      } else {
        await storage.updateStripeSubscription(obj.subscription, {
          accountId: sessionRec.accountId,
          customerId: obj.customer || null,
          status: 'active'
        });
      }
    }

    await storage.updateCheckoutSession(sessionRec.id, { status: 'completed' });
  }

  async function handleSubscriptionUpdated(event) {
    const obj = event.data && event.data.object;
    if (!obj || !obj.id) return;
    const subRec = await storage.findStripeSubscription(obj.id);
    if (!subRec) return;
    const status = obj.status === 'active' || obj.status === 'trialing' ? 'active' : 'inactive';
    const account = await storage.findAccountById(subRec.accountId);
    if (account) {
      await storage.updateAccount(account.id, { status });
    }
    await storage.updateStripeSubscription(subRec.id, { status: obj.status || status });
  }

  async function handleSubscriptionDeleted(event) {
    const obj = event.data && event.data.object;
    if (!obj || !obj.id) return;
    const subRec = await storage.findStripeSubscription(obj.id);
    if (!subRec) return;
    const account = await storage.findAccountById(subRec.accountId);
    if (account) {
      await storage.updateAccount(account.id, { status: 'inactive' });
    }
    await storage.updateStripeSubscription(subRec.id, { status: 'canceled' });
  }

  async function handleStripeWebhook(request) {
    if (request.method !== 'POST') return jsonResponse(405, { error: 'method not allowed' });
    const secret = env.STRIPE_WEBHOOK_SECRET;
    if (!secret) return jsonResponse(500, { error: 'missing secret' });

    const verification = await verifyWebhookSignature(request, secret);
    if (verification.error) {
      return jsonResponse(verification.status, { error: verification.error });
    }

    let event;
    try {
      event = JSON.parse(verification.body);
    } catch {
      return jsonResponse(400, { error: 'invalid event' });
    }
    if (!event || typeof event.type !== 'string') {
      return jsonResponse(400, { error: 'missing event type' });
    }

    switch (event.type) {
      case 'checkout.session.completed':
        await handleCheckoutSessionCompleted(event);
        break;
      case 'customer.subscription.updated':
        await handleSubscriptionUpdated(event);
        break;
      case 'customer.subscription.deleted':
        await handleSubscriptionDeleted(event);
        break;
      default:
        break;
    }
    return jsonResponse(200, { received: true });
  }

  async function handleClaim(request, url) {
    if (request.method !== 'GET') return jsonResponse(405, { error: 'method not allowed' });
    const sessionId = url.searchParams.get('session_id');
    if (!sessionId) return jsonResponse(400, { error: 'missing session_id' });

    const session = await storage.findCheckoutSession(sessionId);
    if (!session) return jsonResponse(404, { error: 'session not found' });
    if (session.status !== 'completed') {
      return jsonResponse(404, { error: 'session not completed' });
    }
    if (session.claimed) return jsonResponse(404, { error: 'already claimed' });

    const accountKey = session.accountKey;
    let account = await storage.findAccountById(session.accountId);
    if (!account) {
      const keyHash = sha256hex(accountKey);
      account = {
        id: session.accountId,
        keyHash,
        status: 'active',
        email: null
      };
      await storage.createAccount(account);
    } else {
      if (!account.keyHash) {
        await storage.updateAccount(account.id, {
          keyHash: sha256hex(accountKey)
        });
      }
      if (account.status !== 'active') {
        await storage.updateAccount(account.id, { status: 'active' });
      }
    }

    // Clear the one-time key now that the buyer has seen it.
    await storage.updateCheckoutSession(sessionId, { claimed: 1, accountKey: '' });
    return jsonResponse(200, { accountKey });
  }

  async function handle(request) {
    let url;
    try {
      url = new URL(request.url);
    } catch {
      return jsonResponse(400, { error: 'bad request' });
    }
    const path = url.pathname;

    if (path === '/health') return textResponse(200, 'ok');
    if (path === '/v1/doc') return handleDoc(request);
    if (path === '/v1/admin/accounts') return handleAdminAccounts(request);
    if (path === '/v1/checkout') return handleCheckout(request);
    if (path === '/v1/stripe/webhook') return handleStripeWebhook(request);
    if (path === '/v1/claim') return handleClaim(request, url);
    if (path === '/claim.html') return htmlResponse(200, CLAIM_HTML);
    return jsonResponse(404, { error: 'not found' });
  }

  return handle;
}

export default function fetchHandler(request, env, ctx) {
  if (!env || !env.DB || typeof env.DB.prepare !== 'function') {
    return new Response(JSON.stringify({ error: 'D1 binding DB is not configured' }), {
      status: 500,
      headers: { 'Content-Type': 'application/json' }
    });
  }
  const worker = createWorker({
    env,
    storage: createD1Storage(env.DB),
    stripe: createStripeClient(env)
  });
  return worker(request);
}
