import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { DatabaseSync } from 'node:sqlite';
import { createHmac, randomBytes } from 'node:crypto';
import workerDefault, { createWorker } from '../src/index.js';
import { InMemoryStorage } from '../src/storage.js';
import { createD1Storage } from '../src/d1storage.js';
import { createMfaService } from '../src/mfa.js';
import {
  buildSecurityNotificationEmail,
  escapeHtml,
  normalizeActivityTypes
} from '../src/activity.js';
import { sha256hex } from '../src/util.js';

const BACKENDS = ['memory', 'd1'];
const DEFAULT_NOW = 1_700_000_000_000;
const IP = '198.51.100.90';
const RETENTION_MS = 30 * 24 * 60 * 60 * 1000;
const MAX_EVENTS = 50;

const ALLOWED_TYPES = [
  'mfa_enabled',
  'device_authorized',
  'device_revoked',
  'other_devices_revoked',
  'device_signed_out',
  'recovery_codes_regenerated',
  'recovery_code_used',
  'mfa_disabled',
  'account_key_reset',
  'billing_accessed'
];

const LABELS = {
  mfa_enabled: 'Multi-factor authentication was enabled.',
  mfa_disabled: 'Multi-factor authentication was disabled.',
  device_authorized: 'A new device was authorized.',
  device_revoked: 'An authorized device was revoked.',
  other_devices_revoked: 'All other authorized devices were signed out.',
  device_signed_out: 'A device signed out.',
  recovery_codes_regenerated: 'New recovery codes were generated.',
  recovery_code_used: 'An MFA recovery code was used.',
  account_key_reset: 'The account key was reset.'
};

function createSqliteD1(initialSql = readFileSync(new URL('../schema.sql', import.meta.url), 'utf8')) {
  const db = new DatabaseSync(':memory:');
  if (initialSql) db.exec(initialSql);
  return {
    db,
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
            },
            async all() {
              return { results: statement.all(...params) };
            }
          };
        }
      };
    }
  };
}

function makeClock(start = DEFAULT_NOW) {
  let value = start;
  const clock = () => value;
  clock.set = (next) => {
    value = next;
  };
  clock.advance = (ms) => {
    value += ms;
  };
  return clock;
}

function baseEnv(overrides = {}) {
  return {
    PUBLIC_URL: 'https://example.com',
    MFA_ENABLED: 'true',
    MFA_ENROLLMENT_ENABLED: 'true',
    MFA_ENCRYPTION_KEY: randomBytes(32).toString('base64url'),
    MFA_ENROLLMENT_TTL_SECONDS: '600',
    MFA_EMAIL_CHALLENGE_TTL_SECONDS: '300',
    MFA_ENROLL_ACCOUNT_LIMIT: '1000',
    MFA_ENROLL_ACCOUNT_WINDOW_SECONDS: '3600',
    MFA_ENROLL_IP_LIMIT: '1000',
    MFA_ENROLL_IP_WINDOW_SECONDS: '3600',
    MFA_VERIFY_ACCOUNT_LIMIT: '1000',
    MFA_VERIFY_ACCOUNT_WINDOW_SECONDS: '900',
    MFA_VERIFY_IP_LIMIT: '1000',
    MFA_VERIFY_IP_WINDOW_SECONDS: '900',
    MFA_LOGIN_ACCOUNT_LIMIT: '1000',
    MFA_LOGIN_ACCOUNT_WINDOW_SECONDS: '900',
    MFA_LOGIN_IP_LIMIT: '1000',
    MFA_LOGIN_IP_WINDOW_SECONDS: '900',
    MFA_MANAGE_ACCOUNT_LIMIT: '1000',
    MFA_MANAGE_ACCOUNT_WINDOW_SECONDS: '900',
    MFA_MANAGE_IP_LIMIT: '1000',
    MFA_MANAGE_IP_WINDOW_SECONDS: '900',
    MFA_STEPUP_ACCOUNT_LIMIT: '1000',
    MFA_STEPUP_ACCOUNT_WINDOW_SECONDS: '900',
    MFA_STEPUP_IP_LIMIT: '1000',
    MFA_STEPUP_IP_WINDOW_SECONDS: '900',
    MFA_LOGIN_CHALLENGE_TTL_SECONDS: '300',
    MFA_LOGIN_MAX_CHALLENGES: '20',
    MFA_DEVICE_TTL_SECONDS: '86400',
    MFA_MAX_DEVICES: '20',
    ...overrides
  };
}

function setup(backend = 'memory', envOverrides = {}, options = {}) {
  const clock = options.clock || makeClock();
  const delivered = [];
  const stripeCalls = [];
  const email = options.email || {
    async send(message) {
      delivered.push(message);
    }
  };
  const stripe = options.stripe || {
    billingPortal: {
      sessions: {
        create: async (params) => {
          stripeCalls.push(params);
          return { id: 'bps_phase5', url: 'https://billing.stripe.com/p/session/phase5' };
        }
      }
    }
  };
  const d1 = backend === 'd1' ? createSqliteD1() : null;
  const storage = backend === 'd1' ? createD1Storage(d1) : new InMemoryStorage();
  const env = baseEnv(envOverrides);
  const service = createMfaService({ env, storage, email, now: clock });
  const worker = createWorker({ env, storage, email, now: clock, stripe });
  return { backend, clock, delivered, email, stripeCalls, d1, storage, env, service, worker };
}

function workerFor(ctx, envOverrides = {}, stripeOverride = null) {
  const env = { ...ctx.env, ...envOverrides };
  const stripe = stripeOverride || {
    billingPortal: {
      sessions: {
        create: async (params) => {
          ctx.stripeCalls.push(params);
          return { id: 'bps_phase5', url: 'https://billing.stripe.com/p/session/phase5' };
        }
      }
    }
  };
  return createWorker({ env, storage: ctx.storage, email: ctx.email, now: ctx.clock, stripe });
}

async function addAccount(storage, options = {}) {
  const id = options.id || 'acct_1';
  const account = {
    id,
    keyHash: sha256hex(options.key || `${id}-key`),
    status: options.status === undefined ? 'active' : options.status,
    email: options.email === undefined ? 'owner@example.com' : options.email
  };
  await storage.createAccount(account);
  return { ...account, key: options.key || `${id}-key` };
}

function decodeBase32(text) {
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
  let bits = '';
  for (const ch of text) {
    const value = alphabet.indexOf(ch);
    assert.notEqual(value, -1, 'secret must be valid Base32');
    bits += value.toString(2).padStart(5, '0');
  }
  const bytes = [];
  for (let i = 0; i + 8 <= bits.length; i += 8) bytes.push(parseInt(bits.slice(i, i + 8), 2));
  return Buffer.from(bytes);
}

function totp(secret, nowMs) {
  const counter = BigInt(Math.floor(nowMs / 30000));
  const counterBytes = Buffer.alloc(8);
  counterBytes.writeBigUInt64BE(counter);
  const digest = createHmac('sha1', decodeBase32(secret)).update(counterBytes).digest();
  const offset = digest[digest.length - 1] & 0x0f;
  const binary = ((digest[offset] & 0x7f) << 24)
    | ((digest[offset + 1] & 0xff) << 16)
    | ((digest[offset + 2] & 0xff) << 8)
    | (digest[offset + 3] & 0xff);
  return String(binary % 1_000_000).padStart(6, '0');
}

function wrongTotp(secret, nowMs) {
  const valid = totp(secret, nowMs);
  return valid === '000000' ? '000001' : '000000';
}

function extractToken(message) {
  const match = /Confirmation code: ([A-Za-z0-9_-]+)/.exec(message.text || '');
  assert.ok(match, 'enrollment email must carry a confirmation code');
  return match[1];
}

async function enrollMfa(ctx, account, ip = IP) {
  const started = await ctx.service.beginEnrollment({ account, ip });
  const token = extractToken(ctx.delivered.at(-1));
  await ctx.service.verifyEmailChallenge({
    account,
    enrollmentId: started.enrollmentId,
    token,
    ip
  });
  const confirmed = await ctx.service.confirmEnrollment({
    account,
    enrollmentId: started.enrollmentId,
    code: totp(started.secret, ctx.clock()),
    ip
  });
  ctx.clock.advance(30_000);
  return { ...started, token, confirmed };
}

function request(path, options = {}) {
  const { method = 'POST', token, body, ip = IP, headers = {} } = options;
  const finalHeaders = { 'CF-Connecting-IP': ip, ...headers };
  if (token !== undefined) finalHeaders.Authorization = `Bearer ${token}`;
  if (body !== undefined) finalHeaders['Content-Type'] = 'application/json';
  return new Request('https://example.com' + path, {
    method,
    headers: finalHeaders,
    body: body === undefined
      ? undefined
      : typeof body === 'string'
        ? body
        : JSON.stringify(body)
  });
}

async function issueDevice(ctx, account, secret, options = {}) {
  const worker = options.worker || ctx.worker;
  const ip = options.ip || IP;
  let challenge = options.challenge;
  if (!challenge) {
    const loginRes = await worker(request('/v1/auth/login', { token: account.key, ip }));
    assert.equal(loginRes.status, 200, `login expected 200, got ${loginRes.status}`);
    challenge = (await loginRes.json()).challenge;
  }
  if (options.advance !== false) ctx.clock.advance(options.advanceMs ?? 30_000);
  const code = options.code || totp(secret, ctx.clock());
  const res = await worker(request('/v1/auth/login/verify', {
    ip,
    body: {
      challenge,
      code,
      ...(options.kind ? { kind: options.kind } : {}),
      ...(options.name !== undefined ? { name: options.name } : {})
    }
  }));
  return { challenge, code, res };
}

async function authorizeDevice(ctx, account, secret, options = {}) {
  const issued = await issueDevice(ctx, account, secret, options);
  assert.equal(issued.res.status, 200, `device verify expected 200, got ${issued.res.status}`);
  const data = await issued.res.json();
  assert.equal(typeof data.deviceId, 'string');
  assert.equal(typeof data.deviceToken, 'string');
  return { ...issued, ...data };
}

async function activityRequest(worker, token, options = {}) {
  return worker(request('/v1/auth/activity', { method: options.method || 'GET', token, ...options }));
}

async function activityEvents(ctx, token) {
  const res = await activityRequest(ctx.worker, token);
  assert.equal(res.status, 200);
  assert.equal(res.headers.get('Cache-Control'), 'no-store');
  const body = await res.json();
  assert.deepEqual(Object.keys(body), ['events']);
  return body.events;
}

async function storedEvents(ctx, accountId) {
  return ctx.storage.listActivity(accountId, ctx.clock());
}

function eventTypes(events) {
  return events.map((event) => event.type);
}

function countType(events, type) {
  return events.filter((event) => event.type === type).length;
}

function assertNotification(message, types, options = {}) {
  assert.ok(message, 'notification email was delivered');
  assert.equal(message.to, options.to || 'owner@example.com');
  assert.equal(typeof message.subject, 'string');
  assert.ok(message.subject.length > 0);
  for (const type of types) {
    assert.ok(message.text.includes(LABELS[type]), `text should include label for ${type}`);
    assert.ok(message.html.includes(LABELS[type]), `html should include label for ${type}`);
  }
  assert.match(message.text, /\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z/);
  assert.match(message.html, /\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z/);
  assert.equal(/https?:\/\//.test(message.text), false, 'notification text must not carry links');
  assert.equal(/https?:\/\//.test(message.html), false, 'notification html must not carry links');
  assert.equal(/<script/i.test(message.html), false);
  for (const secret of options.secrets || []) {
    if (!secret) continue;
    assert.equal(message.text.includes(secret), false, 'text must not leak secrets');
    assert.equal(message.html.includes(secret), false, 'html must not leak secrets');
    assert.equal(message.subject.includes(secret), false, 'subject must not leak secrets');
  }
}

function linkStripeAccount(storage, accountId, id = 'sub_phase5', customerId = 'cus_phase5') {
  return storage.createStripeSubscription({
    id,
    accountId,
    customerId,
    status: 'active'
  });
}

function createResetToken(storage, accountId, token, now, ttlMs = 600_000) {
  return storage.createRecoveryToken({
    tokenHash: sha256hex(token),
    accountId,
    expiresAt: now + ttlMs,
    createdAt: now
  });
}

for (const backend of BACKENDS) {
  test(`${backend}: activity route requires a current hosted MFA device and is always no-store`, async () => {
    const ctx = setup(backend);
    const account = await addAccount(ctx.storage);
    const enrolled = await enrollMfa(ctx, account);
    const device = await authorizeDevice(ctx, account, enrolled.secret, { name: 'Laptop' });

    const ok = await activityRequest(ctx.worker, device.deviceToken);
    assert.equal(ok.status, 200);
    assert.equal(ok.headers.get('Cache-Control'), 'no-store');
    assert.equal(ok.headers.get('Strict-Transport-Security'), 'max-age=31536000; includeSubDomains');
    const body = await ok.json();
    assert.deepEqual(Object.keys(body), ['events']);
    assert.ok(Array.isArray(body.events));
    for (const event of body.events) {
      assert.deepEqual(Object.keys(event), ['type', 'createdAt']);
      assert.ok(ALLOWED_TYPES.includes(event.type));
      assert.equal(typeof event.createdAt, 'number');
      assert.ok(Number.isInteger(event.createdAt));
    }
    assert.ok(body.events.length >= 2);

    // Missing, wrong, account-key and device-token credentials are rejected.
    for (const options of [
      {},
      { token: 'not-a-token' },
      { token: account.key },
      { token: enrolled.token }
    ]) {
      const res = await activityRequest(ctx.worker, options.token, options);
      assert.equal(res.status, 401);
      assert.equal(res.headers.get('Cache-Control'), 'no-store');
    }

    // Only GET is exposed; no clearing route exists.
    for (const method of ['POST', 'DELETE', 'PUT']) {
      const res = await activityRequest(ctx.worker, device.deviceToken, { method, body: {} });
      assert.equal(res.status, 405);
      assert.equal(res.headers.get('Cache-Control'), 'no-store');
    }
    const afterMethods = await activityEvents(ctx, device.deviceToken);
    assert.deepEqual(eventTypes(afterMethods).slice(0, body.events.length), eventTypes(body.events));

    // A revoked device token stops working immediately.
    const logout = await ctx.worker(request('/v1/auth/logout', { token: device.deviceToken }));
    assert.equal(logout.status, 200);
    const revoked = await activityRequest(ctx.worker, device.deviceToken);
    assert.equal(revoked.status, 401);
    assert.equal(revoked.headers.get('Cache-Control'), 'no-store');

    // Expired device tokens are rejected as well.
    const second = await authorizeDevice(ctx, account, enrolled.secret, { name: 'Second' });
    ctx.clock.advance(86_400_000 + 1);
    const expired = await activityRequest(ctx.worker, second.deviceToken);
    assert.equal(expired.status, 401);
    assert.equal(expired.headers.get('Cache-Control'), 'no-store');

    // A legacy (non-MFA) account key never opens the activity route.
    const plain = await addAccount(ctx.storage, { id: 'acct_plain', key: 'plain-key', email: 'plain@example.com' });
    const plainRes = await activityRequest(ctx.worker, plain.key);
    assert.equal(plainRes.status, 401);
    assert.equal(plainRes.headers.get('Cache-Control'), 'no-store');
  });

  test(`${backend}: all allowed activity types are recorded by real transitions and never exceed bounds`, async () => {
    const ctx = setup(backend);
    const account = await addAccount(ctx.storage);
    const enrolled = await enrollMfa(ctx, account);
    const secrets = new Set([account.key, enrolled.token]);
    const codes = enrolled.confirmed.recoveryCodes;

    assert.equal(ctx.delivered.length, 2, 'enrollment email plus mfa_enabled notification');
    assertNotification(ctx.delivered[1], ['mfa_enabled']);

    // New device with TOTP.
    let before = ctx.delivered.length;
    const deviceA = await authorizeDevice(ctx, account, enrolled.secret, { name: 'Laptop A' });
    secrets.add(deviceA.deviceToken);
    assert.equal(ctx.delivered.length, before + 1);
    assertNotification(ctx.delivered.at(-1), ['device_authorized'], { secrets: [...secrets] });

    // New device with a recovery code: one coalesced email for both events.
    before = ctx.delivered.length;
    const deviceB = await authorizeDevice(ctx, account, enrolled.secret, {
      name: 'Phone B',
      code: codes[0],
      kind: 'recovery',
      advance: false
    });
    secrets.add(deviceB.deviceToken).add(codes[0]);
    assert.equal(ctx.delivered.length, before + 1);
    assertNotification(ctx.delivered.at(-1), ['device_authorized', 'recovery_code_used'], {
      secrets: [...secrets]
    });
    assert.equal(ctx.delivered.at(-1).text.includes('Phone B'), false);

    // Revoke one device.
    before = ctx.delivered.length;
    const revoke = await ctx.worker(request('/v1/auth/devices/revoke', {
      token: deviceA.deviceToken,
      body: { deviceId: deviceB.deviceId }
    }));
    assert.equal(revoke.status, 200);
    assert.equal(ctx.delivered.length, before + 1);
    assertNotification(ctx.delivered.at(-1), ['device_revoked'], { secrets: [...secrets] });

    // No-op revoke-others records nothing and sends no email.
    const snapshot = await storedEvents(ctx, account.id);
    before = ctx.delivered.length;
    const noop = await ctx.worker(request('/v1/auth/devices/revoke-others', {
      token: deviceA.deviceToken,
      body: {}
    }));
    assert.equal(noop.status, 200);
    assert.equal((await noop.json()).revoked, 0);
    assert.equal(ctx.delivered.length, before);
    assert.deepEqual(await storedEvents(ctx, account.id), snapshot);

    // revoke-others with one other device: one event and one email.
    const deviceC = await authorizeDevice(ctx, account, enrolled.secret, { name: 'Tablet C' });
    secrets.add(deviceC.deviceToken);
    before = ctx.delivered.length;
    const others = await ctx.worker(request('/v1/auth/devices/revoke-others', {
      token: deviceA.deviceToken,
      body: {}
    }));
    assert.equal(others.status, 200);
    assert.equal((await others.json()).revoked, 1);
    assert.equal(ctx.delivered.length, before + 1);
    assertNotification(ctx.delivered.at(-1), ['other_devices_revoked'], { secrets: [...secrets] });
    assert.equal((await activityRequest(ctx.worker, deviceC.deviceToken)).status, 401);

    // Sign out of a device.
    const deviceD = await authorizeDevice(ctx, account, enrolled.secret, { name: 'Desktop D' });
    secrets.add(deviceD.deviceToken);
    before = ctx.delivered.length;
    const logout = await ctx.worker(request('/v1/auth/logout', { token: deviceD.deviceToken }));
    assert.equal(logout.status, 200);
    assert.equal(ctx.delivered.length, before + 1);
    assertNotification(ctx.delivered.at(-1), ['device_signed_out'], { secrets: [...secrets] });

    // Regenerate recovery codes with TOTP.
    ctx.clock.advance(30_000);
    let code = totp(enrolled.secret, ctx.clock());
    secrets.add(code);
    before = ctx.delivered.length;
    const regen = await ctx.worker(request('/v1/auth/mfa/recovery-codes', {
      token: deviceA.deviceToken,
      body: { accountKey: account.key, code, kind: 'totp' }
    }));
    assert.equal(regen.status, 200);
    const newCodes = (await regen.json()).recoveryCodes;
    assert.equal(ctx.delivered.length, before + 1);
    assertNotification(ctx.delivered.at(-1), ['recovery_codes_regenerated'], { secrets: [...secrets] });
    for (const value of newCodes) secrets.add(value);

    // Billing portal with a recovery code: event plus one coalesced recovery email.
    await linkStripeAccount(ctx.storage, account.id);
    before = ctx.delivered.length;
    const billingRecovery = await ctx.worker(request('/v1/billing/portal', {
      token: account.key,
      body: { code: newCodes[0], kind: 'recovery' }
    }));
    assert.equal(billingRecovery.status, 200);
    assert.equal(ctx.delivered.length, before + 1);
    assertNotification(ctx.delivered.at(-1), ['recovery_code_used'], { secrets: [...secrets] });
    assert.equal(/billing/i.test(ctx.delivered.at(-1).text), false, 'billing event is not emailed');
    assert.equal(/billing/i.test(ctx.delivered.at(-1).html), false, 'billing event is not emailed');

    // MFA account-key reset with TOTP rotates the key and records the reset.
    await createResetToken(ctx.storage, account.id, 'phase5-reset-token', ctx.clock());
    ctx.clock.advance(30_000);
    code = totp(enrolled.secret, ctx.clock());
    secrets.add(code).add('phase5-reset-token');
    before = ctx.delivered.length;
    const reset = await ctx.worker(request('/v1/account/reset', {
      body: { token: 'phase5-reset-token', code, kind: 'totp' }
    }));
    assert.equal(reset.status, 200);
    const newKey = (await reset.json()).accountKey;
    secrets.add(newKey);
    assert.equal(ctx.delivered.length, before + 1);
    assertNotification(ctx.delivered.at(-1), ['account_key_reset'], { secrets: [...secrets] });
    assert.equal((await activityRequest(ctx.worker, deviceA.deviceToken)).status, 401);

    // Sign in again with the new key and disable MFA with TOTP.
    const deviceE = await authorizeDevice(ctx, { key: newKey }, enrolled.secret, { name: 'Laptop E' });
    secrets.add(deviceE.deviceToken);
    ctx.clock.advance(30_000);
    code = totp(enrolled.secret, ctx.clock());
    secrets.add(code);
    before = ctx.delivered.length;
    const disable = await ctx.worker(request('/v1/auth/mfa/disable', {
      token: deviceE.deviceToken,
      body: { accountKey: newKey, code, kind: 'totp' }
    }));
    assert.equal(disable.status, 200);
    assert.deepEqual(await disable.json(), { ok: true });
    assert.equal(ctx.delivered.length, before + 1);
    assertNotification(ctx.delivered.at(-1), ['mfa_disabled'], { secrets: [...secrets] });
    assert.equal((await activityRequest(ctx.worker, deviceE.deviceToken)).status, 401);

    const events = await storedEvents(ctx, account.id);
    assert.deepEqual(new Set(eventTypes(events)), new Set(ALLOWED_TYPES));
    for (const event of events) {
      assert.deepEqual(Object.keys(event), ['type', 'createdAt']);
      assert.ok(ALLOWED_TYPES.includes(event.type));
      assert.equal(typeof event.createdAt, 'number');
    }
    // Newest first.
    for (let i = 1; i < events.length; i += 1) {
      assert.ok(events[i - 1].createdAt >= events[i].createdAt);
    }
    assert.equal(countType(events, 'mfa_enabled'), 1);
    assert.equal(countType(events, 'device_authorized'), 5);
    assert.equal(countType(events, 'device_revoked'), 1);
    assert.equal(countType(events, 'other_devices_revoked'), 1);
    assert.equal(countType(events, 'device_signed_out'), 1);
    assert.equal(countType(events, 'recovery_codes_regenerated'), 1);
    assert.equal(countType(events, 'recovery_code_used'), 2);
    assert.equal(countType(events, 'billing_accessed'), 1);
    assert.equal(countType(events, 'account_key_reset'), 1);
    assert.equal(countType(events, 'mfa_disabled'), 1);
    assert.equal(events.length, 15);
    // 14 emails for 15 events: billing_accessed is recorded without its own email.
    assert.equal(ctx.delivered.length, 14);

    // Privacy: events never contain IDs, names, emails, tokens, codes or IPs.
    const serialized = JSON.stringify(events);
    for (const forbidden of [
      account.id,
      account.key,
      newKey,
      account.email,
      'Laptop A',
      'Phone B',
      'Laptop E',
      deviceA.deviceId,
      deviceA.deviceToken,
      deviceB.deviceId,
      deviceE.deviceId,
      IP
    ]) {
      assert.equal(serialized.includes(forbidden), false, `events must not contain ${forbidden}`);
    }
    if (backend === 'd1') {
      const columns = ctx.d1.db.prepare('PRAGMA table_info(account_activity)').all().map((col) => col.name);
      assert.deepEqual(columns, ['id', 'account_id', 'type', 'created_at']);
      const rows = ctx.d1.db.prepare('SELECT * FROM account_activity WHERE account_id = ?').all(account.id);
      assert.ok(rows.length > 0);
      for (const row of rows) {
        assert.deepEqual(Object.keys(row), ['id', 'account_id', 'type', 'created_at']);
        assert.ok(ALLOWED_TYPES.includes(row.type));
        assert.equal(row.account_id, account.id);
        assert.equal(typeof row.created_at, 'number');
      }
    }
  });

  test(`${backend}: recovery-code actions and MFA disable emit one coalesced email`, async () => {
    // Disable with a recovery code while two devices exist: only the MFA events
    // appear (no per-device revocations) and a single email covers both.
    {
      const ctx = setup(backend);
      const account = await addAccount(ctx.storage);
      const enrolled = await enrollMfa(ctx, account);
      const device1 = await authorizeDevice(ctx, account, enrolled.secret, { name: 'First' });
      const device2 = await authorizeDevice(ctx, account, enrolled.secret, { name: 'Second' });
      const recoveryCode = enrolled.confirmed.recoveryCodes[0];
      const before = ctx.delivered.length;
      const res = await ctx.worker(request('/v1/auth/mfa/disable', {
        token: device1.deviceToken,
        body: { accountKey: account.key, code: recoveryCode, kind: 'recovery' }
      }));
      assert.equal(res.status, 200);
      assert.equal(ctx.delivered.length, before + 1);
      assertNotification(ctx.delivered.at(-1), ['mfa_disabled', 'recovery_code_used'], {
        secrets: [account.key, device1.deviceToken, device2.deviceToken, recoveryCode]
      });
      const events = await storedEvents(ctx, account.id);
      assert.equal(countType(events, 'mfa_disabled'), 1);
      assert.equal(countType(events, 'recovery_code_used'), 1);
      assert.equal(countType(events, 'device_revoked'), 0);
      assert.equal(countType(events, 'device_signed_out'), 0);
      assert.equal(countType(events, 'other_devices_revoked'), 0);

      const beforeEmails = ctx.delivered.length;
      const repeat = await ctx.worker(request('/v1/auth/mfa/disable', {
        token: device2.deviceToken,
        body: { accountKey: account.key, code: recoveryCode, kind: 'recovery' }
      }));
      assert.equal(repeat.status, 401);
      assert.equal(ctx.delivered.length, beforeEmails, 'failed action sends no notification');
      const after = await storedEvents(ctx, account.id);
      assert.deepEqual(after, events);
    }

    // MFA reset with a recovery code: account_key_reset and recovery_code_used
    // share one email, and devices are not reported individually.
    {
      const ctx = setup(backend);
      const account = await addAccount(ctx.storage);
      const enrolled = await enrollMfa(ctx, account);
      const device = await authorizeDevice(ctx, account, enrolled.secret, { name: 'First' });
      await createResetToken(ctx.storage, account.id, 'phase5-recovery-reset', ctx.clock());
      const recoveryCode = enrolled.confirmed.recoveryCodes[0];
      const before = ctx.delivered.length;
      const res = await ctx.worker(request('/v1/account/reset', {
        body: { token: 'phase5-recovery-reset', code: recoveryCode, kind: 'recovery' }
      }));
      assert.equal(res.status, 200);
      const newKey = (await res.json()).accountKey;
      assert.equal(ctx.delivered.length, before + 1);
      assertNotification(ctx.delivered.at(-1), ['account_key_reset', 'recovery_code_used'], {
        secrets: [account.key, newKey, device.deviceToken, recoveryCode, 'phase5-recovery-reset']
      });
      const events = await storedEvents(ctx, account.id);
      assert.equal(countType(events, 'account_key_reset'), 1);
      assert.equal(countType(events, 'recovery_code_used'), 1);
      assert.equal(countType(events, 'device_revoked'), 0);
      assert.equal(countType(events, 'device_signed_out'), 0);
      assert.equal(countType(events, 'other_devices_revoked'), 0);
    }
  });

  test(`${backend}: billing portal records only hosted MFA session creation and sends no billing email`, async () => {
    const ctx = setup(backend);
    const account = await addAccount(ctx.storage);
    const enrolled = await enrollMfa(ctx, account);
    const device = await authorizeDevice(ctx, account, enrolled.secret, { name: 'Laptop' });
    await linkStripeAccount(ctx.storage, account.id);
    await ctx.storage.updateAccount(account.id, { status: 'inactive' });

    ctx.clock.advance(30_000);
    const code = totp(enrolled.secret, ctx.clock());
    const before = ctx.delivered.length;
    const portal = await ctx.worker(request('/v1/billing/portal', {
      token: account.key,
      body: { code, kind: 'totp' }
    }));
    assert.equal(portal.status, 200);
    assert.equal((await portal.json()).url, 'https://billing.stripe.com/p/session/phase5');
    assert.equal(ctx.delivered.length, before, 'billing access alone sends no email');

    const events = await activityEvents(ctx, device.deviceToken);
    assert.equal(countType(events, 'billing_accessed'), 1);
    assert.equal(countType(events, 'recovery_code_used'), 0);

    // A failing Stripe call is not a successful portal session creation.
    const failing = workerFor(ctx, {}, {
      billingPortal: {
        sessions: {
          create: async () => {
            throw new Error('stripe unavailable');
          }
        }
      }
    });
    ctx.clock.advance(30_000);
    const failed = await failing(request('/v1/billing/portal', {
      token: account.key,
      body: { code: totp(enrolled.secret, ctx.clock()), kind: 'totp' }
    }));
    assert.equal(failed.status, 502);
    const afterFailure = await activityEvents(ctx, device.deviceToken);
    assert.equal(afterFailure.length, events.length);
    assert.equal(ctx.delivered.length, before);
  });

  test(`${backend}: legacy non-MFA flows and failed transitions record nothing`, async () => {
    // Legacy account-key reset and billing portal: no activity, no email.
    {
      const ctx = setup(backend);
      const plain = await addAccount(ctx.storage, { key: 'plain-key', email: 'plain@example.com' });
      await linkStripeAccount(ctx.storage, plain.id);
      await createResetToken(ctx.storage, plain.id, 'legacy-reset', ctx.clock());
      const reset = await ctx.worker(request('/v1/account/reset', { body: { token: 'legacy-reset' } }));
      assert.equal(reset.status, 200);
      const { accountKey: resetKey } = await reset.json();
      const billing = await ctx.worker(request('/v1/billing/portal', {
        token: resetKey,
        body: {}
      }));
      assert.equal(billing.status, 200);
      assert.deepEqual(await storedEvents(ctx, plain.id), []);
      assert.equal(ctx.delivered.length, 0);
    }

    // Failed MFA enrollment attempts never record mfa_enabled.
    {
      const ctx = setup(backend);
      const account = await addAccount(ctx.storage);
      const started = await ctx.service.beginEnrollment({ account, ip: IP });
      const token = extractToken(ctx.delivered.at(-1));
      await assert.rejects(
        () => ctx.service.verifyEmailChallenge({ account, enrollmentId: started.enrollmentId, token: 'wrong', ip: IP }),
        (error) => error.code === 'invalid_challenge'
      );
      assert.deepEqual(await storedEvents(ctx, account.id), []);
      await ctx.service.verifyEmailChallenge({ account, enrollmentId: started.enrollmentId, token, ip: IP });
      await assert.rejects(
        () => ctx.service.confirmEnrollment({
          account,
          enrollmentId: started.enrollmentId,
          code: wrongTotp(started.secret, ctx.clock()),
          ip: IP
        }),
        (error) => error.code === 'invalid_code'
      );
      assert.deepEqual(await storedEvents(ctx, account.id), []);
      assert.equal(ctx.delivered.length, 1, 'only the enrollment confirmation email');
    }

    // Failed transitions on an MFA account change neither events nor emails.
    {
      const ctx = setup(backend);
      const account = await addAccount(ctx.storage);
      const other = await addAccount(ctx.storage, { id: 'acct_other', key: 'other-key', email: 'other@example.com' });
      const enrolled = await enrollMfa(ctx, account);
      const otherEnrolled = await enrollMfa(ctx, other);
      const otherDevice = await authorizeDevice(ctx, other, otherEnrolled.secret, { name: 'Other' });
      const device = await authorizeDevice(ctx, account, enrolled.secret, { name: 'Laptop' });
      await linkStripeAccount(ctx.storage, account.id);
      await createResetToken(ctx.storage, account.id, 'phase5-missing-code', ctx.clock());
      const eventsBefore = await storedEvents(ctx, account.id);
      const emailsBefore = ctx.delivered.length;
      const stripeBefore = ctx.stripeCalls.length;

      // Wrong TOTP login verification.
      const login = await ctx.worker(request('/v1/auth/login', { token: account.key }));
      assert.equal(login.status, 200);
      const challenge = (await login.json()).challenge;
      ctx.clock.advance(30_000);
      const wrongLogin = await ctx.worker(request('/v1/auth/login/verify', {
        body: { challenge, code: wrongTotp(enrolled.secret, ctx.clock()), kind: 'totp', name: 'Bad' }
      }));
      assert.equal(wrongLogin.status, 401);

      // Revoking a foreign/unknown device.
      const foreign = await ctx.worker(request('/v1/auth/devices/revoke', {
        token: device.deviceToken,
        body: { deviceId: otherDevice.deviceId }
      }));
      assert.equal(foreign.status, 404);
      const missing = await ctx.worker(request('/v1/auth/devices/revoke', {
        token: device.deviceToken,
        body: { deviceId: 'does-not-exist' }
      }));
      assert.equal(missing.status, 404);

      // No-op revoke-others.
      const noop = await ctx.worker(request('/v1/auth/devices/revoke-others', {
        token: device.deviceToken,
        body: {}
      }));
      assert.equal((await noop.json()).revoked, 0);

      // Wrong codes for regeneration, billing, disable and reset.
      ctx.clock.advance(30_000);
      const wrong = wrongTotp(enrolled.secret, ctx.clock());
      const regen = await ctx.worker(request('/v1/auth/mfa/recovery-codes', {
        token: device.deviceToken,
        body: { accountKey: account.key, code: wrong, kind: 'totp' }
      }));
      assert.equal(regen.status, 401);
      const billing = await ctx.worker(request('/v1/billing/portal', {
        token: account.key,
        body: { code: wrong, kind: 'totp' }
      }));
      assert.equal(billing.status, 401);
      const disable = await ctx.worker(request('/v1/auth/mfa/disable', {
        token: device.deviceToken,
        body: { accountKey: account.key, code: wrong, kind: 'totp' }
      }));
      assert.equal(disable.status, 401);
      const reset = await ctx.worker(request('/v1/account/reset', {
        body: { token: 'phase5-missing-code', code: wrong, kind: 'totp' }
      }));
      assert.equal(reset.status, 401);

      // Missing code on an MFA reset and closed MFA flags record nothing.
      const missingCode = await ctx.worker(request('/v1/account/reset', {
        body: { token: 'phase5-missing-code' }
      }));
      assert.equal(missingCode.status, 401);
      const disabledFlags = workerFor(ctx, { MFA_ENABLED: 'false' });
      ctx.clock.advance(30_000);
      const fresh = totp(enrolled.secret, ctx.clock());
      const flagReset = await disabledFlags(request('/v1/account/reset', {
        body: { token: 'phase5-missing-code', code: fresh, kind: 'totp' }
      }));
      assert.equal(flagReset.status, 403);
      const flagBilling = await disabledFlags(request('/v1/billing/portal', {
        token: account.key,
        body: { code: fresh, kind: 'totp' }
      }));
      assert.equal(flagBilling.status, 403);

      assert.equal(ctx.stripeCalls.length, stripeBefore);
      assert.equal(ctx.delivered.length, emailsBefore);
      assert.deepEqual(await storedEvents(ctx, account.id), eventsBefore);
      // The other account only has its own enrollment/device events.
      const otherEvents = await storedEvents(ctx, other.id);
      assert.deepEqual(new Set(eventTypes(otherEvents)), new Set(['mfa_enabled', 'device_authorized']));
    }
  });

  test(`${backend}: activity storage is bounded, expires after 30 days and is newest first`, async () => {
    const ctx = setup(backend);
    const account = await addAccount(ctx.storage);
    const enrolled = await enrollMfa(ctx, account);
    const device = await authorizeDevice(ctx, account, enrolled.secret, { name: 'Laptop' });

    // Clear existing rows so counts are deterministic (D1) or reset memory.
    if (backend === 'd1') {
      ctx.d1.db.prepare('DELETE FROM account_activity WHERE account_id = ?').run(account.id);
    } else {
      ctx.storage.activityEvents = ctx.storage.activityEvents.filter((row) => row.accountId !== account.id);
    }

    const now = ctx.clock();
    // Seed 60 events a second apart; only the newest 50 may be retained.
    for (let i = 0; i < 60; i += 1) {
      await ctx.storage.recordActivity(account.id, ['device_authorized'], now - (59 - i) * 1000);
    }
    const events = await activityEvents(ctx, device.deviceToken);
    assert.equal(events.length, MAX_EVENTS);
    assert.equal(events[0].createdAt, now);
    assert.equal(events.at(-1).createdAt, now - 49 * 1000);
    for (let i = 1; i < events.length; i += 1) {
      assert.ok(events[i - 1].createdAt >= events[i].createdAt);
    }

    // An event past the 30-day window is not returned and is pruned.
    const expiredAt = now - RETENTION_MS - 1;
    if (backend === 'd1') {
      ctx.d1.db
        .prepare('INSERT INTO account_activity (account_id, type, created_at) VALUES (?1, ?2, ?3)')
        .run(account.id, 'device_authorized', expiredAt);
    } else {
      ctx.storage.activityEvents.push({
        id: ++ctx.storage.activitySeq,
        accountId: account.id,
        type: 'device_authorized',
        createdAt: expiredAt
      });
    }
    const filtered = await activityEvents(ctx, device.deviceToken);
    assert.equal(filtered.length, MAX_EVENTS);
    assert.equal(filtered.some((event) => event.createdAt === expiredAt), false);

    if (backend === 'memory') {
      const removed = await ctx.storage.pruneActivity(now);
      assert.ok(removed >= 1, 'prune removes expired memory rows');
      const remaining = await ctx.storage.listActivity(account.id, now);
      assert.equal(remaining.length, MAX_EVENTS);
      assert.equal(remaining.some((event) => event.createdAt === expiredAt), false);
    } else {
      // Scheduled cleanup removes expired rows even for inactive accounts and
      // trims per-account history to the newest 50.
      const inactive = await addAccount(ctx.storage, { id: 'acct_inactive', email: 'inactive@example.com', status: 'inactive' });
      const insert = ctx.d1.db.prepare(
        'INSERT INTO account_activity (account_id, type, created_at) VALUES (?1, ?2, ?3)'
      );
      insert.run(inactive.id, 'device_authorized', now - RETENTION_MS - 10_000);
      for (let i = 0; i < 55; i += 1) {
        insert.run(inactive.id, 'device_authorized', now - i * 1000);
      }
      // Boundary row exactly 30 days old is still inside the window.
      const boundaryAccount = await addAccount(ctx.storage, {
        id: 'acct_boundary',
        email: 'boundary@example.com',
        status: 'inactive'
      });
      insert.run(boundaryAccount.id, 'device_authorized', now - RETENTION_MS);

      const waited = [];
      await workerDefault.scheduled(
        { scheduledTime: now },
        { DB: ctx.d1 },
        { waitUntil: (promise) => waited.push(promise) }
      );
      assert.equal(waited.length, 1);
      await waited[0];

      const expiredLeft = ctx.d1.db
        .prepare('SELECT COUNT(*) AS count FROM account_activity WHERE created_at < ?')
        .get(now - RETENTION_MS);
      assert.equal(Number(expiredLeft.count), 0);
      const inactiveRows = ctx.d1.db
        .prepare('SELECT created_at FROM account_activity WHERE account_id = ? ORDER BY created_at DESC')
        .all(inactive.id);
      assert.equal(inactiveRows.length, MAX_EVENTS);
      assert.equal(Number(inactiveRows[0].created_at), now);
      assert.equal(Number(inactiveRows.at(-1).created_at), now - 49 * 1000);
      const boundary = ctx.d1.db
        .prepare('SELECT COUNT(*) AS count FROM account_activity WHERE account_id = ? AND created_at = ?')
        .get(boundaryAccount.id, now - RETENTION_MS);
      assert.equal(Number(boundary.count), 1);

      // Missing DB binding is a safe no-op for the scheduled handler.
      await workerDefault.scheduled({ scheduledTime: now }, {}, {});
    }

    // Unknown or duplicate event types are never stored.
    const normalized = await ctx.storage.recordActivity(
      'acct_types',
      ['not_a_real_type', 'device_authorized', 'mfa_enabled', 'device_authorized', 42],
      now
    );
    assert.deepEqual(new Set(eventTypes(normalized)), new Set(['device_authorized', 'mfa_enabled']));
    const stored = await ctx.storage.listActivity('acct_types', now);
    assert.deepEqual(new Set(eventTypes(stored)), new Set(['device_authorized', 'mfa_enabled']));
    assert.equal(stored.length, 2);
  });

  test(`${backend}: activity history is isolated per account`, async () => {
    const ctx = setup(backend);
    const accountA = await addAccount(ctx.storage, { id: 'acct_a', key: 'key-a', email: 'a@example.com' });
    const accountB = await addAccount(ctx.storage, { id: 'acct_b', key: 'key-b', email: 'b@example.com' });
    const enrolledA = await enrollMfa(ctx, accountA);
    const enrolledB = await enrollMfa(ctx, accountB);
    const deviceA = await authorizeDevice(ctx, accountA, enrolledA.secret, { name: 'A laptop' });
    const deviceA2 = await authorizeDevice(ctx, accountA, enrolledA.secret, { name: 'A phone' });
    const deviceB = await authorizeDevice(ctx, accountB, enrolledB.secret, { name: 'B laptop' });

    const revokeOthers = await ctx.worker(request('/v1/auth/devices/revoke-others', {
      token: deviceA.deviceToken,
      body: {}
    }));
    assert.equal(revokeOthers.status, 200);
    assert.equal((await revokeOthers.json()).revoked, 1);
    assert.equal((await activityRequest(ctx.worker, deviceA2.deviceToken)).status, 401);

    const eventsA = await activityEvents(ctx, deviceA.deviceToken);
    const eventsB = await activityEvents(ctx, deviceB.deviceToken);
    assert.equal(countType(eventsA, 'mfa_enabled'), 1);
    assert.equal(countType(eventsA, 'device_authorized'), 2);
    assert.equal(countType(eventsA, 'other_devices_revoked'), 1);
    assert.equal(countType(eventsA, 'device_signed_out'), 0);
    assert.equal(eventsA.length, 4);

    assert.equal(countType(eventsB, 'mfa_enabled'), 1);
    assert.equal(countType(eventsB, 'device_authorized'), 1);
    assert.equal(countType(eventsB, 'other_devices_revoked'), 0);
    assert.equal(countType(eventsB, 'device_signed_out'), 0);
    assert.equal(eventsB.length, 2);

    const logoutB = await ctx.worker(request('/v1/auth/logout', { token: deviceB.deviceToken }));
    assert.equal(logoutB.status, 200);
    assert.equal((await activityRequest(ctx.worker, deviceB.deviceToken)).status, 401);

    const storedA = await storedEvents(ctx, accountA.id);
    const storedB = await storedEvents(ctx, accountB.id);
    assert.equal(countType(storedA, 'device_signed_out'), 0, 'B sign-out must not appear in A history');
    assert.equal(countType(storedA, 'other_devices_revoked'), 1);
    assert.equal(countType(storedB, 'device_signed_out'), 1);
    assert.equal(countType(storedB, 'other_devices_revoked'), 0, 'A revocations must not appear in B history');
    assert.equal(storedB.length, 3);
    assert.equal(storedA.length, 4);
  });
}

test('security notification builder is generic, timestamped, escaped and never emails billing-only access', () => {
  const at = Date.UTC(2026, 0, 2, 3, 4, 5, 678);
  assert.equal(buildSecurityNotificationEmail(['billing_accessed'], at), null);
  const built = buildSecurityNotificationEmail(['device_authorized', 'recovery_code_used'], at);
  assert.ok(built);
  assert.equal(typeof built.subject, 'string');
  assert.ok(built.text.includes('2026-01-02T03:04:05.678Z'));
  assert.ok(built.html.includes('2026-01-02T03:04:05.678Z'));
  assert.ok(built.text.includes(LABELS.device_authorized));
  assert.ok(built.text.includes(LABELS.recovery_code_used));
  assert.ok(built.html.includes(LABELS.device_authorized));
  assert.ok(built.html.includes(LABELS.recovery_code_used));
  assert.equal(/https?:\/\//.test(built.text), false);
  assert.equal(/https?:\/\//.test(built.html), false);
  assert.equal(escapeHtml('<script>&"\''), '&lt;script&gt;&amp;&quot;&#39;');
  assert.deepEqual(normalizeActivityTypes(['mfa_enabled', 'bogus', 'mfa_enabled']), ['mfa_enabled']);
});

test('activity route internal errors stay no-store and do not leak', async () => {
  const ctx = setup('memory');
  const account = await addAccount(ctx.storage);
  const enrolled = await enrollMfa(ctx, account);
  const device = await authorizeDevice(ctx, account, enrolled.secret, { name: 'Laptop' });
  const failingStorage = Object.create(ctx.storage);
  failingStorage.listActivity = async () => {
    throw new Error('storage unavailable: ' + device.deviceToken);
  };
  const worker = createWorker({ env: ctx.env, storage: failingStorage, email: ctx.email, now: ctx.clock });
  const originalError = console.error;
  const calls = [];
  console.error = (...args) => calls.push(args.join(' '));
  try {
    const res = await activityRequest(worker, device.deviceToken);
    assert.equal(res.status, 500);
    assert.equal(res.headers.get('Cache-Control'), 'no-store');
    assert.deepEqual(await res.json(), { error: 'internal error' });
  } finally {
    console.error = originalError;
  }
  for (const call of calls) {
    assert.equal(call.includes(device.deviceToken), false);
    assert.equal(call.includes(account.key), false);
  }
});

test('email delivery failures never affect MFA operations and logs stay clean', async () => {
  const delivered = [];
  const failingEmail = {
    async send(message) {
      if (message.subject !== 'Confirm your Sungrazer Sync MFA email') {
        throw new Error('mail provider rejected message');
      }
      delivered.push(message);
    }
  };
  const ctx = setup('d1', {}, { email: failingEmail });
  ctx.delivered = delivered;
  const account = await addAccount(ctx.storage);
  const originalError = console.error;
  const calls = [];
  console.error = (...args) => calls.push(args.join(' '));
  try {
    // Enrollment confirmation succeeds even though the mfa_enabled notification fails.
    const enrolled = await enrollMfa(ctx, account);
    assert.equal(delivered.length, 1, 'only the required enrollment confirmation reached the provider');
    assert.equal(countType(await storedEvents(ctx, account.id), 'mfa_enabled'), 1);

    // New device login succeeds despite the notification failure.
    const device = await authorizeDevice(ctx, account, enrolled.secret, { name: 'Laptop' });
    assert.ok(device.deviceToken.length > 20);
    assert.equal(countType(await storedEvents(ctx, account.id), 'device_authorized'), 1);

    // Regenerating recovery codes succeeds and returns the codes.
    ctx.clock.advance(30_000);
    const regen = await ctx.worker(request('/v1/auth/mfa/recovery-codes', {
      token: device.deviceToken,
      body: { accountKey: account.key, code: totp(enrolled.secret, ctx.clock()), kind: 'totp' }
    }));
    assert.equal(regen.status, 200);
    const newCodes = (await regen.json()).recoveryCodes;
    assert.equal(newCodes.length, 10);

    // Billing portal succeeds and returns a URL.
    await linkStripeAccount(ctx.storage, account.id);
    const billing = await ctx.worker(request('/v1/billing/portal', {
      token: account.key,
      body: { code: newCodes[0], kind: 'recovery' }
    }));
    assert.equal(billing.status, 200);
    assert.equal((await billing.json()).url, 'https://billing.stripe.com/p/session/phase5');

    // Logout succeeds.
    const logout = await ctx.worker(request('/v1/auth/logout', { token: device.deviceToken }));
    assert.equal(logout.status, 200);

    // MFA reset succeeds and rotates the key.
    await createResetToken(ctx.storage, account.id, 'phase5-failmail-reset', ctx.clock());
    ctx.clock.advance(30_000);
    const reset = await ctx.worker(request('/v1/account/reset', {
      body: { token: 'phase5-failmail-reset', code: totp(enrolled.secret, ctx.clock()), kind: 'totp' }
    }));
    assert.equal(reset.status, 200);
    const newKey = (await reset.json()).accountKey;
    assert.notEqual(newKey, account.key);

    // Disable succeeds with the new key.
    const next = await authorizeDevice(ctx, { key: newKey }, enrolled.secret, { name: 'Next' });
    ctx.clock.advance(30_000);
    const disable = await ctx.worker(request('/v1/auth/mfa/disable', {
      token: next.deviceToken,
      body: { accountKey: newKey, code: totp(enrolled.secret, ctx.clock()), kind: 'totp' }
    }));
    assert.equal(disable.status, 200);
    assert.deepEqual(await disable.json(), { ok: true });

    const events = await storedEvents(ctx, account.id);
    for (const type of [
      'mfa_enabled',
      'device_authorized',
      'recovery_codes_regenerated',
      'recovery_code_used',
      'billing_accessed',
      'device_signed_out',
      'account_key_reset',
      'mfa_disabled'
    ]) {
      assert.ok(countType(events, type) >= 1, `failure of email must not drop ${type}`);
    }
  } finally {
    console.error = originalError;
  }
  assert.ok(calls.length > 0, 'delivery failures are logged generically');
  const secrets = [account.key];
  for (const call of calls) {
    assert.match(call, /security notification email could not be sent/);
    for (const secret of secrets) {
      assert.equal(call.includes(secret), false);
    }
  }
});

test('migration 0005 matches schema.sql for account activity and is additive', () => {
  const schemaSql = readFileSync(new URL('../schema.sql', import.meta.url), 'utf8');
  const migrationSql = readFileSync(
    new URL('../migrations/0005-security-activity.sql', import.meta.url),
    'utf8'
  );

  const schemaDb = new DatabaseSync(':memory:');
  schemaDb.exec(schemaSql);

  const legacyDb = new DatabaseSync(':memory:');
  legacyDb.exec(schemaSql);
  legacyDb.exec('DROP TABLE account_activity');
  legacyDb.exec('DROP INDEX IF EXISTS idx_account_activity_account');
  legacyDb.exec('DROP INDEX IF EXISTS idx_account_activity_created');
  legacyDb
    .prepare('INSERT INTO accounts (id, key_hash, status, email) VALUES (?1, ?2, ?3, ?4)')
    .run('acct_existing', sha256hex('existing-key'), 'active', 'existing@example.com');

  legacyDb.exec(migrationSql);
  legacyDb.exec(migrationSql);

  const selectObjects = (db) =>
    db
      .prepare(
        "SELECT type, name, tbl_name, sql FROM sqlite_master " +
          "WHERE name IN ('account_activity', 'idx_account_activity_account', 'idx_account_activity_created') " +
          'ORDER BY type, name'
      )
      .all()
      .map((row) => ({
        ...row,
        sql: row.sql ? row.sql.replace(/\s+/g, ' ').trim() : null
      }));

  assert.deepEqual(selectObjects(legacyDb), selectObjects(schemaDb));
  const columns = (db, table) =>
    db.prepare(`PRAGMA table_info(${table})`).all().map((col) => col.name);
  assert.deepEqual(columns(legacyDb, 'account_activity'), ['id', 'account_id', 'type', 'created_at']);
  const existing = legacyDb.prepare('SELECT id, status FROM accounts WHERE id = ?').get('acct_existing');
  assert.deepEqual({ ...existing }, { id: 'acct_existing', status: 'active' });
});

test('wrangler keeps MFA flags off and configures scheduled activity cleanup', () => {
  const wrangler = readFileSync(new URL('../wrangler.toml', import.meta.url), 'utf8');
  assert.match(wrangler, /MFA_ENABLED\s*=\s*"false"/);
  assert.match(wrangler, /MFA_ENROLLMENT_ENABLED\s*=\s*"false"/);
  assert.match(wrangler, /\[triggers\]/);
  assert.match(wrangler, /crons\s*=\s*\[/);
});
