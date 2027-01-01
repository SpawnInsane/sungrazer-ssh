import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { DatabaseSync } from 'node:sqlite';
import { createHmac, randomBytes } from 'node:crypto';
import { createWorker } from '../src/index.js';
import { InMemoryStorage } from '../src/storage.js';
import { createD1Storage } from '../src/d1storage.js';
import { createMfaService } from '../src/mfa.js';
import { sha256hex } from '../src/util.js';

const BACKENDS = ['memory', 'd1'];
const DEFAULT_NOW = 1_700_000_000_000;
const IP = '198.51.100.80';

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
          return { id: 'bps_phase4', url: 'https://billing.stripe.com/p/session/phase4' };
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

function workerFor(ctx, envOverrides = {}) {
  const env = { ...ctx.env, ...envOverrides };
  return createWorker({
    env,
    storage: ctx.storage,
    email: ctx.email,
    now: ctx.clock,
    stripe: {
      billingPortal: {
        sessions: {
          create: async (params) => {
            ctx.stripeCalls.push(params);
            return { id: 'bps_phase4', url: 'https://billing.stripe.com/p/session/phase4' };
          }
        }
      }
    }
  });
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

function nextTotp(ctx, secret, advanceMs = 30_000) {
  ctx.clock.advance(advanceMs);
  return totp(secret, ctx.clock());
}

function extractToken(message) {
  const match = /Confirmation code: ([A-Za-z0-9_-]+)/.exec(message.text || '');
  assert.ok(match, 'enrollment email must carry a confirmation code');
  return match[1];
}

function extractResetToken(message) {
  const match = /reset\.html\?token=([A-Za-z0-9_-]+)/.exec(message.text || '');
  assert.ok(match, 'recovery email must carry a reset link');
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

async function deviceList(worker, token) {
  const res = await worker(request('/v1/auth/devices', { method: 'GET', token }));
  assert.equal(res.status, 200);
  return (await res.json()).devices;
}

async function seedPendingEnrollment(ctx, account) {
  const now = ctx.clock();
  const factor = {
    id: 'pending_factor_1',
    accountId: account.id,
    status: 'pending',
    secretCiphertext: 'v1.pending.pending',
    emailVerified: false,
    expiresAt: now + 600_000,
    createdAt: now,
    confirmedAt: null,
    lastUsedStep: null,
    version: 0,
    recoveryBatchId: null
  };
  const tokenHash = sha256hex('pending-email-token');
  const challenge = {
    tokenHash,
    factorId: factor.id,
    accountId: account.id,
    expiresAt: now + 600_000,
    createdAt: now,
    used: false
  };
  await ctx.storage.createMfaEnrollment(factor, challenge);
  return { factor, tokenHash };
}

function pendingChallengeUsed(ctx, tokenHash) {
  if (ctx.backend === 'd1') {
    const row = ctx.d1.db
      .prepare('SELECT used FROM mfa_email_challenges WHERE token_hash = ?')
      .get(tokenHash);
    return Boolean(row && row.used);
  }
  const row = ctx.storage.mfaEmailChallenges.get(tokenHash);
  return Boolean(row && row.used);
}

function recoveryRows(ctx, accountId) {
  if (ctx.backend === 'd1') {
    return ctx.d1.db
      .prepare('SELECT * FROM mfa_recovery_codes WHERE account_id = ?')
      .all(accountId);
  }
  return [...ctx.storage.mfaRecoveryCodes.values()].filter((code) => code.accountId === accountId);
}

for (const backend of BACKENDS) {
  test(`${backend}: revoke-others revokes only other devices for the account and is atomic`, async () => {
    const ctx = setup(backend);
    const accountA = await addAccount(ctx.storage, { id: 'acct_a', key: 'key-a', email: 'a@example.com' });
    const accountB = await addAccount(ctx.storage, { id: 'acct_b', key: 'key-b', email: 'b@example.com' });
    const mfaA = await enrollMfa(ctx, accountA);
    const mfaB = await enrollMfa(ctx, accountB);
    const a1 = await authorizeDevice(ctx, accountA, mfaA.secret, { name: 'A1' });
    const a2 = await authorizeDevice(ctx, accountA, mfaA.secret, { name: 'A2' });
    const a3 = await authorizeDevice(ctx, accountA, mfaA.secret, { name: 'A3' });
    const a4 = await authorizeDevice(ctx, accountA, mfaA.secret, { name: 'A4' });
    const b1 = await authorizeDevice(ctx, accountB, mfaB.secret, { name: 'B1' });

    const concurrent = await Promise.all([
      ctx.worker(request('/v1/auth/devices/revoke-others', { token: a1.deviceToken, body: {} })),
      ctx.worker(request('/v1/auth/devices/revoke-others', { token: a1.deviceToken, body: {} }))
    ]);
    for (const res of concurrent) {
      assert.equal(res.status, 200);
      assert.equal(res.headers.get('Cache-Control'), 'no-store');
    }
    const counts = await Promise.all(concurrent.map((res) => res.json()));
    assert.equal(counts.reduce((sum, item) => sum + item.revoked, 0), 3);
    for (const item of counts) assert.deepEqual(Object.keys(item), ['revoked']);

    // Caller survives; every other device for the same account is revoked.
    assert.deepEqual((await deviceList(ctx.worker, a1.deviceToken)).map((d) => d.id), [a1.deviceId]);
    for (const revoked of [a2, a3, a4]) {
      assert.equal((await ctx.worker(request('/v1/doc', { method: 'GET', token: revoked.deviceToken }))).status, 401);
    }
    // Another account's device is untouched.
    assert.deepEqual((await deviceList(ctx.worker, b1.deviceToken)).map((d) => d.id), [b1.deviceId]);

    const again = await ctx.worker(request('/v1/auth/devices/revoke-others', { token: a1.deviceToken, body: {} }));
    assert.equal(again.status, 200);
    assert.deepEqual(await again.json(), { revoked: 0 });
  });

  test(`${backend}: regenerate recovery codes invalidates the old set and returns new codes once`, async () => {
    const ctx = setup(backend);
    const account = await addAccount(ctx.storage);
    const enrolled = await enrollMfa(ctx, account);
    const device = await authorizeDevice(ctx, account, enrolled.secret, { name: 'Laptop' });
    const oldCodes = enrolled.confirmed.recoveryCodes;

    const fresh = nextTotp(ctx, enrolled.secret);
    const res = await ctx.worker(request('/v1/auth/mfa/recovery-codes', {
      token: device.deviceToken,
      body: { accountKey: account.key, code: fresh, kind: 'totp' }
    }));
    assert.equal(res.status, 200);
    assert.equal(res.headers.get('Cache-Control'), 'no-store');
    const data = await res.json();
    assert.deepEqual(Object.keys(data), ['recoveryCodes']);
    assert.equal(data.recoveryCodes.length, 10);
    assert.equal(new Set(data.recoveryCodes).size, 10);
    for (const oldCode of oldCodes) assert.equal(data.recoveryCodes.includes(oldCode), false);

    // Only account-scoped hashes are stored, never the raw codes.
    const rows = recoveryRows(ctx, account.id);
    assert.equal(rows.length, 10);
    const rawJson = JSON.stringify(rows);
    for (const code of data.recoveryCodes) {
      assert.equal(rawJson.includes(code), false);
      assert.match(JSON.stringify(rows.map((row) => row.codeHash || row.code_hash)), /[0-9a-f]{64}/);
    }

    // An old code no longer signs in, while a new code works once.
    const login = await ctx.worker(request('/v1/auth/login', { token: account.key }));
    assert.equal(login.status, 200);
    const challenge = (await login.json()).challenge;
    const oldAttempt = await ctx.worker(request('/v1/auth/login/verify', {
      body: { challenge, code: oldCodes[0], kind: 'recovery', name: 'Old code' }
    }));
    assert.equal(oldAttempt.status, 401);
    assert.equal((await oldAttempt.json()).error, 'invalid_code');
    const newAttempt = await ctx.worker(request('/v1/auth/login/verify', {
      body: { challenge, code: data.recoveryCodes[0], kind: 'recovery', name: 'New code' }
    }));
    assert.equal(newAttempt.status, 200);
    const replay = await issueDevice(ctx, account, enrolled.secret, {
      code: data.recoveryCodes[0],
      kind: 'recovery',
      name: 'Replay',
      advance: false
    });
    assert.equal(replay.res.status, 401);
    assert.equal((await replay.res.json()).error, 'invalid_code');
  });

  test(`${backend}: disable invalidates devices, challenges, pending enrollments, factor and recovery codes`, async () => {
    const ctx = setup(backend);
    const account = await addAccount(ctx.storage);
    const enrolled = await enrollMfa(ctx, account);
    const device1 = await authorizeDevice(ctx, account, enrolled.secret, { name: 'Laptop' });
    const device2 = await authorizeDevice(ctx, account, enrolled.secret, { name: 'Phone' });
    const outstanding = await ctx.worker(request('/v1/auth/login', { token: account.key }));
    const outstandingChallenge = (await outstanding.json()).challenge;
    const pending = await seedPendingEnrollment(ctx, account);
    await ctx.storage.createRecoveryToken({
      tokenHash: sha256hex('pending-reset-link'),
      accountId: account.id,
      expiresAt: ctx.clock() + 600_000,
      createdAt: ctx.clock()
    });

    const fresh = nextTotp(ctx, enrolled.secret);
    const res = await ctx.worker(request('/v1/auth/mfa/disable', {
      token: device1.deviceToken,
      body: { accountKey: account.key, code: fresh, kind: 'totp' }
    }));
    assert.equal(res.status, 200);
    assert.equal(res.headers.get('Cache-Control'), 'no-store');
    assert.deepEqual(await res.json(), { ok: true });

    // Every device, including the caller, is revoked.
    for (const device of [device1, device2]) {
      assert.equal((await ctx.worker(request('/v1/auth/devices', { method: 'GET', token: device.deviceToken }))).status, 401);
      assert.equal((await ctx.worker(request('/v1/doc', { method: 'GET', token: device.deviceToken }))).status, 401);
    }
    // Outstanding login challenges and pending enrollments are dead.
    ctx.clock.advance(30_000);
    const stale = await ctx.worker(request('/v1/auth/login/verify', {
      body: { challenge: outstandingChallenge, code: totp(enrolled.secret, ctx.clock()), kind: 'totp' }
    }));
    assert.equal(stale.status, 401);
    assert.equal((await ctx.storage.findMfaFactorById(pending.factor.id)).status, 'disabled');
    assert.equal(pendingChallengeUsed(ctx, pending.tokenHash), true);
    assert.equal(await ctx.storage.findActiveMfaFactor(account.id), null);
    assert.equal(recoveryRows(ctx, account.id).every((row) => Boolean(row.used)), true);
    assert.equal((await ctx.storage.findRecoveryToken(sha256hex('pending-reset-link'))).used, true);

    // MFA is off: the account key works again, and login reports not enrolled.
    assert.equal((await ctx.worker(request('/v1/doc', { method: 'GET', token: account.key }))).status, 404);
    const login = await ctx.worker(request('/v1/auth/login', { token: account.key }));
    assert.equal(login.status, 409);
    assert.equal((await login.json()).error, 'not_enrolled');
  });

  test(`${backend}: MFA management rejects wrong, replayed and cross-account step-up input`, async () => {
    const ctx = setup(backend);
    const accountA = await addAccount(ctx.storage, { id: 'acct_a', key: 'key-a', email: 'a@example.com' });
    const accountB = await addAccount(ctx.storage, { id: 'acct_b', key: 'key-b', email: 'b@example.com' });
    const mfaA = await enrollMfa(ctx, accountA);
    const mfaB = await enrollMfa(ctx, accountB);
    const deviceA = await authorizeDevice(ctx, accountA, mfaA.secret, { name: 'A laptop', ip: '198.51.100.81' });
    const deviceB = await authorizeDevice(ctx, accountB, mfaB.secret, { name: 'B laptop', ip: '198.51.100.82' });

    ctx.clock.advance(30_000);
    const fresh = totp(mfaA.secret, ctx.clock());
    const wrong = wrongTotp(mfaA.secret, ctx.clock());

    // Another account's key or device cannot step up account A.
    for (const attempt of [
      { token: deviceA.deviceToken, body: { accountKey: accountB.key, code: fresh, kind: 'totp' } },
      { token: deviceB.deviceToken, body: { accountKey: accountA.key, code: totp(mfaB.secret, ctx.clock()), kind: 'totp' } },
      { token: deviceA.deviceToken, body: { accountKey: accountA.key, code: totp(mfaB.secret, ctx.clock()), kind: 'totp' } }
    ]) {
      const res = await ctx.worker(request('/v1/auth/mfa/recovery-codes', attempt));
      assert.ok([401, 403].includes(res.status), `got ${res.status}`);
      assert.equal(res.headers.get('Cache-Control'), 'no-store');
    }
    assert.equal(recoveryRows(ctx, accountA.id).length, 10);
    assert.equal(recoveryRows(ctx, accountB.id).length, 10);

    // Wrong code and invalid kind do not consume the fresh TOTP step.
    const wrongRes = await ctx.worker(request('/v1/auth/mfa/recovery-codes', {
      token: deviceA.deviceToken,
      body: { accountKey: accountA.key, code: wrong, kind: 'totp' }
    }));
    assert.equal(wrongRes.status, 401);
    assert.equal((await wrongRes.json()).error, 'invalid_code');
    const badKind = await ctx.worker(request('/v1/auth/mfa/recovery-codes', {
      token: deviceA.deviceToken,
      body: { accountKey: accountA.key, code: fresh, kind: 'auto' }
    }));
    assert.equal(badKind.status, 400);
    assert.equal((await badKind.json()).error, 'invalid_request');

    // The same TOTP step still works after those failures.
    const ok = await ctx.worker(request('/v1/auth/mfa/recovery-codes', {
      token: deviceA.deviceToken,
      body: { accountKey: accountA.key, code: fresh, kind: 'totp' }
    }));
    assert.equal(ok.status, 200);
    const batch2 = (await ok.json()).recoveryCodes;

    // Replaying the consumed TOTP step fails with code_replayed.
    const replayTotp = await ctx.worker(request('/v1/auth/mfa/recovery-codes', {
      token: deviceA.deviceToken,
      body: { accountKey: accountA.key, code: fresh, kind: 'totp' }
    }));
    assert.equal(replayTotp.status, 409);
    assert.equal((await replayTotp.json()).error, 'code_replayed');

    // A recovery code works once and invalidates the rest of its batch.
    const byRecovery = await ctx.worker(request('/v1/auth/mfa/recovery-codes', {
      token: deviceA.deviceToken,
      body: { accountKey: accountA.key, code: batch2[0], kind: 'recovery' }
    }));
    assert.equal(byRecovery.status, 200);
    const batch3 = (await byRecovery.json()).recoveryCodes;
    assert.equal(batch3.includes(batch2[1]), false);
    const replayRecovery = await ctx.worker(request('/v1/auth/mfa/recovery-codes', {
      token: deviceA.deviceToken,
      body: { accountKey: accountA.key, code: batch2[0], kind: 'recovery' }
    }));
    assert.equal(replayRecovery.status, 401);
    assert.equal((await replayRecovery.json()).error, 'invalid_code');

    // Cross-account disable uses the calling device's account only.
    const crossDisable = await ctx.worker(request('/v1/auth/mfa/disable', {
      token: deviceB.deviceToken,
      body: { accountKey: accountA.key, code: batch2[1], kind: 'recovery' }
    }));
    assert.equal(crossDisable.status, 401);
    assert.equal((await ctx.storage.findActiveMfaFactor(accountA.id)).id, mfaA.confirmed.factorId);
    assert.equal((await ctx.storage.findActiveMfaFactor(accountB.id)).id, mfaB.confirmed.factorId);
  });

  test(`${backend}: MFA management rate limits apply per account`, async () => {
    const ctx = setup(backend, {
      MFA_MANAGE_ACCOUNT_LIMIT: '2',
      MFA_MANAGE_ACCOUNT_WINDOW_SECONDS: '900',
      MFA_MANAGE_IP_LIMIT: '100'
    });
    const account = await addAccount(ctx.storage);
    const enrolled = await enrollMfa(ctx, account);
    const device = await authorizeDevice(ctx, account, enrolled.secret, { name: 'Laptop' });
    const wrong = wrongTotp(enrolled.secret, ctx.clock());
    for (let i = 0; i < 2; i += 1) {
      const res = await ctx.worker(request('/v1/auth/mfa/recovery-codes', {
        token: device.deviceToken,
        body: { accountKey: account.key, code: wrong, kind: 'totp' }
      }));
      assert.equal(res.status, 401);
    }
    ctx.clock.advance(30_000);
    const limited = await ctx.worker(request('/v1/auth/mfa/recovery-codes', {
      token: device.deviceToken,
      body: { accountKey: account.key, code: totp(enrolled.secret, ctx.clock()), kind: 'totp' }
    }));
    assert.equal(limited.status, 429);
    assert.equal(limited.headers.get('Cache-Control'), 'no-store');
    assert.equal((await limited.json()).error, 'rate_limited');
  });

  test(`${backend}: flag off closes MFA management, MFA reset and billing without consuming material`, async () => {
    const ctx = setup(backend);
    const account = await addAccount(ctx.storage);
    const enrolled = await enrollMfa(ctx, account);
    const device = await authorizeDevice(ctx, account, enrolled.secret, { name: 'Laptop' });
    await ctx.storage.createRecoveryToken({
      tokenHash: sha256hex('flag-off-reset'),
      accountId: account.id,
      expiresAt: ctx.clock() + 600_000,
      createdAt: ctx.clock()
    });
    const disabled = workerFor(ctx, { MFA_ENABLED: 'false' });
    ctx.clock.advance(30_000);
    const fresh = totp(enrolled.secret, ctx.clock());

    for (const [path, body] of [
      ['/v1/auth/mfa/recovery-codes', { accountKey: account.key, code: fresh, kind: 'totp' }],
      ['/v1/auth/mfa/disable', { accountKey: account.key, code: fresh, kind: 'totp' }],
      ['/v1/auth/mfa/recovery-codes', '{not json']
    ]) {
      const res = await disabled(request(path, { token: device.deviceToken, body }));
      assert.equal(res.status, 403, `${path} should be closed while MFA is off`);
      assert.equal(res.headers.get('Cache-Control'), 'no-store');
      assert.equal((await res.json()).error, 'mfa_disabled');
    }
    assert.ok(await ctx.storage.findActiveMfaFactor(account.id));

    const reset = await disabled(request('/v1/account/reset', {
      body: { token: 'flag-off-reset', code: fresh, kind: 'totp' }
    }));
    assert.equal(reset.status, 403);
    assert.equal((await reset.json()).error, 'mfa_disabled');
    assert.equal((await ctx.storage.findRecoveryToken(sha256hex('flag-off-reset'))).used, false);
    assert.equal((await ctx.storage.findAccountById(account.id)).keyHash, account.keyHash);

    const portal = await disabled(request('/v1/billing/portal', {
      token: account.key,
      body: { code: fresh, kind: 'totp' }
    }));
    assert.equal(portal.status, 403);
    assert.equal((await portal.json()).error, 'mfa_disabled');
    assert.equal(ctx.stripeCalls.length, 0);

    const before = ctx.delivered.length;
    const recover = await disabled(request('/v1/account/recover', { body: { email: account.email } }));
    assert.equal(recover.status, 200);
    assert.equal((await recover.json()).ok, true);
    assert.equal(ctx.delivered.length, before, 'no reset email while MFA is disabled');
  });

  test(`${backend}: inactive accounts cannot change MFA settings`, async () => {
    const ctx = setup(backend);
    const account = await addAccount(ctx.storage);
    const enrolled = await enrollMfa(ctx, account);
    const device = await authorizeDevice(ctx, account, enrolled.secret, { name: 'Laptop' });
    await ctx.storage.updateAccount(account.id, { status: 'inactive' });
    ctx.clock.advance(30_000);
    for (const path of ['/v1/auth/mfa/recovery-codes', '/v1/auth/mfa/disable']) {
      const res = await ctx.worker(request(path, {
        token: device.deviceToken,
        body: { accountKey: account.key, code: totp(enrolled.secret, ctx.clock()), kind: 'totp' }
      }));
      assert.equal(res.status, 402);
      assert.equal((await res.json()).error, 'account_inactive');
    }
    assert.ok(await ctx.storage.findActiveMfaFactor(account.id));
  });

  test(`${backend}: MFA recovery email and TOTP reset lifecycle rotates key once, retains MFA`, async () => {
    const ctx = setup(backend);
    const account = await addAccount(ctx.storage);
    const enrolled = await enrollMfa(ctx, account);
    const device = await authorizeDevice(ctx, account, enrolled.secret, { name: 'Laptop' });
    await ctx.worker(request('/v1/doc', {
      method: 'PUT',
      token: device.deviceToken,
      headers: { 'If-None-Match': '*' },
      body: { state: 'kept' }
    }));

    const beforeEmails = ctx.delivered.length;
    const recover = await ctx.worker(request('/v1/account/recover', { body: { email: ' OWNER@example.com ' } }));
    assert.equal(recover.status, 200);
    assert.equal(ctx.delivered.length, beforeEmails + 1);
    const resetToken = extractResetToken(ctx.delivered.at(-1));
    const tokenHash = sha256hex(resetToken);

    // The emailed link alone never resets an MFA account or consumes the link.
    const noFactor = await ctx.worker(request('/v1/account/reset', {
      body: { token: resetToken }
    }));
    assert.equal(noFactor.status, 401);
    assert.equal((await noFactor.json()).error, 'mfa_code_required');
    assert.equal((await ctx.storage.findRecoveryToken(tokenHash)).used, false);

    // A fresh factor without the emailed link never resolves an account.
    ctx.clock.advance(30_000);
    const fresh = totp(enrolled.secret, ctx.clock());
    const noToken = await ctx.worker(request('/v1/account/reset', {
      body: { code: fresh, kind: 'totp' }
    }));
    assert.equal(noToken.status, 400);
    assert.equal((await ctx.storage.findAccountById(account.id)).keyHash, account.keyHash);

    // The account is resolved from the emailed token only. A foreign account
    // key is irrelevant; only a factor belonging to the token's account works.
    const foreign = await addAccount(ctx.storage, { id: 'acct_other', key: 'other-key', email: 'other@example.com' });
    const crossKey = await ctx.worker(request('/v1/account/reset', {
      body: { token: resetToken, accountKey: foreign.key, code: '123456', kind: 'totp' }
    }));
    assert.equal(crossKey.status, 401);
    assert.equal((await crossKey.json()).error, 'invalid_code');
    assert.equal((await ctx.storage.findRecoveryToken(tokenHash)).used, false);

    const wrongCode = await ctx.worker(request('/v1/account/reset', {
      body: { token: resetToken, code: wrongTotp(enrolled.secret, ctx.clock()), kind: 'totp' }
    }));
    assert.equal(wrongCode.status, 401);
    assert.equal((await wrongCode.json()).error, 'invalid_code');
    assert.equal((await ctx.storage.findRecoveryToken(tokenHash)).used, false);
    assert.equal((await ctx.storage.findAccountById(account.id)).keyHash, account.keyHash);
    assert.ok(await ctx.storage.findActiveMfaFactor(account.id));

    const pending = await seedPendingEnrollment(ctx, account);
    const valid = await ctx.worker(request('/v1/account/reset', {
      body: { token: resetToken, code: fresh, kind: 'totp' }
    }));
    assert.equal(valid.status, 200);
    assert.equal(valid.headers.get('Cache-Control'), 'no-store');
    const { accountKey: newKey } = await valid.json();
    assert.ok(newKey.length >= 40 && newKey !== account.key);
    const updated = await ctx.storage.findAccountById(account.id);
    assert.equal(updated.keyHash, sha256hex(newKey));
    assert.equal(updated.keyGeneration, 1);
    assert.equal((await ctx.storage.findRecoveryToken(tokenHash)).used, true);
    assert.equal((await ctx.storage.findMfaFactorById(pending.factor.id)).status, 'superseded');
    assert.equal(pendingChallengeUsed(ctx, pending.tokenHash), true);
    assert.ok(await ctx.storage.findActiveMfaFactor(account.id), 'MFA factor is retained');

    // Old device and old key are dead; the encrypted document was not deleted.
    assert.equal((await ctx.worker(request('/v1/auth/devices', { method: 'GET', token: device.deviceToken }))).status, 401);
    assert.equal((await ctx.worker(request('/v1/auth/login', { token: account.key }))).status, 401);

    // The new key can sign in with the next TOTP step and still reads the doc.
    const login = await ctx.worker(request('/v1/auth/login', { token: newKey }));
    assert.equal(login.status, 200);
    const challenge = (await login.json()).challenge;
    ctx.clock.advance(30_000);
    const verify = await ctx.worker(request('/v1/auth/login/verify', {
      body: { challenge, code: totp(enrolled.secret, ctx.clock()), kind: 'totp', name: 'After reset' }
    }));
    assert.equal(verify.status, 200);
    const nextDevice = await verify.json();
    const doc = await ctx.worker(request('/v1/doc', { method: 'GET', token: nextDevice.deviceToken }));
    assert.equal(doc.status, 200);
    assert.deepEqual(await doc.json(), { state: 'kept' });

    // The emailed link is single-use even with a fresh valid code.
    ctx.clock.advance(30_000);
    const replay = await ctx.worker(request('/v1/account/reset', {
      body: {
        token: resetToken,
        code: totp(enrolled.secret, ctx.clock()),
        kind: 'totp'
      }
    }));
    assert.equal(replay.status, 400);
  });

  test(`${backend}: lost authenticator reset works with one MFA recovery code and retains the rest`, async () => {
    const ctx = setup(backend);
    const account = await addAccount(ctx.storage);
    const enrolled = await enrollMfa(ctx, account);
    const codes = enrolled.confirmed.recoveryCodes;
    await ctx.storage.createRecoveryToken({
      tokenHash: sha256hex('recovery-reset-token'),
      accountId: account.id,
      expiresAt: ctx.clock() + 600_000,
      createdAt: ctx.clock()
    });

    const wrong = await ctx.worker(request('/v1/account/reset', {
      body: { token: 'recovery-reset-token', code: wrongTotp(enrolled.secret, ctx.clock()), kind: 'totp' }
    }));
    assert.equal(wrong.status, 401);
    assert.equal((await wrong.json()).error, 'invalid_code');
    assert.equal((await ctx.storage.findRecoveryToken(sha256hex('recovery-reset-token'))).used, false);

    const res = await ctx.worker(request('/v1/account/reset', {
      body: { token: 'recovery-reset-token', code: codes[0], kind: 'recovery' }
    }));
    assert.equal(res.status, 200);
    assert.equal(res.headers.get('Cache-Control'), 'no-store');
    const { accountKey: newKey } = await res.json();
    const accountRow = await ctx.storage.findAccountById(account.id);
    assert.equal(accountRow.keyHash, sha256hex(newKey));
    assert.equal(accountRow.keyGeneration, 1);
    assert.ok(await ctx.storage.findActiveMfaFactor(account.id));
    assert.equal((await ctx.storage.findRecoveryToken(sha256hex('recovery-reset-token'))).used, true);

    // The used recovery code cannot sign in, but the next unused code can.
    const login = await ctx.worker(request('/v1/auth/login', { token: newKey }));
    assert.equal(login.status, 200);
    const challenge = (await login.json()).challenge;
    const usedCode = await ctx.worker(request('/v1/auth/login/verify', {
      body: { challenge, code: codes[0], kind: 'recovery', name: 'Replay' }
    }));
    assert.equal(usedCode.status, 401);
    assert.equal((await usedCode.json()).error, 'invalid_code');
    const nextCode = await ctx.worker(request('/v1/auth/login/verify', {
      body: { challenge, code: codes[1], kind: 'recovery', name: 'Recovered device' }
    }));
    assert.equal(nextCode.status, 200);
    const device = await nextCode.json();
    assert.equal((await ctx.worker(request('/v1/doc', { method: 'GET', token: device.deviceToken }))).status, 404);
  });

  test(`${backend}: billing portal step-up works with TOTP and recovery codes, including inactive accounts`, async () => {
    const ctx = setup(backend);
    const account = await addAccount(ctx.storage);
    const enrolled = await enrollMfa(ctx, account);
    const other = await addAccount(ctx.storage, { id: 'acct_other', key: 'other-key', email: 'other@example.com' });
    const mfaOther = await enrollMfa(ctx, other);
    await ctx.storage.createStripeSubscription({
      id: 'sub_phase4',
      accountId: account.id,
      customerId: 'cus_phase4',
      status: 'active'
    });

    // No code, wrong code and cross-account code never call Stripe.
    const noCode = await ctx.worker(request('/v1/billing/portal', { token: account.key }));
    assert.equal(noCode.status, 401);
    assert.equal((await noCode.json()).error, 'mfa_code_required');
    ctx.clock.advance(30_000);
    const current = totp(enrolled.secret, ctx.clock());
    const wrong = await ctx.worker(request('/v1/billing/portal', {
      token: account.key,
      body: { code: wrongTotp(enrolled.secret, ctx.clock()), kind: 'totp' }
    }));
    assert.equal(wrong.status, 401);
    assert.equal((await wrong.json()).error, 'invalid_code');
    const cross = await ctx.worker(request('/v1/billing/portal', {
      token: account.key,
      body: { code: totp(mfaOther.secret, ctx.clock()), kind: 'totp' }
    }));
    assert.equal(cross.status, 401);
    assert.equal((await cross.json()).error, 'invalid_code');
    assert.equal(ctx.stripeCalls.length, 0);

    const valid = await ctx.worker(request('/v1/billing/portal', {
      token: account.key,
      body: { code: current, kind: 'totp' }
    }));
    assert.equal(valid.status, 200);
    assert.equal(valid.headers.get('Cache-Control'), 'no-store');
    assert.equal((await valid.json()).url, 'https://billing.stripe.com/p/session/phase4');
    assert.equal(ctx.stripeCalls.length, 1);
    assert.equal(ctx.stripeCalls[0].customer, 'cus_phase4');
    assert.equal(ctx.stripeCalls[0].return_url, 'https://example.com/billing.html');

    const replay = await ctx.worker(request('/v1/billing/portal', {
      token: account.key,
      body: { code: current, kind: 'totp' }
    }));
    assert.equal(replay.status, 409);
    assert.equal((await replay.json()).error, 'code_replayed');
    assert.equal(ctx.stripeCalls.length, 1);

    // A lapsed MFA subscriber can still step up and reach billing to fix card.
    await ctx.storage.updateAccount(account.id, { status: 'inactive' });
    const next = nextTotp(ctx, enrolled.secret);
    const inactive = await ctx.worker(request('/v1/billing/portal', {
      token: account.key,
      body: { code: next, kind: 'totp' }
    }));
    assert.equal(inactive.status, 200);
    assert.equal(ctx.stripeCalls.length, 2);

    // A recovery code also works for step-up and is single-use.
    const recoveryCode = enrolled.confirmed.recoveryCodes[0];
    const byRecovery = await ctx.worker(request('/v1/billing/portal', {
      token: account.key,
      body: { code: recoveryCode, kind: 'recovery' }
    }));
    assert.equal(byRecovery.status, 200);
    assert.equal(ctx.stripeCalls.length, 3);
    const reuse = await ctx.worker(request('/v1/billing/portal', {
      token: account.key,
      body: { code: recoveryCode, kind: 'recovery' }
    }));
    assert.equal(reuse.status, 401);
    assert.equal((await reuse.json()).error, 'invalid_code');
    assert.equal(ctx.stripeCalls.length, 3);

    // Non-MFA billing still works without a body, even while MFA is enabled.
    const plain = await addAccount(ctx.storage, { id: 'acct_plain', key: 'plain-key', email: 'plain@example.com' });
    await ctx.storage.createStripeSubscription({
      id: 'sub_plain',
      accountId: plain.id,
      customerId: 'cus_plain',
      status: 'active'
    });
    const legacy = await ctx.worker(request('/v1/billing/portal', { token: plain.key, body: undefined }));
    assert.equal(legacy.status, 200);
    assert.equal(ctx.stripeCalls.at(-1).customer, 'cus_plain');
  });

  test(`${backend}: reset step-up rate limit does not consume the emailed link`, async () => {
    const ctx = setup(backend, {
      MFA_STEPUP_ACCOUNT_LIMIT: '2',
      MFA_STEPUP_ACCOUNT_WINDOW_SECONDS: '900',
      MFA_STEPUP_IP_LIMIT: '100'
    });
    const account = await addAccount(ctx.storage);
    const enrolled = await enrollMfa(ctx, account);
    await ctx.storage.createRecoveryToken({
      tokenHash: sha256hex('rate-reset-token'),
      accountId: account.id,
      expiresAt: ctx.clock() + 600_000,
      createdAt: ctx.clock()
    });
    ctx.clock.advance(30_000);
    const wrong = wrongTotp(enrolled.secret, ctx.clock());
    for (let i = 0; i < 2; i += 1) {
      const res = await ctx.worker(request('/v1/account/reset', {
        body: { token: 'rate-reset-token', code: wrong, kind: 'totp' }
      }));
      assert.equal(res.status, 401);
    }
    const limited = await ctx.worker(request('/v1/account/reset', {
      body: {
        token: 'rate-reset-token',
        code: totp(enrolled.secret, ctx.clock()),
        kind: 'totp'
      }
    }));
    assert.equal(limited.status, 429);
    assert.equal(limited.headers.get('Cache-Control'), 'no-store');
    assert.equal((await ctx.storage.findRecoveryToken(sha256hex('rate-reset-token'))).used, false);
    assert.equal((await ctx.storage.findAccountById(account.id)).keyHash, account.keyHash);
  });

  test(`${backend}: concurrent reset and disable consume one-time material and rotate once`, async () => {
    // Concurrent reset with the same TOTP step: exactly one success.
    {
      const ctx = setup(backend);
      const account = await addAccount(ctx.storage);
      const enrolled = await enrollMfa(ctx, account);
      const device = await authorizeDevice(ctx, account, enrolled.secret, { name: 'Laptop' });
      await ctx.storage.createRecoveryToken({
        tokenHash: sha256hex('concurrent-totp-token'),
        accountId: account.id,
        expiresAt: ctx.clock() + 600_000,
        createdAt: ctx.clock()
      });
      const fresh = nextTotp(ctx, enrolled.secret);
      const body = { token: 'concurrent-totp-token', code: fresh, kind: 'totp' };
      const responses = await Promise.all([
        ctx.worker(request('/v1/account/reset', { body })),
        ctx.worker(request('/v1/account/reset', { body }))
      ]);
      const statuses = responses.map((res) => res.status).sort();
      assert.deepEqual(statuses, [200, 409]);
      const updated = await ctx.storage.findAccountById(account.id);
      assert.equal(updated.keyGeneration, 1);
      assert.equal((await ctx.storage.findRecoveryToken(sha256hex('concurrent-totp-token'))).used, true);
      assert.ok(await ctx.storage.findActiveMfaFactor(account.id));
      // Devices are invalidated by the winning rotation.
      assert.equal((await ctx.worker(request('/v1/auth/devices', { method: 'GET', token: device.deviceToken }))).status, 401);
    }

    // Concurrent reset with the same recovery code: exactly one success.
    {
      const ctx = setup(backend);
      const account = await addAccount(ctx.storage);
      const enrolled = await enrollMfa(ctx, account);
      await ctx.storage.createRecoveryToken({
        tokenHash: sha256hex('concurrent-recovery-token'),
        accountId: account.id,
        expiresAt: ctx.clock() + 600_000,
        createdAt: ctx.clock()
      });
      const body = {
        token: 'concurrent-recovery-token',
        code: enrolled.confirmed.recoveryCodes[0],
        kind: 'recovery'
      };
      const responses = await Promise.all([
        ctx.worker(request('/v1/account/reset', { body })),
        ctx.worker(request('/v1/account/reset', { body }))
      ]);
      assert.deepEqual(responses.map((res) => res.status).sort(), [200, 401]);
      assert.equal((await ctx.storage.findAccountById(account.id)).keyGeneration, 1);
      assert.equal(recoveryRows(ctx, account.id).filter((row) => Boolean(row.used)).length, 1);
    }

    // Concurrent reset with two different valid factors on one link: the link
    // is consumed atomically and the key rotates exactly once.
    {
      const ctx = setup(backend);
      const account = await addAccount(ctx.storage);
      const enrolled = await enrollMfa(ctx, account);
      await ctx.storage.createRecoveryToken({
        tokenHash: sha256hex('concurrent-mixed-token'),
        accountId: account.id,
        expiresAt: ctx.clock() + 600_000,
        createdAt: ctx.clock()
      });
      const fresh = nextTotp(ctx, enrolled.secret);
      const responses = await Promise.all([
        ctx.worker(request('/v1/account/reset', {
          body: { token: 'concurrent-mixed-token', code: fresh, kind: 'totp' }
        })),
        ctx.worker(request('/v1/account/reset', {
          body: {
            token: 'concurrent-mixed-token',
            code: enrolled.confirmed.recoveryCodes[0],
            kind: 'recovery'
          }
        }))
      ]);
      const statuses = responses.map((res) => res.status).sort();
      assert.equal(statuses[0], 200);
      assert.ok([400, 409].includes(statuses[1]), `unexpected losing status ${statuses[1]}`);
      assert.equal((await ctx.storage.findAccountById(account.id)).keyGeneration, 1);
      assert.equal((await ctx.storage.findRecoveryToken(sha256hex('concurrent-mixed-token'))).used, true);
    }

    // Concurrent disable with the same recovery code: exactly one success.
    {
      const ctx = setup(backend);
      const account = await addAccount(ctx.storage);
      const enrolled = await enrollMfa(ctx, account);
      const device1 = await authorizeDevice(ctx, account, enrolled.secret, { name: 'Laptop' });
      const device2 = await authorizeDevice(ctx, account, enrolled.secret, { name: 'Phone' });
      const body = {
        accountKey: account.key,
        code: enrolled.confirmed.recoveryCodes[0],
        kind: 'recovery'
      };
      const responses = await Promise.all([
        ctx.worker(request('/v1/auth/mfa/disable', { token: device1.deviceToken, body })),
        ctx.worker(request('/v1/auth/mfa/disable', { token: device2.deviceToken, body }))
      ]);
      // Both requests may authenticate before either revokes the other; the
      // recovery code itself is consumed exactly once.
      const statuses = responses.map((res) => res.status).sort();
      assert.deepEqual(statuses, [200, 401]);
      assert.equal(await ctx.storage.findActiveMfaFactor(account.id), null);
      for (const device of [device1, device2]) {
        assert.equal((await ctx.worker(request('/v1/auth/devices', { method: 'GET', token: device.deviceToken }))).status, 401);
      }
    }
  });
}

test('hosted reset, recover and billing forms collect MFA step-up fields safely', async () => {
  const env = baseEnv();
  const storage = new InMemoryStorage();
  const worker = createWorker({ env, storage });

  const reset = await worker(new Request('https://example.com/reset.html'));
  assert.equal(reset.status, 200);
  const resetHtml = await reset.text();
  for (const expected of [
    'id="code"',
    'id="kind"',
    'type="password"',
    'autocomplete="off"',
    'value="totp"',
    'value="recovery"',
    'MFA recovery code',
    'Multi-factor authentication stays on after this reset',
    'does not use up the link',
    'old account key is not needed'
  ]) {
    assert.ok(resetHtml.includes(expected), `reset.html should include ${expected}`);
  }
  assert.equal(resetHtml.includes('id="account-key"'), false, 'reset.html must not require the old account key');
  assert.equal(resetHtml.toLowerCase().includes('clipboard.write'), false);

  const billing = await worker(new Request('https://billing.sungrazer.dev/billing.html'));
  assert.equal(billing.status, 200);
  const billingHtml = await billing.text();
  for (const expected of [
    'id="account-key"',
    'id="mfa-code"',
    'id="mfa-kind"',
    'type="password"',
    'autocomplete="off"',
    'MFA recovery code',
    'separate from MFA recovery codes',
    'not protected by Sungrazer Sync multi-factor authentication'
  ]) {
    assert.ok(billingHtml.includes(expected), `billing.html should include ${expected}`);
  }
  assert.equal(billingHtml.toLowerCase().includes('clipboard.write'), false);

  const recover = await worker(new Request('https://example.com/recover.html'));
  assert.equal(recover.status, 200);
  const recoverHtml = await recover.text();
  assert.ok(recoverHtml.includes('Email alone cannot reset an MFA-protected account'));
  assert.ok(recoverHtml.includes('does not restore your encrypted sync file'));
  assert.ok(recoverHtml.includes('old account key is not needed'));

  // Inline scripts must at least parse cleanly.
  for (const html of [resetHtml, billingHtml, recoverHtml]) {
    assertInlineScriptsParse(html);
  }
});

function assertInlineScriptsParse(html) {
  const scripts = [...html.matchAll(/<script\s*>([\s\S]*?)<\/script\s*>/gi)];
  assert.ok(scripts.length, 'missing inline script');
  for (const [, source] of scripts) new Function(source);
}

test('inline syntax checks include mixed-case tags and require a script', () => {
  assertInlineScriptsParse('<SCRIPT>0</sCrIpT>');
  assert.throws(() => assertInlineScriptsParse('<script>0</script><ScRiPt>const =</SCRIPT>'), SyntaxError);
  assert.throws(() => assertInlineScriptsParse('<main></main>'), /missing inline script/);
});
