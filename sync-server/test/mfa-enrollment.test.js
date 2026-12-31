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
const IP = '198.51.100.60';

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
    MFA_ENROLL_ACCOUNT_LIMIT: '100',
    MFA_ENROLL_ACCOUNT_WINDOW_SECONDS: '3600',
    MFA_ENROLL_IP_LIMIT: '100',
    MFA_ENROLL_IP_WINDOW_SECONDS: '3600',
    MFA_VERIFY_ACCOUNT_LIMIT: '100',
    MFA_VERIFY_ACCOUNT_WINDOW_SECONDS: '900',
    MFA_VERIFY_IP_LIMIT: '100',
    MFA_VERIFY_IP_WINDOW_SECONDS: '900',
    MFA_LOGIN_ACCOUNT_LIMIT: '100',
    MFA_LOGIN_ACCOUNT_WINDOW_SECONDS: '900',
    MFA_LOGIN_IP_LIMIT: '100',
    MFA_LOGIN_IP_WINDOW_SECONDS: '900',
    MFA_LOGIN_CHALLENGE_TTL_SECONDS: '300',
    MFA_LOGIN_MAX_CHALLENGES: '10',
    MFA_DEVICE_TTL_SECONDS: '86400',
    MFA_MAX_DEVICES: '10',
    ...overrides
  };
}

function setup(backend = 'memory', envOverrides = {}, options = {}) {
  const clock = options.clock || makeClock();
  const delivered = [];
  const email = options.email || {
    async send(message) {
      delivered.push(message);
    }
  };
  const d1 = backend === 'd1' ? createSqliteD1() : null;
  const storage = backend === 'd1' ? createD1Storage(d1) : new InMemoryStorage();
  const env = baseEnv(envOverrides);
  const service = createMfaService({ env, storage, email, now: clock });
  const worker = createWorker({ env, storage, email, now: clock });
  return { backend, clock, delivered, email, d1, storage, env, service, worker };
}

function workerFor(ctx, envOverrides = {}) {
  const env = { ...ctx.env, ...envOverrides };
  return createWorker({ env, storage: ctx.storage, email: ctx.email, now: ctx.clock });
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
  assert.ok(match, 'enrollment email must carry a copyable confirmation code');
  return match[1];
}

function enrollRequest(path, key, body, ip = IP) {
  const headers = { 'CF-Connecting-IP': ip };
  if (key !== undefined) headers.Authorization = `Bearer ${key}`;
  if (body !== undefined) headers['Content-Type'] = 'application/json';
  return new Request(`https://example.com${path}`, {
    method: 'POST',
    headers,
    body: body === undefined ? undefined : typeof body === 'string' ? body : JSON.stringify(body)
  });
}

function loginRequest(key, ip = IP) {
  return new Request('https://example.com/v1/auth/login', {
    method: 'POST',
    headers: { Authorization: `Bearer ${key}`, 'CF-Connecting-IP': ip }
  });
}

function verifyRequest(body, ip = IP) {
  return new Request('https://example.com/v1/auth/login/verify', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'CF-Connecting-IP': ip },
    body: JSON.stringify(body)
  });
}

function docRequest(token, init = {}) {
  return new Request('https://example.com/v1/doc', {
    ...init,
    headers: { Authorization: `Bearer ${token}`, ...(init.headers || {}) }
  });
}

function putDocRequest(token, body) {
  return docRequest(token, {
    method: 'PUT',
    headers: { 'Content-Type': 'application/json', 'If-None-Match': '*' },
    body: JSON.stringify(body)
  });
}

function devicesRequest(token) {
  return new Request('https://example.com/v1/auth/devices', {
    headers: { Authorization: `Bearer ${token}` }
  });
}

function deviceCount(ctx, accountId) {
  if (ctx.backend === 'd1') {
    return Number(
      ctx.d1.db
        .prepare('SELECT COUNT(*) AS count FROM authorized_devices WHERE account_id = ?')
        .get(accountId).count
    );
  }
  return [...ctx.storage.devices.values()].filter((device) => device.accountId === accountId).length;
}

async function expectError(res, status, code) {
  assert.equal(res.status, status, `expected ${status}, got ${res.status}`);
  assert.equal(res.headers.get('Cache-Control'), 'no-store');
  assert.deepEqual(await res.json(), { error: code });
}

async function startEnrollmentViaRoute(ctx, key) {
  const res = await ctx.worker(enrollRequest('/v1/auth/enroll/start', key, {}));
  assert.equal(res.status, 200, `enroll/start expected 200, got ${res.status}`);
  const data = await res.json();
  const token = extractToken(ctx.delivered.at(-1));
  return { ...data, token };
}

for (const backend of BACKENDS) {
  test(`${backend}: route enrollment lifecycle returns only contract fields and never auto-logs-in`, async () => {
    const ctx = setup(backend);
    const account = await addAccount(ctx.storage);

    // POST /v1/auth/enroll/start -> { enrollmentId } only; emails a copyable token.
    const startRes = await ctx.worker(enrollRequest('/v1/auth/enroll/start', account.key, {}));
    assert.equal(startRes.status, 200);
    assert.equal(startRes.headers.get('Cache-Control'), 'no-store');
    const started = await startRes.json();
    assert.deepEqual(Object.keys(started), ['enrollmentId']);
    assert.match(started.enrollmentId, /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/);
    assert.equal(ctx.delivered.length, 1);
    const message = ctx.delivered[0];
    assert.equal(message.to, account.email);
    assert.equal(message.subject, 'Confirm your Sungrazer Sync MFA email');
    const token = extractToken(message);
    assert.ok(token.length >= 40);
    assert.equal(message.text.includes('Confirmation code: ' + token), true);
    assert.equal(message.text.includes('The code works once'), true);

    // The start response and the email never carry the authenticator secret.
    assert.equal(JSON.stringify(started).includes('secret'), false);
    assert.equal(message.text.includes('secret'), false);
    let factor = await ctx.storage.findMfaFactorById(started.enrollmentId);
    assert.equal(factor.status, 'pending');
    assert.equal(factor.emailVerified, false);
    assert.match(factor.secretCiphertext, /^v1\.[A-Za-z0-9_-]{16}\.[A-Za-z0-9_-]+$/);
    assert.equal(await deviceCount(ctx, account.id), 0);

    // Confirming before the email token is exchanged is rejected.
    await expectError(
      await ctx.worker(enrollRequest('/v1/auth/enroll/confirm', account.key, {
        enrollmentId: started.enrollmentId,
        code: '123456'
      })),
      400,
      'email_not_verified'
    );

    // A wrong email token does not reveal the secret or consume the challenge.
    await expectError(
      await ctx.worker(enrollRequest('/v1/auth/enroll/email', account.key, {
        enrollmentId: started.enrollmentId,
        token: 'definitely-wrong-token'
      })),
      400,
      'invalid_challenge'
    );

    // POST /v1/auth/enroll/email -> { secret } base32, exactly once.
    const emailRes = await ctx.worker(enrollRequest('/v1/auth/enroll/email', account.key, {
      enrollmentId: started.enrollmentId,
      token
    }));
    assert.equal(emailRes.status, 200);
    assert.equal(emailRes.headers.get('Cache-Control'), 'no-store');
    const emailBody = await emailRes.json();
    assert.deepEqual(Object.keys(emailBody), ['secret']);
    assert.match(emailBody.secret, /^[A-Z2-7]{32}$/);
    assert.equal(message.text.includes(emailBody.secret), false, 'email must not reveal the TOTP secret');
    factor = await ctx.storage.findMfaFactorById(started.enrollmentId);
    assert.equal(factor.emailVerified, true);
    assert.equal(factor.status, 'pending');
    await expectError(
      await ctx.worker(enrollRequest('/v1/auth/enroll/email', account.key, {
        enrollmentId: started.enrollmentId,
        token
      })),
      400,
      'invalid_challenge'
    );

    // A wrong authenticator code leaves the enrollment pending.
    await expectError(
      await ctx.worker(enrollRequest('/v1/auth/enroll/confirm', account.key, {
        enrollmentId: started.enrollmentId,
        code: wrongTotp(emailBody.secret, ctx.clock())
      })),
      401,
      'invalid_code'
    );
    factor = await ctx.storage.findMfaFactorById(started.enrollmentId);
    assert.equal(factor.status, 'pending');

    // POST /v1/auth/enroll/confirm -> { recoveryCodes } only; no device is issued.
    const confirmCode = totp(emailBody.secret, ctx.clock());
    const confirmRes = await ctx.worker(enrollRequest('/v1/auth/enroll/confirm', account.key, {
      enrollmentId: started.enrollmentId,
      code: confirmCode
    }));
    assert.equal(confirmRes.status, 200);
    assert.equal(confirmRes.headers.get('Cache-Control'), 'no-store');
    const confirmed = await confirmRes.json();
    assert.deepEqual(Object.keys(confirmed), ['recoveryCodes']);
    assert.equal(confirmed.recoveryCodes.length, 10);
    assert.equal(new Set(confirmed.recoveryCodes).size, 10);
    for (const code of confirmed.recoveryCodes) {
      assert.match(code, /^[A-Z2-7]{4}(-[A-Z2-7]{4}){5}-[A-Z2-7]{2}$/);
    }
    assert.equal(await deviceCount(ctx, account.id), 0, 'confirmation must not auto-log-in');
    assert.equal((await ctx.worker(docRequest(account.key))).status, 401);
    assert.equal(ctx.delivered.length, 2, 'enrollment confirmation plus the MFA-enabled security notification');
    assert.equal(ctx.delivered[1].to, account.email);
    assert.match(ctx.delivered[1].text, /Multi-factor authentication was enabled\./);

    // A confirmed account cannot restart or replay enrollment material.
    await expectError(
      await ctx.worker(enrollRequest('/v1/auth/enroll/start', account.key, {})),
      409,
      'already_enrolled'
    );
    await expectError(
      await ctx.worker(enrollRequest('/v1/auth/enroll/email', account.key, {
        enrollmentId: started.enrollmentId,
        token
      })),
      409,
      'already_enrolled'
    );
    await expectError(
      await ctx.worker(enrollRequest('/v1/auth/enroll/confirm', account.key, {
        enrollmentId: started.enrollmentId,
        code: confirmCode
      })),
      409,
      'already_enrolled'
    );
    assert.equal(ctx.delivered.length, 2, 'no further enrollment email');

    // The confirm code was consumed: the first login needs the next fresh code.
    const loginRes = await ctx.worker(loginRequest(account.key));
    assert.equal(loginRes.status, 200);
    assert.equal(loginRes.headers.get('Cache-Control'), 'no-store');
    const login = await loginRes.json();
    await expectError(
      await ctx.worker(verifyRequest({ challenge: login.challenge, code: confirmCode, kind: 'totp', name: 'Laptop' })),
      409,
      'code_replayed'
    );
    ctx.clock.advance(30_000);
    const totpRes = await ctx.worker(verifyRequest({
      challenge: login.challenge,
      code: totp(emailBody.secret, ctx.clock()),
      kind: 'totp',
      name: 'Laptop'
    }));
    assert.equal(totpRes.status, 200);
    assert.equal(totpRes.headers.get('Cache-Control'), 'no-store');
    const totpDevice = await totpRes.json();
    assert.ok(totpDevice.deviceToken.length >= 40);
    assert.equal(totpDevice.name, 'Laptop');
    assert.equal((await ctx.worker(putDocRequest(totpDevice.deviceToken, { enrolled: true }))).status, 204);
    assert.deepEqual(await (await ctx.worker(docRequest(totpDevice.deviceToken))).json(), { enrolled: true });

    // Login with a recovery code issues a separate device token.
    const secondLogin = await (await ctx.worker(loginRequest(account.key))).json();
    const recoveryRes = await ctx.worker(verifyRequest({
      challenge: secondLogin.challenge,
      code: confirmed.recoveryCodes[0],
      kind: 'recovery',
      name: 'Recovery device'
    }));
    assert.equal(recoveryRes.status, 200);
    assert.equal(recoveryRes.headers.get('Cache-Control'), 'no-store');
    const recoveryDevice = await recoveryRes.json();
    assert.ok(recoveryDevice.deviceToken.length >= 40);
    assert.notEqual(recoveryDevice.deviceToken, totpDevice.deviceToken);
    assert.equal(recoveryDevice.name, 'Recovery device');

    // The used recovery code cannot be replayed on another login.
    const thirdLogin = await (await ctx.worker(loginRequest(account.key))).json();
    await expectError(
      await ctx.worker(verifyRequest({
        challenge: thirdLogin.challenge,
        code: confirmed.recoveryCodes[0],
        kind: 'recovery'
      })),
      401,
      'invalid_code'
    );

    const listRes = await ctx.worker(devicesRequest(recoveryDevice.deviceToken));
    assert.equal(listRes.status, 200);
    assert.equal(listRes.headers.get('Cache-Control'), 'no-store');
    const list = await listRes.json();
    assert.equal(list.devices.length, 2);
    assert.equal(list.devices.filter((device) => device.current).length, 1);
    assert.equal(JSON.stringify(list).includes('secret'), false);
  });

  test(`${backend}: stale enrollment material cannot reach other flows or credentials`, async () => {
    const ctx = setup(backend);
    const accountA = await addAccount(ctx.storage, { id: 'acct_a', key: 'key-a', email: 'a@example.com' });
    const accountB = await addAccount(ctx.storage, { id: 'acct_b', key: 'key-b', email: 'b@example.com' });

    const first = await startEnrollmentViaRoute(ctx, accountA.key);
    ctx.clock.advance(1000);
    const second = await startEnrollmentViaRoute(ctx, accountA.key);
    assert.notEqual(first.enrollmentId, second.enrollmentId);
    assert.notEqual(first.token, second.token);

    // Superseded enrollment: its id and token no longer work in any combination.
    await expectError(
      await ctx.worker(enrollRequest('/v1/auth/enroll/email', accountA.key, {
        enrollmentId: first.enrollmentId,
        token: first.token
      })),
      409,
      'invalid_enrollment'
    );
    await expectError(
      await ctx.worker(enrollRequest('/v1/auth/enroll/email', accountA.key, {
        enrollmentId: second.enrollmentId,
        token: first.token
      })),
      400,
      'invalid_challenge'
    );
    await expectError(
      await ctx.worker(enrollRequest('/v1/auth/enroll/email', accountA.key, {
        enrollmentId: first.enrollmentId,
        token: second.token
      })),
      409,
      'invalid_enrollment'
    );
    await expectError(
      await ctx.worker(enrollRequest('/v1/auth/enroll/confirm', accountA.key, {
        enrollmentId: first.enrollmentId,
        code: '123456'
      })),
      409,
      'invalid_enrollment'
    );

    // The email token is bound to its account: another account key is refused.
    await expectError(
      await ctx.worker(enrollRequest('/v1/auth/enroll/email', accountB.key, {
        enrollmentId: second.enrollmentId,
        token: second.token
      })),
      404,
      'enrollment_not_found'
    );
    await expectError(
      await ctx.worker(enrollRequest('/v1/auth/enroll/confirm', accountB.key, {
        enrollmentId: second.enrollmentId,
        code: '123456'
      })),
      404,
      'enrollment_not_found'
    );

    // The emailed enrollment token is not a Bearer credential or a login challenge.
    await expectError(await ctx.worker(loginRequest(second.token)), 401, 'unauthorized');
    assert.equal((await ctx.worker(docRequest(second.token))).status, 401);
    await expectError(
      await ctx.worker(verifyRequest({ challenge: second.token, code: '123456', kind: 'totp' })),
      401,
      'invalid_challenge'
    );

    // Finish account A's enrollment through the routes.
    const emailRes = await ctx.worker(enrollRequest('/v1/auth/enroll/email', accountA.key, {
      enrollmentId: second.enrollmentId,
      token: second.token
    }));
    assert.equal(emailRes.status, 200);
    const { secret } = await emailRes.json();
    const confirmRes = await ctx.worker(enrollRequest('/v1/auth/enroll/confirm', accountA.key, {
      enrollmentId: second.enrollmentId,
      code: totp(secret, ctx.clock())
    }));
    assert.equal(confirmRes.status, 200);
    const { recoveryCodes } = await confirmRes.json();
    assert.equal(recoveryCodes.length, 10);
    ctx.clock.advance(30_000);

    // Issue an authorized device for account A.
    const challengeA = (await (await ctx.worker(loginRequest(accountA.key))).json()).challenge;
    const deviceA = await (await ctx.worker(verifyRequest({
      challenge: challengeA,
      code: totp(secret, ctx.clock()),
      kind: 'totp',
      name: 'Laptop'
    }))).json();
    assert.ok(deviceA.deviceToken.length >= 40);

    // Device tokens are not accepted on enrollment routes.
    await expectError(await ctx.worker(enrollRequest('/v1/auth/enroll/start', deviceA.deviceToken, {})), 401, 'unauthorized');
    await expectError(
      await ctx.worker(enrollRequest('/v1/auth/enroll/email', deviceA.deviceToken, {
        enrollmentId: second.enrollmentId,
        token: second.token
      })),
      401,
      'unauthorized'
    );
    await expectError(
      await ctx.worker(enrollRequest('/v1/auth/enroll/confirm', deviceA.deviceToken, {
        enrollmentId: second.enrollmentId,
        code: '123456'
      })),
      401,
      'unauthorized'
    );

    // A login challenge for A cannot be redeemed as B's email token, and A's
    // enrollment email token cannot be used as an authenticator code.
    const accountBStart = await startEnrollmentViaRoute(ctx, accountB.key);
    const loginChallengeA = (await (await ctx.worker(loginRequest(accountA.key))).json()).challenge;
    await expectError(
      await ctx.worker(enrollRequest('/v1/auth/enroll/email', accountB.key, {
        enrollmentId: accountBStart.enrollmentId,
        token: loginChallengeA
      })),
      400,
      'invalid_challenge'
    );
    await expectError(
      await ctx.worker(verifyRequest({ challenge: loginChallengeA, code: second.token, kind: 'totp' })),
      401,
      'invalid_code'
    );
    // That challenge is still usable with the next fresh TOTP code.
    ctx.clock.advance(30_000);
    const stillValid = await ctx.worker(verifyRequest({
      challenge: loginChallengeA,
      code: totp(secret, ctx.clock()),
      kind: 'totp',
      name: 'Laptop 2'
    }));
    assert.equal(stillValid.status, 200);
  });

  test(`${backend}: enrollment requires MFA_ENABLED and MFA_ENROLLMENT_ENABLED both explicit true`, async () => {
    const ctx = setup(backend);
    const account = await addAccount(ctx.storage);
    const started = await startEnrollmentViaRoute(ctx, account.key);
    const token = started.token;
    const deliveredAfterStart = ctx.delivered.length;

    const routes = [
      ['/v1/auth/enroll/start', {}],
      ['/v1/auth/enroll/email', { enrollmentId: started.enrollmentId, token }],
      ['/v1/auth/enroll/confirm', { enrollmentId: started.enrollmentId, code: '123456' }]
    ];

    // MFA_ENABLED true: enrollment needs the separate explicit flag.
    for (const value of [undefined, '', 'false', '1', 'yes', 'TRUE', ' true', 'true ']) {
      const worker = workerFor(ctx, { MFA_ENROLLMENT_ENABLED: value });
      for (const [path, body] of routes) {
        await expectError(await worker(enrollRequest(path, account.key, body)), 403, 'mfa_enrollment_disabled');
      }
      // An empty start body is rejected by the flag, not by body parsing.
      await expectError(
        await worker(enrollRequest('/v1/auth/enroll/start', account.key, undefined)),
        403,
        'mfa_enrollment_disabled'
      );
      // Invalid JSON is rejected by the flag before parsing.
      await expectError(
        await worker(enrollRequest('/v1/auth/enroll/email', account.key, '{not json')),
        403,
        'mfa_enrollment_disabled'
      );
    }
    assert.equal(ctx.delivered.length, deliveredAfterStart, 'closed enrollment sends no email');
    let factor = await ctx.storage.findMfaFactorById(started.enrollmentId);
    assert.equal(factor.status, 'pending');
    assert.equal(factor.emailVerified, false);

    // MFA_ENROLLMENT_ENABLED true: enrollment still needs MFA_ENABLED.
    for (const value of [undefined, '', 'false', '1', 'yes', 'TRUE']) {
      const worker = workerFor(ctx, { MFA_ENABLED: value });
      for (const [path, body] of routes) {
        await expectError(await worker(enrollRequest(path, account.key, body)), 403, 'mfa_disabled');
      }
    }
    assert.equal(ctx.delivered.length, deliveredAfterStart);

    // A malformed encryption key fails closed with 500.
    for (const value of [undefined, '', 'short']) {
      const worker = workerFor(ctx, { MFA_ENCRYPTION_KEY: value });
      for (const [path, body] of routes) {
        await expectError(await worker(enrollRequest(path, account.key, body)), 500, 'mfa_misconfigured');
      }
    }
    assert.equal(ctx.delivered.length, deliveredAfterStart);

    // Authentication is checked before the feature flag.
    const closed = workerFor(ctx, { MFA_ENROLLMENT_ENABLED: 'false' });
    for (const [path, body] of routes) {
      await expectError(await closed(enrollRequest(path, 'wrong-account-key', body)), 401, 'unauthorized');
      await expectError(await closed(enrollRequest(path, undefined, body)), 401, 'unauthorized');
    }

    // Non-POST methods are rejected with no-store.
    for (const path of ['/v1/auth/enroll/start', '/v1/auth/enroll/email', '/v1/auth/enroll/confirm']) {
      const res = await ctx.worker(new Request(`https://example.com${path}`));
      await expectError(res, 405, 'method not allowed');
    }

    // The flag does not interfere with device login for an account enrolled
    // while both flags were on.
    const emailRes = await ctx.worker(enrollRequest('/v1/auth/enroll/email', account.key, {
      enrollmentId: started.enrollmentId,
      token
    }));
    assert.equal(emailRes.status, 200);
    const { secret } = await emailRes.json();
    const confirmRes = await ctx.worker(enrollRequest('/v1/auth/enroll/confirm', account.key, {
      enrollmentId: started.enrollmentId,
      code: totp(secret, ctx.clock())
    }));
    assert.equal(confirmRes.status, 200);
    ctx.clock.advance(30_000);

    const enrollmentClosed = workerFor(ctx, { MFA_ENROLLMENT_ENABLED: 'false' });
    await expectError(
      await enrollmentClosed(enrollRequest('/v1/auth/enroll/start', account.key, {})),
      403,
      'mfa_enrollment_disabled'
    );
    const loginRes = await enrollmentClosed(loginRequest(account.key));
    assert.equal(loginRes.status, 200);
    const login = await loginRes.json();
    const verified = await enrollmentClosed(verifyRequest({
      challenge: login.challenge,
      code: totp(secret, ctx.clock()),
      kind: 'totp',
      name: 'Laptop'
    }));
    assert.equal(verified.status, 200);
    assert.ok((await verified.json()).deviceToken.length >= 40);

    // Enrollment stays closed once an active factor exists, even if the flags
    // are turned back on.
    await expectError(
      await ctx.worker(enrollRequest('/v1/auth/enroll/start', account.key, {})),
      409,
      'already_enrolled'
    );
    factor = await ctx.storage.findMfaFactorById(started.enrollmentId);
    assert.equal(factor.status, 'active');
  });

  test(`${backend}: enrollment email delivery failure is reported without pending state`, async () => {
    const failingEmail = {
      async send() {
        throw new Error('mail provider rejected message');
      }
    };
    const ctx = setup(backend, {}, { email: failingEmail });
    const account = await addAccount(ctx.storage);
    const original = console.error;
    const logged = [];
    console.error = (...args) => logged.push(args.map(String).join(' '));
    try {
      await expectError(
        await ctx.worker(enrollRequest('/v1/auth/enroll/start', account.key, {})),
        502,
        'delivery_failed'
      );
    } finally {
      console.error = original;
    }
    assert.equal(await ctx.storage.findLatestMfaFactor(account.id), null);
    assert.equal(logged.length, 0);
  });

  test(`${backend}: enrollment route attempts are rate limited per account`, async () => {
    const ctx = setup(backend, {
      MFA_VERIFY_ACCOUNT_LIMIT: '2',
      MFA_VERIFY_IP_LIMIT: '100',
      MFA_ENROLLMENT_TTL_SECONDS: '7200',
      MFA_EMAIL_CHALLENGE_TTL_SECONDS: '7200'
    });
    const account = await addAccount(ctx.storage);
    const started = await startEnrollmentViaRoute(ctx, account.key);
    for (let attempt = 0; attempt < 2; attempt += 1) {
      await expectError(
        await ctx.worker(enrollRequest('/v1/auth/enroll/email', account.key, {
          enrollmentId: started.enrollmentId,
          token: 'wrong-token-' + attempt
        })),
        400,
        'invalid_challenge'
      );
    }
    await expectError(
      await ctx.worker(enrollRequest('/v1/auth/enroll/email', account.key, {
        enrollmentId: started.enrollmentId,
        token: started.token
      })),
      429,
      'rate_limited'
    );
    ctx.clock.advance(900 * 1000 + 1);
    const res = await ctx.worker(enrollRequest('/v1/auth/enroll/email', account.key, {
      enrollmentId: started.enrollmentId,
      token: started.token
    }));
    assert.equal(res.status, 200);
    assert.equal(res.headers.get('Cache-Control'), 'no-store');
  });

  test(`${backend}: key rotation invalidates stale enrollment and login credentials`, async () => {
    const ctx = setup(backend);
    const account = await addAccount(ctx.storage);
    const pending = await startEnrollmentViaRoute(ctx, account.key);
    const pendingToken = pending.token;

    // Real legacy routes rotate the key while enrollment is still pending.
    const recoverRes = await ctx.worker(new Request('https://example.com/v1/account/recover', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'CF-Connecting-IP': IP },
      body: JSON.stringify({ email: account.email })
    }));
    assert.equal(recoverRes.status, 200);
    assert.equal(ctx.delivered.length, 2);
    const resetLink = /reset\.html\?token=([A-Za-z0-9_-]+)/.exec(ctx.delivered[1].text);
    assert.ok(resetLink, 'recovery email carries the reset link');
    const resetRes = await ctx.worker(new Request('https://example.com/v1/account/reset', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ token: resetLink[1] })
    }));
    assert.equal(resetRes.status, 200);
    const firstKey = (await resetRes.json()).accountKey;

    // The old key can no longer touch the pending enrollment or sign in.
    await expectError(
      await ctx.worker(enrollRequest('/v1/auth/enroll/email', account.key, {
        enrollmentId: pending.enrollmentId,
        token: pendingToken
      })),
      401,
      'unauthorized'
    );
    await expectError(
      await ctx.worker(enrollRequest('/v1/auth/enroll/confirm', account.key, {
        enrollmentId: pending.enrollmentId,
        code: '123456'
      })),
      401,
      'unauthorized'
    );
    await expectError(await ctx.worker(enrollRequest('/v1/auth/enroll/start', account.key, {})), 401, 'unauthorized');
    await expectError(await ctx.worker(loginRequest(account.key)), 401, 'unauthorized');

    // Enroll again with the rotated key through the routes.
    const restarted = await startEnrollmentViaRoute(ctx, firstKey);
    const emailRes = await ctx.worker(enrollRequest('/v1/auth/enroll/email', firstKey, {
      enrollmentId: restarted.enrollmentId,
      token: restarted.token
    }));
    assert.equal(emailRes.status, 200);
    const { secret } = await emailRes.json();
    const confirmRes = await ctx.worker(enrollRequest('/v1/auth/enroll/confirm', firstKey, {
      enrollmentId: restarted.enrollmentId,
      code: totp(secret, ctx.clock())
    }));
    assert.equal(confirmRes.status, 200);
    ctx.clock.advance(30_000);

    // Authorize a device and leave a login challenge outstanding.
    const firstChallenge = (await (await ctx.worker(loginRequest(firstKey))).json()).challenge;
    const deviceRes = await ctx.worker(verifyRequest({
      challenge: firstChallenge,
      code: totp(secret, ctx.clock()),
      kind: 'totp',
      name: 'Laptop'
    }));
    assert.equal(deviceRes.status, 200);
    const device = await deviceRes.json();
    const outstanding = (await (await ctx.worker(loginRequest(firstKey))).json()).challenge;

    const before = await ctx.storage.findAccountById(account.id);
    const beforeGeneration = before.keyGeneration;
    const rotated = await ctx.storage.rotateAccountKey(
      account.id,
      sha256hex('next-rotated-key'),
      ctx.clock(),
      'reset'
    );
    assert.equal(rotated.keyGeneration, beforeGeneration + 1);

    // The previous key, device token and challenge are all invalid now.
    await expectError(await ctx.worker(enrollRequest('/v1/auth/enroll/start', firstKey, {})), 401, 'unauthorized');
    await expectError(
      await ctx.worker(enrollRequest('/v1/auth/enroll/email', firstKey, {
        enrollmentId: restarted.enrollmentId,
        token: restarted.token
      })),
      401,
      'unauthorized'
    );
    await expectError(
      await ctx.worker(enrollRequest('/v1/auth/enroll/confirm', firstKey, {
        enrollmentId: restarted.enrollmentId,
        code: '123456'
      })),
      401,
      'unauthorized'
    );
    await expectError(await ctx.worker(loginRequest(firstKey)), 401, 'unauthorized');
    assert.equal((await ctx.worker(docRequest(firstKey))).status, 401);
    assert.equal((await ctx.worker(devicesRequest(device.deviceToken))).status, 401);
    ctx.clock.advance(30_000);
    await expectError(
      await ctx.worker(verifyRequest({ challenge: outstanding, code: totp(secret, ctx.clock()), kind: 'totp' })),
      401,
      'invalid_challenge'
    );

    // The new key logs in at the new generation with a fresh TOTP code.
    const nextLogin = await ctx.worker(loginRequest('next-rotated-key'));
    assert.equal(nextLogin.status, 200);
    const nextChallenge = (await nextLogin.json()).challenge;
    const nextDeviceRes = await ctx.worker(verifyRequest({
      challenge: nextChallenge,
      code: totp(secret, ctx.clock()),
      kind: 'totp',
      name: 'After rotation'
    }));
    assert.equal(nextDeviceRes.status, 200);
    const nextDevice = await nextDeviceRes.json();
    assert.equal((await ctx.worker(putDocRequest(nextDevice.deviceToken, { rotated: true }))).status, 204);
    assert.deepEqual(await (await ctx.worker(docRequest(nextDevice.deviceToken))).json(), { rotated: true });

    // An active factor still blocks new enrollment with the new key.
    await expectError(await ctx.worker(enrollRequest('/v1/auth/enroll/start', 'next-rotated-key', {})), 409, 'already_enrolled');
  });
}

test('enrollment route body validation and HSTS headers', async () => {
  const ctx = setup('memory');
  const account = await addAccount(ctx.storage);

  // Malformed bodies never reach the service.
  await expectError(
    await ctx.worker(enrollRequest('/v1/auth/enroll/email', account.key, '{not json')),
    400,
    'invalid JSON'
  );
  await expectError(
    await ctx.worker(enrollRequest('/v1/auth/enroll/email', account.key, '[]')),
    400,
    'invalid body'
  );
  await expectError(
    await ctx.worker(enrollRequest('/v1/auth/enroll/email', account.key, {})),
    400,
    'invalid_request'
  );
  await expectError(
    await ctx.worker(enrollRequest('/v1/auth/enroll/confirm', account.key, { code: '123456' })),
    400,
    'invalid_request'
  );

  // Both an empty body and an empty JSON object are accepted by start.
  for (const body of [undefined, '{}']) {
    const res = await ctx.worker(enrollRequest('/v1/auth/enroll/start', account.key, body));
    assert.equal(res.status, 200);
    assert.equal(res.headers.get('Cache-Control'), 'no-store');
    assert.equal(res.headers.get('Strict-Transport-Security'), 'max-age=31536000; includeSubDomains');
    const data = await res.json();
    assert.deepEqual(Object.keys(data), ['enrollmentId']);
  }

  // Oversized or unparseable start bodies are rejected before any email is sent.
  const delivered = ctx.delivered.length;
  await expectError(
    await ctx.worker(enrollRequest('/v1/auth/enroll/start', account.key, '{not json')),
    400,
    'invalid JSON'
  );
  const tooLarge = '{"x":"' + 'a'.repeat(5000) + '"}';
  await expectError(await ctx.worker(enrollRequest('/v1/auth/enroll/start', account.key, tooLarge)), 413, 'payload too large');
  assert.equal(ctx.delivered.length, delivered);

  // Accounts need an email address and an active subscription to enroll.
  const noEmail = await addAccount(ctx.storage, { id: 'acct_no_email', key: 'no-email-key', email: null });
  await expectError(await ctx.worker(enrollRequest('/v1/auth/enroll/start', noEmail.key, {})), 400, 'email_required');
  const inactive = await addAccount(ctx.storage, {
    id: 'acct_inactive',
    key: 'inactive-key',
    email: 'inactive@example.com',
    status: 'inactive'
  });
  await expectError(await ctx.worker(enrollRequest('/v1/auth/enroll/start', inactive.key, {})), 402, 'account_inactive');
  assert.equal(ctx.delivered.length, delivered);
});
