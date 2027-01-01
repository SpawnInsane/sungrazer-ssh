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
const IP = '198.51.100.40';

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
  const worker = createWorker({ env, storage, email, now: clock, stripe: options.stripe });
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

function extractToken(message) {
  const match = /Confirmation code: ([A-Za-z0-9_-]+)/.exec(message.text || '');
  assert.ok(match, 'enrollment email must carry a confirmation code');
  return match[1];
}

async function enrollMfa(ctx, account, ip = IP) {
  const started = await ctx.service.beginEnrollment({ account, ip });
  const message = ctx.delivered.at(-1);
  const token = extractToken(message);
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
  // The confirmation step records the current TOTP step; move to the next one
  // so login verification is not treated as a replay.
  ctx.clock.advance(30_000);
  return { ...started, token, confirmed };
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

async function startLogin(worker, key, ip = IP) {
  const res = await worker(loginRequest(key, ip));
  assert.equal(res.status, 200, `login expected 200, got ${res.status}`);
  const data = await res.json();
  assert.equal(typeof data.challenge, 'string');
  assert.ok(data.challenge.length >= 40);
  assert.equal(typeof data.expiresAt, 'number');
  return data;
}

async function issueDevice(ctx, account, secret, options = {}) {
  const worker = options.worker || ctx.worker;
  const ip = options.ip || IP;
  const challenge = options.challenge || (await startLogin(worker, account.key, ip)).challenge;
  if (options.advance !== false) ctx.clock.advance(options.advanceMs ?? 30_000);
  const code = options.code || totp(secret, ctx.clock());
  const res = await worker(verifyRequest({
    challenge,
    code,
    ...(options.kind ? { kind: options.kind } : {}),
    ...(options.name !== undefined ? { name: options.name } : {})
  }, ip));
  return { challenge, code, res };
}

async function authorizeDevice(ctx, account, secret, options = {}) {
  const issued = await issueDevice(ctx, account, secret, options);
  assert.equal(issued.res.status, 200, `device verify expected 200, got ${issued.res.status}`);
  const data = await issued.res.json();
  assert.equal(typeof data.deviceId, 'string');
  assert.equal(typeof data.deviceToken, 'string');
  assert.ok(data.deviceToken.length >= 40);
  return { ...issued, ...data };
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

for (const backend of BACKENDS) {
  test(`${backend}: account-key login, challenge, verify and device token lifecycle`, async () => {
    const ctx = setup(backend);
    const account = await addAccount(ctx.storage);
    const enrolled = await enrollMfa(ctx, account);

    // MFA-enabled accounts can no longer use the account key for documents.
    const keyDoc = await ctx.worker(docRequest(account.key));
    assert.equal(keyDoc.status, 401);

    // Login issues a short-lived single-use challenge bound to the account.
    const loginRes = await ctx.worker(loginRequest(account.key));
    assert.equal(loginRes.status, 200);
    assert.equal(loginRes.headers.get('Cache-Control'), 'no-store');
    const login = await loginRes.json();
    assert.deepEqual(Object.keys(login).sort(), ['challenge', 'expiresAt']);
    assert.ok(login.challenge.length >= 40);
    assert.ok(login.expiresAt > ctx.clock());

    // Challenge is stored only as a hash, with the account id and key generation.
    if (backend === 'd1') {
      const row = ctx.d1.db
        .prepare('SELECT * FROM device_login_challenges WHERE token_hash = ?')
        .get(sha256hex(login.challenge));
      assert.ok(row, 'challenge row is keyed by token hash');
      assert.equal(JSON.stringify(row).includes(login.challenge), false);
      assert.equal(row.account_id, account.id);
      assert.equal(row.key_generation, 0);
      assert.equal(row.used, 0);
    } else {
      const row = ctx.storage.deviceChallenges.get(sha256hex(login.challenge));
      assert.ok(row);
      assert.equal(row.accountId, account.id);
      assert.equal(JSON.stringify(row).includes(login.challenge), false);
    }

    ctx.clock.advance(30_000);
    const code = totp(enrolled.secret, ctx.clock());
    const verifyRes = await ctx.worker(verifyRequest({
      challenge: login.challenge,
      code,
      name: '  Work\tLaptop\u0000\n  '
    }));
    assert.equal(verifyRes.status, 200);
    assert.equal(verifyRes.headers.get('Cache-Control'), 'no-store');
    const device = await verifyRes.json();
    assert.deepEqual(
      Object.keys(device).sort(),
      ['createdAt', 'deviceId', 'deviceToken', 'expiresAt', 'name']
    );
    assert.equal(device.name, 'Work Laptop');
    assert.ok(device.deviceToken.length >= 40);
    assert.notEqual(device.deviceToken, login.challenge);
    assert.ok(device.createdAt <= ctx.clock());
    assert.ok(device.expiresAt > device.createdAt);

    // The raw device token is never stored.
    const storedRow = backend === 'd1'
      ? ctx.d1.db.prepare('SELECT * FROM authorized_devices WHERE id = ?').get(device.deviceId)
      : ctx.storage.devices.get(device.deviceId);
    const storedText = JSON.stringify(storedRow);
    assert.equal(storedText.includes(device.deviceToken), false);
    assert.equal(storedText.includes(enrolled.secret), false);
    assert.equal(storedText.includes(code), false);
    if (backend === 'd1') {
      assert.match(storedRow.token_hash, /^[0-9a-f]{64}$/);
      assert.equal(storedRow.token_hash, sha256hex(device.deviceToken));
      assert.equal(storedRow.key_generation, 0);
      assert.equal(storedRow.revoked_at, null);
      const challengeRow = ctx.d1.db
        .prepare('SELECT used FROM device_login_challenges WHERE token_hash = ?')
        .get(sha256hex(login.challenge));
      assert.equal(challengeRow.used, 1);
    } else {
      assert.equal(storedRow.tokenHash, sha256hex(device.deviceToken));
      assert.equal(storedRow.revokedAt, null);
      assert.equal(ctx.storage.deviceChallenges.get(sha256hex(login.challenge)).used, true);
    }

    // The authorized device can read and write the account's document.
    const put = await ctx.worker(putDocRequest(device.deviceToken, { hello: 'device' }));
    assert.equal(put.status, 204);
    const get = await ctx.worker(docRequest(device.deviceToken));
    assert.equal(get.status, 200);
    assert.deepEqual(await get.json(), { hello: 'device' });

    // Listing is account-scoped and exposes no hashes or secrets.
    const listRes = await ctx.worker(new Request('https://example.com/v1/auth/devices', {
      headers: { Authorization: `Bearer ${device.deviceToken}` }
    }));
    assert.equal(listRes.status, 200);
    assert.equal(listRes.headers.get('Cache-Control'), 'no-store');
    const listText = await listRes.text();
    assert.equal(listText.includes(device.deviceToken), false);
    assert.equal(listText.includes(sha256hex(device.deviceToken)), false);
    assert.equal(listText.includes('tokenHash'), false);
    const list = JSON.parse(listText);
    assert.equal(list.devices.length, 1);
    assert.deepEqual(
      Object.keys(list.devices[0]).sort(),
      ['createdAt', 'current', 'expiresAt', 'id', 'lastUsedAt', 'name']
    );
    assert.equal(list.devices[0].id, device.deviceId);
    assert.equal(list.devices[0].name, 'Work Laptop');
    assert.equal(list.devices[0].current, true);
  });

  test(`${backend}: challenge and TOTP/recovery codes are single-use`, async () => {
    const ctx = setup(backend);
    const account = await addAccount(ctx.storage);
    const enrolled = await enrollMfa(ctx, account);
    const first = await authorizeDevice(ctx, account, enrolled.secret, { name: 'Laptop' });

    // Replaying the consumed challenge is rejected even with the next TOTP step.
    const replayChallenge = await issueDevice(ctx, account, enrolled.secret, {
      challenge: first.challenge,
      name: 'Laptop',
      advance: false
    });
    assert.equal(replayChallenge.res.status, 401);
    assert.equal((await replayChallenge.res.json()).error, 'invalid_challenge');

    // A new challenge cannot reuse the already consumed TOTP step.
    const replayTotp = await issueDevice(ctx, account, enrolled.secret, {
      advance: false,
      name: 'Laptop'
    });
    assert.equal(replayTotp.res.status, 409);
    assert.equal((await replayTotp.res.json()).error, 'code_replayed');

    // A recovery code authorizes once, then fails on a fresh challenge.
    const recovery = enrolled.confirmed.recoveryCodes[0];
    const recoveryDevice = await issueDevice(ctx, account, enrolled.secret, {
      code: recovery,
      name: 'Recovery device',
      advance: false
    });
    assert.equal(recoveryDevice.res.status, 200);
    const recoveryToken = (await recoveryDevice.res.json()).deviceToken;
    assert.equal((await ctx.worker(docRequest(recoveryToken))).status, 404);

    const recoveryReplay = await issueDevice(ctx, account, enrolled.secret, {
      code: recovery,
      name: 'Recovery replay',
      advance: false
    });
    assert.equal(recoveryReplay.res.status, 401);
    assert.equal((await recoveryReplay.res.json()).error, 'invalid_code');
  });

  test(`${backend}: revoke, logout and cross-account scoping`, async () => {
    const ctx = setup(backend);
    const accountA = await addAccount(ctx.storage, { id: 'acct_a', key: 'key-a', email: 'a@example.com' });
    const accountB = await addAccount(ctx.storage, { id: 'acct_b', key: 'key-b', email: 'b@example.com' });
    const mfaA = await enrollMfa(ctx, accountA, '198.51.100.41');
    const mfaB = await enrollMfa(ctx, accountB, '198.51.100.42');
    const deviceA1 = await authorizeDevice(ctx, accountA, mfaA.secret, { name: 'A1', ip: '198.51.100.41' });
    const deviceA2 = await authorizeDevice(ctx, accountA, mfaA.secret, { name: 'A2', ip: '198.51.100.41' });
    const deviceB1 = await authorizeDevice(ctx, accountB, mfaB.secret, { name: 'B1', ip: '198.51.100.42' });

    await ctx.worker(putDocRequest(deviceA1.deviceToken, { owner: 'a' }));
    await ctx.worker(putDocRequest(deviceB1.deviceToken, { owner: 'b' }));

    // Each account only sees its own devices.
    const listA = await (await ctx.worker(new Request('https://example.com/v1/auth/devices', {
      headers: { Authorization: `Bearer ${deviceA1.deviceToken}` }
    }))).json();
    const listB = await (await ctx.worker(new Request('https://example.com/v1/auth/devices', {
      headers: { Authorization: `Bearer ${deviceB1.deviceToken}` }
    }))).json();
    assert.deepEqual(listA.devices.map((d) => d.id).sort(), [deviceA1.deviceId, deviceA2.deviceId].sort());
    assert.deepEqual(listB.devices.map((d) => d.id), [deviceB1.deviceId]);
    assert.equal(listA.devices.find((d) => d.id === deviceA1.deviceId).current, true);
    assert.equal(listA.devices.find((d) => d.id === deviceA2.deviceId).current, false);

    // Cross-account revocation looks like a missing device and changes nothing.
    const crossRevoke = await ctx.worker(new Request('https://example.com/v1/auth/devices/revoke', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${deviceA1.deviceToken}` },
      body: JSON.stringify({ deviceId: deviceB1.deviceId })
    }));
    assert.equal(crossRevoke.status, 404);
    assert.equal(crossRevoke.headers.get('Cache-Control'), 'no-store');
    assert.equal((await crossRevoke.json()).error, 'device_not_found');
    assert.equal((await ctx.worker(docRequest(deviceB1.deviceToken))).status, 200);

    // Device tokens never cross accounts.
    assert.deepEqual(await (await ctx.worker(docRequest(deviceA1.deviceToken))).json(), { owner: 'a' });
    assert.deepEqual(await (await ctx.worker(docRequest(deviceB1.deviceToken))).json(), { owner: 'b' });

    // Revoke A2; its token stops working immediately and leaves the list.
    const revoke = await ctx.worker(new Request('https://example.com/v1/auth/devices/revoke', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${deviceA1.deviceToken}` },
      body: JSON.stringify({ deviceId: deviceA2.deviceId })
    }));
    assert.equal(revoke.status, 200);
    assert.equal(revoke.headers.get('Cache-Control'), 'no-store');
    assert.deepEqual(await revoke.json(), { revoked: true, deviceId: deviceA2.deviceId });
    assert.equal((await ctx.worker(docRequest(deviceA2.deviceToken))).status, 401);
    const listAfterRevoke = await (await ctx.worker(new Request('https://example.com/v1/auth/devices', {
      headers: { Authorization: `Bearer ${deviceA1.deviceToken}` }
    }))).json();
    assert.deepEqual(listAfterRevoke.devices.map((d) => d.id), [deviceA1.deviceId]);

    // Revoking an already revoked device is not silently reported as success.
    const again = await ctx.worker(new Request('https://example.com/v1/auth/devices/revoke', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${deviceA1.deviceToken}` },
      body: JSON.stringify({ deviceId: deviceA2.deviceId })
    }));
    assert.equal(again.status, 404);

    // Logout revokes only the calling device.
    const logout = await ctx.worker(new Request('https://example.com/v1/auth/logout', {
      method: 'POST',
      headers: { Authorization: `Bearer ${deviceB1.deviceToken}` }
    }));
    assert.equal(logout.status, 200);
    assert.equal(logout.headers.get('Cache-Control'), 'no-store');
    assert.deepEqual(await logout.json(), { loggedOut: true, deviceId: deviceB1.deviceId });
    assert.equal((await ctx.worker(docRequest(deviceB1.deviceToken))).status, 401);
    assert.equal((await ctx.worker(new Request('https://example.com/v1/auth/devices', {
      headers: { Authorization: `Bearer ${deviceB1.deviceToken}` }
    }))).status, 401);
    // A2 is revoked but A1 still works.
    assert.equal((await ctx.worker(docRequest(deviceA1.deviceToken))).status, 200);
  });

  test(`${backend}: challenges and devices expire and expired credentials are rejected`, async () => {
    const ctx = setup(backend, { MFA_LOGIN_CHALLENGE_TTL_SECONDS: '120', MFA_DEVICE_TTL_SECONDS: '60' });
    const account = await addAccount(ctx.storage);
    const enrolled = await enrollMfa(ctx, account);

    const login = await startLogin(ctx.worker, account.key);
    assert.ok(login.expiresAt <= ctx.clock() + 120_000);
    ctx.clock.advance(121_000);
    const expiredChallenge = await ctx.worker(verifyRequest({
      challenge: login.challenge,
      code: totp(enrolled.secret, ctx.clock())
    }));
    assert.equal(expiredChallenge.status, 401);
    assert.equal((await expiredChallenge.json()).error, 'invalid_challenge');

    const device = await authorizeDevice(ctx, account, enrolled.secret, { name: 'Short lived' });
    assert.ok(device.expiresAt <= ctx.clock() + 60_000);
    assert.equal((await ctx.worker(docRequest(device.deviceToken))).status, 404);
    ctx.clock.advance(61_000);
    assert.equal((await ctx.worker(docRequest(device.deviceToken))).status, 401);
    assert.equal((await ctx.worker(new Request('https://example.com/v1/auth/devices', {
      headers: { Authorization: `Bearer ${device.deviceToken}` }
    }))).status, 401);
  });

  test(`${backend}: challenge, device and login rate limits`, async () => {
    const accountCtx = setup(backend, { MFA_LOGIN_MAX_CHALLENGES: '2' });
    const account = await addAccount(accountCtx.storage);
    await enrollMfa(accountCtx, account);
    await startLogin(accountCtx.worker, account.key);
    await startLogin(accountCtx.worker, account.key);
    const tooMany = await accountCtx.worker(loginRequest(account.key));
    assert.equal(tooMany.status, 429);
    assert.equal(tooMany.headers.get('Cache-Control'), 'no-store');
    assert.equal((await tooMany.json()).error, 'too_many_challenges');

    const deviceCtx = setup(backend, { MFA_MAX_DEVICES: '1' });
    const deviceAccount = await addAccount(deviceCtx.storage);
    const deviceMfa = await enrollMfa(deviceCtx, deviceAccount);
    await authorizeDevice(deviceCtx, deviceAccount, deviceMfa.secret, { name: 'First' });
    const overLimit = await issueDevice(deviceCtx, deviceAccount, deviceMfa.secret, { name: 'Second' });
    assert.equal(overLimit.res.status, 409);
    assert.equal((await overLimit.res.json()).error, 'device_limit');
    // The second issuance must not have created a device row.
    if (backend === 'd1') {
      const row = deviceCtx.d1.db.prepare('SELECT COUNT(*) AS count FROM authorized_devices').get();
      assert.equal(Number(row.count), 1);
    } else {
      assert.equal(deviceCtx.storage.devices.size, 1);
    }

    const rateCtx = setup(backend, {
      MFA_LOGIN_ACCOUNT_LIMIT: '2',
      MFA_LOGIN_IP_LIMIT: '100',
      MFA_LOGIN_MAX_CHALLENGES: '10'
    });
    const rateAccount = await addAccount(rateCtx.storage);
    await enrollMfa(rateCtx, rateAccount);
    await startLogin(rateCtx.worker, rateAccount.key);
    await startLogin(rateCtx.worker, rateAccount.key);
    const limited = await rateCtx.worker(loginRequest(rateAccount.key));
    assert.equal(limited.status, 429);
    assert.equal((await limited.json()).error, 'rate_limited');

    const ipCtx = setup(backend, {
      MFA_LOGIN_ACCOUNT_LIMIT: '100',
      MFA_LOGIN_IP_LIMIT: '2',
      MFA_LOGIN_MAX_CHALLENGES: '10'
    });
    const ipAccount = await addAccount(ipCtx.storage);
    await enrollMfa(ipCtx, ipAccount);
    await startLogin(ipCtx.worker, ipAccount.key, '198.51.100.55');
    await startLogin(ipCtx.worker, ipAccount.key, '198.51.100.55');
    const ipLimited = await ipCtx.worker(loginRequest(ipAccount.key, '198.51.100.55'));
    assert.equal(ipLimited.status, 429);
    assert.equal((await ipLimited.json()).error, 'rate_limited');
  });
}

for (const backend of BACKENDS) {
  test(`${backend}: device names are sanitized and bounded`, async () => {
    const ctx = setup(backend);
    const account = await addAccount(ctx.storage);
    const enrolled = await enrollMfa(ctx, account);

    const empty = await authorizeDevice(ctx, account, enrolled.secret, { name: '  \u0000\t  ' });
    assert.equal(empty.name, 'Sync device');
    const long = await authorizeDevice(ctx, account, enrolled.secret, {
      name: 'x'.repeat(200)
    });
    assert.equal(long.name.length, 64);
    const defaulted = await authorizeDevice(ctx, account, enrolled.secret);
    assert.equal(defaulted.name, 'Sync device');

    const bad = await issueDevice(ctx, account, enrolled.secret, { name: 42 });
    assert.equal(bad.res.status, 400);
    assert.equal((await bad.res.json()).error, 'invalid_request');
  });

  test(`${backend}: reset rotation invalidates devices and challenges and binds generation`, async () => {
    const ctx = setup(backend);
    const account = await addAccount(ctx.storage);
    const enrolled = await enrollMfa(ctx, account);
    const device = await authorizeDevice(ctx, account, enrolled.secret, { name: 'Before reset' });
    const outstanding = await startLogin(ctx.worker, account.key);

    // Rotate through the same storage primitive the reset route uses.
    const rotated = await ctx.storage.rotateAccountKey(
      account.id,
      sha256hex('rotated-account-key'),
      ctx.clock(),
      'reset'
    );
    assert.ok(rotated);
    const current = await ctx.storage.findAccountById(account.id);
    assert.equal(current.keyGeneration, 1);

    // Existing device token and outstanding challenge stop working.
    assert.equal((await ctx.worker(docRequest(device.deviceToken))).status, 401);
    ctx.clock.advance(30_000);
    const staleChallenge = await ctx.worker(verifyRequest({
      challenge: outstanding.challenge,
      code: totp(enrolled.secret, ctx.clock()),
      name: 'Stale challenge'
    }));
    assert.equal(staleChallenge.status, 401);
    assert.equal((await staleChallenge.json()).error, 'invalid_challenge');

    // The rotated key logs in at the new generation and can authorize again.
    const next = await authorizeDevice(ctx, { ...account, key: 'rotated-account-key' }, enrolled.secret, {
      name: 'After reset'
    });
    assert.equal((await ctx.worker(docRequest(next.deviceToken))).status, 404);
    const deviceRow = backend === 'd1'
      ? ctx.d1.db.prepare('SELECT key_generation FROM authorized_devices WHERE id = ?').get(next.deviceId)
      : ctx.storage.devices.get(next.deviceId);
    assert.equal(backend === 'd1' ? deviceRow.key_generation : deviceRow.keyGeneration, 1);
    const allRevoked = backend === 'd1'
      ? ctx.d1.db.prepare('SELECT COUNT(*) AS count FROM authorized_devices WHERE account_id = ? AND revoked_at IS NULL').get(account.id)
      : null;
    if (backend === 'd1') assert.equal(Number(allRevoked.count), 1);
    else {
      const active = [...ctx.storage.devices.values()].filter((d) => d.accountId === account.id && d.revokedAt === null);
      assert.equal(active.length, 1);
    }
  });

  test(`${backend}: key rotation invalidates every outstanding recovery token`, async () => {
    const ctx = setup(backend);
    const account = await addAccount(ctx.storage, { id: 'acct_reset_tokens', key: 'before-rotation' });
    for (const token of ['rotation-reset-one', 'rotation-reset-two']) {
      await ctx.storage.createRecoveryToken({
        tokenHash: sha256hex(token),
        accountId: account.id,
        expiresAt: ctx.clock() + 600_000,
        createdAt: ctx.clock()
      });
    }

    const rotated = await ctx.storage.rotateAccountKey(
      account.id,
      sha256hex('after-rotation'),
      ctx.clock(),
      'reset'
    );
    assert.ok(rotated);
    for (const token of ['rotation-reset-one', 'rotation-reset-two']) {
      const record = await ctx.storage.findRecoveryToken(sha256hex(token));
      assert.equal(record.used, true, `rotation must invalidate ${token}`);
    }

    const secondReset = await ctx.worker(new Request('https://example.com/v1/account/reset', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ token: 'rotation-reset-two' })
    }));
    assert.equal(secondReset.status, 400, 'the second outstanding link must not rotate the key again');
  });

  test(`${backend}: MFA account reset and billing require step-up and never silently downgrade`, async () => {
    const stripeCalls = [];
    const stripe = {
      checkout: { sessions: { create: async (p) => { stripeCalls.push(['checkout', p]); return { id: 'cs', url: 'https://example.com' }; } } },
      billingPortal: { sessions: { create: async (p) => { stripeCalls.push(['portal', p]); return { url: 'https://example.com/portal' }; } } }
    };
    const ctx = setup(backend, {}, { stripe });
    const account = await addAccount(ctx.storage);
    const enrolled = await enrollMfa(ctx, account);
    const device = await authorizeDevice(ctx, account, enrolled.secret, { name: 'Laptop' });
    await ctx.worker(putDocRequest(device.deviceToken, { state: 'kept' }));

    await ctx.storage.createRecoveryToken({
      tokenHash: sha256hex('legacy-reset-token'),
      accountId: account.id,
      expiresAt: ctx.clock() + 600_000,
      createdAt: ctx.clock()
    });

    // The emailed link alone is no longer accepted for an MFA account; it is
    // rejected before the one-time token is consumed or the key changes.
    const reset = await ctx.worker(new Request('https://example.com/v1/account/reset', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ token: 'legacy-reset-token' })
    }));
    assert.equal(reset.status, 401);
    assert.equal((await reset.json()).error, 'mfa_code_required');
    const afterReset = await ctx.storage.findAccountById(account.id);
    assert.equal(afterReset.keyHash, account.keyHash);
    assert.equal((await ctx.storage.findRecoveryToken(sha256hex('legacy-reset-token'))).used, false);
    assert.deepEqual(await (await ctx.worker(docRequest(device.deviceToken))).json(), { state: 'kept' });

    // Recovery email now goes out for MFA accounts so the reset page can ask
    // for the extra step-up factor.
    const beforeEmails = ctx.delivered.length;
    const recover = await ctx.worker(new Request('https://example.com/v1/account/recover', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'CF-Connecting-IP': IP },
      body: JSON.stringify({ email: account.email })
    }));
    assert.equal(recover.status, 200);
    assert.equal((await recover.json()).ok, true);
    assert.equal(ctx.delivered.length, beforeEmails + 1, 'MFA accounts receive a recovery email');
    assert.match(ctx.delivered.at(-1).text, /reset\.html\?token=/);

    // The account key without a fresh TOTP/recovery code cannot open billing.
    const portal = await ctx.worker(new Request('https://example.com/v1/billing/portal', {
      method: 'POST',
      headers: { Authorization: `Bearer ${account.key}` }
    }));
    assert.equal(portal.status, 401);
    assert.equal((await portal.json()).error, 'mfa_code_required');
    assert.equal(stripeCalls.length, 0);

    // Device tokens are not accepted as a billing credential either.
    const portalDevice = await ctx.worker(new Request('https://example.com/v1/billing/portal', {
      method: 'POST',
      headers: { Authorization: `Bearer ${device.deviceToken}` }
    }));
    assert.ok(portalDevice.status === 401 || portalDevice.status === 403);
    assert.equal(stripeCalls.length, 0);
  });

  test(`${backend}: flag off keeps account keys rejected for MFA and login disabled`, async () => {
    const ctx = setup(backend);
    const account = await addAccount(ctx.storage);
    const enrolled = await enrollMfa(ctx, account);
    const device = await authorizeDevice(ctx, account, enrolled.secret, { name: 'Laptop' });

    const legacy = await addAccount(ctx.storage, { id: 'acct_plain', key: 'plain-key', email: 'plain@example.com' });

    const disabled = workerFor(ctx, { MFA_ENABLED: 'false' });
    assert.equal((await disabled(docRequest(account.key))).status, 401);
    const login = await disabled(loginRequest(account.key));
    assert.equal(login.status, 403);
    assert.equal(login.headers.get('Cache-Control'), 'no-store');
    assert.equal((await login.json()).error, 'mfa_disabled');

    // The default (flag absent) behaves the same as explicitly false.
    const unset = workerFor(ctx, { MFA_ENABLED: undefined });
    assert.equal((await unset(docRequest(account.key))).status, 401);
    assert.equal((await unset(loginRequest(account.key))).status, 403);

    // Already-authorized devices remain usable and revocable.
    const put = await disabled(putDocRequest(device.deviceToken, { flagOff: true }));
    assert.equal(put.status, 204);
    assert.equal((await disabled(docRequest(device.deviceToken))).status, 200);
    assert.equal((await disabled(new Request('https://example.com/v1/auth/devices', {
      headers: { Authorization: `Bearer ${device.deviceToken}` }
    }))).status, 200);

    // Accounts without MFA keep working with their account key.
    assert.equal((await disabled(docRequest(legacy.key))).status, 404);
    assert.equal((await disabled(putDocRequest(legacy.key, { legacy: true }))).status, 204);
    assert.deepEqual(await (await disabled(docRequest(legacy.key))).json(), { legacy: true });
  });

  test(`${backend}: inactive subscriptions are blocked for devices and login`, async () => {
    const ctx = setup(backend);
    const account = await addAccount(ctx.storage);
    const enrolled = await enrollMfa(ctx, account);
    const device = await authorizeDevice(ctx, account, enrolled.secret, { name: 'Laptop' });
    await ctx.worker(putDocRequest(device.deviceToken, { state: 'saved' }));

    await ctx.storage.updateAccount(account.id, { status: 'inactive' });
    assert.equal((await ctx.worker(docRequest(device.deviceToken))).status, 402);
    const inactiveLogin = await ctx.worker(loginRequest(account.key));
    assert.equal(inactiveLogin.status, 402);
    assert.equal((await inactiveLogin.json()).error, 'account_inactive');
    // Account key is still rejected outright for an MFA-enabled account.
    assert.equal((await ctx.worker(docRequest(account.key))).status, 401);

    await ctx.storage.updateAccount(account.id, { status: 'active' });
    assert.deepEqual(await (await ctx.worker(docRequest(device.deviceToken))).json(), { state: 'saved' });
  });

  test(`${backend}: non-MFA accounts remain compatible with MFA enabled and unrelated MFA paths stay unexposed`, async () => {
    const ctx = setup(backend);
    const plain = await addAccount(ctx.storage, { id: 'acct_compat', key: 'compat-key' });

    assert.equal((await ctx.worker(putDocRequest(plain.key, { compatible: true }))).status, 204);
    assert.deepEqual(await (await ctx.worker(docRequest(plain.key))).json(), { compatible: true });

    const login = await ctx.worker(loginRequest(plain.key));
    assert.equal(login.status, 409);
    assert.equal((await login.json()).error, 'not_enrolled');

    for (const [path, method] of [
      ['/v1/mfa/enroll', 'POST'],
      ['/v1/mfa/enrollment', 'POST'],
      ['/v1/mfa/verify', 'POST'],
      ['/v1/mfa/recovery', 'POST'],
      ['/v1/auth/enroll', 'POST'],
      ['/mfa.html', 'GET']
    ]) {
      const res = await ctx.worker(new Request(`https://example.com${path}`, { method }));
      assert.equal(res.status, 404, `${method} ${path}`);
    }
  });

  test(`${backend}: non-MFA reset still rotates the key and bumps generation`, async () => {
    const ctx = setup(backend);
    const plain = await addAccount(ctx.storage, { id: 'acct_plain_reset', key: 'plain-old-key' });
    await ctx.storage.createRecoveryToken({
      tokenHash: sha256hex('plain-reset-token'),
      accountId: plain.id,
      expiresAt: ctx.clock() + 600_000,
      createdAt: ctx.clock()
    });
    const res = await ctx.worker(new Request('https://example.com/v1/account/reset', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ token: 'plain-reset-token' })
    }));
    assert.equal(res.status, 200);
    const data = await res.json();
    assert.ok(data.accountKey.length >= 40);
    const account = await ctx.storage.findAccountById(plain.id);
    assert.equal(account.keyHash, sha256hex(data.accountKey));
    assert.equal(account.keyGeneration, 1);
    assert.equal((await ctx.worker(docRequest(plain.key))).status, 401);
    assert.equal((await ctx.worker(docRequest(data.accountKey))).status, 404);
  });
}

test('migration 0004 matches schema.sql for device auth and is additive', () => {
  const schemaSql = readFileSync(new URL('../schema.sql', import.meta.url), 'utf8');
  const migrationSql = readFileSync(
    new URL('../migrations/0004-sync-mfa-devices.sql', import.meta.url),
    'utf8'
  );

  const schemaDb = new DatabaseSync(':memory:');
  schemaDb.exec(schemaSql);

  // Simulate a Phase 1 database by removing everything migration 0004 adds.
  const legacyDb = new DatabaseSync(':memory:');
  legacyDb.exec(schemaSql);
  legacyDb.exec('DROP TABLE authorized_devices');
  legacyDb.exec('DROP TABLE device_login_challenges');
  legacyDb.exec('ALTER TABLE accounts DROP COLUMN key_generation');
  legacyDb
    .prepare('INSERT INTO accounts (id, key_hash, status, email) VALUES (?1, ?2, ?3, ?4)')
    .run('acct_existing', sha256hex('existing-key'), 'active', 'existing@example.com');

  legacyDb.exec(migrationSql);

  const selectObjects = (db) =>
    db
      .prepare(
        "SELECT type, name, tbl_name, sql FROM sqlite_master " +
          "WHERE name IN ('authorized_devices', 'device_login_challenges', " +
          "'idx_authorized_devices_account', 'idx_device_login_challenges_account') " +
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
  for (const table of ['authorized_devices', 'device_login_challenges', 'accounts']) {
    assert.deepEqual(columns(legacyDb, table), columns(schemaDb, table));
  }
  const existing = legacyDb
    .prepare('SELECT id, email, key_generation FROM accounts WHERE id = ?')
    .get('acct_existing');
  assert.deepEqual(
    { id: existing.id, email: existing.email, keyGeneration: existing.key_generation },
    { id: 'acct_existing', email: 'existing@example.com', keyGeneration: 0 }
  );
  // Existing account rows keep working without any new columns being required.
  const existingRow = legacyDb.prepare('SELECT * FROM accounts WHERE id = ?').get('acct_existing');
  assert.equal(existingRow.status, 'active');
});
