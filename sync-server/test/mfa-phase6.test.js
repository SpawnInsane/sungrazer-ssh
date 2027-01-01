import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { DatabaseSync } from 'node:sqlite';
import { createHmac, randomBytes } from 'node:crypto';
import workerDefault, { createWorker } from '../src/index.js';
import { InMemoryStorage } from '../src/storage.js';
import { createD1Storage } from '../src/d1storage.js';
import { createMfaService } from '../src/mfa.js';
import { hashCode } from '../src/mfa-factors.js';
import { sha256hex } from '../src/util.js';

const BACKENDS = ['memory', 'd1'];
const DEFAULT_NOW = 1_700_000_000_000;
const IP = '198.51.100.100';
const GRACE_MS = 24 * 60 * 60 * 1000;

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

function setup(backend = 'memory', envOverrides = {}) {
  const clock = makeClock();
  const delivered = [];
  const stripeCalls = [];
  const email = {
    async send(message) {
      delivered.push(message);
    }
  };
  const stripe = {
    billingPortal: {
      sessions: {
        create: async (params) => {
          stripeCalls.push(params);
          return { id: 'bps_phase6', url: 'https://billing.stripe.com/p/session/phase6' };
        }
      }
    }
  };
  const d1 = backend === 'd1' ? createSqliteD1() : null;
  const storage = backend === 'd1' ? createD1Storage(d1) : new InMemoryStorage();
  const env = baseEnv(envOverrides);
  const service = createMfaService({ env, storage, email, now: clock });
  const worker = createWorker({ env, storage, email, now: clock, stripe });
  return { backend, clock, delivered, email, stripe, stripeCalls, d1, storage, env, service, worker };
}

function workerFor(ctx, envOverrides = {}) {
  const env = { ...ctx.env, ...envOverrides };
  return createWorker({
    env,
    storage: ctx.storage,
    email: ctx.email,
    now: ctx.clock,
    stripe: ctx.stripe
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

async function authorizeDevice(ctx, account, secret, options = {}) {
  const worker = options.worker || ctx.worker;
  const ip = options.ip || IP;
  const loginRes = await worker(request('/v1/auth/login', { token: account.key, ip }));
  assert.equal(loginRes.status, 200, `login expected 200, got ${loginRes.status}`);
  const challenge = (await loginRes.json()).challenge;
  if (options.advance !== false) ctx.clock.advance(options.advanceMs ?? 30_000);
  const code = options.code || totp(secret, ctx.clock());
  const res = await worker(request('/v1/auth/login/verify', {
    ip,
    body: {
      challenge,
      code,
      ...(options.kind ? { kind: options.kind } : {}),
      name: options.name
    }
  }));
  assert.equal(res.status, 200, `device verify expected 200, got ${res.status}`);
  const data = await res.json();
  return { challenge, code, res, ...data };
}

function recoveryRows(ctx, accountId) {
  if (ctx.backend === 'd1') {
    return ctx.d1.db
      .prepare('SELECT * FROM mfa_recovery_codes WHERE account_id = ?')
      .all(accountId);
  }
  return [...ctx.storage.mfaRecoveryCodes.values()].filter((code) => code.accountId === accountId);
}

function rawCount(ctx, table) {
  if (ctx.backend === 'd1') {
    return Number(ctx.d1.db.prepare(`SELECT COUNT(*) AS count FROM ${table}`).get().count);
  }
  switch (table) {
    case 'authorized_devices': return ctx.storage.devices.size;
    case 'device_login_challenges': return ctx.storage.deviceChallenges.size;
    case 'mfa_email_challenges': return ctx.storage.mfaEmailChallenges.size;
    case 'mfa_factors': return ctx.storage.mfaFactors.size;
    case 'mfa_recovery_codes': return ctx.storage.mfaRecoveryCodes.size;
    case 'recovery_tokens': return ctx.storage.recoveryTokens.size;
    default: throw new Error(`unknown table ${table}`);
  }
}

function hasRow(ctx, table, column, value) {
  if (ctx.backend === 'd1') {
    const row = ctx.d1.db
      .prepare(`SELECT COUNT(*) AS count FROM ${table} WHERE ${column} = ?`)
      .get(value);
    return Number(row.count) > 0;
  }
  switch (table) {
    case 'authorized_devices': return ctx.storage.devices.has(value);
    case 'device_login_challenges': return ctx.storage.deviceChallenges.has(value);
    case 'mfa_email_challenges': return ctx.storage.mfaEmailChallenges.has(value);
    case 'mfa_factors': return ctx.storage.mfaFactors.has(value);
    case 'mfa_recovery_codes': return ctx.storage.mfaRecoveryCodes.has(value);
    case 'recovery_tokens': return ctx.storage.recoveryTokens.has(value);
    default: throw new Error(`unknown table ${table}`);
  }
}

function seedDevice(ctx, device) {
  const row = {
    id: device.id,
    accountId: device.accountId,
    tokenHash: device.tokenHash || `hash-${device.id}`,
    name: device.name || 'Device',
    keyGeneration: device.keyGeneration ?? 0,
    createdAt: device.createdAt,
    expiresAt: device.expiresAt,
    lastUsedAt: device.lastUsedAt ?? null,
    revokedAt: device.revokedAt ?? null,
    revokedReason: device.revokedReason ?? null
  };
  if (ctx.backend === 'd1') {
    ctx.d1.db.prepare(
      'INSERT INTO authorized_devices (id, account_id, token_hash, name, key_generation, created_at, expires_at, last_used_at, revoked_at, revoked_reason) ' +
        'VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)'
    ).run(
      row.id, row.accountId, row.tokenHash, row.name, row.keyGeneration,
      row.createdAt, row.expiresAt, row.lastUsedAt, row.revokedAt, row.revokedReason
    );
  } else {
    ctx.storage.devices.set(row.id, row);
  }
}

function seedDeviceChallenge(ctx, challenge) {
  const row = {
    tokenHash: challenge.tokenHash,
    accountId: challenge.accountId,
    keyGeneration: challenge.keyGeneration ?? 0,
    expiresAt: challenge.expiresAt,
    createdAt: challenge.createdAt,
    used: Boolean(challenge.used)
  };
  if (ctx.backend === 'd1') {
    ctx.d1.db.prepare(
      'INSERT INTO device_login_challenges (token_hash, account_id, key_generation, expires_at, created_at, used) ' +
        'VALUES (?, ?, ?, ?, ?, ?)'
    ).run(row.tokenHash, row.accountId, row.keyGeneration, row.expiresAt, row.createdAt, row.used ? 1 : 0);
  } else {
    ctx.storage.deviceChallenges.set(row.tokenHash, row);
  }
}

function seedEmailChallenge(ctx, challenge) {
  const row = {
    tokenHash: challenge.tokenHash,
    factorId: challenge.factorId,
    accountId: challenge.accountId,
    expiresAt: challenge.expiresAt,
    createdAt: challenge.createdAt,
    used: Boolean(challenge.used)
  };
  if (ctx.backend === 'd1') {
    ctx.d1.db.prepare(
      'INSERT INTO mfa_email_challenges (token_hash, factor_id, account_id, expires_at, created_at, used) ' +
        'VALUES (?, ?, ?, ?, ?, ?)'
    ).run(row.tokenHash, row.factorId, row.accountId, row.expiresAt, row.createdAt, row.used ? 1 : 0);
  } else {
    ctx.storage.mfaEmailChallenges.set(row.tokenHash, row);
  }
}

function seedFactor(ctx, factor) {
  const row = {
    id: factor.id,
    accountId: factor.accountId,
    status: factor.status,
    secretCiphertext: factor.secretCiphertext || 'v1.sealed.secret',
    emailVerified: Boolean(factor.emailVerified),
    expiresAt: factor.expiresAt ?? null,
    createdAt: factor.createdAt,
    confirmedAt: factor.confirmedAt ?? null,
    lastUsedStep: factor.lastUsedStep ?? null,
    version: factor.version ?? 0,
    recoveryBatchId: factor.recoveryBatchId ?? null
  };
  if (ctx.backend === 'd1') {
    ctx.d1.db.prepare(
      'INSERT INTO mfa_factors (id, account_id, status, secret_ciphertext, email_verified, expires_at, created_at, confirmed_at, last_used_step, version, recovery_batch_id) ' +
        'VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)'
    ).run(
      row.id, row.accountId, row.status, row.secretCiphertext, row.emailVerified ? 1 : 0,
      row.expiresAt, row.createdAt, row.confirmedAt, row.lastUsedStep, row.version, row.recoveryBatchId
    );
  } else {
    ctx.storage.mfaFactors.set(row.id, row);
  }
}

function seedRecoveryCode(ctx, code) {
  const row = {
    codeHash: code.codeHash,
    factorId: code.factorId,
    accountId: code.accountId,
    batchId: code.batchId,
    used: Boolean(code.used),
    createdAt: code.createdAt
  };
  if (ctx.backend === 'd1') {
    ctx.d1.db.prepare(
      'INSERT INTO mfa_recovery_codes (code_hash, factor_id, account_id, batch_id, used, created_at) ' +
        'VALUES (?, ?, ?, ?, ?, ?)'
    ).run(row.codeHash, row.factorId, row.accountId, row.batchId, row.used ? 1 : 0, row.createdAt);
  } else {
    ctx.storage.mfaRecoveryCodes.set(row.codeHash, row);
  }
}

function seedRecoveryToken(ctx, token) {
  const row = {
    tokenHash: token.tokenHash,
    accountId: token.accountId,
    expiresAt: token.expiresAt,
    createdAt: token.createdAt,
    used: Boolean(token.used)
  };
  if (ctx.backend === 'd1') {
    ctx.d1.db.prepare(
      'INSERT INTO recovery_tokens (token_hash, account_id, expires_at, created_at, used) ' +
        'VALUES (?, ?, ?, ?, ?)'
    ).run(row.tokenHash, row.accountId, row.expiresAt, row.createdAt, row.used ? 1 : 0);
  } else {
    ctx.storage.recoveryTokens.set(row.tokenHash, row);
  }
}

for (const backend of BACKENDS) {
  test(`${backend}: daily cleanup prunes terminal rows after 24h grace and protects usable state`, async () => {
    const ctx = setup(backend);
    const now = ctx.clock();
    const cutoff = now - GRACE_MS;
    const account = await addAccount(ctx.storage, { email: 'cleanup@example.com' });

    // Devices: active, revoked, and expired states around the grace boundary.
    const deviceRows = [
      { id: 'dev_active', key: 'active', expiresAt: now + 3_600_000, revokedAt: null },
      { id: 'dev_expired_recent', key: 'expired_recent', expiresAt: now - 3_600_000, revokedAt: null },
      { id: 'dev_expired_old', key: 'expired_old', expiresAt: cutoff - 1, revokedAt: null },
      { id: 'dev_revoked_recent', key: 'revoked_recent', expiresAt: now + 3_600_000, revokedAt: now - 3_600_000 },
      { id: 'dev_revoked_old', key: 'revoked_old', expiresAt: now + 3_600_000, revokedAt: cutoff - 1 }
    ];
    for (const row of deviceRows) {
      seedDevice(ctx, {
        ...row,
        accountId: account.id,
        tokenHash: row.id === 'dev_active'
          ? sha256hex('active-device-token')
          : `device-token-hash-${row.key}`,
        createdAt: cutoff - 10_000,
        revokedReason: row.revokedAt === null ? null : 'revoked'
      });
    }

    // Device login challenges: in-flight, expired, and used rows.
    const deviceChallenges = [
      { tokenHash: 'dc_valid', expiresAt: now + 300_000, createdAt: cutoff - 10_000, used: false },
      { tokenHash: 'dc_expired_recent', expiresAt: now - 1_000, createdAt: cutoff - 10_000, used: false },
      { tokenHash: 'dc_expired_old', expiresAt: cutoff - 1, createdAt: cutoff - 10_000, used: false },
      { tokenHash: 'dc_used_recent', expiresAt: now + 300_000, createdAt: now - 3_600_000, used: true },
      { tokenHash: 'dc_used_old', expiresAt: now + 300_000, createdAt: cutoff - 1, used: true }
    ];
    for (const row of deviceChallenges) {
      seedDeviceChallenge(ctx, { ...row, accountId: account.id });
    }

    // Email challenges: same retention rules as login challenges.
    const emailChallenges = [
      { tokenHash: 'ec_valid', expiresAt: now + 300_000, createdAt: cutoff - 10_000, used: false },
      { tokenHash: 'ec_expired_recent', expiresAt: now - 1_000, createdAt: cutoff - 10_000, used: false },
      { tokenHash: 'ec_expired_old', expiresAt: cutoff - 1, createdAt: cutoff - 10_000, used: false },
      { tokenHash: 'ec_used_recent', expiresAt: now + 300_000, createdAt: now - 3_600_000, used: true },
      { tokenHash: 'ec_used_old', expiresAt: now + 300_000, createdAt: cutoff - 1, used: true }
    ];
    for (const row of emailChallenges) {
      seedEmailChallenge(ctx, { ...row, accountId: account.id, factorId: 'factor_cleanup' });
    }

    // Factors: active factors are never touched, even with an old enrollment
    // expiry. Pending, superseded and disabled factors expire after grace.
    seedFactor(ctx, {
      id: 'factor_cleanup',
      accountId: account.id,
      status: 'active',
      emailVerified: true,
      expiresAt: cutoff - 100_000,
      createdAt: cutoff - 200_000,
      confirmedAt: cutoff - 190_000,
      lastUsedStep: 42,
      version: 7,
      recoveryBatchId: 'batch_current'
    });
    const factorRows = [
      { id: 'factor_pending_valid', status: 'pending', expiresAt: now + 600_000, createdAt: now - 1_000 },
      { id: 'factor_pending_expired_recent', status: 'pending', expiresAt: now - 1_000, createdAt: cutoff - 10_000 },
      { id: 'factor_pending_expired_old', status: 'pending', expiresAt: cutoff - 1, createdAt: cutoff - 10_000 },
      { id: 'factor_superseded_recent', status: 'superseded', expiresAt: now - 1_000, createdAt: cutoff - 10_000 },
      { id: 'factor_superseded_old', status: 'superseded', expiresAt: cutoff - 1, createdAt: cutoff - 10_000 },
      { id: 'factor_disabled_old', status: 'disabled', expiresAt: cutoff - 1, createdAt: cutoff - 200_000, confirmedAt: cutoff - 190_000 }
    ];
    for (const row of factorRows) {
      seedFactor(ctx, { ...row, accountId: account.id, emailVerified: true, version: 1 });
    }

    // Recovery codes: only unused codes in the active factor's current batch
    // are valid. Obsolete codes wait out the grace period from created_at.
    const recoveryCodes = [
      { codeHash: 'rc_valid_old', factorId: 'factor_cleanup', batchId: 'batch_current', used: false, createdAt: cutoff - 100_000 },
      { codeHash: 'rc_used_recent', factorId: 'factor_cleanup', batchId: 'batch_current', used: true, createdAt: now - 1_000 },
      { codeHash: 'rc_used_old', factorId: 'factor_cleanup', batchId: 'batch_current', used: true, createdAt: cutoff - 1 },
      { codeHash: 'rc_old_batch_recent', factorId: 'factor_cleanup', batchId: 'batch_old', used: false, createdAt: now - 1_000 },
      { codeHash: 'rc_old_batch_old', factorId: 'factor_cleanup', batchId: 'batch_old', used: false, createdAt: cutoff - 1 },
      { codeHash: 'rc_inactive_recent', factorId: 'factor_superseded_recent', batchId: 'batch_inactive', used: false, createdAt: now - 1_000 },
      { codeHash: 'rc_inactive_old', factorId: 'factor_superseded_recent', batchId: 'batch_inactive', used: false, createdAt: cutoff - 1 }
    ];
    for (const row of recoveryCodes) {
      seedRecoveryCode(ctx, { ...row, accountId: account.id });
    }

    // Reset tokens: valid, expired, and used tokens around the grace boundary.
    const resetTokens = [
      { tokenHash: 'rt_valid', expiresAt: now + 300_000, createdAt: cutoff - 100_000, used: false },
      { tokenHash: 'rt_expired_recent', expiresAt: now - 1_000, createdAt: cutoff - 10_000, used: false },
      { tokenHash: 'rt_expired_old', expiresAt: cutoff - 1, createdAt: cutoff - 10_000, used: false },
      { tokenHash: 'rt_used_recent', expiresAt: now + 300_000, createdAt: now - 1_000, used: true },
      { tokenHash: 'rt_used_old', expiresAt: now + 300_000, createdAt: cutoff - 1, used: true }
    ];
    for (const row of resetTokens) {
      seedRecoveryToken(ctx, { ...row, accountId: account.id });
    }

    const result = await ctx.storage.pruneExpired(now);
    assert.ok(result, 'cleanup returns per-table counts');

    // Protected state remains usable.
    assert.equal(hasRow(ctx, 'authorized_devices', 'id', 'dev_active'), true);
    assert.equal(hasRow(ctx, 'authorized_devices', 'id', 'dev_expired_recent'), true);
    assert.equal(hasRow(ctx, 'authorized_devices', 'id', 'dev_revoked_recent'), true);
    assert.equal(hasRow(ctx, 'device_login_challenges', 'token_hash', 'dc_valid'), true);
    assert.equal(hasRow(ctx, 'device_login_challenges', 'token_hash', 'dc_used_recent'), true);
    assert.equal(hasRow(ctx, 'mfa_email_challenges', 'token_hash', 'ec_valid'), true);
    assert.equal(hasRow(ctx, 'mfa_email_challenges', 'token_hash', 'ec_used_recent'), true);
    assert.equal(hasRow(ctx, 'mfa_factors', 'id', 'factor_cleanup'), true);
    assert.equal(hasRow(ctx, 'mfa_factors', 'id', 'factor_pending_valid'), true);
    assert.equal(hasRow(ctx, 'mfa_factors', 'id', 'factor_pending_expired_recent'), true);
    assert.equal(hasRow(ctx, 'mfa_factors', 'id', 'factor_superseded_recent'), true);
    assert.equal(hasRow(ctx, 'mfa_recovery_codes', 'code_hash', 'rc_valid_old'), true);
    assert.equal(hasRow(ctx, 'mfa_recovery_codes', 'code_hash', 'rc_used_recent'), true);
    assert.equal(hasRow(ctx, 'mfa_recovery_codes', 'code_hash', 'rc_old_batch_recent'), true);
    assert.equal(hasRow(ctx, 'mfa_recovery_codes', 'code_hash', 'rc_inactive_recent'), true);
    assert.equal(hasRow(ctx, 'recovery_tokens', 'token_hash', 'rt_valid'), true);
    assert.equal(hasRow(ctx, 'recovery_tokens', 'token_hash', 'rt_expired_recent'), true);
    assert.equal(hasRow(ctx, 'recovery_tokens', 'token_hash', 'rt_used_recent'), true);

    // Active factor replay metadata is untouched.
    const active = await ctx.storage.findActiveMfaFactor(account.id);
    assert.equal(active.id, 'factor_cleanup');
    assert.equal(active.lastUsedStep, 42);
    assert.equal(active.version, 7);
    assert.equal(active.recoveryBatchId, 'batch_current');

    // Terminal rows older than the grace period are removed.
    for (const id of ['dev_expired_old', 'dev_revoked_old']) {
      assert.equal(hasRow(ctx, 'authorized_devices', 'id', id), false, `${id} should be pruned`);
    }
    for (const hash of ['dc_expired_old', 'dc_used_old']) {
      assert.equal(hasRow(ctx, 'device_login_challenges', 'token_hash', hash), false, `${hash} should be pruned`);
    }
    for (const hash of ['ec_expired_old', 'ec_used_old']) {
      assert.equal(hasRow(ctx, 'mfa_email_challenges', 'token_hash', hash), false, `${hash} should be pruned`);
    }
    for (const id of ['factor_pending_expired_old', 'factor_superseded_old', 'factor_disabled_old']) {
      assert.equal(hasRow(ctx, 'mfa_factors', 'id', id), false, `${id} should be pruned`);
    }
    for (const hash of ['rc_used_old', 'rc_old_batch_old', 'rc_inactive_old']) {
      assert.equal(hasRow(ctx, 'mfa_recovery_codes', 'code_hash', hash), false, `${hash} should be pruned`);
    }
    for (const hash of ['rt_expired_old', 'rt_used_old']) {
      assert.equal(hasRow(ctx, 'recovery_tokens', 'token_hash', hash), false, `${hash} should be pruned`);
    }

    // Usable credentials and in-flight operations still work after cleanup.
    const devicesRes = await ctx.worker(request('/v1/auth/devices', {
      method: 'GET',
      token: 'active-device-token'
    }));
    assert.equal(devicesRes.status, 200);
    const listedDevices = await devicesRes.json();
    assert.deepEqual(listedDevices.devices.map((device) => device.id), ['dev_active']);
    assert.equal(
      await ctx.storage.consumeRecoveryToken('rt_valid', now),
      account.id,
      'valid reset token survives cleanup'
    );
    const challenge = await ctx.storage.consumeDeviceChallenge('dc_valid', account.id, 0, now);
    assert.ok(challenge, 'valid login challenge survives cleanup');
    const consumed = await ctx.storage.consumeMfaRecoveryCode('rc_valid_old', account.id);
    assert.ok(consumed, 'valid current-batch recovery code survives cleanup');
    assert.equal(rawCount(ctx, 'mfa_recovery_codes') >= 1, true);
  });

  test(`${backend}: concurrent recovery-code regeneration has one winner and keeps only its set`, async () => {
    const ctx = setup(backend);
    const account = await addAccount(ctx.storage);
    const enrolled = await enrollMfa(ctx, account);
    const device = await authorizeDevice(ctx, account, enrolled.secret, { name: 'Laptop' });
    const oldCodes = enrolled.confirmed.recoveryCodes;

    const responses = await Promise.all([
      ctx.worker(request('/v1/auth/mfa/recovery-codes', {
        token: device.deviceToken,
        body: { accountKey: account.key, code: oldCodes[0], kind: 'recovery' }
      })),
      ctx.worker(request('/v1/auth/mfa/recovery-codes', {
        token: device.deviceToken,
        body: { accountKey: account.key, code: oldCodes[1], kind: 'recovery' }
      }))
    ]);
    const statuses = responses.map((res) => res.status).sort();
    assert.deepEqual(statuses, [200, 409]);
    const winner = responses.find((res) => res.status === 200);
    const loser = responses.find((res) => res.status === 409);
    assert.equal((await loser.json()).error, 'conflict');
    const newCodes = (await winner.json()).recoveryCodes;
    assert.equal(newCodes.length, 10);
    assert.equal(new Set(newCodes).size, 10);

    const rows = recoveryRows(ctx, account.id);
    assert.equal(rows.length, 10);
    const storedHashes = new Set(rows.map((row) => row.codeHash || row.code_hash));
    for (const oldCode of oldCodes) {
      assert.equal(storedHashes.has(await hashCode(account.id, oldCode)), false);
    }
    for (const newCode of newCodes) {
      assert.equal(storedHashes.has(await hashCode(account.id, newCode)), true);
    }
    assert.ok(await ctx.storage.findActiveMfaFactor(account.id));
  });

  test(`${backend}: completed reset invalidates a second outstanding reset link`, async () => {
    const ctx = setup(backend);
    const account = await addAccount(ctx.storage);
    const enrolled = await enrollMfa(ctx, account);
    const now = ctx.clock();
    for (const token of ['first-token', 'second-token']) {
      await ctx.storage.createRecoveryToken({
        tokenHash: sha256hex(token),
        accountId: account.id,
        expiresAt: now + 600_000,
        createdAt: now
      });
    }
    const fresh = nextTotp(ctx, enrolled.secret);
    const first = await ctx.worker(request('/v1/account/reset', {
      body: { token: 'first-token', code: fresh, kind: 'totp' }
    }));
    assert.equal(first.status, 200);
    const { accountKey } = await first.json();
    const updated = await ctx.storage.findAccountById(account.id);
    assert.equal(updated.keyHash, sha256hex(accountKey));
    assert.equal(updated.keyGeneration, 1);
    assert.equal((await ctx.storage.findRecoveryToken(sha256hex('first-token'))).used, true);
    assert.equal((await ctx.storage.findRecoveryToken(sha256hex('second-token'))).used, true);

    ctx.clock.advance(30_000);
    const second = await ctx.worker(request('/v1/account/reset', {
      body: {
        token: 'second-token',
        code: totp(enrolled.secret, ctx.clock()),
        kind: 'totp'
      }
    }));
    assert.equal(second.status, 400);
    assert.equal((await ctx.storage.findAccountById(account.id)).keyGeneration, 1);
  });

  test(`${backend}: management IP limit applies across accounts and resets on another IP`, async () => {
    const ctx = setup(backend, {
      MFA_MANAGE_ACCOUNT_LIMIT: '1000',
      MFA_MANAGE_IP_LIMIT: '2',
      MFA_MANAGE_IP_WINDOW_SECONDS: '900'
    });
    const accountA = await addAccount(ctx.storage, { id: 'acct_a', key: 'key-a', email: 'a@example.com' });
    const accountB = await addAccount(ctx.storage, { id: 'acct_b', key: 'key-b', email: 'b@example.com' });
    const mfaA = await enrollMfa(ctx, accountA);
    const mfaB = await enrollMfa(ctx, accountB);
    const deviceA = await authorizeDevice(ctx, accountA, mfaA.secret, { name: 'A' });
    const deviceB = await authorizeDevice(ctx, accountB, mfaB.secret, { name: 'B' });
    const limitedIp = '203.0.113.88';

    const wrongA = wrongTotp(mfaA.secret, ctx.clock());
    const first = await ctx.worker(request('/v1/auth/mfa/recovery-codes', {
      token: deviceA.deviceToken,
      ip: limitedIp,
      body: { accountKey: accountA.key, code: wrongA, kind: 'totp' }
    }));
    assert.equal(first.status, 401);
    const second = await ctx.worker(request('/v1/auth/mfa/recovery-codes', {
      token: deviceB.deviceToken,
      ip: limitedIp,
      body: { accountKey: accountB.key, code: wrongTotp(mfaB.secret, ctx.clock()), kind: 'totp' }
    }));
    assert.equal(second.status, 401);

    ctx.clock.advance(30_000);
    const third = await ctx.worker(request('/v1/auth/mfa/recovery-codes', {
      token: deviceA.deviceToken,
      ip: limitedIp,
      body: { accountKey: accountA.key, code: totp(mfaA.secret, ctx.clock()), kind: 'totp' }
    }));
    assert.equal(third.status, 429);
    assert.equal((await third.json()).error, 'rate_limited');
    assert.equal(recoveryRows(ctx, accountA.id).length, 10, 'limited request does not replace codes');

    const otherIp = await ctx.worker(request('/v1/auth/mfa/recovery-codes', {
      token: deviceA.deviceToken,
      ip: '203.0.113.89',
      body: { accountKey: accountA.key, code: totp(mfaA.secret, ctx.clock()), kind: 'totp' }
    }));
    assert.equal(otherIp.status, 200);
    assert.equal((await otherIp.json()).recoveryCodes.length, 10);
  });

  test(`${backend}: logout and device revocation still work while new logins are off`, async () => {
    const ctx = setup(backend);
    const account = await addAccount(ctx.storage);
    const enrolled = await enrollMfa(ctx, account);
    const device1 = await authorizeDevice(ctx, account, enrolled.secret, { name: 'One' });
    const device2 = await authorizeDevice(ctx, account, enrolled.secret, { name: 'Two' });
    const device3 = await authorizeDevice(ctx, account, enrolled.secret, { name: 'Three' });

    const disabled = workerFor(ctx, {
      MFA_ENABLED: 'false',
      MFA_ENROLLMENT_ENABLED: 'false'
    });
    // New logins are closed.
    const login = await disabled(request('/v1/auth/login', { token: account.key }));
    assert.equal(login.status, 403);
    assert.equal((await login.json()).error, 'mfa_disabled');

    const revoke = await disabled(request('/v1/auth/devices/revoke', {
      token: device1.deviceToken,
      body: { deviceId: device2.deviceId }
    }));
    assert.equal(revoke.status, 200);
    assert.deepEqual(await revoke.json(), { revoked: true, deviceId: device2.deviceId });
    assert.equal((await disabled(request('/v1/auth/devices', {
      method: 'GET',
      token: device2.deviceToken
    }))).status, 401);

    const revokeOthers = await disabled(request('/v1/auth/devices/revoke-others', {
      token: device1.deviceToken,
      body: {}
    }));
    assert.equal(revokeOthers.status, 200);
    assert.deepEqual(await revokeOthers.json(), { revoked: 1 });
    assert.equal((await disabled(request('/v1/auth/devices', {
      method: 'GET',
      token: device3.deviceToken
    }))).status, 401);
    assert.equal((await disabled(request('/v1/auth/devices', {
      method: 'GET',
      token: device1.deviceToken
    }))).status, 200);

    const logout = await disabled(request('/v1/auth/logout', { token: device1.deviceToken }));
    assert.equal(logout.status, 200);
    assert.deepEqual(await logout.json(), { loggedOut: true, deviceId: device1.deviceId });
    assert.equal((await disabled(request('/v1/auth/devices', {
      method: 'GET',
      token: device1.deviceToken
    }))).status, 401);
  });
}

test('scheduled daily cleanup prunes activity and terminal MFA state in one run', async () => {
  const ctx = setup('d1');
  const now = ctx.clock();
  const cutoff = now - GRACE_MS;
  const account = await addAccount(ctx.storage, { email: 'scheduled@example.com' });
  seedDevice(ctx, {
    id: 'scheduled_old_device',
    accountId: account.id,
    tokenHash: 'scheduled-old-token',
    createdAt: cutoff - 100_000,
    expiresAt: cutoff - 1,
    revokedAt: null
  });
  seedDevice(ctx, {
    id: 'scheduled_active_device',
    accountId: account.id,
    tokenHash: 'scheduled-active-token',
    createdAt: cutoff - 100_000,
    expiresAt: now + 3_600_000,
    revokedAt: null
  });
  ctx.d1.db.prepare(
    'INSERT INTO account_activity (account_id, type, created_at) VALUES (?, ?, ?)'
  ).run(account.id, 'device_authorized', now - 31 * 24 * 60 * 60 * 1000);

  const waited = [];
  await workerDefault.scheduled(
    { scheduledTime: now },
    { DB: ctx.d1 },
    { waitUntil: (promise) => waited.push(promise) }
  );
  assert.equal(waited.length, 1);
  await waited[0];

  const devices = ctx.d1.db.prepare('SELECT id FROM authorized_devices').all().map((row) => row.id);
  assert.deepEqual(devices, ['scheduled_active_device']);
  const activity = ctx.d1.db
    .prepare('SELECT COUNT(*) AS count FROM account_activity WHERE account_id = ?')
    .get(account.id);
  assert.equal(Number(activity.count), 0);
});
