import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { DatabaseSync } from 'node:sqlite';
import { createHash, createHmac, randomBytes } from 'node:crypto';
import { createWorker } from '../src/index.js';
import { InMemoryStorage } from '../src/storage.js';
import { createD1Storage } from '../src/d1storage.js';
import { createMfaService, MfaError } from '../src/mfa.js';
import { sha256hex } from '../src/util.js';

const BACKENDS = ['memory', 'd1'];
const DEFAULT_NOW = 1_700_000_000_000;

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
    MFA_ENABLED: 'true',
    MFA_ENROLLMENT_ENABLED: 'true',
    MFA_ENCRYPTION_KEY: randomBytes(32).toString('base64url'),
    MFA_ENROLLMENT_TTL_SECONDS: '600',
    MFA_EMAIL_CHALLENGE_TTL_SECONDS: '300',
    MFA_ENROLL_ACCOUNT_LIMIT: '50',
    MFA_ENROLL_ACCOUNT_WINDOW_SECONDS: '3600',
    MFA_ENROLL_IP_LIMIT: '50',
    MFA_ENROLL_IP_WINDOW_SECONDS: '3600',
    MFA_VERIFY_ACCOUNT_LIMIT: '50',
    MFA_VERIFY_ACCOUNT_WINDOW_SECONDS: '900',
    MFA_VERIFY_IP_LIMIT: '50',
    MFA_VERIFY_IP_WINDOW_SECONDS: '900',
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
  return { backend, clock, delivered, email, d1, storage, env, service };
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
  return account;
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

async function startEnrollment(ctx, account, ip = '198.51.100.7') {
  const started = await ctx.service.beginEnrollment({ account, ip });
  const message = ctx.delivered.at(-1);
  assert.ok(message, 'enrollment email was delivered');
  return { ...started, token: extractToken(message), message };
}

async function finishEnrollment(ctx, account, ip = '198.51.100.7') {
  const started = await startEnrollment(ctx, account, ip);
  await ctx.service.verifyEmailChallenge({
    account,
    enrollmentId: started.enrollmentId,
    token: started.token,
    ip
  });
  const confirmed = await ctx.service.confirmEnrollment({
    account,
    enrollmentId: started.enrollmentId,
    code: totp(started.secret, ctx.clock()),
    ip
  });
  return { ...started, confirmed };
}

async function rejectsWithCode(fn, code) {
  await assert.rejects(fn, (error) => {
    assert.ok(error instanceof MfaError, `expected MfaError, got ${error}`);
    assert.equal(error.code, code);
    assert.equal(typeof error.status, 'number');
    return true;
  });
}

function countRecoveryRows(ctx, factorId) {
  if (ctx.backend === 'd1') {
    const row = ctx.d1.db
      .prepare('SELECT COUNT(*) AS count FROM mfa_recovery_codes WHERE factor_id = ?')
      .get(factorId);
    return Number(row.count);
  }
  let count = 0;
  for (const row of ctx.storage.mfaRecoveryCodes.values()) {
    if (row.factorId === factorId) count += 1;
  }
  return count;
}

test('MFA is disabled unless MFA_ENABLED is explicitly true', async () => {
  for (const value of [undefined, '', 'false', '1', 'yes', 'TRUE']) {
    const ctx = setup('memory', { MFA_ENABLED: value });
    const account = await addAccount(ctx.storage);
    await rejectsWithCode(
      () => ctx.service.beginEnrollment({ account, ip: '198.51.100.7' }),
      'mfa_disabled'
    );
    await rejectsWithCode(() => ctx.service.getStatus({ account }), 'mfa_disabled');
    await rejectsWithCode(
      () => ctx.service.verify({ account, code: '123456', ip: '198.51.100.7' }),
      'mfa_disabled'
    );
    assert.equal(ctx.delivered.length, 0);
    assert.equal(ctx.storage.accounts.size, 1);
    assert.equal(ctx.storage.mfaFactors ? ctx.storage.mfaFactors.size : 0, 0);
  }
});

test('MFA fails closed when the encryption key is missing or malformed', async () => {
  const key = randomBytes(32).toString('base64url');
  const badKeys = [
    undefined,
    '',
    'short',
    randomBytes(16).toString('base64url'),
    randomBytes(33).toString('base64url'),
    `${key}=`,
    `${key.slice(0, -1)}+`,
    `${key.slice(0, -1)}/`
  ];
  for (const bad of badKeys) {
    const ctx = setup('memory', { MFA_ENCRYPTION_KEY: bad });
    const account = await addAccount(ctx.storage);
    await rejectsWithCode(
      () => ctx.service.beginEnrollment({ account, ip: '198.51.100.7' }),
      'mfa_misconfigured'
    );
    await rejectsWithCode(
      () => ctx.service.verify({ account, code: '123456', ip: '198.51.100.7' }),
      'mfa_misconfigured'
    );
    await rejectsWithCode(() => ctx.service.getStatus({ account }), 'mfa_misconfigured');
    assert.equal(ctx.delivered.length, 0, `no email for bad key ${String(bad)}`);
    assert.equal(ctx.storage.mfaFactors ? ctx.storage.mfaFactors.size : 0, 0);
  }
});

test('rejects unknown or inactive accounts and accounts without an email', async () => {
  const ctx = setup();
  await rejectsWithCode(
    () => ctx.service.beginEnrollment({ account: { id: 'missing' }, ip: '198.51.100.7' }),
    'account_not_found'
  );
  const inactive = await addAccount(ctx.storage, { id: 'acct_inactive', status: 'inactive' });
  await rejectsWithCode(
    () => ctx.service.beginEnrollment({ account: inactive, ip: '198.51.100.7' }),
    'account_inactive'
  );
  const noEmail = await addAccount(ctx.storage, { id: 'acct_no_email', email: null });
  await rejectsWithCode(
    () => ctx.service.beginEnrollment({ account: noEmail, ip: '198.51.100.7' }),
    'email_required'
  );
  const active = await addAccount(ctx.storage, { id: 'acct_plain' });
  await rejectsWithCode(
    () => ctx.service.verify({ account: active, code: '123456', ip: '198.51.100.7' }),
    'not_enrolled'
  );
});

for (const backend of BACKENDS) {
  test(`${backend}: full enrollment, confirmation, TOTP and recovery lifecycle`, async () => {
    const ctx = setup(backend);
    const account = await addAccount(ctx.storage);
    const ip = '198.51.100.7';

    assert.deepEqual(await ctx.service.getStatus({ account }), {
      enabled: true,
      enrolled: false,
      factor: null
    });

    const started = await startEnrollment(ctx, account, ip);
    assert.match(started.enrollmentId, /\S/);
    assert.match(started.secret, /^[A-Z2-7]{32}$/);
    assert.equal(ctx.delivered.length, 1);
    assert.equal(ctx.delivered[0].to, account.email);
    assert.equal(ctx.delivered[0].text.includes(started.secret), false, 'email must not reveal the TOTP secret');
    assert.equal(ctx.delivered[0].text.includes(started.token), true);
    assert.ok(started.expiresAt > ctx.clock());
    assert.ok(started.challengeExpiresAt > ctx.clock());
    assert.ok(started.challengeExpiresAt <= started.expiresAt);

    let status = await ctx.service.getStatus({ account });
    assert.equal(status.enrolled, false);
    assert.equal(status.factor.status, 'pending');
    assert.equal(status.factor.emailVerified, false);
    assert.equal(JSON.stringify(status).includes(started.secret), false);
    assert.equal(JSON.stringify(status).includes('secret_ciphertext'), false);

    await rejectsWithCode(
      () => ctx.service.verifyEmailChallenge({
        account,
        enrollmentId: started.enrollmentId,
        token: 'definitely-wrong-token',
        ip
      }),
      'invalid_challenge'
    );

    const verified = await ctx.service.verifyEmailChallenge({
      account,
      enrollmentId: started.enrollmentId,
      token: started.token,
      ip
    });
    assert.equal(verified.verified, true);
    await rejectsWithCode(
      () => ctx.service.verifyEmailChallenge({
        account,
        enrollmentId: started.enrollmentId,
        token: started.token,
        ip
      }),
      'invalid_challenge'
    );

    const badCode = wrongTotp(started.secret, ctx.clock());
    await rejectsWithCode(
      () => ctx.service.confirmEnrollment({
        account,
        enrollmentId: started.enrollmentId,
        code: badCode,
        ip
      }),
      'invalid_code'
    );
    status = await ctx.service.getStatus({ account });
    assert.equal(status.factor.status, 'pending');

    const confirmCode = totp(started.secret, ctx.clock());
    const confirmed = await ctx.service.confirmEnrollment({
      account,
      enrollmentId: started.enrollmentId,
      code: confirmCode,
      ip
    });
    assert.equal(confirmed.factorId, started.enrollmentId);
    assert.equal(confirmed.confirmedAt, ctx.clock());
    assert.ok(confirmed.version > 0);
    assert.equal(confirmed.recoveryCodes.length, 10);
    assert.equal(new Set(confirmed.recoveryCodes).size, 10);
    for (const code of confirmed.recoveryCodes) {
      assert.match(code, /^[A-Z2-7]{4}(-[A-Z2-7]{4}){5}-[A-Z2-7]{2}$/);
    }

    status = await ctx.service.getStatus({ account });
    assert.equal(status.enrolled, true);
    assert.equal(status.factor.id, started.enrollmentId);
    assert.equal(status.factor.status, 'active');
    assert.equal(status.factor.emailVerified, true);
    assert.equal(JSON.stringify(status).includes(started.secret), false);

    await rejectsWithCode(
      () => ctx.service.confirmEnrollment({
        account,
        enrollmentId: started.enrollmentId,
        code: confirmCode,
        ip
      }),
      'already_enrolled'
    );

    await rejectsWithCode(
      () => ctx.service.verify({ account, code: confirmCode, ip }),
      'code_replayed'
    );

    ctx.clock.advance(30000);
    const nextCode = totp(started.secret, ctx.clock());
    const totpResult = await ctx.service.verify({ account, code: nextCode, ip });
    assert.equal(totpResult.ok, true);
    assert.equal(totpResult.method, 'totp');
    assert.ok(totpResult.version > confirmed.version);
    await rejectsWithCode(
      () => ctx.service.verify({ account, code: nextCode, ip }),
      'code_replayed'
    );

    const recoveryOne = confirmed.recoveryCodes[0];
    const recoveryResult = await ctx.service.verify({ account, code: recoveryOne, ip });
    assert.equal(recoveryResult.ok, true);
    assert.equal(recoveryResult.method, 'recovery');
    assert.ok(recoveryResult.version > totpResult.version);
    await rejectsWithCode(
      () => ctx.service.verify({ account, code: recoveryOne, ip }),
      'invalid_code'
    );

    const recoveryTwo = await ctx.service.verify({
      account,
      code: confirmed.recoveryCodes[1],
      kind: 'recovery',
      ip
    });
    assert.equal(recoveryTwo.ok, true);
    assert.equal(recoveryTwo.method, 'recovery');
    assert.ok(recoveryTwo.version > recoveryResult.version);

    const recoveryByAuto = await ctx.service.verify({
      account,
      code: confirmed.recoveryCodes[2],
      ip
    });
    assert.equal(recoveryByAuto.ok, true);
    assert.equal(recoveryByAuto.method, 'recovery');

    const statusAfter = await ctx.service.getStatus({ account });
    assert.equal(statusAfter.factor.version, recoveryByAuto.version);
    assert.equal(statusAfter.factor.lastUsedStep, Math.floor(ctx.clock() / 30000));
  });

  test(`${backend}: concurrent confirmation, TOTP and recovery replays consume exactly once`, async () => {
    {
      const ctx = setup(backend);
      const account = await addAccount(ctx.storage);
      const ip = '198.51.100.8';
      const started = await startEnrollment(ctx, account, ip);
      await ctx.service.verifyEmailChallenge({
        account,
        enrollmentId: started.enrollmentId,
        token: started.token,
        ip
      });
      const code = totp(started.secret, ctx.clock());
      const results = await Promise.allSettled([
        ctx.service.confirmEnrollment({ account, enrollmentId: started.enrollmentId, code, ip }),
        ctx.service.confirmEnrollment({ account, enrollmentId: started.enrollmentId, code, ip })
      ]);
      const fulfilled = results.filter((result) => result.status === 'fulfilled');
      const rejected = results.filter((result) => result.status === 'rejected');
      assert.equal(fulfilled.length, 1);
      assert.equal(rejected.length, 1);
      assert.equal(rejected[0].reason.code, 'invalid_enrollment');
      assert.equal(countRecoveryRows(ctx, started.enrollmentId), 10);
    }

    {
      const ctx = setup(backend);
      const account = await addAccount(ctx.storage);
      const ip = '198.51.100.9';
      const enrolled = await finishEnrollment(ctx, account, ip);
      ctx.clock.advance(30000);
      const code = totp(enrolled.secret, ctx.clock());
      const results = await Promise.allSettled([
        ctx.service.verify({ account, code, ip }),
        ctx.service.verify({ account, code, ip })
      ]);
      const fulfilled = results.filter((result) => result.status === 'fulfilled');
      const rejected = results.filter((result) => result.status === 'rejected');
      assert.equal(fulfilled.length, 1);
      assert.equal(rejected.length, 1);
      assert.equal(rejected[0].reason.code, 'code_replayed');
    }

    {
      const ctx = setup(backend);
      const account = await addAccount(ctx.storage);
      const ip = '198.51.100.10';
      const enrolled = await finishEnrollment(ctx, account, ip);
      const recoveryCode = enrolled.confirmed.recoveryCodes[0];
      const results = await Promise.allSettled([
        ctx.service.verify({ account, code: recoveryCode, ip }),
        ctx.service.verify({ account, code: recoveryCode, ip })
      ]);
      const fulfilled = results.filter((result) => result.status === 'fulfilled');
      const rejected = results.filter((result) => result.status === 'rejected');
      assert.equal(fulfilled.length, 1);
      assert.equal(rejected.length, 1);
      assert.equal(rejected[0].reason.code, 'invalid_code');
    }
  });
}

test('email challenge and pending enrollment expire independently', async () => {
  {
    const ctx = setup();
    const account = await addAccount(ctx.storage);
    const started = await startEnrollment(ctx, account);
    ctx.clock.advance(300 * 1000 + 1);
    await rejectsWithCode(
      () => ctx.service.verifyEmailChallenge({
        account,
        enrollmentId: started.enrollmentId,
        token: started.token,
        ip: '198.51.100.7'
      }),
      'invalid_challenge'
    );
  }

  {
    const ctx = setup();
    const account = await addAccount(ctx.storage);
    const ip = '198.51.100.7';
    const started = await startEnrollment(ctx, account);
    await ctx.service.verifyEmailChallenge({
      account,
      enrollmentId: started.enrollmentId,
      token: started.token,
      ip
    });
    ctx.clock.advance(600 * 1000 + 1);
    const code = totp(started.secret, ctx.clock());
    await rejectsWithCode(
      () => ctx.service.confirmEnrollment({ account, enrollmentId: started.enrollmentId, code, ip }),
      'enrollment_expired'
    );
    await rejectsWithCode(
      () => ctx.service.verifyEmailChallenge({
        account,
        enrollmentId: started.enrollmentId,
        token: started.token,
        ip
      }),
      'enrollment_expired'
    );
  }

  {
    const ctx = setup();
    const account = await addAccount(ctx.storage);
    const ip = '198.51.100.7';
    const first = await startEnrollment(ctx, account, ip);
    ctx.clock.advance(600 * 1000 + 1);
    await rejectsWithCode(
      () => ctx.service.confirmEnrollment({
        account,
        enrollmentId: first.enrollmentId,
        code: totp(first.secret, ctx.clock()),
        ip
      }),
      'enrollment_expired'
    );
    const second = await startEnrollment(ctx, account, ip);
    assert.notEqual(second.enrollmentId, first.enrollmentId);
    await ctx.service.verifyEmailChallenge({
      account,
      enrollmentId: second.enrollmentId,
      token: second.token,
      ip
    });
    const confirmed = await ctx.service.confirmEnrollment({
      account,
      enrollmentId: second.enrollmentId,
      code: totp(second.secret, ctx.clock()),
      ip
    });
    assert.equal(confirmed.factorId, second.enrollmentId);
  }
});

test('starting a new enrollment supersedes the previous pending secret and challenge', async () => {
  const ctx = setup();
  const account = await addAccount(ctx.storage);
  const ip = '198.51.100.7';
  const first = await startEnrollment(ctx, account, ip);
  ctx.clock.advance(1000);
  const second = await startEnrollment(ctx, account, ip);
  assert.notEqual(second.enrollmentId, first.enrollmentId);
  assert.notEqual(second.token, first.token);

  await rejectsWithCode(
    () => ctx.service.verifyEmailChallenge({
      account,
      enrollmentId: first.enrollmentId,
      token: first.token,
      ip
    }),
    'invalid_enrollment'
  );
  await rejectsWithCode(
    () => ctx.service.confirmEnrollment({
      account,
      enrollmentId: first.enrollmentId,
      code: totp(first.secret, ctx.clock()),
      ip
    }),
    'invalid_enrollment'
  );

  await ctx.service.verifyEmailChallenge({
    account,
    enrollmentId: second.enrollmentId,
    token: second.token,
    ip
  });
  const confirmed = await ctx.service.confirmEnrollment({
    account,
    enrollmentId: second.enrollmentId,
    code: totp(second.secret, ctx.clock()),
    ip
  });
  assert.equal(confirmed.factorId, second.enrollmentId);
});

test('enrollment rate limits apply per account and per IP', async () => {
  {
    const ctx = setup('memory', {
      MFA_ENROLL_ACCOUNT_LIMIT: '2',
      MFA_ENROLL_ACCOUNT_WINDOW_SECONDS: '3600',
      MFA_ENROLL_IP_LIMIT: '50'
    });
    const account = await addAccount(ctx.storage);
    await ctx.service.beginEnrollment({ account, ip: '198.51.100.7' });
    await ctx.service.beginEnrollment({ account, ip: '198.51.100.7' });
    await rejectsWithCode(
      () => ctx.service.beginEnrollment({ account, ip: '198.51.100.7' }),
      'rate_limited'
    );
    ctx.clock.advance(3600 * 1000 + 1);
    await ctx.service.beginEnrollment({ account, ip: '198.51.100.7' });
  }

  {
    const ctx = setup('memory', {
      MFA_ENROLL_ACCOUNT_LIMIT: '50',
      MFA_ENROLL_IP_LIMIT: '2',
      MFA_ENROLL_IP_WINDOW_SECONDS: '3600'
    });
    const first = await addAccount(ctx.storage, { id: 'acct_ip_1' });
    const second = await addAccount(ctx.storage, { id: 'acct_ip_2' });
    const third = await addAccount(ctx.storage, { id: 'acct_ip_3' });
    await ctx.service.beginEnrollment({ account: first, ip: '203.0.113.5' });
    await ctx.service.beginEnrollment({ account: second, ip: '203.0.113.5' });
    await rejectsWithCode(
      () => ctx.service.beginEnrollment({ account: third, ip: '203.0.113.5' }),
      'rate_limited'
    );
    await ctx.service.beginEnrollment({ account: third, ip: '203.0.113.6' });
  }
});

test('verification rate limits apply per account and per IP', async () => {
  {
    const base = setup();
    const account = await addAccount(base.storage);
    const ip = '198.51.100.7';
    const enrolled = await finishEnrollment(base, account, ip);
    const limited = createMfaService({
      env: { ...base.env, MFA_VERIFY_ACCOUNT_LIMIT: '2', MFA_VERIFY_ACCOUNT_WINDOW_SECONDS: '900' },
      storage: base.storage,
      email: base.email,
      now: base.clock
    });
    base.clock.advance(900 * 1000);
    const bad = wrongTotp(enrolled.secret, base.clock());
    await rejectsWithCode(() => limited.verify({ account, code: bad, ip }), 'invalid_code');
    await rejectsWithCode(() => limited.verify({ account, code: bad, ip }), 'invalid_code');
    await rejectsWithCode(() => limited.verify({ account, code: bad, ip }), 'rate_limited');
    base.clock.advance(900 * 1000 + 1);
    const ok = await limited.verify({
      account,
      code: totp(enrolled.secret, base.clock()),
      ip
    });
    assert.equal(ok.ok, true);
  }

  {
    const base = setup();
    const first = await addAccount(base.storage, { id: 'acct_a', email: 'a@example.com' });
    const second = await addAccount(base.storage, { id: 'acct_b', email: 'b@example.com' });
    const ip = '198.51.100.20';
    const firstEnrolled = await finishEnrollment(base, first, ip);
    const secondEnrolled = await finishEnrollment(base, second, ip);
    const limited = createMfaService({
      env: { ...base.env, MFA_VERIFY_IP_LIMIT: '2', MFA_VERIFY_IP_WINDOW_SECONDS: '900' },
      storage: base.storage,
      email: base.email,
      now: base.clock
    });
    base.clock.advance(900 * 1000);
    const firstBad = wrongTotp(firstEnrolled.secret, base.clock());
    const secondBad = wrongTotp(secondEnrolled.secret, base.clock());
    await rejectsWithCode(() => limited.verify({ account: first, code: firstBad, ip }), 'invalid_code');
    await rejectsWithCode(() => limited.verify({ account: first, code: firstBad, ip }), 'invalid_code');
    await rejectsWithCode(() => limited.verify({ account: second, code: secondBad, ip }), 'rate_limited');
    await rejectsWithCode(
      () => limited.verify({ account: second, code: secondBad, ip: '198.51.100.21' }),
      'invalid_code'
    );
  }
});

test('delivery failures clean up pending state and no secret material is logged', async () => {
  const consoleMethods = ['log', 'info', 'warn', 'error', 'debug'];
  const original = {};
  const calls = [];
  for (const method of consoleMethods) {
    original[method] = console[method];
    console[method] = (...args) => {
      calls.push(args.map((arg) => String(arg)).join(' '));
    };
  }
  try {
    const failingEmail = {
      async send() {
        throw new Error('mail provider rejected message');
      }
    };
    const ctx = setup('memory', {}, { email: failingEmail });
    const account = await addAccount(ctx.storage);
    await assert.rejects(
      () => ctx.service.beginEnrollment({ account, ip: '198.51.100.7' }),
      (error) => {
        assert.ok(error instanceof MfaError);
        assert.equal(error.code, 'delivery_failed');
        assert.equal(/mail provider|Confirmation code/.test(error.message), false);
        return true;
      }
    );
    assert.equal(await ctx.service.getStatus({ account }).then((s) => s.factor), null);
    assert.equal(ctx.storage.mfaFactors.size, 0);
    assert.equal(ctx.storage.mfaEmailChallenges.size, 0);
    assert.equal(calls.length, 0);

    const working = setup('memory');
    const owner = await addAccount(working.storage, { id: 'acct_log' });
    const ip = '198.51.100.7';
    const started = await startEnrollment(working, owner, ip);
    await working.service.verifyEmailChallenge({
      account: owner,
      enrollmentId: started.enrollmentId,
      token: started.token,
      ip
    });
    await working.service.confirmEnrollment({
      account: owner,
      enrollmentId: started.enrollmentId,
      code: totp(started.secret, working.clock()),
      ip
    });
    working.clock.advance(30000);
    const code = totp(started.secret, working.clock());
    const verified = await working.service.verify({ account: owner, code, ip });
    const confirmedCodes = working.delivered.length;
    assert.ok(verified.ok);
    const secretValues = [started.secret, started.token, code];
    for (const message of calls) {
      for (const value of secretValues) {
        assert.equal(message.includes(value), false, `log must not contain ${value}`);
      }
    }
    assert.equal(confirmedCodes, 2, 'enrollment confirmation plus the MFA-enabled security notification');
  } finally {
    for (const method of consoleMethods) console[method] = original[method];
  }
});

test('d1: bound listDevices and listActivity apply account and time bindings through all()', async () => {
  const ctx = setup('d1');
  const accountA = await addAccount(ctx.storage, { id: 'acct_list_a' });
  const accountB = await addAccount(ctx.storage, { id: 'acct_list_b' });
  const now = ctx.clock();
  const base = { keyGeneration: 0, createdAt: now - 1_000 };
  await ctx.storage.createDevice({
    ...base,
    id: 'dev_a_active',
    accountId: accountA.id,
    tokenHash: 'hash_a_active',
    name: 'A active',
    expiresAt: now + 60_000
  });
  await ctx.storage.createDevice({
    ...base,
    id: 'dev_a_expired',
    accountId: accountA.id,
    tokenHash: 'hash_a_expired',
    name: 'A expired',
    expiresAt: now - 1
  });
  await ctx.storage.createDevice({
    ...base,
    id: 'dev_a_revoked',
    accountId: accountA.id,
    tokenHash: 'hash_a_revoked',
    name: 'A revoked',
    expiresAt: now + 60_000,
    revokedAt: now - 500
  });
  await ctx.storage.createDevice({
    ...base,
    id: 'dev_b_active',
    accountId: accountB.id,
    tokenHash: 'hash_b_active',
    name: 'B active',
    expiresAt: now + 60_000
  });

  const devices = await ctx.storage.listDevices(accountA.id, now);
  assert.deepEqual(devices.map((device) => device.id), ['dev_a_active']);

  await ctx.storage.recordActivity(accountA.id, ['device_authorized'], now - 5_000);
  await ctx.storage.recordActivity(accountB.id, ['device_revoked'], now - 5_000);
  const events = await ctx.storage.listActivity(accountA.id, now);
  assert.deepEqual(events, [{ type: 'device_authorized', createdAt: now - 5_000 }]);
});

test('D1 stores only sealed secrets, hashed email challenges and hashed recovery codes', async () => {
  const ctx = setup('d1');
  const account = await addAccount(ctx.storage);
  const ip = '198.51.100.7';
  const enrolled = await finishEnrollment(ctx, account, ip);
  const factor = ctx.d1.db
    .prepare('SELECT * FROM mfa_factors WHERE id = ?')
    .get(enrolled.enrollmentId);
  assert.equal(factor.status, 'active');
  assert.equal(factor.email_verified, 1);
  assert.match(factor.secret_ciphertext, /^v1\.[A-Za-z0-9_-]{16}\.[A-Za-z0-9_-]+$/);
  assert.equal(factor.secret_ciphertext.includes(enrolled.secret), false);
  assert.equal(factor.recovery_batch_id.length > 0, true);

  const challenge = ctx.d1.db
    .prepare('SELECT * FROM mfa_email_challenges WHERE factor_id = ?')
    .get(enrolled.enrollmentId);
  assert.equal(challenge.used, 1);
  assert.match(challenge.token_hash, /^[0-9a-f]{64}$/);
  assert.notEqual(challenge.token_hash, enrolled.token);
  assert.equal(challenge.token_hash, await (await import('../src/mfa-factors.js')).hashCode(account.id, enrolled.token));
  assert.equal(JSON.stringify(challenge).includes(enrolled.token), false);

  const codes = ctx.d1.db
    .prepare('SELECT * FROM mfa_recovery_codes WHERE factor_id = ?')
    .all(enrolled.enrollmentId);
  assert.equal(codes.length, 10);
  const storedHashes = new Set(codes.map((row) => row.code_hash));
  assert.equal(storedHashes.size, 10);
  for (const row of codes) {
    assert.equal(row.batch_id, factor.recovery_batch_id);
    assert.match(row.code_hash, /^[0-9a-f]{64}$/);
    assert.equal(row.used, 0);
  }
  for (const plain of enrolled.confirmed.recoveryCodes) {
    assert.equal(storedHashes.has(plain), false);
    assert.equal(storedHashes.has(createHash('sha256').update(plain).digest('hex')), false);
  }
});

test('migration 0003 matches schema.sql for MFA tables and is idempotent', () => {
  const schemaDb = new DatabaseSync(':memory:');
  schemaDb.exec(readFileSync(new URL('../schema.sql', import.meta.url), 'utf8'));
  const migrationSql = readFileSync(
    new URL('../migrations/0003-mfa-foundation.sql', import.meta.url),
    'utf8'
  );

  const migratedDb = new DatabaseSync(':memory:');
  migratedDb.exec(readFileSync(new URL('../schema.sql', import.meta.url), 'utf8'));
  migratedDb
    .prepare('INSERT INTO accounts (id, key_hash, status, email) VALUES (?1, ?2, ?3, ?4)')
    .run('acct_existing', 'hash', 'active', 'existing@example.com');
  migratedDb.exec('DROP TABLE mfa_recovery_codes');
  migratedDb.exec('DROP TABLE mfa_email_challenges');
  migratedDb.exec('DROP TABLE mfa_factors');
  migratedDb.exec(migrationSql);
  migratedDb.exec(migrationSql);

  const selectObjects = (db) =>
    db
      .prepare(
        "SELECT type, name, tbl_name, sql FROM sqlite_master " +
          "WHERE (name LIKE 'mfa_%' OR tbl_name LIKE 'mfa_%') AND type IN ('table', 'index') " +
          'ORDER BY type, name'
      )
      .all()
      .map((row) => ({
        type: row.type,
        name: row.name,
        table: row.tbl_name,
        sql: row.sql ? row.sql.replace(/\s+/g, ' ').trim() : null
      }));

  assert.deepEqual(selectObjects(migratedDb), selectObjects(schemaDb));
  const existing = migratedDb
    .prepare('SELECT id, email FROM accounts WHERE id = ?')
    .get('acct_existing');
  assert.deepEqual({ ...existing }, { id: 'acct_existing', email: 'existing@example.com' });

  const columns = (db, table) =>
    db.prepare(`PRAGMA table_info(${table})`).all().map((col) => col.name);
  for (const table of ['mfa_factors', 'mfa_email_challenges', 'mfa_recovery_codes']) {
    assert.deepEqual(columns(migratedDb, table), columns(schemaDb, table));
  }
  const mfaTables = migratedDb
    .prepare("SELECT name FROM sqlite_master WHERE type = 'table' AND name LIKE 'mfa_%' ORDER BY name")
    .all()
    .map((row) => row.name);
  assert.deepEqual(mfaTables, ['mfa_email_challenges', 'mfa_factors', 'mfa_recovery_codes']);
});

test('existing account-key doc flow is unchanged and no public MFA routes are exposed', async () => {
  const ctx = setup();
  const storage = ctx.storage;
  const account = await addAccount(storage);
  const worker = createWorker({ env: ctx.env, storage, email: ctx.email });

  for (const [path, method] of [
    ['/v1/mfa/enroll', 'POST'],
    ['/v1/mfa/enrollment', 'POST'],
    ['/v1/mfa/verify', 'POST'],
    ['/v1/mfa/recovery', 'POST'],
    ['/mfa.html', 'GET']
  ]) {
    const res = await worker(new Request(`https://example.com${path}`, { method }));
    assert.equal(res.status, 404, `${method} ${path}`);
  }
  assert.equal(ctx.delivered.length, 0);

  const docRes = await worker(new Request('https://example.com/v1/doc', {
    method: 'PUT',
    headers: {
      Authorization: `Bearer ${account.id}-key`,
      'Content-Type': 'application/json',
      'If-None-Match': '*'
    },
    body: JSON.stringify({ hello: 'world' })
  }));
  assert.equal(docRes.status, 204);
  const getRes = await worker(new Request('https://example.com/v1/doc', {
    headers: { Authorization: `Bearer ${account.id}-key` }
  }));
  assert.equal(getRes.status, 200);
  assert.deepEqual(await getRes.json(), { hello: 'world' });
});
