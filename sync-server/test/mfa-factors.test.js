import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHash, createHmac, randomBytes } from 'node:crypto';
import {
  newSecret,
  verifyTotp,
  sealSecret,
  openSecret,
  recoveryCodes,
  hashCode
} from '../src/mfa-factors.js';

const RFC_SECRET = 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ'; // Base32 of "12345678901234567890"

function newKey() {
  return randomBytes(32).toString('base64url');
}

// RFC 4226 SHA-1 HMAC codes for counters 0..9 with the RFC test secret,
// truncated to six digits. RFC 6238 uses the same secret and SHA-1.
const HOTP_SIX_DIGIT = [
  '755224', '287082', '359152', '969429', '338314',
  '254676', '287922', '162583', '399871', '520489'
];

test('newSecret returns a non-empty Base32 string and is awaitable', async () => {
  const pending = newSecret();
  assert.ok(pending instanceof Promise);
  const secret = await pending;
  assert.equal(typeof secret, 'string');
  assert.match(secret, /^[A-Z2-7]{32}$/);
});

test('newSecret produces unique values', async () => {
  const secrets = new Set();
  for (let i = 0; i < 200; i += 1) await secrets.add(await newSecret());
  assert.equal(secrets.size, 200);
});

test('verifyTotp matches RFC 6238 SHA-1 vectors at six digits', async () => {
  // time in seconds -> expected six-digit code from the RFC 6238 appendix
  const vectors = [
    [59, '287082'],
    [1111111109, '081804'],
    [1111111111, '050471'],
    [1234567890, '005924'],
    [2000000000, '279037'],
    [20000000000, '353130']
  ];
  for (const [seconds, code] of vectors) {
    const nowMs = seconds * 1000;
    const step = Math.floor(nowMs / 30000);
    assert.equal(await verifyTotp(RFC_SECRET, code, nowMs), step, `time ${seconds}`);
  }
});

test('verifyTotp matches RFC 4226 SHA-1 counters 0..9', async () => {
  for (let counter = 0; counter < HOTP_SIX_DIGIT.length; counter += 1) {
    const nowMs = counter * 30000;
    assert.equal(
      await verifyTotp(RFC_SECRET, HOTP_SIX_DIGIT[counter], nowMs),
      counter,
      `counter ${counter}`
    );
  }
});

function decodeBase32(text) {
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
  let bits = '';
  for (const ch of text) {
    const value = alphabet.indexOf(ch);
    assert.notEqual(value, -1, 'test secret must be valid Base32');
    bits += value.toString(2).padStart(5, '0');
  }
  const bytes = [];
  for (let i = 0; i + 8 <= bits.length; i += 8) bytes.push(parseInt(bits.slice(i, i + 8), 2));
  return Buffer.from(bytes);
}

function nodeTotp(base32Secret, nowMs) {
  const counter = BigInt(Math.floor(nowMs / 30000));
  const counterBytes = Buffer.alloc(8);
  counterBytes.writeBigUInt64BE(counter);
  const digest = createHmac('sha1', decodeBase32(base32Secret)).update(counterBytes).digest();
  const offset = digest[digest.length - 1] & 0x0f;
  const binary = ((digest[offset] & 0x7f) << 24)
    | ((digest[offset + 1] & 0xff) << 16)
    | ((digest[offset + 2] & 0xff) << 8)
    | (digest[offset + 3] & 0xff);
  return String(binary % 1_000_000).padStart(6, '0');
}

function randomSecretBase32(bytes) {
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
  let bits = '';
  for (const byte of randomBytes(bytes)) bits += byte.toString(2).padStart(8, '0');
  let out = '';
  for (let i = 0; i < bits.length; i += 5) {
    out += alphabet[parseInt(bits.slice(i, i + 5).padEnd(5, '0'), 2)];
  }
  return out;
}

test('verifyTotp accepts one step of clock skew on either side', async () => {
  const nowMs = 10 * 30000 + 1234; // step 10
  assert.equal(await verifyTotp(RFC_SECRET, nodeTotp(RFC_SECRET, 9 * 30000), nowMs), 9);
  assert.equal(await verifyTotp(RFC_SECRET, nodeTotp(RFC_SECRET, 10 * 30000), nowMs), 10);
  assert.equal(await verifyTotp(RFC_SECRET, nodeTotp(RFC_SECRET, 11 * 30000), nowMs), 11);
});

test('verifyTotp returns the matched step for the previous and next window', async () => {
  const nowMs = 50 * 30000 + 500;
  const step49Code = nodeTotp(RFC_SECRET, 49 * 30000);
  const step51Code = nodeTotp(RFC_SECRET, 51 * 30000);
  assert.equal(await verifyTotp(RFC_SECRET, step49Code, nowMs), 49);
  assert.equal(await verifyTotp(RFC_SECRET, step51Code, nowMs), 51);
});

test('verifyTotp rejects codes outside the +/-1 step window', async () => {
  const nowMs = 20 * 30000;
  const code = nodeTotp(RFC_SECRET, nowMs);
  const farPast = nodeTotp(RFC_SECRET, nowMs - 2 * 30000);
  const farFuture = nodeTotp(RFC_SECRET, nowMs + 2 * 30000);
  assert.equal(await verifyTotp(RFC_SECRET, code, nowMs), 20);
  assert.equal(await verifyTotp(RFC_SECRET, farPast, nowMs), null);
  assert.equal(await verifyTotp(RFC_SECRET, farFuture, nowMs), null);
});

test('verifyTotp rejects a code produced by another secret', async () => {
  const nowMs = 1_000_000;
  let secret = randomSecretBase32(20);
  while (nodeTotp(secret, nowMs) === nodeTotp(RFC_SECRET, nowMs)) secret = randomSecretBase32(20);
  const otherCode = nodeTotp(secret, nowMs);
  assert.equal(await verifyTotp(RFC_SECRET, otherCode, nowMs), null);
});

test('verifyTotp rejects malformed codes by returning null', async () => {
  const nowMs = 59_000;
  assert.equal(await verifyTotp(RFC_SECRET, '', nowMs), null);
  assert.equal(await verifyTotp(RFC_SECRET, '28708', nowMs), null);
  assert.equal(await verifyTotp(RFC_SECRET, '2870820', nowMs), null);
  assert.equal(await verifyTotp(RFC_SECRET, '28708a', nowMs), null);
  assert.equal(await verifyTotp(RFC_SECRET, ' 287082', nowMs), null);
  assert.equal(await verifyTotp(RFC_SECRET, '287082 ', nowMs), null);
  assert.equal(await verifyTotp(RFC_SECRET, '287 082', nowMs), null);
  assert.equal(await verifyTotp(RFC_SECRET, '287082\n', nowMs), null);
  assert.equal(await verifyTotp(RFC_SECRET, '000000', 0), null);
});

test('verifyTotp rejects malformed arguments and secrets', async () => {
  const nowMs = 59_000;
  await assert.rejects(() => verifyTotp(null, '287082', nowMs), TypeError);
  await assert.rejects(() => verifyTotp(123, '287082', nowMs), TypeError);
  await assert.rejects(() => verifyTotp(RFC_SECRET, null, nowMs), TypeError);
  await assert.rejects(() => verifyTotp(RFC_SECRET, 287082, nowMs), TypeError);
  await assert.rejects(() => verifyTotp(RFC_SECRET, '287082', NaN), TypeError);
  await assert.rejects(() => verifyTotp(RFC_SECRET, '287082', Infinity), TypeError);
  await assert.rejects(() => verifyTotp(RFC_SECRET, '287082', -1), RangeError);
  await assert.rejects(() => verifyTotp(RFC_SECRET, '287082', '59000'), TypeError);

  for (const bad of ['', '=', 'GEZDGNBVGY3TQOJQ=', 'gezdgnbvgy3tqojqgezdgnbvgy3tqojq',
    'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJ1', 'GEZD GNBVGY3TQOJQGEZDGNBVGY3TQOJQ', 'A', 'AB']) {
    await assert.rejects(() => verifyTotp(bad, '287082', nowMs), `secret ${JSON.stringify(bad)}`);
  }
});

test('sealSecret/openSecret round-trips and produces a versioned ciphertext', async () => {
  const key = newKey();
  const accountId = 'acct_01HXYZ';
  const secret = await newSecret();
  const sealed = await sealSecret(key, accountId, secret);
  assert.equal(typeof sealed, 'string');
  assert.match(sealed, /^v1\.[A-Za-z0-9_-]{16}\.[A-Za-z0-9_-]+$/);
  assert.ok(!sealed.includes(secret));
  assert.equal(await openSecret(key, accountId, sealed), secret);
});

test('sealSecret uses a fresh IV per call', async () => {
  const key = newKey();
  const accountId = 'acct_1';
  const secret = 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ';
  const first = await sealSecret(key, accountId, secret);
  const second = await sealSecret(key, accountId, secret);
  assert.notEqual(first, second);
  assert.equal(await openSecret(key, accountId, first), secret);
  assert.equal(await openSecret(key, accountId, second), secret);
});

test('openSecret rejects the wrong key or account', async () => {
  const key = newKey();
  const sealed = await sealSecret(key, 'acct_a', 'JBSWY3DPEHPK3PXP');
  await assert.rejects(() => openSecret(newKey(), 'acct_a', sealed));
  await assert.rejects(() => openSecret(key, 'acct_b', sealed));
  await assert.rejects(() => openSecret(key, 'ACCT_A', sealed));
  await assert.rejects(() => openSecret(key, 'acct_a ', sealed));
});

test('openSecret rejects tampered and malformed ciphertexts', async () => {
  const key = newKey();
  const accountId = 'acct_tamper';
  const sealed = await sealSecret(key, accountId, 'JBSWY3DPEHPK3PXP');
  const [version, iv, body] = sealed.split('.');

  function flip(text, index) {
    const chars = text.split('');
    chars[index] = chars[index] === 'A' ? 'B' : 'A';
    return chars.join('');
  }

  const variants = [
    '',
    'v1',
    'v1.',
    'v1..',
    `v2.${iv}.${body}`,
    `v1.${flip(iv, 0)}.${body}`,
    `v1.${iv}.${flip(body, 0)}`,
    `v1.${iv}.${body.slice(0, -1)}`,
    `v1.${iv}.${body}A`,
    `v1.${iv}.${body}=`,
    `v1.${iv}.${body}.extra`,
    `v1.${iv}.${body.replace(/[A-Za-z0-9_-]/, '+')}`,
    `${sealed}x`
  ];
  for (const variant of variants) {
    await assert.rejects(() => openSecret(key, accountId, variant), `ciphertext ${JSON.stringify(variant)}`);
  }
});

test('sealSecret/openSecret reject malformed inputs and do not leak material', async () => {
  const key = newKey();
  const valid = await sealSecret(key, 'acct', 'JBSWY3DPEHPK3PXP');

  await assert.rejects(() => sealSecret(null, 'acct', 'secret'), TypeError);
  await assert.rejects(() => sealSecret(key, null, 'secret'), TypeError);
  await assert.rejects(() => sealSecret(key, 'acct', null), TypeError);
  await assert.rejects(() => sealSecret(key, '', 'secret'));
  await assert.rejects(() => sealSecret(key, 'acct', ''));
  await assert.rejects(() => openSecret(null, 'acct', valid), TypeError);
  await assert.rejects(() => openSecret(key, null, valid), TypeError);
  await assert.rejects(() => openSecret(key, 'acct', null), TypeError);

  for (const badKey of ['', 'short', randomBytes(16).toString('base64url'),
    randomBytes(33).toString('base64url'), `${key}=`,
    `${key.slice(0, -1)}+`, `${key.slice(0, -1)}/`]) {
    await assert.rejects(() => sealSecret(badKey, 'acct', 'secret'), `key ${badKey}`);
    await assert.rejects(() => openSecret(badKey, 'acct', valid), `key ${badKey}`);
  }

  const secret = 'SUPER-SECRET-VALUE';
  const sealed = await sealSecret(key, 'acct', secret);
  try {
    await assert.rejects(() => openSecret(newKey(), 'acct', sealed), (error) => {
      assert.ok(error instanceof Error);
      assert.ok(!String(error.message).includes(secret));
      return true;
    });
  } catch (error) {
    assert.fail(error);
  }
  assert.ok(!sealed.includes(secret));
});

test('recoveryCodes returns ten unique human-copyable 128-bit codes', async () => {
  const pending = recoveryCodes();
  assert.ok(pending instanceof Promise);
  const codes = await pending;
  assert.ok(Array.isArray(codes));
  assert.equal(codes.length, 10);
  assert.equal(new Set(codes).size, 10);
  for (const code of codes) {
    assert.equal(typeof code, 'string');
    assert.match(code, /^[A-Z2-7]{4}(-[A-Z2-7]{4}){5}-[A-Z2-7]{2}$/);
    const compact = code.replaceAll('-', '');
    assert.equal(compact.length, 26); // ceil(128 / 5) Base32 symbols
  }
});

test('recoveryCodes generates fresh codes on each call', async () => {
  const first = await recoveryCodes();
  const second = await recoveryCodes();
  const overlap = first.filter((code) => second.includes(code));
  assert.equal(overlap.length, 0);
});

test('hashCode returns account-scoped SHA-256 hex and preserves exact input', async () => {
  const digest = await hashCode('acct_1', '123456');
  assert.equal(typeof digest, 'string');
  assert.match(digest, /^[0-9a-f]{64}$/);
  assert.equal(await hashCode('acct_1', '123456'), digest);
  assert.notEqual(await hashCode('acct_2', '123456'), digest);
  assert.notEqual(await hashCode('acct_1', '123457'), digest);

  // Exact input, no trimming, case folding, or Unicode normalization.
  const variants = ['token', 'Token', 'TOKEN', 'token ', ' token', ' token ',
    'caf\u00e9', 'cafe\u0301'];
  const hashes = new Set();
  for (const value of variants) hashes.add(await hashCode('acct_1', value));
  assert.equal(hashes.size, variants.length);

  // Opaque email challenge tokens may contain arbitrary punctuation.
  assert.notEqual(await hashCode('acct_1', 'a.b-c_d~e'), await hashCode('acct_1', 'a.b-c_d~f'));
  assert.equal(await hashCode('acct_1', 'a.b-c_d~e'), await hashCode('acct_1', 'a.b-c_d~e'));
});

test('hashCode is domain-separated from a plain SHA-256 of the input', async () => {
  const code = '123456';
  const plain = createHash('sha256').update(code, 'utf8').digest('hex');
  const digest = await hashCode('acct_1', code);
  assert.notEqual(digest, plain);
  const accountOnly = createHash('sha256').update('acct_1', 'utf8').digest('hex');
  assert.notEqual(digest, accountOnly);
});

test('hashCode does not collide on field boundaries', async () => {
  assert.notEqual(await hashCode('a:1', 'b'), await hashCode('a', '1:b'));
  assert.notEqual(await hashCode('a', 'bc'), await hashCode('ab', 'c'));
  assert.notEqual(
    await hashCode('caf\u00e9', 'x'),
    await hashCode('caf', '\u00e9x')
  );
});

test('hashCode rejects malformed inputs', async () => {
  await assert.rejects(() => hashCode(null, '123456'), TypeError);
  await assert.rejects(() => hashCode('acct', null), TypeError);
  await assert.rejects(() => hashCode(123, '123456'), TypeError);
  await assert.rejects(() => hashCode('acct', 123456), TypeError);
  await assert.rejects(() => hashCode('', '123456'));
  await assert.rejects(() => hashCode('acct', ''));
});
