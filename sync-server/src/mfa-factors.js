// MFA factor helpers built only on the Web Crypto API so the same code runs
// in the Worker runtime and in Node tests without dependencies.
//
// - newSecret(): 160-bit Base32 TOTP secret (RFC 4648 alphabet, no padding).
// - verifyTotp(secret, code, nowMs): RFC 6238 SHA-1, six digits, 30 s step,
//   +/-1 step drift. Returns the matched step counter or null.
// - sealSecret/openSecret: versioned AES-256-GCM envelope, 32-byte base64url
//   key, account id bound as additional authenticated data.
// - recoveryCodes(): ten unique 128-bit Base32 codes grouped for copying.
// - hashCode(accountId, code): account-scoped SHA-256 hex of exact input.

const encoder = new TextEncoder();
const decoder = new TextDecoder();

const BASE32_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
const BASE64URL_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';
const BASE64URL_VALUES = new Map(
  Array.from(BASE64URL_ALPHABET, (char, index) => [char, index])
);

const SECRET_BYTES = 20; // 160 bits, RFC 4226 recommendation for SHA-1
const KEY_BYTES = 32;
const IV_BYTES = 12;
const GCM_TAG_BYTES = 16;
const RECOVERY_BYTES = 16; // 128 bits
const RECOVERY_CODE_COUNT = 10;

const STEP_MS = 30_000;
const TOTP_DIGITS = 6;
const TOTP_MODULO = 10 ** TOTP_DIGITS;
const DRIFT_STEPS = [-1, 0, 1];

const SEAL_VERSION = 'v1';

function webCrypto() {
  const crypto = globalThis.crypto;
  if (!crypto || !crypto.subtle || typeof crypto.getRandomValues !== 'function') {
    throw new Error('Web Crypto API is unavailable');
  }
  return crypto;
}

function base32Encode(bytes) {
  let out = '';
  let buffer = 0;
  let bits = 0;
  for (const byte of bytes) {
    buffer = ((buffer << 8) | byte) & 0x7fffffff;
    bits += 8;
    while (bits >= 5) {
      bits -= 5;
      out += BASE32_ALPHABET[(buffer >>> bits) & 31];
    }
    if (bits > 0) buffer &= (1 << bits) - 1;
    else buffer = 0;
  }
  if (bits > 0) out += BASE32_ALPHABET[(buffer << (5 - bits)) & 31];
  return out;
}

function base32Decode(text) {
  if (typeof text !== 'string' || text.length === 0) {
    throw new Error('invalid Base32 secret');
  }
  const bytes = [];
  let buffer = 0;
  let bits = 0;
  for (const char of text) {
    const value = BASE32_ALPHABET.indexOf(char);
    if (value === -1) throw new Error('invalid Base32 secret');
    buffer = ((buffer << 5) | value) & 0x7fffffff;
    bits += 5;
    if (bits >= 8) {
      bits -= 8;
      bytes.push((buffer >>> bits) & 0xff);
      if (bits > 0) buffer &= (1 << bits) - 1;
      else buffer = 0;
    }
  }
  // Only leftover pads of 1-4 bits with zero value are canonical unpadded
  // Base32; longer leftovers or non-zero pad bits indicate a malformed secret.
  if (bits >= 5) throw new Error('invalid Base32 secret');
  if (bits > 0 && (buffer & ((1 << bits) - 1)) !== 0) {
    throw new Error('invalid Base32 secret');
  }
  return Uint8Array.from(bytes);
}

function base64UrlEncode(bytes) {
  let out = '';
  for (let i = 0; i < bytes.length; i += 3) {
    const b0 = bytes[i];
    const hasB1 = i + 1 < bytes.length;
    const hasB2 = i + 2 < bytes.length;
    const b1 = hasB1 ? bytes[i + 1] : 0;
    const b2 = hasB2 ? bytes[i + 2] : 0;
    out += BASE64URL_ALPHABET[b0 >> 2];
    out += BASE64URL_ALPHABET[((b0 & 0x03) << 4) | (b1 >> 4)];
    if (hasB1) out += BASE64URL_ALPHABET[((b1 & 0x0f) << 2) | (b2 >> 6)];
    if (hasB2) out += BASE64URL_ALPHABET[b2 & 0x3f];
  }
  return out;
}

function base64UrlDecode(text) {
  if (typeof text !== 'string' || text.length === 0) {
    throw new Error('invalid base64url');
  }
  if (text.length % 4 === 1) throw new Error('invalid base64url');
  const bytes = [];
  for (let i = 0; i < text.length; i += 4) {
    const c0 = BASE64URL_VALUES.get(text[i]);
    const c1 = BASE64URL_VALUES.get(text[i + 1]);
    const c2 = i + 2 < text.length ? BASE64URL_VALUES.get(text[i + 2]) : undefined;
    const c3 = i + 3 < text.length ? BASE64URL_VALUES.get(text[i + 3]) : undefined;
    if (c0 === undefined || c1 === undefined) throw new Error('invalid base64url');
    if (i + 2 < text.length && c2 === undefined) throw new Error('invalid base64url');
    if (i + 3 < text.length && c3 === undefined) throw new Error('invalid base64url');
    bytes.push((c0 << 2) | (c1 >> 4));
    if (c2 !== undefined) {
      bytes.push(((c1 & 0x0f) << 4) | (c2 >> 2));
      if (c3 !== undefined) bytes.push(((c2 & 0x03) << 6) | c3);
    }
  }
  const result = Uint8Array.from(bytes);
  // Reject non-canonical trailing bits and any encoding that would round-trip
  // differently, so malformed inputs fail before reaching a cipher operation.
  if (base64UrlEncode(result) !== text) throw new Error('invalid base64url');
  return result;
}

function decodeKey(key) {
  if (typeof key !== 'string') throw new TypeError('key must be a string');
  let bytes;
  try {
    bytes = base64UrlDecode(key);
  } catch {
    throw new Error('invalid key');
  }
  if (bytes.length !== KEY_BYTES) throw new Error('invalid key');
  return bytes;
}

function validateAccountId(accountId) {
  if (typeof accountId !== 'string') throw new TypeError('accountId must be a string');
  if (accountId.length === 0) throw new Error('accountId must not be empty');
  return accountId;
}

function buildSecretAad(accountId) {
  const accountBytes = encoder.encode(accountId);
  const prefix = encoder.encode(`mfa-factor:secret:${SEAL_VERSION}:${accountBytes.length}:`);
  const aad = new Uint8Array(prefix.length + accountBytes.length);
  aad.set(prefix, 0);
  aad.set(accountBytes, prefix.length);
  return aad;
}

function validateNow(nowMs) {
  if (typeof nowMs !== 'number' || !Number.isFinite(nowMs)) {
    throw new TypeError('nowMs must be a finite number');
  }
  if (nowMs < 0) throw new RangeError('nowMs must not be negative');
  const step = Math.floor(nowMs / STEP_MS);
  if (!Number.isSafeInteger(step)) throw new RangeError('nowMs out of range');
  return step;
}

function counterBytes(step) {
  const bytes = new Uint8Array(8);
  let value = BigInt(step);
  for (let i = 7; i >= 0; i -= 1) {
    bytes[i] = Number(value & 0xffn);
    value >>= 8n;
  }
  return bytes;
}

function dynamicTruncate(signature) {
  const offset = signature[signature.length - 1] & 0x0f;
  const binary = ((signature[offset] & 0x7f) << 24)
    | ((signature[offset + 1] & 0xff) << 16)
    | ((signature[offset + 2] & 0xff) << 8)
    | (signature[offset + 3] & 0xff);
  return String(binary % TOTP_MODULO).padStart(TOTP_DIGITS, '0');
}

function constantTimeEqualText(a, b) {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i += 1) {
    diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  }
  return diff === 0;
}

export async function newSecret() {
  const bytes = new Uint8Array(SECRET_BYTES);
  webCrypto().getRandomValues(bytes);
  return base32Encode(bytes);
}

export async function verifyTotp(secret, code, nowMs) {
  if (typeof secret !== 'string') throw new TypeError('secret must be a string');
  if (typeof code !== 'string') throw new TypeError('code must be a string');
  const currentStep = validateNow(nowMs);
  const secretBytes = base32Decode(secret);

  if (!/^[0-9]{6}$/.test(code)) return null;

  const crypto = webCrypto();
  const key = await crypto.subtle.importKey(
    'raw',
    secretBytes,
    { name: 'HMAC', hash: 'SHA-1' },
    false,
    ['sign']
  );

  let matchedStep = null;
  for (const delta of DRIFT_STEPS) {
    const step = currentStep + delta;
    if (step < 0 || !Number.isSafeInteger(step)) continue;
    const signature = new Uint8Array(
      await crypto.subtle.sign('HMAC', key, counterBytes(step))
    );
    const candidate = dynamicTruncate(signature);
    // Compare every window in constant time; do not short-circuit on a match.
    if (constantTimeEqualText(candidate, code)) matchedStep = step;
  }
  return matchedStep;
}

export async function sealSecret(key, accountId, secret) {
  if (typeof secret !== 'string') throw new TypeError('secret must be a string');
  validateAccountId(accountId);
  if (secret.length === 0) throw new Error('secret must not be empty');
  const keyBytes = decodeKey(key);

  const crypto = webCrypto();
  const iv = new Uint8Array(IV_BYTES);
  crypto.getRandomValues(iv);
  const cryptoKey = await crypto.subtle.importKey(
    'raw',
    keyBytes,
    { name: 'AES-GCM' },
    false,
    ['encrypt']
  );
  const encrypted = new Uint8Array(await crypto.subtle.encrypt(
    {
      name: 'AES-GCM',
      iv,
      additionalData: buildSecretAad(accountId),
      tagLength: GCM_TAG_BYTES * 8
    },
    cryptoKey,
    encoder.encode(secret)
  ));
  return `${SEAL_VERSION}.${base64UrlEncode(iv)}.${base64UrlEncode(encrypted)}`;
}

export async function openSecret(key, accountId, ciphertext) {
  validateAccountId(accountId);
  if (typeof ciphertext !== 'string') throw new TypeError('ciphertext must be a string');
  const keyBytes = decodeKey(key);

  const parts = ciphertext.split('.');
  if (parts.length !== 3 || parts[0] !== SEAL_VERSION) {
    throw new Error('invalid ciphertext');
  }
  let iv;
  let encrypted;
  try {
    iv = base64UrlDecode(parts[1]);
    encrypted = base64UrlDecode(parts[2]);
  } catch {
    throw new Error('invalid ciphertext');
  }
  if (iv.length !== IV_BYTES || encrypted.length < GCM_TAG_BYTES + 1) {
    throw new Error('invalid ciphertext');
  }

  const crypto = webCrypto();
  const cryptoKey = await crypto.subtle.importKey(
    'raw',
    keyBytes,
    { name: 'AES-GCM' },
    false,
    ['decrypt']
  );
  let plaintext;
  try {
    plaintext = await crypto.subtle.decrypt(
      {
        name: 'AES-GCM',
        iv,
        additionalData: buildSecretAad(accountId),
        tagLength: GCM_TAG_BYTES * 8
      },
      cryptoKey,
      encrypted
    );
  } catch {
    throw new Error('ciphertext authentication failed');
  }
  return decoder.decode(new Uint8Array(plaintext));
}

export async function recoveryCodes() {
  const crypto = webCrypto();
  const seen = new Set();
  const codes = [];
  while (codes.length < RECOVERY_CODE_COUNT) {
    const bytes = new Uint8Array(RECOVERY_BYTES);
    crypto.getRandomValues(bytes);
    const compact = base32Encode(bytes);
    const code = [
      compact.slice(0, 4),
      compact.slice(4, 8),
      compact.slice(8, 12),
      compact.slice(12, 16),
      compact.slice(16, 20),
      compact.slice(20, 24),
      compact.slice(24)
    ].join('-');
    if (seen.has(code)) continue;
    seen.add(code);
    codes.push(code);
  }
  return codes;
}

export async function hashCode(accountId, code) {
  validateAccountId(accountId);
  if (typeof code !== 'string') throw new TypeError('code must be a string');
  if (code.length === 0) throw new Error('code must not be empty');

  const accountBytes = encoder.encode(accountId);
  const codeBytes = encoder.encode(code);
  const prefix = encoder.encode(`mfa-factor:hash:v1:${accountBytes.length}:`);
  const input = new Uint8Array(prefix.length + accountBytes.length + 1 + codeBytes.length);
  input.set(prefix, 0);
  input.set(accountBytes, prefix.length);
  input[prefix.length + accountBytes.length] = 0x3a; // ':'
  input.set(codeBytes, prefix.length + accountBytes.length + 1);

  const digest = new Uint8Array(await webCrypto().subtle.digest('SHA-256', input));
  return Array.from(digest, (byte) => byte.toString(16).padStart(2, '0')).join('');
}
