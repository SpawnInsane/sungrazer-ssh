import { createHash, createHmac } from 'node:crypto';

const encoder = new TextEncoder();

function toBytes(input) {
  if (typeof input === 'string') return encoder.encode(input);
  if (input instanceof ArrayBuffer) return new Uint8Array(input);
  if (ArrayBuffer.isView(input)) {
    return new Uint8Array(input.buffer, input.byteOffset, input.byteLength);
  }
  throw new TypeError('unsupported input type');
}

export function sha256hex(input) {
  return createHash('sha256').update(toBytes(input)).digest('hex');
}

export function secureEqual(a, b) {
  const bytesA = encoder.encode(String(a));
  const bytesB = encoder.encode(String(b));
  if (bytesA.length !== bytesB.length) return false;
  let diff = 0;
  for (let i = 0; i < bytesA.length; i += 1) {
    diff |= bytesA[i] ^ bytesB[i];
  }
  return diff === 0;
}

export function computeEtag(body) {
  // body is a string (the JSON document text)
  if (typeof body !== 'string') {
    throw new TypeError('body must be a string');
  }
  const hex = sha256hex(body);
  return `"${hex}"`;
}

export function hmacHex(secret, data) {
  return createHmac('sha256', secret).update(data).digest('hex');
}

export const DEFAULT_PUBLIC_URL = 'https://sync.sungrazer.dev';

// Terminal MFA/device rows are kept for one day after they become unusable so
// recent sign-out/revocation history and in-flight requests can finish cleanly
// before the daily scheduled cleanup removes them.
export const TERMINAL_CLEANUP_GRACE_MS = 24 * 60 * 60 * 1000;

// Trim trailing slashes in linear time. A regular expression such as /\/+$/
// backtracks quadratically on a long run of slashes followed by a non-slash,
// so walk the string from the end instead.
export function trimTrailingSlashes(value) {
  let end = value.length;
  while (end > 0 && value.charCodeAt(end - 1) === 0x2f) end -= 1;
  return value.slice(0, end);
}

export function publicBaseUrl(publicUrl) {
  return trimTrailingSlashes(publicUrl || DEFAULT_PUBLIC_URL);
}
