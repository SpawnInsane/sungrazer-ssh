import { createHash, timingSafeEqual, createHmac } from 'node:crypto';

export function sha256hex(input) {
  let data;
  if (typeof input === 'string') {
    data = Buffer.from(input, 'utf8');
  } else if (input instanceof ArrayBuffer) {
    data = Buffer.from(input);
  } else if (input instanceof Uint8Array) {
    data = Buffer.from(input);
  } else {
    throw new TypeError('unsupported input type');
  }
  return createHash('sha256').update(data).digest('hex');
}

export function secureEqual(a, b) {
  const bufA = Buffer.from(String(a));
  const bufB = Buffer.from(String(b));
  if (bufA.length !== bufB.length) return false;
  return timingSafeEqual(bufA, bufB);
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
