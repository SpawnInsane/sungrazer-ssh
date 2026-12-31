// Phase 1 internal MFA service. There are intentionally no HTTP routes here:
// callers must authenticate the account before invoking these methods, and
// public enrollment waits for the device-authorization flow in Phase 2.
//
// Every method fails closed unless MFA_ENABLED is exactly 'true' and
// MFA_ENCRYPTION_KEY is a canonical 32-byte base64url key. Secrets and tokens
// are never logged or returned in errors; they are stored sealed or hashed.

import { randomBytes, randomUUID } from 'node:crypto';
import {
  newSecret,
  verifyTotp,
  sealSecret,
  openSecret,
  recoveryCodes,
  hashCode
} from './mfa-factors.js';
import { createEmailClient } from './email.js';

const DEFAULT_ENROLLMENT_TTL_SECONDS = 600;
const DEFAULT_CHALLENGE_TTL_SECONDS = 600;
const MAX_TTL_SECONDS = 3600;

const RATE_DEFAULTS = {
  enroll: { accountLimit: 5, accountWindow: 3600, ipLimit: 10, ipWindow: 3600 },
  verify: { accountLimit: 20, accountWindow: 900, ipLimit: 30, ipWindow: 900 }
};

export class MfaError extends Error {
  constructor(code, message, status) {
    super(message);
    this.name = 'MfaError';
    this.code = code;
    this.status = status;
  }
}

function positiveSetting(value, fallback) {
  const parsed = Number(value);
  return Number.isFinite(parsed) && parsed > 0 ? parsed : fallback;
}

function ttlSeconds(value, fallback) {
  const parsed = Number(value);
  if (!Number.isFinite(parsed) || parsed <= 0) return fallback;
  return Math.min(Math.max(Math.floor(parsed), 1), MAX_TTL_SECONDS);
}

function isValidEncryptionKey(key) {
  if (typeof key !== 'string') return false;
  if (!/^[A-Za-z0-9_-]{43}$/.test(key)) return false;
  try {
    const bytes = Buffer.from(key, 'base64url');
    return bytes.length === 32 && bytes.toString('base64url') === key;
  } catch {
    return false;
  }
}

function enrollmentEmailText(token, ttlSecondsValue) {
  const minutes = Math.max(1, Math.ceil(ttlSecondsValue / 60));
  return (
    'Sungrazer Sync — Confirm your email for multi-factor authentication\n\n' +
    'A request was made to add an authenticator app to your Sungrazer Sync account.\n' +
    'Enter this confirmation code to verify that you own this email address:\n\n' +
    'Confirmation code: ' + token + '\n\n' +
    'The code works once and expires in ' + minutes + ' minutes. If you did not request\n' +
    'this, ignore this email and no factor will be added.\n\n' +
    '— Sungrazer · https://sungrazer.dev\n'
  );
}

function sanitizeIp(ip) {
  const text = typeof ip === 'string' && ip.length > 0 ? ip : 'unknown';
  return text.slice(0, 128);
}

export function createMfaService(config = {}) {
  const {
    env = {},
    storage,
    email = createEmailClient(env),
    now: clock = Date.now
  } = config;
  if (!storage) throw new TypeError('storage is required');

  function requireReady() {
    if (env.MFA_ENABLED !== 'true') {
      throw new MfaError('mfa_disabled', 'MFA is disabled', 403);
    }
    if (!isValidEncryptionKey(env.MFA_ENCRYPTION_KEY)) {
      throw new MfaError('mfa_misconfigured', 'MFA configuration is invalid', 500);
    }
    return env.MFA_ENCRYPTION_KEY;
  }

  async function resolveAccount(account) {
    const id = typeof account === 'string'
      ? account
      : account && typeof account.id === 'string'
        ? account.id
        : null;
    if (!id) throw new MfaError('account_required', 'Account is required', 400);
    const stored = await storage.findAccountById(id);
    if (!stored) throw new MfaError('account_not_found', 'Account not found', 404);
    if (stored.status !== 'active') {
      throw new MfaError('account_inactive', 'Account is not active', 402);
    }
    return stored;
  }

  async function enforceRateLimit(action, accountId, ip, now) {
    const defaults = RATE_DEFAULTS[action];
    const upper = action.toUpperCase();
    const accountLimit = Math.floor(
      positiveSetting(env[`MFA_${upper}_ACCOUNT_LIMIT`], defaults.accountLimit)
    );
    const accountWindowMs =
      positiveSetting(env[`MFA_${upper}_ACCOUNT_WINDOW_SECONDS`], defaults.accountWindow) * 1000;
    const ipLimit = Math.floor(positiveSetting(env[`MFA_${upper}_IP_LIMIT`], defaults.ipLimit));
    const ipWindowMs =
      positiveSetting(env[`MFA_${upper}_IP_WINDOW_SECONDS`], defaults.ipWindow) * 1000;
    const address = sanitizeIp(ip);
    const accountAllowed = await storage.allowRequest(
      `mfa:${action}:account:${accountId}`,
      now,
      accountWindowMs,
      accountLimit
    );
    const ipAllowed = await storage.allowRequest(
      `mfa:${action}:ip:${address}`,
      now,
      ipWindowMs,
      ipLimit
    );
    if (!accountAllowed || !ipAllowed) {
      throw new MfaError('rate_limited', 'Too many MFA requests, try again later', 429);
    }
  }

  async function decryptFactorSecret(key, accountId, factor) {
    try {
      return await openSecret(key, accountId, factor.secretCiphertext);
    } catch {
      throw new MfaError('mfa_misconfigured', 'MFA factor could not be opened', 500);
    }
  }

  async function getStatus({ account } = {}) {
    requireReady();
    const stored = await resolveAccount(account);
    const factor = await storage.findLatestMfaFactor(stored.id);
    if (!factor) return { enabled: true, enrolled: false, factor: null };
    return {
      enabled: true,
      enrolled: factor.status === 'active',
      factor: {
        id: factor.id,
        status: factor.status,
        emailVerified: Boolean(factor.emailVerified),
        expiresAt: factor.expiresAt,
        createdAt: factor.createdAt,
        confirmedAt: factor.confirmedAt,
        lastUsedStep: factor.lastUsedStep,
        version: factor.version
      }
    };
  }

  async function beginEnrollment({ account, ip } = {}) {
    const key = requireReady();
    const stored = await resolveAccount(account);
    const recipient = typeof stored.email === 'string' ? stored.email.trim() : '';
    if (!recipient || recipient.length > 254 || /\s/.test(recipient)) {
      throw new MfaError('email_required', 'An account email is required for MFA', 400);
    }
    if (await storage.findActiveMfaFactor(stored.id)) {
      throw new MfaError('already_enrolled', 'MFA is already active for this account', 409);
    }
    const now = clock();
    await enforceRateLimit('enroll', stored.id, ip, now);

    const secret = await newSecret();
    let ciphertext;
    try {
      ciphertext = await sealSecret(key, stored.id, secret);
    } catch {
      throw new MfaError('mfa_misconfigured', 'MFA configuration is invalid', 500);
    }
    const enrollmentTtlMs =
      ttlSeconds(env.MFA_ENROLLMENT_TTL_SECONDS, DEFAULT_ENROLLMENT_TTL_SECONDS) * 1000;
    const challengeTtlMs = Math.min(
      ttlSeconds(env.MFA_EMAIL_CHALLENGE_TTL_SECONDS, DEFAULT_CHALLENGE_TTL_SECONDS) * 1000,
      enrollmentTtlMs
    );
    const factor = {
      id: randomUUID(),
      accountId: stored.id,
      status: 'pending',
      secretCiphertext: ciphertext,
      emailVerified: false,
      expiresAt: now + enrollmentTtlMs,
      createdAt: now,
      confirmedAt: null,
      lastUsedStep: null,
      version: 0,
      recoveryBatchId: null
    };
    const token = randomBytes(32).toString('base64url');
    const challenge = {
      tokenHash: await hashCode(stored.id, token),
      factorId: factor.id,
      accountId: stored.id,
      expiresAt: now + challengeTtlMs,
      createdAt: now,
      used: false
    };
    await storage.createMfaEnrollment(factor, challenge);
    try {
      await email.send({
        to: recipient,
        subject: 'Confirm your Sungrazer Sync MFA email',
        text: enrollmentEmailText(token, challengeTtlMs / 1000)
      });
    } catch {
      try {
        await storage.deleteMfaEnrollment(factor.id, stored.id);
      } catch {
        // Keep the original delivery failure; an unusable pending row expires.
      }
      throw new MfaError('delivery_failed', 'MFA confirmation email could not be sent', 502);
    }
    return {
      enrollmentId: factor.id,
      secret,
      expiresAt: factor.expiresAt,
      challengeExpiresAt: challenge.expiresAt
    };
  }

  async function verifyEmailChallenge({ account, enrollmentId, token, ip } = {}) {
    requireReady();
    const stored = await resolveAccount(account);
    if (
      typeof enrollmentId !== 'string' || enrollmentId.length === 0 || enrollmentId.length > 128 ||
      typeof token !== 'string' || token.length === 0 || token.length > 256
    ) {
      throw new MfaError('invalid_request', 'Enrollment id and code are required', 400);
    }
    const now = clock();
    await enforceRateLimit('verify', stored.id, ip, now);
    const factor = await storage.findMfaFactorById(enrollmentId);
    if (!factor || factor.accountId !== stored.id) {
      throw new MfaError('enrollment_not_found', 'Enrollment not found', 404);
    }
    if (factor.status === 'active') {
      throw new MfaError('already_enrolled', 'MFA is already active for this account', 409);
    }
    if (factor.status !== 'pending') {
      throw new MfaError('invalid_enrollment', 'Enrollment is no longer pending', 409);
    }
    if (!(factor.expiresAt > now)) {
      throw new MfaError('enrollment_expired', 'Enrollment has expired', 410);
    }
    const tokenHash = await hashCode(stored.id, token);
    const consumed = await storage.verifyMfaEmailChallenge(
      tokenHash,
      factor.id,
      stored.id,
      now
    );
    if (!consumed) {
      throw new MfaError('invalid_challenge', 'Email confirmation code is invalid or expired', 400);
    }
    const updated = await storage.markMfaEmailVerified(factor.id, stored.id, now);
    if (!updated) {
      throw new MfaError('enrollment_expired', 'Enrollment has expired', 410);
    }
    return { verified: true, enrollmentId: factor.id, expiresAt: updated.expiresAt };
  }

  async function confirmEnrollment({ account, enrollmentId, code, ip } = {}) {
    const key = requireReady();
    const stored = await resolveAccount(account);
    if (typeof enrollmentId !== 'string' || enrollmentId.length === 0 || enrollmentId.length > 128) {
      throw new MfaError('invalid_request', 'Enrollment id is required', 400);
    }
    const now = clock();
    await enforceRateLimit('verify', stored.id, ip, now);
    const factor = await storage.findMfaFactorById(enrollmentId);
    if (!factor || factor.accountId !== stored.id) {
      throw new MfaError('enrollment_not_found', 'Enrollment not found', 404);
    }
    if (factor.status === 'active') {
      throw new MfaError('already_enrolled', 'MFA is already active for this account', 409);
    }
    if (factor.status !== 'pending') {
      throw new MfaError('invalid_enrollment', 'Enrollment is no longer pending', 409);
    }
    if (!(factor.expiresAt > now)) {
      throw new MfaError('enrollment_expired', 'Enrollment has expired', 410);
    }
    if (!factor.emailVerified) {
      throw new MfaError('email_not_verified', 'Confirm the account email first', 400);
    }
    if (typeof code !== 'string' || !/^[0-9]{6}$/.test(code)) {
      throw new MfaError('invalid_code', 'Authentication code is invalid', 401);
    }
    const secret = await decryptFactorSecret(key, stored.id, factor);
    let step;
    try {
      step = await verifyTotp(secret, code, now);
    } catch {
      throw new MfaError('mfa_misconfigured', 'MFA factor could not be verified', 500);
    }
    if (step === null) {
      throw new MfaError('invalid_code', 'Authentication code is invalid', 401);
    }
    if (factor.lastUsedStep !== null && step <= factor.lastUsedStep) {
      throw new MfaError('code_replayed', 'Authentication code has already been used', 409);
    }
    const codes = await recoveryCodes();
    const recoveryCodeHashes = [];
    for (const recoveryCode of codes) {
      recoveryCodeHashes.push(await hashCode(stored.id, recoveryCode));
    }
    const recoveryBatchId = randomBytes(16).toString('base64url');
    const activated = await storage.activateMfaFactorWithRecoveryCodes({
      factorId: factor.id,
      accountId: stored.id,
      expectedVersion: factor.version,
      now,
      step,
      recoveryBatchId,
      recoveryCodeHashes
    });
    if (!activated) {
      throw new MfaError('invalid_enrollment', 'Enrollment could not be confirmed', 409);
    }
    return {
      factorId: activated.id,
      enrollmentId: activated.id,
      confirmedAt: activated.confirmedAt,
      version: activated.version,
      recoveryCodes: codes
    };
  }

  async function verify({ account, code, kind, ip } = {}) {
    const key = requireReady();
    const stored = await resolveAccount(account);
    const now = clock();
    await enforceRateLimit('verify', stored.id, ip, now);
    if (typeof code !== 'string' || code.length === 0 || code.length > 256) {
      throw new MfaError('invalid_code', 'Authentication code is invalid', 401);
    }
    const factor = await storage.findActiveMfaFactor(stored.id);
    if (!factor) {
      throw new MfaError('not_enrolled', 'MFA is not active for this account', 404);
    }
    let method = kind === undefined || kind === null ? 'auto' : kind;
    if (method !== 'auto' && method !== 'totp' && method !== 'recovery') {
      throw new MfaError('invalid_request', 'Unknown verification method', 400);
    }
    if (method === 'auto') method = /^[0-9]{6}$/.test(code) ? 'totp' : 'recovery';

    if (method === 'totp') {
      if (!/^[0-9]{6}$/.test(code)) {
        throw new MfaError('invalid_code', 'Authentication code is invalid', 401);
      }
      const secret = await decryptFactorSecret(key, stored.id, factor);
      let step;
      try {
        step = await verifyTotp(secret, code, now);
      } catch {
        throw new MfaError('mfa_misconfigured', 'MFA factor could not be verified', 500);
      }
      if (step === null) {
        throw new MfaError('invalid_code', 'Authentication code is invalid', 401);
      }
      if (factor.lastUsedStep !== null && step <= factor.lastUsedStep) {
        throw new MfaError('code_replayed', 'Authentication code has already been used', 409);
      }
      const updated = await storage.consumeMfaTotpStep(
        factor.id,
        stored.id,
        factor.version,
        step
      );
      if (!updated) {
        throw new MfaError('code_replayed', 'Authentication code has already been used', 409);
      }
      return {
        ok: true,
        method: 'totp',
        factorId: updated.id,
        version: updated.version,
        step
      };
    }

    const codeHash = await hashCode(stored.id, code);
    const updated = await storage.consumeMfaRecoveryCode(codeHash, stored.id);
    if (!updated) {
      throw new MfaError('invalid_code', 'Authentication code is invalid', 401);
    }
    return {
      ok: true,
      method: 'recovery',
      factorId: updated.id,
      version: updated.version
    };
  }

  return {
    getStatus,
    beginEnrollment,
    verifyEmailChallenge,
    confirmEnrollment,
    verify
  };
}
