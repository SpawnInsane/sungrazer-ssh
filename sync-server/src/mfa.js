// Internal MFA service. Callers must authenticate the account before invoking
// these methods; HTTP routes live in index.js.
//
// Every method fails closed unless MFA_ENABLED is exactly 'true' and
// MFA_ENCRYPTION_KEY is a canonical 32-byte base64url key. Enrollment methods
// additionally require MFA_ENROLLMENT_ENABLED to be exactly 'true'. Secrets
// and tokens are never logged or returned in errors; they are stored sealed
// or hashed.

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
import { createActivityService } from './activity.js';
import { sha256hex, secureEqual } from './util.js';

const DEFAULT_ENROLLMENT_TTL_SECONDS = 600;
const DEFAULT_CHALLENGE_TTL_SECONDS = 600;
const MAX_TTL_SECONDS = 3600;
const DEFAULT_LOGIN_CHALLENGE_TTL_SECONDS = 300;
const DEFAULT_DEVICE_TTL_SECONDS = 30 * 24 * 60 * 60;
const MAX_DEVICE_TTL_SECONDS = 365 * 24 * 60 * 60;
const DEFAULT_MAX_CHALLENGES = 5;
const DEFAULT_MAX_DEVICES = 10;
const DEFAULT_DEVICE_NAME = 'Sync device';
const MAX_DEVICE_NAME_LENGTH = 64;

const RATE_DEFAULTS = {
  enroll: { accountLimit: 5, accountWindow: 3600, ipLimit: 10, ipWindow: 3600 },
  verify: { accountLimit: 20, accountWindow: 900, ipLimit: 30, ipWindow: 900 },
  login: { accountLimit: 10, accountWindow: 900, ipLimit: 20, ipWindow: 900 },
  manage: { accountLimit: 10, accountWindow: 900, ipLimit: 20, ipWindow: 900 },
  stepup: { accountLimit: 20, accountWindow: 900, ipLimit: 30, ipWindow: 900 }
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

function deviceTtlSeconds(value) {
  const parsed = Number(value);
  if (!Number.isFinite(parsed) || parsed <= 0) return DEFAULT_DEVICE_TTL_SECONDS;
  return Math.min(Math.max(Math.floor(parsed), 1), MAX_DEVICE_TTL_SECONDS);
}

function accountKeyGeneration(account) {
  const value = account && account.keyGeneration;
  return Number.isInteger(value) && value >= 0 ? value : 0;
}

function requireExplicitKind(kind) {
  if (kind !== 'totp' && kind !== 'recovery') {
    throw new MfaError('invalid_request', "kind must be 'totp' or 'recovery'", 400);
  }
}

function sanitizeStoredName(value) {
  if (typeof value !== 'string') return DEFAULT_DEVICE_NAME;
  const cleaned = value
    .replace(/[\u0000-\u001f\u007f]/g, ' ')
    .replace(/\s+/g, ' ')
    .trim()
    .slice(0, MAX_DEVICE_NAME_LENGTH);
  return cleaned || DEFAULT_DEVICE_NAME;
}

function sanitizeDeviceName(value) {
  if (value === undefined || value === null) return DEFAULT_DEVICE_NAME;
  if (typeof value !== 'string') {
    throw new MfaError('invalid_request', 'Device name must be a string', 400);
  }
  return sanitizeStoredName(value);
}

function summarizeDevice(device, currentDeviceId) {
  return {
    id: device.id,
    name: sanitizeStoredName(device.name),
    createdAt: device.createdAt,
    expiresAt: device.expiresAt,
    lastUsedAt: device.lastUsedAt === undefined ? null : device.lastUsedAt,
    current: device.id === currentDeviceId
  };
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
    now: clock = Date.now,
    activity: activityOverride
  } = config;
  if (!storage) throw new TypeError('storage is required');
  const activity = activityOverride || createActivityService({ env, storage, email, now: clock });

  function requireReady() {
    if (env.MFA_ENABLED !== 'true') {
      throw new MfaError('mfa_disabled', 'MFA is disabled', 403);
    }
    if (!isValidEncryptionKey(env.MFA_ENCRYPTION_KEY)) {
      throw new MfaError('mfa_misconfigured', 'MFA configuration is invalid', 500);
    }
    return env.MFA_ENCRYPTION_KEY;
  }

  // Enrollment is a separate switch from login/verification so operators can
  // keep MFA login on while public enrollment stays closed (or turn both off).
  function requireEnrollmentReady() {
    const key = requireReady();
    if (env.MFA_ENROLLMENT_ENABLED !== 'true') {
      throw new MfaError('mfa_enrollment_disabled', 'MFA enrollment is disabled', 403);
    }
    return key;
  }

  function assertEnrollmentEnabled() {
    requireEnrollmentReady();
  }

  function assertEnabled() {
    requireReady();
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

  async function requireStoredAccount(account) {
    const id = typeof account === 'string'
      ? account
      : account && typeof account.id === 'string'
        ? account.id
        : null;
    if (!id) throw new MfaError('account_required', 'Account is required', 400);
    const stored = await storage.findAccountById(id);
    if (!stored) throw new MfaError('account_not_found', 'Account not found', 404);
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
    const key = requireEnrollmentReady();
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
    const key = requireEnrollmentReady();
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
    // The authenticator secret is only revealed after the emailed one-time
    // token is exchanged, so a pending enrollment alone leaks no secret.
    const secret = await decryptFactorSecret(key, stored.id, updated);
    return { verified: true, enrollmentId: factor.id, expiresAt: updated.expiresAt, secret };
  }

  async function confirmEnrollment({ account, enrollmentId, code, ip } = {}) {
    const key = requireEnrollmentReady();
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
    await activity.record(stored, ['mfa_enabled'], now);
    return {
      factorId: activated.id,
      enrollmentId: activated.id,
      confirmedAt: activated.confirmedAt,
      version: activated.version,
      recoveryCodes: codes
    };
  }

  async function verify({ account, code, kind, ip, allowInactive = false } = {}) {
    const key = requireReady();
    const stored = allowInactive ? await requireStoredAccount(account) : await resolveAccount(account);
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

  // Phase 2: exchange an authenticated account key for a short-lived,
  // single-use, account-bound login challenge. Requires an active MFA factor;
  // the challenge is stored only as a hash together with the key generation.
  async function startLogin({ account, ip } = {}) {
    requireReady();
    const stored = await resolveAccount(account);
    const factor = await storage.findActiveMfaFactor(stored.id);
    if (!factor) {
      throw new MfaError('not_enrolled', 'MFA is not active for this account', 409);
    }
    const now = clock();
    await enforceRateLimit('login', stored.id, ip, now);
    const maxChallenges = Math.floor(
      positiveSetting(env.MFA_LOGIN_MAX_CHALLENGES, DEFAULT_MAX_CHALLENGES)
    );
    const outstanding = await storage.countActiveDeviceChallenges(stored.id, now);
    if (outstanding >= maxChallenges) {
      throw new MfaError('too_many_challenges', 'Too many pending login challenges', 429);
    }
    const challengeTtlMs =
      ttlSeconds(env.MFA_LOGIN_CHALLENGE_TTL_SECONDS, DEFAULT_LOGIN_CHALLENGE_TTL_SECONDS) * 1000;
    const token = randomBytes(32).toString('base64url');
    const challenge = {
      tokenHash: sha256hex(token),
      accountId: stored.id,
      keyGeneration: accountKeyGeneration(stored),
      expiresAt: now + challengeTtlMs,
      createdAt: now,
      used: false
    };
    await storage.createDeviceChallenge(challenge);
    return { challenge: token, expiresAt: challenge.expiresAt };
  }

  // Phase 2: verify TOTP or a recovery code for a login challenge, then issue a
  // random per-device token. The raw token is returned once and only its hash
  // is stored; the device is bound to the account and current key generation.
  async function completeLogin({ challenge, code, kind, name, deviceName, ip } = {}) {
    requireReady();
    if (
      typeof challenge !== 'string' ||
      challenge.length === 0 ||
      challenge.length > 256
    ) {
      throw new MfaError('invalid_challenge', 'Login challenge is invalid or expired', 401);
    }
    const now = clock();
    const challengeHash = sha256hex(challenge);
    const record = await storage.findDeviceChallenge(challengeHash);
    if (!record || record.used || !(record.expiresAt > now)) {
      throw new MfaError('invalid_challenge', 'Login challenge is invalid or expired', 401);
    }
    const stored = await resolveAccount(record.accountId);
    if (record.keyGeneration !== accountKeyGeneration(stored)) {
      throw new MfaError('invalid_challenge', 'Login challenge is invalid or expired', 401);
    }
    const factor = await storage.findActiveMfaFactor(stored.id);
    if (!factor) {
      throw new MfaError('not_enrolled', 'MFA is not active for this account', 409);
    }
    const deviceLabel = sanitizeDeviceName(name !== undefined ? name : deviceName);
    const maxDevices = Math.floor(positiveSetting(env.MFA_MAX_DEVICES, DEFAULT_MAX_DEVICES));
    if ((await storage.countActiveDevices(stored.id, now)) >= maxDevices) {
      throw new MfaError('device_limit', 'Too many authorized devices', 409);
    }
    // Verify TOTP/recovery through the Phase 1 service: this enforces its rate
    // limits, consumes the TOTP step or recovery code exactly once, and rejects
    // replayed or invalid codes.
    const verified = await verify({ account: stored, code, kind, ip });
    const consumed = await storage.consumeDeviceChallenge(
      challengeHash,
      stored.id,
      record.keyGeneration,
      clock()
    );
    if (!consumed) {
      throw new MfaError('invalid_challenge', 'Login challenge is invalid or expired', 401);
    }
    // Re-read after consuming so a concurrent key rotation fails closed.
    const current = await storage.findAccountById(stored.id);
    if (
      !current ||
      current.status !== 'active' ||
      accountKeyGeneration(current) !== record.keyGeneration
    ) {
      throw new MfaError('invalid_challenge', 'Login challenge is invalid or expired', 401);
    }
    if (!(await storage.findActiveMfaFactor(stored.id))) {
      throw new MfaError('not_enrolled', 'MFA is not active for this account', 409);
    }
    const issuedAt = clock();
    const token = randomBytes(32).toString('base64url');
    const ttlMs = deviceTtlSeconds(env.MFA_DEVICE_TTL_SECONDS) * 1000;
    const device = {
      id: randomUUID(),
      accountId: stored.id,
      tokenHash: sha256hex(token),
      name: deviceLabel,
      keyGeneration: record.keyGeneration,
      createdAt: issuedAt,
      expiresAt: issuedAt + ttlMs,
      lastUsedAt: null,
      revokedAt: null,
      revokedReason: null
    };
    await storage.createDevice(device);
    const loginEvents = ['device_authorized'];
    if (verified && verified.method === 'recovery') loginEvents.push('recovery_code_used');
    await activity.record(stored, loginEvents, issuedAt);
    return {
      deviceId: device.id,
      deviceToken: token,
      name: device.name,
      createdAt: device.createdAt,
      expiresAt: device.expiresAt
    };
  }

  // Phase 4 step-up: require the account's current account key plus a fresh
  // TOTP or recovery code against the same account's active factor. Used by
  // MFA management and billing portal issuance. Runs only after the caller has
  // already authenticated a current device or the account key.
  async function verifyStepUp({
    account,
    accountKey,
    code,
    kind,
    ip,
    allowInactive = false
  } = {}) {
    requireReady();
    const stored = allowInactive
      ? await requireStoredAccount(account)
      : await resolveAccount(account);
    if (typeof accountKey !== 'string' || accountKey.trim().length === 0) {
      throw new MfaError('invalid_account_key', 'Account key is required', 401);
    }
    if (!secureEqual(sha256hex(accountKey.trim()), stored.keyHash)) {
      throw new MfaError('invalid_account_key', 'Account key is incorrect', 401);
    }
    if (typeof code !== 'string' || code.length === 0 || code.length > 256) {
      throw new MfaError('mfa_code_required', 'An authenticator or recovery code is required', 401);
    }
    requireExplicitKind(kind);
    await enforceRateLimit('stepup', stored.id, ip, clock());
    return verify({ account: stored, code, kind, ip, allowInactive });
  }

  // Phase 4 account recovery: the emailed single-use recovery token has already
  // resolved the account, so a lost account key is not required. Require both
  // the token-resolved account and a fresh TOTP code or unused recovery code
  // bound to that same account. Strict accountKey step-up remains for MFA
  // management and billing.
  async function verifyResetFactor({ account, code, kind, ip } = {}) {
    requireReady();
    const stored = await resolveAccount(account);
    if (typeof code !== 'string' || code.length === 0 || code.length > 256) {
      throw new MfaError('mfa_code_required', 'An authenticator or recovery code is required', 401);
    }
    requireExplicitKind(kind);
    await enforceRateLimit('stepup', stored.id, ip, clock());
    return verify({ account: stored, code, kind, ip });
  }

  async function regenerateRecoveryCodes({ account, accountKey, code, kind, ip } = {}) {
    requireReady();
    const stored = await resolveAccount(account);
    await enforceRateLimit('manage', stored.id, ip, clock());
    const verified = await verifyStepUp({ account: stored, accountKey, code, kind, ip });
    const codes = await recoveryCodes();
    const codeHashes = [];
    for (const recoveryCode of codes) {
      codeHashes.push(await hashCode(stored.id, recoveryCode));
    }
    const batchId = randomBytes(16).toString('base64url');
    const updated = await storage.replaceMfaRecoveryCodes({
      factorId: verified.factorId,
      accountId: stored.id,
      expectedVersion: verified.version,
      batchId,
      codeHashes,
      now: clock()
    });
    if (!updated) {
      throw new MfaError('conflict', 'MFA state changed, try again', 409);
    }
    const regenerateEvents = ['recovery_codes_regenerated'];
    if (verified && verified.method === 'recovery') regenerateEvents.push('recovery_code_used');
    await activity.record(stored, regenerateEvents, clock());
    return { recoveryCodes: codes };
  }

  async function disableMfa({ account, accountKey, code, kind, ip } = {}) {
    requireReady();
    const stored = await resolveAccount(account);
    await enforceRateLimit('manage', stored.id, ip, clock());
    const verified = await verifyStepUp({ account: stored, accountKey, code, kind, ip });
    const disabled = await storage.disableMfa(stored.id, clock());
    if (!disabled) {
      throw new MfaError('not_enrolled', 'MFA is not active for this account', 404);
    }
    const disableEvents = ['mfa_disabled'];
    if (verified && verified.method === 'recovery') disableEvents.push('recovery_code_used');
    await activity.record(stored, disableEvents, clock());
    return { ok: true };
  }

  async function revokeOtherDevices({ account, deviceId } = {}) {
    const stored = await requireStoredAccount(account);
    if (typeof deviceId !== 'string' || deviceId.length === 0 || deviceId.length > 128) {
      throw new MfaError('invalid_request', 'Device id is required', 400);
    }
    const now = clock();
    const revoked = await storage.revokeOtherDevices(stored.id, deviceId, now, 'revoked');
    if (revoked > 0) {
      await activity.record(stored, ['other_devices_revoked'], now);
    }
    return { revoked };
  }

  async function listDevices({ account, currentDeviceId } = {}) {
    const stored = await requireStoredAccount(account);
    const now = clock();
    const rows = await storage.listDevices(stored.id, now);
    return {
      devices: rows.map((device) => summarizeDevice(device, currentDeviceId))
    };
  }

  async function listActivity({ account } = {}) {
    const stored = await requireStoredAccount(account);
    return activity.list(stored.id);
  }

  async function revokeDevice({ account, deviceId } = {}) {
    const stored = await requireStoredAccount(account);
    if (typeof deviceId !== 'string' || deviceId.length === 0 || deviceId.length > 128) {
      throw new MfaError('invalid_request', 'Device id is required', 400);
    }
    const now = clock();
    const revoked = await storage.revokeDevice(deviceId, stored.id, now, 'revoked');
    if (!revoked) throw new MfaError('device_not_found', 'Device not found', 404);
    await activity.record(stored, ['device_revoked'], now);
    return { revoked: true, deviceId: revoked.id };
  }

  async function logoutDevice({ account, deviceId } = {}) {
    const stored = await requireStoredAccount(account);
    if (typeof deviceId !== 'string' || deviceId.length === 0 || deviceId.length > 128) {
      throw new MfaError('invalid_request', 'Device id is required', 400);
    }
    const now = clock();
    const revoked = await storage.revokeDevice(deviceId, stored.id, now, 'logout');
    if (!revoked) throw new MfaError('device_not_found', 'Device not found', 404);
    await activity.record(stored, ['device_signed_out'], now);
    return { loggedOut: true, deviceId: revoked.id };
  }

  return {
    getStatus,
    assertEnrollmentEnabled,
    assertEnabled,
    beginEnrollment,
    verifyEmailChallenge,
    confirmEnrollment,
    verify,
    verifyStepUp,
    verifyResetFactor,
    regenerateRecoveryCodes,
    disableMfa,
    startLogin,
    completeLogin,
    listDevices,
    listActivity,
    revokeDevice,
    revokeOtherDevices,
    logoutDevice
  };
}
