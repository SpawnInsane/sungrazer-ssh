// Phase 5 security activity and notifications.
//
// Activity rows store only an account id, one of the fixed event types below
// and a UTC epoch-millisecond timestamp. No free text, device names, ids, IPs,
// email addresses, locations or secrets are ever stored. History is bounded to
// the latest 50 events per account from the last 30 days and is pruned by the
// Worker's scheduled handler even for accounts that never sign in again.

import { createEmailClient } from './email.js';

export const ACTIVITY_TYPES = Object.freeze([
  'mfa_enabled',
  'device_authorized',
  'device_revoked',
  'other_devices_revoked',
  'device_signed_out',
  'recovery_codes_regenerated',
  'recovery_code_used',
  'mfa_disabled',
  'account_key_reset',
  'billing_accessed'
]);

const ALLOWED = new Set(ACTIVITY_TYPES);

// billing_accessed is recorded but intentionally never emailed on its own:
// the action that opened the portal is already notified when it consumed a
// recovery code (recovery_code_used is in this set).
const NOTIFY_TYPES = new Set([
  'mfa_enabled',
  'mfa_disabled',
  'device_authorized',
  'device_revoked',
  'other_devices_revoked',
  'device_signed_out',
  'recovery_codes_regenerated',
  'recovery_code_used',
  'account_key_reset'
]);

export const ACTIVITY_RETENTION_MS = 30 * 24 * 60 * 60 * 1000;
export const ACTIVITY_MAX_EVENTS = 50;

const LABELS = Object.freeze({
  mfa_enabled: 'Multi-factor authentication was enabled.',
  mfa_disabled: 'Multi-factor authentication was disabled.',
  device_authorized: 'A new device was authorized.',
  device_revoked: 'An authorized device was revoked.',
  other_devices_revoked: 'All other authorized devices were signed out.',
  device_signed_out: 'A device signed out.',
  recovery_codes_regenerated: 'New recovery codes were generated.',
  recovery_code_used: 'An MFA recovery code was used.',
  account_key_reset: 'The account key was reset.',
  billing_accessed: 'The billing portal was opened.'
});

const SUBJECT = 'Sungrazer Sync security activity';
const ADVICE =
  'If you did this, no action is needed. If you did not, open Sungrazer SSH, ' +
  'go to Settings \u2192 Sync \u2192 Sungrazer Sync, review recent security activity, ' +
  'and reset your account key or disable multi-factor authentication as appropriate.';

export function normalizeActivityTypes(types) {
  const input = Array.isArray(types) ? types : [types];
  const seen = new Set();
  const normalized = [];
  for (const type of input) {
    if (typeof type !== 'string' || !ALLOWED.has(type) || seen.has(type)) continue;
    seen.add(type);
    normalized.push(type);
  }
  return normalized;
}

export function escapeHtml(value) {
  return String(value)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function validRecipient(value) {
  if (typeof value !== 'string') return null;
  const trimmed = value.trim();
  if (trimmed.length < 3 || trimmed.length > 254) return null;
  if (/\s/.test(trimmed)) return null;
  const at = trimmed.indexOf('@');
  if (at <= 0 || at !== trimmed.lastIndexOf('@')) return null;
  const domain = trimmed.slice(at + 1);
  if (!domain.includes('.') || domain.startsWith('.') || domain.endsWith('.')) return null;
  return trimmed;
}

export function buildSecurityNotificationEmail(types, createdAt) {
  const normalized = normalizeActivityTypes(types);
  const items = normalized.filter((type) => NOTIFY_TYPES.has(type));
  if (!items.length) return null;
  const time = Number.isFinite(createdAt) ? new Date(createdAt).toISOString() : '';
  const labels = items.map((type) => LABELS[type]);
  const text =
    'Sungrazer Sync \u2014 Security activity on your account\n\n' +
    'Time: ' + time + '\n\n' +
    'This was recorded on your Sungrazer Sync account:\n' +
    labels.map((label) => '- ' + label).join('\n') + '\n\n' +
    ADVICE + '\n\n' +
    'Sungrazer Sync will never ask you for your account key, authenticator codes, ' +
    'recovery codes, or a password by email.\n\n' +
    '\u2014 Sungrazer\n';
  const html =
    '<!doctype html>\n' +
    '<html>\n' +
    '<head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">' +
    '<title>' + escapeHtml(SUBJECT) + '</title></head>\n' +
    '<body style="margin:0;padding:24px;background-color:#070c14;color:#dce6f2;font-family:Inter,\'Segoe UI\',Arial,sans-serif;">\n' +
    '  <table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0">\n' +
    '    <tr><td align="center">\n' +
    '      <table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0" ' +
    'style="max-width:560px;background-color:#0e1723;border:1px solid #223044;border-radius:16px;padding:28px 30px;">\n' +
    '        <tr><td>\n' +
    '          <h1 style="margin:0 0 14px 0;font-size:24px;line-height:1.25;color:#f2f8ff;">Security activity on your account</h1>\n' +
    '          <p style="margin:0 0 14px 0;font-size:14px;line-height:1.6;color:#93a8c0;">Time: <strong>' + escapeHtml(time) + '</strong></p>\n' +
    '          <ul style="margin:0 0 16px 0;padding-left:20px;color:#dce6f2;font-size:15px;line-height:1.65;">\n' +
    items.map((_, index) =>
      '            <li>' + escapeHtml(labels[index]) + '</li>'
    ).join('\n') + '\n' +
    '          </ul>\n' +
    '          <p style="margin:0 0 14px 0;font-size:14px;line-height:1.65;color:#93a8c0;">' + escapeHtml(ADVICE) + '</p>\n' +
    '          <p style="margin:0 0 14px 0;font-size:13px;line-height:1.6;color:#6f839b;">Sungrazer Sync will never ask you for your account key, authenticator codes, recovery codes, or a password by email.</p>\n' +
    '          <p style="margin:0;font-size:13px;line-height:1.6;color:#6f839b;">\u2014 Sungrazer</p>\n' +
    '        </td></tr>\n' +
    '      </table>\n' +
    '    </td></tr>\n' +
    '  </table>\n' +
    '</body>\n' +
    '</html>';
  return { subject: SUBJECT, text, html };
}

export function createActivityService({
  env = {},
  storage,
  email = createEmailClient(env),
  now: clock = Date.now
} = {}) {
  if (!storage) throw new TypeError('storage is required');

  async function record(account, types, at = clock()) {
    const normalized = normalizeActivityTypes(types);
    if (!normalized.length) return [];
    const accountId = typeof account === 'string'
      ? account
      : account && typeof account.id === 'string'
        ? account.id
        : null;
    if (!accountId) return [];

    // Activity and notifications are supportive: a storage or delivery failure
    // must never fail the MFA transition that already succeeded.
    try {
      await storage.recordActivity(accountId, normalized, at);
    } catch {
      console.error('security activity could not be recorded');
    }

    const emailTypes = normalized.filter((type) => NOTIFY_TYPES.has(type));
    if (emailTypes.length) {
      try {
        let recipient = account && typeof account === 'object' ? validRecipient(account.email) : null;
        if (!recipient) {
          const stored = await storage.findAccountById(accountId);
          recipient = stored ? validRecipient(stored.email) : null;
        }
        if (recipient) {
          const message = buildSecurityNotificationEmail(emailTypes, at);
          if (message) {
            await email.send({
              to: recipient,
              subject: message.subject,
              text: message.text,
              html: message.html
            });
          }
        }
      } catch {
        console.error('security notification email could not be sent');
      }
    }
    return normalized;
  }

  async function list(accountId) {
    const events = await storage.listActivity(accountId, clock());
    return { events };
  }

  return { record, list };
}
