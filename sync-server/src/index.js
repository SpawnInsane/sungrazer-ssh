import { sha256hex, secureEqual, hmacHex, publicBaseUrl } from './util.js';
import { InMemoryStorage } from './storage.js';
import { createStripeClient } from './stripe.js';
import { createD1Storage } from './d1storage.js';
import { createEmailClient } from './email.js';
import { createMfaService, MfaError } from './mfa.js';
import { createActivityService } from './activity.js';

const MAX_BODY_SIZE = 1024 * 1024; // 1 MiB
const DEFAULT_RECOVERY_TTL_MINUTES = 30;
const DEFAULT_RECOVERY_COOLDOWN_SECONDS = 300;
const DEFAULT_RECOVERY_IP_WINDOW_SECONDS = 15 * 60;
const DEFAULT_RECOVERY_IP_LIMIT = 5;
const DEFAULT_RECOVERY_ACCOUNT_WINDOW_SECONDS = 60 * 60;
const DEFAULT_RECOVERY_ACCOUNT_LIMIT = 5;

function positiveSetting(value, fallback) {
  const parsed = Number(value);
  return Number.isFinite(parsed) && parsed > 0 ? parsed : fallback;
}
const BILLING_LOGIN_URL = 'https://billing.stripe.com/p/login/eVqdR9gGU7g1gVn0sH1Jm00';
const HSTS_VALUE = 'max-age=31536000; includeSubDomains';

function withSecurityHeaders(response) {
  response.headers.set('Strict-Transport-Security', HSTS_VALUE);
  return response;
}

function plainHttpRedirect(url) {
  if (url.protocol !== 'http:') return null;
  const secureUrl = new URL(url);
  secureUrl.protocol = 'https:';
  return withSecurityHeaders(
    new Response(null, { status: 308, headers: { Location: secureUrl.toString() } })
  );
}

const PAGE_STYLE = `
  :root { color-scheme: dark; }
  * { box-sizing: border-box; }
  body {
    margin: 0; min-height: 100vh; padding: 48px 20px;
    display: flex; flex-direction: column; align-items: center;
    background: radial-gradient(70% 50% at 50% 0%, rgba(107, 230, 183, 0.08), transparent 60%), #070c14;
    color: #dce6f2; font-family: Inter, "Segoe UI", system-ui, -apple-system, sans-serif;
    font-size: 15.5px; line-height: 1.65; -webkit-font-smoothing: antialiased;
  }
  body > * { width: 100%; max-width: 640px; }
  h1 {
    margin: 0 0 18px; color: #f2f8ff; font-size: clamp(1.7rem, 4vw, 2.3rem);
    line-height: 1.15; letter-spacing: -0.03em; font-weight: 760;
  }
  p { margin: 0 0 14px; color: #93a8c0; }
  a { color: #6be6b7; text-underline-offset: 2px; }
  a:hover { color: #9df3d4; }
  code, pre { font-family: "JetBrains Mono", ui-monospace, Consolas, monospace; }
  code {
    padding: 2px 6px; border-radius: 6px; border: 1px solid rgba(107, 230, 183, 0.22);
    background: rgba(107, 230, 183, 0.08); color: #dce6f2; font-size: 0.88em; word-break: break-all;
  }
  form {
    display: flex; flex-wrap: wrap; gap: 12px; align-items: flex-end;
    margin: 22px 0 14px; padding: 20px; border: 1px solid #223044; border-radius: 16px;
    background: linear-gradient(180deg, rgba(17, 26, 38, 0.86), rgba(10, 16, 25, 0.92));
  }
  label { display: grid; gap: 8px; flex: 1 1 260px; font-size: 13px; color: #93a8c0; }
  input, select {
    width: 100%; padding: 11px 13px; border-radius: 10px; border: 1px solid #2d3f57;
    background: #0b111a; color: #f2f8ff; font: inherit;
  }
  input:focus, select:focus { outline: 2px solid rgba(107, 230, 183, 0.5); outline-offset: 1px; border-color: #6be6b7; }
  button {
    min-height: 44px; padding: 0 20px; border: 0; border-radius: 10px;
    background: linear-gradient(135deg, #8ff0cc, #6be6b7 55%, #4fd3a1); color: #06251a;
    font: inherit; font-weight: 650; cursor: pointer;
  }
  button:hover:not(:disabled) { filter: brightness(1.05); }
  button:disabled { opacity: 0.6; cursor: progress; }
  pre {
    margin: 0 0 16px; padding: 14px 16px; border-radius: 12px; border: 1px solid #223044;
    background: #0b111a; color: #f2f8ff; white-space: pre-wrap; overflow-wrap: anywhere;
  }
  #status { min-height: 1.4em; color: #6be6b7; }
`;

function recoveryEmailText(link, ttlMinutes) {
  return (
    'Sungrazer Sync — Reset your account key\n\n' +
    'Someone asked to recover the Sungrazer Sync account key for this address.\n\n' +
    'Open this link within ' + ttlMinutes + ' minutes to generate a new key. The link works once, and the old key stops working after the reset:\n' +
    link + '\n\n' +
    'If multi-factor authentication is enabled, the reset page also asks for a fresh authenticator code or one of your MFA recovery codes; your old account key is not needed.\n\n' +
    'If you did not ask for this, ignore this email and your current key stays the same.\n\n' +
    'Sungrazer Sync is $5/month and only covers the relay\'s operating costs; cloud-folder and WebDAV sync in Sungrazer SSH are free.\n' +
    '— Sungrazer · https://sungrazer.dev\n'
  );
}

function claimEmailText(link) {
  return (
    'Sungrazer Sync — Your account key is ready\n\n' +
    'Your Sungrazer Sync subscription is active. Open this one-time link to reveal and save your account key:\n' +
    link + '\n\n' +
    'The link works once. Keep the key safe; you can recover a new key later at https://sync.sungrazer.dev/recover.html.\n\n' +
    'Sungrazer Sync is $5/month and only covers the relay\'s operating costs; cloud-folder and WebDAV sync in Sungrazer SSH are free.\n' +
    '— Sungrazer · https://sungrazer.dev\n'
  );
}

function claimEmailHtml(link) {
  return `<!doctype html>
<html>
<head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>Your Sungrazer Sync account key is ready</title></head>
<body style="margin:0;padding:0;background-color:#070c14;">
  <table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0" style="background-color:#070c14;padding:32px 16px;">
    <tr><td align="center">
      <table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0" style="max-width:560px;background-color:#0e1723;border:1px solid #223044;border-radius:16px;overflow:hidden;">
        <tr><td style="padding:28px 30px 6px 30px;font-family:Inter,'Segoe UI',Arial,sans-serif;">
          <span style="font-family:'JetBrains Mono',Consolas,monospace;font-size:11px;letter-spacing:0.18em;text-transform:uppercase;color:#6be6b7;">Sungrazer Sync</span>
        </td></tr>
        <tr><td style="padding:0 30px 6px 30px;font-family:Inter,'Segoe UI',Arial,sans-serif;">
          <h1 style="margin:0 0 14px 0;font-size:26px;line-height:1.2;color:#f2f8ff;font-weight:700;">Your account key is ready</h1>
          <p style="margin:0 0 16px 0;font-size:15px;line-height:1.65;color:#93a8c0;">Your Sungrazer Sync subscription is active. Use the button below to reveal your one-time account key and save it in Sungrazer SSH.</p>
        </td></tr>
        <tr><td style="padding:4px 30px 22px 30px;">
          <a href="${link}" style="display:inline-block;padding:13px 22px;border-radius:10px;background-color:#6be6b7;color:#06251a;font-family:Inter,'Segoe UI',Arial,sans-serif;font-size:15px;font-weight:700;text-decoration:none;">Reveal my account key</a>
        </td></tr>
        <tr><td style="padding:0 30px 24px 30px;font-family:Inter,'Segoe UI',Arial,sans-serif;">
          <p style="margin:0 0 8px 0;font-size:13px;line-height:1.6;color:#6f839b;">This link works once. If the button doesn't work, paste this address into your browser:</p>
          <p style="margin:0 0 16px 0;font-size:12px;line-height:1.5;word-break:break-all;"><a href="${link}" style="color:#6be6b7;text-decoration:underline;">${link}</a></p>
          <hr style="border:0;border-top:1px solid #223044;margin:20px 0;">
          <p style="margin:0;font-size:12px;line-height:1.6;color:#6f839b;">Sungrazer Sync is $5/month and only covers the relay's operating costs; cloud-folder and WebDAV sync in Sungrazer SSH are <a href="https://sungrazer.dev/#sync" style="color:#6be6b7;">free</a>.</p>
        </td></tr>
      </table>
    </td></tr>
  </table>
</body>
</html>`;
}

function recoveryEmailHtml(link, ttlMinutes) {
  const font = "Inter,'Segoe UI',Arial,sans-serif";
  const mono = "'JetBrains Mono',Consolas,monospace";
  return `<!doctype html>
<html>
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Reset your Sungrazer Sync account key</title>
</head>
<body style="margin:0;padding:0;background-color:#070c14;">
  <div style="display:none;max-height:0;overflow:hidden;opacity:0;color:transparent;">Reset your Sungrazer Sync account key — the link expires in ${ttlMinutes} minutes.</div>
  <table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0" style="background-color:#070c14;padding:32px 16px;">
    <tr>
      <td align="center">
        <table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0" style="max-width:560px;background-color:#0e1723;border:1px solid #223044;border-radius:16px;overflow:hidden;">
          <tr>
            <td style="padding:28px 30px 6px 30px;font-family:${font};">
              <span style="font-family:${mono};font-size:11px;letter-spacing:0.18em;text-transform:uppercase;color:#6be6b7;">Sungrazer Sync</span>
            </td>
          </tr>
          <tr>
            <td style="padding:0 30px 6px 30px;font-family:${font};">
              <h1 style="margin:0 0 14px 0;font-size:26px;line-height:1.2;letter-spacing:-0.02em;color:#f2f8ff;font-weight:700;">Reset your account key</h1>
              <p style="margin:0 0 16px 0;font-size:15px;line-height:1.65;color:#93a8c0;">Someone asked to recover the Sungrazer Sync account key for this email address. If that was you, use the button below to generate a new key. The old key stops working immediately after the reset. If multi-factor authentication is enabled, the reset page also asks for a fresh authenticator code or one of your MFA recovery codes; your old account key is not needed.</p>
            </td>
          </tr>
          <tr>
            <td style="padding:4px 30px 22px 30px;">
              <a href="${link}" style="display:inline-block;padding:13px 22px;border-radius:10px;background-color:#6be6b7;color:#06251a;font-family:${font};font-size:15px;font-weight:700;text-decoration:none;">Generate a new account key</a>
            </td>
          </tr>
          <tr>
            <td style="padding:0 30px 24px 30px;font-family:${font};">
              <p style="margin:0 0 8px 0;font-size:13px;line-height:1.6;color:#6f839b;">This link works once and expires in ${ttlMinutes} minutes. If the button doesn't work, paste this address into your browser:</p>
              <p style="margin:0 0 16px 0;font-size:12px;line-height:1.5;word-break:break-all;"><a href="${link}" style="color:#6be6b7;text-decoration:underline;">${link}</a></p>
              <p style="margin:0 0 18px 0;font-size:13px;line-height:1.6;color:#93a8c0;">If you didn't request this, ignore this email — your current account key stays the same.</p>
              <hr style="border:0;border-top:1px solid #223044;margin:20px 0;">
              <p style="margin:0;font-size:12px;line-height:1.6;color:#6f839b;">Sungrazer Sync is $5/month and only covers the relay's operating costs; cloud-folder and WebDAV sync in Sungrazer SSH are <a href="https://sungrazer.dev/#sync" style="color:#6be6b7;">free</a>.</p>
            </td>
          </tr>
        </table>
        <p style="margin:16px 0 0 0;font-family:${font};font-size:11px;line-height:1.5;color:#6f839b;">Sungrazer · <a href="https://sungrazer.dev/" style="color:#6f839b;">sungrazer.dev</a><br>You received this because someone requested an account-key reset at sync.sungrazer.dev.</p>
      </td>
    </tr>
  </table>
</body>
</html>`;
}

const CLAIM_HTML = `<!doctype html>
<html>
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Claim your sync account key</title>
  <style>${PAGE_STYLE}</style>
</head>
<body>
  <h1>Claim your sync account key</h1>
  <p>Sungrazer Sync costs $5/month only to cover the cost of running this relay server. The cloud-folder and WebDAV sync options in the Sungrazer SSH app are free and do the same end-to-end encrypted sync.</p>
  <p id="status">Loading...</p>
  <pre id="key"></pre>
  <p><a href="/recover.html">Lost your account key? Recover it by email</a></p>
  <p><a href="/billing.html">Manage or cancel your subscription</a> &middot; <a href="${BILLING_LOGIN_URL}">Manage billing with your checkout email</a></p>
  <script>
    (async () => {
      const params = new URLSearchParams(location.search);
      const sessionId = params.get('session_id');
      const claimToken = params.get('token') || '';
      const status = document.getElementById('status');
      const key = document.getElementById('key');
      if (!sessionId) {
        status.textContent = 'Missing session_id';
        return;
      }
      if (!claimToken) {
        status.textContent = 'Open the claim link sent to your checkout email to reveal your account key.';
        return;
      }
      try {
        const res = await fetch('/v1/claim?session_id=' + encodeURIComponent(sessionId) + '&token=' + encodeURIComponent(claimToken));
        if (res.ok) {
          const data = await res.json();
          key.textContent = data.accountKey || '';
          status.textContent = 'Your account key (save it now, it is shown only once):';
        } else if (res.status === 409) {
          status.textContent = 'Your payment is still being processed. Refresh this page in a moment.';
        } else {
          status.textContent = 'This claim link is invalid or was already used.';
        }
      } catch (err) {
        status.textContent = 'Claim failed: ' + err.message;
      }
    })();
  </script>
</body>
</html>`;

const RECOVER_HTML = `<!doctype html>
<html>
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Recover your Sungrazer Sync account key</title>
  <style>${PAGE_STYLE}</style>
</head>
<body>
  <h1>Recover your Sungrazer Sync account key</h1>
  <p>Enter the email address you used at checkout. If an account exists for it, we will email a one-time link that issues a new account key. The old key stops working after the reset.</p>
  <p>If multi-factor authentication (MFA) is on, the reset page also asks for a fresh authenticator code or one of your MFA recovery codes; your old account key is not needed. Email alone cannot reset an MFA-protected account. This recovers the account key only; it does not restore your encrypted sync file, and MFA recovery codes are different from account key recovery.</p>
  <p>The $5/month price only covers the cost of running this relay; cloud-folder and WebDAV sync in the app are free.</p>
  <form id="recover">
    <label>Email <input id="email" type="email" autocomplete="email" required></label>
    <button type="submit" id="send">Email me a recovery link</button>
  </form>
  <p id="status" role="status"></p>
  <script>
    (async () => {
      const status = document.getElementById('status');
      document.getElementById('recover').addEventListener('submit', async (event) => {
        event.preventDefault();
        const email = document.getElementById('email').value;
        status.textContent = 'Sending...';
        try {
          const res = await fetch('/v1/account/recover', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ email: email })
          });
          const data = await res.json().catch(() => ({}));
          status.textContent = (data && data.message) || 'If an account exists for that email, a recovery link has been sent.';
        } catch (err) {
          status.textContent = 'Could not reach the server.';
        }
      });
    })();
  </script>
</body>
</html>`;

const RESET_HTML = `<!doctype html>
<html>
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Reset your Sungrazer Sync account key</title>
  <style>${PAGE_STYLE}</style>
</head>
<body>
  <h1>Reset your Sungrazer Sync account key</h1>
  <p>This issues a new account key and stops the old one from working. Your encrypted sync file is not changed.</p>
  <p>If multi-factor authentication (MFA) is on for this account, enter a fresh authenticator code or one of your MFA recovery codes together with this emailed link. The link alone is not enough, and your old account key is not needed. A wrong or missing code does not use up the link.</p>
  <p id="status">Checking the recovery link...</p>
  <form id="reset-form">
    <label>Authenticator or MFA recovery code (required with MFA) <input id="code" type="password" autocomplete="off" spellcheck="false" maxlength="64"></label>
    <label>Code type <select id="kind"><option value="totp">Authenticator code</option><option value="recovery">MFA recovery code</option></select></label>
    <button type="submit" id="reset" disabled>Generate a new account key</button>
  </form>
  <pre id="key"></pre>
  <p id="next" hidden>Paste this key into Sungrazer SSH under Settings &rarr; Sync &rarr; Sungrazer Sync &rarr; Account key. Keep it safe; it is shown only once. Multi-factor authentication stays on after this reset, so every device must sign in again with the new account key and a fresh code.</p>
  <script>
    (async () => {
      const status = document.getElementById('status');
      const key = document.getElementById('key');
      const next = document.getElementById('next');
      const button = document.getElementById('reset');
      const form = document.getElementById('reset-form');
      const token = new URLSearchParams(location.search).get('token') || '';
      if (!token) {
        status.textContent = 'This page needs the recovery link from your email.';
        return;
      }
      status.textContent = 'Select the button to replace your account key.';
      button.disabled = false;
      form.addEventListener('submit', async (event) => {
        event.preventDefault();
        button.disabled = true;
        status.textContent = 'Generating a new key...';
        const code = document.getElementById('code').value.trim();
        const kind = document.getElementById('kind').value;
        const payload = { token: token };
        if (code) {
          payload.code = code;
          payload.kind = kind;
        }
        try {
          const res = await fetch('/v1/account/reset', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(payload)
          });
          const data = await res.json().catch(() => ({}));
          if (res.ok && data.accountKey) {
            key.textContent = data.accountKey;
            next.hidden = false;
            status.textContent = 'Your new account key (shown only once):';
            return;
          }
          const messages = {
            mfa_code_required: 'Enter a fresh authenticator code or an MFA recovery code.',
            invalid_code: 'The authenticator or recovery code was not accepted.',
            code_replayed: 'That code was already used. Wait for a new authenticator code or use an MFA recovery code.',
            rate_limited: 'Too many attempts. Try again later.',
            mfa_disabled: 'Multi-factor authentication is disabled on this server.'
          };
          status.textContent = messages[data.error] || data.error || ('Could not reset the key (' + res.status + ').');
        } catch (err) {
          status.textContent = 'Could not reach the server.';
        }
        button.disabled = false;
      });
    })();
  </script>
</body>
</html>`;

const BILLING_HTML = `<!doctype html>
<html>
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Billing — Sungrazer Sync</title>
  <style>${PAGE_STYLE}</style>
</head>
<body>
  <h1>Billing for Sungrazer Sync</h1>
  <p>Manage or cancel your subscription, update your payment method, and view invoices in Stripe's secure customer portal.</p>
  <p>Enter the account key from Sungrazer SSH (Settings &rarr; Sync &rarr; Sungrazer Sync &rarr; Account key). Lost it? <a href="/recover.html">Recover it by email</a>.</p>
  <p>If multi-factor authentication (MFA) is on, also enter a fresh authenticator code or one of your MFA recovery codes. Account-key recovery by email is separate from MFA recovery codes.</p>
  <form id="billing-form">
    <label>Account key <input id="account-key" type="password" autocomplete="off" spellcheck="false" required></label>
    <label>Authenticator or MFA recovery code (only if MFA is on) <input id="mfa-code" type="password" autocomplete="off" spellcheck="false" maxlength="64"></label>
    <label>Code type <select id="mfa-kind"><option value="totp">Authenticator code</option><option value="recovery">MFA recovery code</option></select></label>
    <button type="submit" id="open-portal">Open billing portal</button>
  </form>
  <p id="status" role="status"></p>
  <p>Prefer to sign in with your checkout email instead? <a href="${BILLING_LOGIN_URL}">Use Stripe's billing login link</a> and Stripe will email you a one-time sign-in link. Stripe's own billing pages and that email sign-in are operated by Stripe and are not protected by Sungrazer Sync multi-factor authentication.</p>
  <p>Sungrazer Sync is $5/month and only covers the relay's operating costs; cloud-folder and WebDAV sync in the app are <a href="https://sungrazer.dev/#sync">free</a>.</p>
  <script>
    (async () => {
      const status = document.getElementById('status');
      const button = document.getElementById('open-portal');
      document.getElementById('billing-form').addEventListener('submit', async (event) => {
        event.preventDefault();
        const key = document.getElementById('account-key').value.trim();
        if (!key) return;
        const code = document.getElementById('mfa-code').value.trim();
        const kind = document.getElementById('mfa-kind').value;
        const payload = {};
        if (code) {
          payload.code = code;
          payload.kind = kind;
        }
        button.disabled = true;
        status.textContent = 'Opening Stripe billing portal...';
        try {
          const res = await fetch('/v1/billing/portal', {
            method: 'POST',
            headers: {
              Authorization: 'Bearer ' + key,
              'Content-Type': 'application/json'
            },
            body: JSON.stringify(payload)
          });
          const data = await res.json().catch(() => ({}));
          if (res.ok && typeof data.url === 'string' && data.url.startsWith('https://')) {
            status.textContent = 'Redirecting to Stripe...';
            window.location.assign(data.url);
            return;
          }
          const messages = {
            invalid_account_key: 'The account key was not accepted.',
            mfa_code_required: 'Enter a fresh authenticator code or an MFA recovery code.',
            invalid_code: 'The authenticator or recovery code was not accepted.',
            code_replayed: 'That code was already used. Wait for a new authenticator code or use an MFA recovery code.',
            rate_limited: 'Too many attempts. Try again later.',
            mfa_disabled: 'Multi-factor authentication is disabled on this server.'
          };
          status.textContent = messages[data.error] || (data && data.error) || ('Could not open billing (' + res.status + ').');
        } catch (err) {
          status.textContent = 'Could not reach the server.';
        }
        button.disabled = false;
      });
    })();
  </script>
</body>
</html>`;

function normalizeEmail(value) {
  if (typeof value !== 'string') return null;
  const trimmed = value.trim();
  if (trimmed.length < 3 || trimmed.length > 254) return null;
  if (trimmed.includes(' ') || trimmed.includes('	')) return null;
  const at = trimmed.indexOf('@');
  if (at <= 0 || at !== trimmed.lastIndexOf('@')) return null;
  const domain = trimmed.slice(at + 1);
  if (!domain.includes('.') || domain.startsWith('.') || domain.endsWith('.')) return null;
  return trimmed;
}

function generateAccountKey() {
  const bytes = new Uint8Array(32);
  crypto.getRandomValues(bytes);
  let binary = '';
  for (let i = 0; i < bytes.length; i++) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function etagMatches(expected, current) {
  let e = String(expected).trim();
  if (e.startsWith('"') && e.endsWith('"') && e.length >= 2) e = e.slice(1, -1);
  let c = String(current).trim();
  if (c.startsWith('"') && c.endsWith('"') && c.length >= 2) c = c.slice(1, -1);
  return e === c;
}

export function createWorker(config = {}) {
  const {
    env = {},
    storage = new InMemoryStorage(),
    stripe = createStripeClient(env),
    email = createEmailClient(env),
    now: clock = Date.now
  } = config;
  const activity = createActivityService({ env, storage, email, now: clock });
  const mfa = createMfaService({ env, storage, email, now: clock, activity });

  const jsonResponse = (status, obj, headers = {}) =>
    new Response(JSON.stringify(obj), {
      status,
      headers: { 'Content-Type': 'application/json', ...headers }
    });

  const jsonNoStore = (status, obj, headers = {}) =>
    jsonResponse(status, obj, { 'Cache-Control': 'no-store', ...headers });

  function clientIp(request) {
    const raw = request.headers.get('CF-Connecting-IP');
    return typeof raw === 'string' && raw.trim() ? raw.trim().slice(0, 128) : 'unknown';
  }

  function accountKeyGeneration(account) {
    const value = account && account.keyGeneration;
    return Number.isInteger(value) && value >= 0 ? value : 0;
  }

  function mfaErrorResponse(error) {
    if (error instanceof MfaError) {
      return jsonNoStore(error.status, { error: error.code });
    }
    throw error;
  }

  const textResponse = (status, text, headers = {}) =>
    new Response(text, {
      status,
      headers: { 'Content-Type': 'text/plain', ...headers }
    });

  const htmlResponse = (status, html, headers = {}) =>
    new Response(html, {
      status,
      headers: { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store', ...headers }
    });

  async function authenticateAccount(request) {
    const auth = request.headers.get('Authorization');
    if (!auth || !auth.startsWith('Bearer ')) return { error: 'unauthorized' };
    const token = auth.slice(7).trim();
    if (!token) return { error: 'unauthorized' };
    const keyHash = sha256hex(token);
    const account = await storage.findAccountByKeyHash(keyHash);
    if (!account) return { error: 'unauthorized' };
    return { account };
  }

  async function authenticateDevice(request) {
    const auth = request.headers.get('Authorization');
    if (!auth || !auth.startsWith('Bearer ')) return { error: 'unauthorized', status: 401 };
    const token = auth.slice(7).trim();
    if (!token) return { error: 'unauthorized', status: 401 };
    const device = await storage.findDeviceByTokenHash(sha256hex(token));
    if (!device) return { error: 'unauthorized', status: 401 };
    if (device.revokedAt !== null && device.revokedAt !== undefined) {
      return { error: 'unauthorized', status: 401 };
    }
    if (!(device.expiresAt > clock())) return { error: 'unauthorized', status: 401 };
    const account = await storage.findAccountById(device.accountId);
    if (!account) return { error: 'unauthorized', status: 401 };
    if (device.keyGeneration !== accountKeyGeneration(account)) {
      return { error: 'unauthorized', status: 401 };
    }
    // Device credentials only exist for accounts with an active MFA factor.
    // Disabling MFA removes the factor first, so any racing device row can
    // never authenticate after the disable commits.
    if (!(await storage.findActiveMfaFactor(account.id))) {
      return { error: 'unauthorized', status: 401 };
    }
    return { device, account };
  }

  async function authenticateDoc(request) {
    // An MFA-enabled account can never fall back to its account key, even when
    // MFA_ENABLED is off: only an authorized device token is accepted.
    const keyAuth = await authenticateAccount(request);
    if (keyAuth.account) {
      if (await storage.findActiveMfaFactor(keyAuth.account.id)) {
        return { error: 'mfa device token required', status: 401 };
      }
      return { account: keyAuth.account };
    }
    const deviceAuth = await authenticateDevice(request);
    if (deviceAuth.error) return deviceAuth;
    if (!(await storage.findActiveMfaFactor(deviceAuth.account.id))) {
      return { error: 'unauthorized', status: 401 };
    }
    await storage.touchDevice(deviceAuth.device.id, deviceAuth.account.id, clock());
    return { account: deviceAuth.account, device: deviceAuth.device };
  }

  async function readBody(request) {
    const data = await request.arrayBuffer();
    return { data, size: data.byteLength };
  }

  async function handleDoc(request) {
    const auth = await authenticateDoc(request);
    if (auth.error) return jsonResponse(auth.status || 401, { error: auth.error });
    const account = auth.account;
    if (account.status !== 'active') {
      return jsonResponse(402, { error: 'subscription not active' });
    }

    if (request.method === 'GET') {
      const doc = await storage.getDocument(account.id);
      if (!doc) return jsonResponse(404, { error: 'not found' });
      return new Response(doc.body, {
        status: 200,
        headers: { 'Content-Type': 'application/json', ETag: doc.etag }
      });
    }

    if (request.method === 'PUT') {
      return handlePutDoc(request, account);
    }

    return jsonResponse(405, { error: 'method not allowed' });
  }

  async function handlePutDoc(request, account) {
    const ct = request.headers.get('Content-Type');
    if (!ct || !ct.toLowerCase().includes('application/json')) {
      return jsonResponse(400, { error: 'content-type must be application/json' });
    }

    const { data, size } = await readBody(request);
    if (size > MAX_BODY_SIZE) {
      return jsonResponse(413, { error: 'payload too large' });
    }
    const text = new TextDecoder().decode(data);
    try {
      JSON.parse(text);
    } catch {
      return jsonResponse(400, { error: 'invalid JSON' });
    }

    const hasIfMatch = request.headers.has('If-Match');
    const hasIfNoneMatch = request.headers.has('If-None-Match');
    if (hasIfMatch && hasIfNoneMatch) {
      return jsonResponse(400, { error: 'conflicting preconditions' });
    }

    const doc = await storage.getDocument(account.id);
    if (hasIfMatch) {
      if (!doc) return jsonResponse(404, { error: 'no document' });
      if (!etagMatches(request.headers.get('If-Match'), doc.etag)) {
        return jsonResponse(412, { error: 'etag mismatch' });
      }
    } else if (hasIfNoneMatch) {
      if (request.headers.get('If-None-Match').trim() !== '*') {
        return jsonResponse(400, { error: 'If-None-Match must be *' });
      }
      if (doc) return jsonResponse(409, { error: 'document already exists' });
    } else {
      return jsonResponse(400, { error: 'missing precondition' });
    }

    const result = hasIfMatch
      ? await storage.putDocument(account.id, text, { ifMatch: doc.etag })
      : await storage.putDocument(account.id, text, { createOnly: true });
    if (!result) {
      return hasIfMatch
        ? jsonResponse(412, { error: 'etag mismatch' })
        : jsonResponse(409, { error: 'document already exists' });
    }
    return new Response(null, { status: 204, headers: { ETag: result.etag } });
  }

  async function handleAdminAccounts(request) {
    if (!env.ADMIN_TOKEN) return jsonResponse(404, { error: 'not found' });
    if (request.method !== 'POST') return jsonResponse(405, { error: 'method not allowed' });

    const auth = request.headers.get('Authorization');
    if (!auth || !auth.startsWith('Bearer ')) {
      return jsonResponse(401, { error: 'unauthorized' });
    }
    const token = auth.slice(7).trim();
    if (!token || !secureEqual(token, env.ADMIN_TOKEN)) {
      return jsonResponse(401, { error: 'unauthorized' });
    }

    let body;
    try {
      body = await request.json();
    } catch {
      return jsonResponse(400, { error: 'invalid JSON' });
    }
    if (typeof body !== 'object' || body === null || Array.isArray(body)) {
      return jsonResponse(400, { error: 'invalid body' });
    }

    let email = body.email;
    let status = body.status;
    if (email !== undefined && email !== null && typeof email !== 'string') {
      return jsonResponse(400, { error: 'email must be a string' });
    }
    if (typeof email === 'string') {
      const normalized = normalizeEmail(email);
      if (!normalized) return jsonResponse(400, { error: 'email is not valid' });
      email = normalized;
    }
    if (status === undefined || status === null) status = 'inactive';
    if (status !== 'active' && status !== 'inactive') {
      return jsonResponse(400, { error: 'status must be active or inactive' });
    }
    if (email === undefined) email = null;

    const accountId = crypto.randomUUID();
    const accountKey = generateAccountKey();
    const keyHash = sha256hex(accountKey);
    await storage.createAccount({ id: accountId, keyHash, status, email });
    return jsonResponse(201, { accountId, accountKey, status });
  }

  function allowedSiteOrigins() {
    const configured = env.SITE_ORIGINS || 'https://sungrazer.dev,https://www.sungrazer.dev';
    return configured
      .split(',')
      .map((origin) => origin.trim())
      .filter(Boolean);
  }

  function isAllowedSiteOrigin(origin) {
    if (!origin) return false;
    if (allowedSiteOrigins().includes(origin)) return true;
    try {
      const parsed = new URL(origin);
      // Cloudflare Pages preview deployments of the marketing site.
      return (
        parsed.protocol === 'https:' &&
        (parsed.hostname === 'sungrazer-site.pages.dev' || parsed.hostname.endsWith('.sungrazer-site.pages.dev'))
      );
    } catch {
      return false;
    }
  }

  function checkoutCorsHeaders(request) {
    const headers = { Vary: 'Origin' };
    const origin = request.headers.get('Origin');
    if (origin && isAllowedSiteOrigin(origin)) {
      headers['Access-Control-Allow-Origin'] = origin;
    }
    return headers;
  }

  function handleCheckoutPreflight(request) {
    return new Response(null, {
      status: 204,
      headers: {
        ...checkoutCorsHeaders(request),
        'Access-Control-Allow-Methods': 'POST, OPTIONS',
        'Access-Control-Allow-Headers': 'Content-Type, Accept',
        'Access-Control-Max-Age': '600'
      }
    });
  }

  async function handleCheckout(request) {
    const cors = checkoutCorsHeaders(request);
    if (request.method !== 'POST') {
      return jsonResponse(405, { error: 'method not allowed' }, cors);
    }
    if (!env.STRIPE_PRICE_ID || !env.PUBLIC_URL) {
      return jsonResponse(500, { error: 'missing configuration' }, cors);
    }

    const accountId = crypto.randomUUID();
    const accountKey = generateAccountKey();
    const params = {
      mode: 'subscription',
      line_items: [{ price: env.STRIPE_PRICE_ID, quantity: 1 }],
      success_url: `${env.PUBLIC_URL}/claim.html?session_id={CHECKOUT_SESSION_ID}`,
      cancel_url: env.PUBLIC_URL,
      metadata: { accountId },
      branding_settings: {
        display_name: 'Sungrazer Sync',
        font_family: 'inter',
        border_style: 'rounded',
        background_color: '#070c14',
        button_color: '#6be6b7'
      }
    };

    let session;
    try {
      session = await stripe.checkout.sessions.create(params);
    } catch {
      return jsonResponse(502, { error: 'stripe error' }, cors);
    }
    if (!session || !session.id || typeof session.url !== 'string' || !session.url.startsWith('https://')) {
      return jsonResponse(502, { error: 'stripe error' }, cors);
    }

    await storage.createCheckoutSession({
      id: session.id,
      accountId,
      accountKey,
      status: 'pending',
      claimed: 0
    });
    return jsonResponse(200, { sessionId: session.id, url: session.url }, cors);
  }

  async function verifyWebhookSignature(request, secret) {
    const sigHeader = request.headers.get('Stripe-Signature');
    if (!sigHeader) return { error: 'missing signature', status: 401 };

    let timestamp = null;
    let signature = null;
    for (const part of sigHeader.split(',')) {
      const idx = part.indexOf('=');
      if (idx === -1) continue;
      const key = part.slice(0, idx).trim();
      const value = part.slice(idx + 1).trim();
      if (key === 't') timestamp = value;
      else if (key === 'v1') signature = value;
    }
    if (!timestamp || !signature) {
      return { error: 'invalid signature header', status: 401 };
    }

    const ts = parseInt(timestamp, 10);
    if (Number.isNaN(ts)) return { error: 'invalid timestamp', status: 400 };
    const now = Math.floor(Date.now() / 1000);
    // Reject timestamps too far in either direction: a future-dated timestamp
    // would otherwise stay "fresh" for as long as an attacker wants and allow
    // replaying a captured signed payload.
    if (Math.abs(now - ts) > 5 * 60) {
      return { error: 'timestamp outside tolerance', status: 400 };
    }

    const rawBody = new TextDecoder().decode(await request.arrayBuffer());
    const expected = hmacHex(secret, `${timestamp}.${rawBody}`);
    if (!secureEqual(expected, signature)) {
      return { error: 'signature mismatch', status: 401 };
    }
    return { body: rawBody };
  }

  async function handleCheckoutSessionCompleted(event) {
    const obj = event.data && event.data.object;
    if (!obj || !obj.id) return;
    const sessionRec = await storage.findCheckoutSession(obj.id);
    if (!sessionRec) return;
    // Stripe can redeliver events. A session already completed is done; a
    // partially processed session (activation written, completion flag not)
    // still reaches the idempotent updates below.
    if (sessionRec.status === 'completed') return;
    let existingSubscription = obj.subscription
      ? await storage.findStripeSubscription(obj.subscription)
      : null;
    // A canceled subscription is terminal: a late or replayed checkout event
    // must not reactivate it.
    if (existingSubscription && existingSubscription.status === 'canceled') {
      await storage.updateCheckoutSession(sessionRec.id, { status: 'completed' });
      return;
    }
    const customerEmail =
      normalizeEmail(obj.customer_details && obj.customer_details.email) ||
      normalizeEmail(obj.customer_email);

    // Create or update the subscription record before activating the account,
    // then re-read it so a concurrent cancellation can never leave the account
    // active.
    if (obj.subscription) {
      if (!existingSubscription) {
        try {
          await storage.createStripeSubscription({
            id: obj.subscription,
            accountId: sessionRec.accountId,
            customerId: obj.customer || null,
            status: 'active'
          });
        } catch {
          // A concurrent deletion may have written the terminal record first.
        }
      } else if (existingSubscription.status !== 'canceled') {
        await storage.updateStripeSubscription(obj.subscription, {
          accountId: sessionRec.accountId,
          customerId: obj.customer || null,
          status: 'active'
        });
      }
      existingSubscription = await storage.findStripeSubscription(obj.subscription);
      if (existingSubscription && existingSubscription.status === 'canceled') {
        await storage.updateCheckoutSession(sessionRec.id, { status: 'completed' });
        return;
      }
    }

    let account = await storage.findAccountById(sessionRec.accountId);
    if (!account) {
      const keyHash = sha256hex(sessionRec.accountKey);
      account = {
        id: sessionRec.accountId,
        keyHash,
        status: 'active',
        email: customerEmail
      };
      await storage.createAccount(account);
    } else {
      await storage.updateAccount(account.id, {
        status: 'active',
        email: account.email || customerEmail || null
      });
    }

    // The claim link is delivered by email; it never appears in Stripe's
    // success URL or dashboard. Only its hash is stored server-side. Store the
    // hash before sending so a retry overwrites it, and mark the session
    // completed only after the email is accepted: if sending fails, return a
    // retryable error so Stripe redelivers the event and the buyer still gets
    // their one-time link.
    const claimToken = generateAccountKey();
    await storage.updateCheckoutSession(sessionRec.id, {
      claimTokenHash: sha256hex(claimToken)
    });
    const recipient = account.email || customerEmail || null;
    if (recipient) {
      const base = publicBaseUrl(env.PUBLIC_URL);
      const claimUrl = `${base}/claim.html?session_id=${encodeURIComponent(sessionRec.id)}&token=${encodeURIComponent(claimToken)}`;
      try {
        await email.send({
          to: recipient,
          subject: 'Your Sungrazer Sync account key is ready',
          text: claimEmailText(claimUrl),
          html: claimEmailHtml(claimUrl)
        });
      } catch (error) {
        console.error('claim email could not be sent');
        return { error: 'claim email could not be sent', status: 500 };
      }
    }
    await storage.updateCheckoutSession(sessionRec.id, { status: 'completed' });
  }

  async function handleSubscriptionUpdated(event) {
    const obj = event.data && event.data.object;
    if (!obj || !obj.id) return;
    const subRec = await storage.findStripeSubscription(obj.id);
    if (!subRec) return;
    // Cancellation is terminal; out-of-order active updates must not revive it.
    if (subRec.status === 'canceled') return;
    const rawStatus = obj.status || 'inactive';
    if (rawStatus === 'canceled') {
      await handleSubscriptionDeleted(event);
      return;
    }
    const status = rawStatus === 'active' || rawStatus === 'trialing' ? 'active' : 'inactive';
    const account = await storage.findAccountById(subRec.accountId);
    if (account) {
      await storage.updateAccount(account.id, { status });
    }
    await storage.updateStripeSubscription(subRec.id, { status: rawStatus });
  }

  async function handleSubscriptionDeleted(event) {
    const obj = event.data && event.data.object;
    if (!obj || !obj.id) return;
    const subRec = await storage.findStripeSubscription(obj.id);
    if (!subRec) {
      // Record a terminal tombstone even if deletion arrives before the
      // checkout event, so a later checkout completion cannot activate it.
      const metadataAccount = obj.metadata && typeof obj.metadata.accountId === 'string'
        ? obj.metadata.accountId
        : '';
      try {
        await storage.createStripeSubscription({
          id: obj.id,
          accountId: metadataAccount,
          customerId: obj.customer || null,
          status: 'canceled'
        });
      } catch {
        // Another event created the record; fall through and cancel it below.
      }
      const created = await storage.findStripeSubscription(obj.id);
      if (!created) return;
      if (created.accountId) {
        const account = await storage.findAccountById(created.accountId);
        if (account) await storage.updateAccount(account.id, { status: 'inactive' });
      }
      await storage.updateStripeSubscription(obj.id, { status: 'canceled' });
      return;
    }
    const account = await storage.findAccountById(subRec.accountId);
    if (account) {
      await storage.updateAccount(account.id, { status: 'inactive' });
    }
    await storage.updateStripeSubscription(subRec.id, { status: 'canceled' });
  }

  async function handleStripeWebhook(request) {
    if (request.method !== 'POST') return jsonResponse(405, { error: 'method not allowed' });
    const secret = env.STRIPE_WEBHOOK_SECRET;
    if (!secret) return jsonResponse(500, { error: 'missing secret' });

    const verification = await verifyWebhookSignature(request, secret);
    if (verification.error) {
      return jsonResponse(verification.status, { error: verification.error });
    }

    let event;
    try {
      event = JSON.parse(verification.body);
    } catch {
      return jsonResponse(400, { error: 'invalid event' });
    }
    if (!event || typeof event.type !== 'string') {
      return jsonResponse(400, { error: 'missing event type' });
    }

    switch (event.type) {
      case 'checkout.session.completed': {
        const result = await handleCheckoutSessionCompleted(event);
        if (result && result.error) {
          return jsonResponse(result.status || 500, { error: result.error });
        }
        break;
      }
      case 'customer.subscription.updated':
        await handleSubscriptionUpdated(event);
        break;
      case 'customer.subscription.deleted':
        await handleSubscriptionDeleted(event);
        break;
      default:
        break;
    }
    return jsonResponse(200, { received: true });
  }

  async function handleClaim(request, url) {
    if (request.method !== 'GET') return jsonResponse(405, { error: 'method not allowed' });
    const sessionId = url.searchParams.get('session_id');
    if (!sessionId) return jsonResponse(400, { error: 'missing session_id' });
    const claimToken = url.searchParams.get('token') || '';

    const session = await storage.findCheckoutSession(sessionId);
    if (!session) return jsonResponse(404, { error: 'session not found' });
    if (!session.claimTokenHash || !claimToken || !secureEqual(sha256hex(claimToken), session.claimTokenHash)) {
      return jsonResponse(404, { error: 'claim link is invalid' });
    }
    if (session.status !== 'completed') {
      return jsonResponse(404, { error: 'session not completed' });
    }
    // Activation and key hashes belong to the Stripe webhook; claiming only
    // hands the buyer the key the webhook already associated with the account.
    const account = await storage.findAccountById(session.accountId);
    if (!account) {
      return jsonResponse(409, { error: 'account not ready, try again shortly' });
    }
    if (account.status !== 'active') {
      return jsonResponse(404, { error: 'account is not active' });
    }
    // If the key stored on the session no longer matches the active account
    // (for example after a key reset), reject before consuming the one-time
    // session so the buyer does not lose the claim link.
    if (session.accountKey && sha256hex(session.accountKey) !== account.keyHash) {
      return jsonResponse(404, { error: 'claim link is invalid' });
    }
    const consumed = await storage.consumeCheckoutSession(sessionId, sha256hex(claimToken));
    if (!consumed) return jsonResponse(404, { error: 'already claimed' });
    if (sha256hex(consumed.accountKey) !== account.keyHash) {
      return jsonResponse(404, { error: 'claim link is invalid' });
    }
    return jsonResponse(200, { accountKey: consumed.accountKey });
  }

  async function handleRecover(request) {
    if (request.method !== 'POST') return jsonResponse(405, { error: 'method not allowed' });
    if (request.headers.get('Content-Length') && Number(request.headers.get('Content-Length')) > 4096) {
      return jsonResponse(413, { error: 'payload too large' });
    }
    let body;
    try {
      body = await request.json();
    } catch {
      return jsonResponse(400, { error: 'invalid JSON' });
    }
    const emailAddress = normalizeEmail(body && body.email);
    if (!emailAddress) return jsonResponse(400, { error: 'Enter a valid email address.' });
    const generic = {
      ok: true,
      message: 'If an account exists for that email, a recovery link has been sent.'
    };
    const now = Date.now();
    const ip = request.headers.get('CF-Connecting-IP') || 'unknown';
    const ipWindowMs =
      positiveSetting(env.RECOVERY_IP_WINDOW_SECONDS, DEFAULT_RECOVERY_IP_WINDOW_SECONDS) * 1000;
    const ipLimit = Math.floor(positiveSetting(env.RECOVERY_IP_LIMIT, DEFAULT_RECOVERY_IP_LIMIT));
    if (!(await storage.allowRequest(`recovery:ip:${ip}`, now, ipWindowMs, ipLimit))) {
      return jsonResponse(200, generic);
    }
    const account = await storage.findAccountByEmail(emailAddress);
    if (!account) return jsonResponse(200, generic);
    if (account.status !== 'active') return jsonResponse(200, generic);
    // MFA accounts can still request a reset link, but the reset itself also
    // requires a fresh authenticator code or unused recovery code together
    // with the emailed one-time link; the old account key is not needed. If
    // MFA is disabled or misconfigured, do not email a link that cannot be
    // completed.
    if (await storage.findActiveMfaFactor(account.id)) {
      try {
        mfa.assertEnabled();
      } catch {
        return jsonResponse(200, generic);
      }
    }
    const configuredCooldown = Number(env.RECOVERY_COOLDOWN_SECONDS);
    const cooldownSeconds = Number.isFinite(configuredCooldown) && configuredCooldown > 0
      ? configuredCooldown
      : DEFAULT_RECOVERY_COOLDOWN_SECONDS;
    // Cooldown is based on the newest token even if it was used or
    // invalidated, so a completed reset cannot immediately mint another link.
    const latest = await storage.findLatestRecoveryTokenAny(account.id);
    if (latest && now - latest.createdAt < cooldownSeconds * 1000) {
      return jsonResponse(200, generic);
    }
    const accountWindowMs =
      positiveSetting(env.RECOVERY_ACCOUNT_WINDOW_SECONDS, DEFAULT_RECOVERY_ACCOUNT_WINDOW_SECONDS) * 1000;
    const accountLimit = Math.floor(positiveSetting(env.RECOVERY_ACCOUNT_LIMIT, DEFAULT_RECOVERY_ACCOUNT_LIMIT));
    if (!(await storage.allowRequest(`recovery:account:${account.id}`, now, accountWindowMs, accountLimit))) {
      return jsonResponse(200, generic);
    }
    const configuredTtl = Number(env.RECOVERY_TOKEN_TTL_MINUTES);
    const ttlMinutes = Number.isFinite(configuredTtl) && configuredTtl > 0
      ? Math.min(configuredTtl, 240)
      : DEFAULT_RECOVERY_TTL_MINUTES;
    // Requesting a new link after the cooldown supersedes any earlier link so
    // only the newest email works.
    await storage.invalidateRecoveryTokens(account.id);
    const token = generateAccountKey();
    await storage.createRecoveryToken({
      tokenHash: sha256hex(token),
      accountId: account.id,
      expiresAt: now + ttlMinutes * 60 * 1000,
      createdAt: now
    });
    const base = publicBaseUrl(env.PUBLIC_URL);
    const link = base + '/reset.html?token=' + encodeURIComponent(token);
    try {
      await email.send({
        to: account.email,
        subject: 'Reset your Sungrazer Sync account key',
        text: recoveryEmailText(link, ttlMinutes),
        html: recoveryEmailHtml(link, ttlMinutes)
      });
    } catch (error) {
      console.error('recovery email could not be sent');
    }
    return jsonResponse(200, generic);
  }

  async function handleReset(request) {
    if (request.method !== 'POST') return jsonNoStore(405, { error: 'method not allowed' });
    if (request.headers.get('Content-Length') && Number(request.headers.get('Content-Length')) > 4096) {
      return jsonNoStore(413, { error: 'payload too large' });
    }
    let body;
    try {
      body = await request.json();
    } catch {
      return jsonNoStore(400, { error: 'invalid JSON' });
    }
    const token = body && typeof body.token === 'string' ? body.token.trim() : '';
    if (!token || token.length > 256) {
      return jsonNoStore(400, { error: 'This recovery link is invalid or has expired.' });
    }
    const now = clock();
    const tokenHash = sha256hex(token);
    const record = await storage.findRecoveryToken(tokenHash);
    if (!record || record.used || !(record.expiresAt > now)) {
      return jsonNoStore(400, { error: 'This recovery link is invalid or has expired.' });
    }
    const existingAccount = await storage.findAccountById(record.accountId);
    if (!existingAccount || existingAccount.status !== 'active') {
      return jsonNoStore(400, { error: 'This recovery link is invalid or has expired.' });
    }
    // Legacy email-only reset would bypass MFA. For an account with an active
    // factor, verify a fresh TOTP or unused recovery code for the account
    // resolved from the emailed token before consuming the link. The old
    // account key is not required and a supplied accountKey is ignored; wrong
    // or replayed factor input must leave the one-time link usable.
    let verifiedReset = null;
    if (await storage.findActiveMfaFactor(existingAccount.id)) {
      try {
        verifiedReset = await mfa.verifyResetFactor({
          account: existingAccount,
          code: body && body.code,
          kind: body && body.kind,
          ip: clientIp(request)
        });
      } catch (error) {
        return mfaErrorResponse(error);
      }
    }
    const accountId = await storage.consumeRecoveryToken(tokenHash, now);
    if (!accountId) {
      return jsonNoStore(400, { error: 'This recovery link is invalid or has expired.' });
    }
    const account = await storage.findAccountById(accountId);
    if (!account) {
      return jsonNoStore(400, { error: 'This recovery link is invalid or has expired.' });
    }
    const accountKey = generateAccountKey();
    // Rotation bumps the key generation and invalidates authorized devices,
    // outstanding device-login challenges, pending MFA enrollments and other
    // recovery links. An active MFA factor and its unused recovery codes are
    // retained.
    const rotated = await storage.rotateAccountKey(account.id, sha256hex(accountKey), now, 'reset');
    await storage.invalidateRecoveryTokens(account.id);
    if (rotated && verifiedReset) {
      const resetEvents = ['account_key_reset'];
      if (verifiedReset.method === 'recovery') resetEvents.push('recovery_code_used');
      await activity.record(existingAccount, resetEvents, now);
    }
    return jsonNoStore(200, { accountKey });
  }

  async function handleBillingPortal(request) {
    if (request.method !== 'POST') return jsonNoStore(405, { error: 'method not allowed' });
    const auth = request.headers.get('Authorization') || '';
    const accountKey = auth.startsWith('Bearer ') ? auth.slice(7).trim() : '';
    if (!accountKey) return jsonNoStore(401, { error: 'account key required' });
    const account = await storage.findAccountByKeyHash(sha256hex(accountKey));
    if (!account) return jsonNoStore(401, { error: 'account key was not accepted' });
    // Accounts with an active MFA factor must step up with the account key plus
    // a fresh TOTP or recovery code. Inactive accounts may still open the
    // portal to fix a lapsed subscription, so step-up allows inactive status.
    let stepUp = null;
    if (await storage.findActiveMfaFactor(account.id)) {
      const parsed = await readSmallJsonBody(request, { allowEmpty: true });
      if (parsed.error) return parsed.error;
      try {
        stepUp = await mfa.verifyStepUp({
          account,
          accountKey,
          code: parsed.body.code,
          kind: parsed.body.kind,
          ip: clientIp(request),
          allowInactive: true
        });
      } catch (error) {
        return mfaErrorResponse(error);
      }
    }
    const customerId = await storage.findStripeCustomerId(account.id);
    if (!customerId) {
      return jsonNoStore(404, { error: 'No Stripe billing account is linked to this account key yet.' });
    }
    const params = {
      customer: customerId,
      return_url: new URL(request.url).origin + '/billing.html'
    };
    if (env.STRIPE_PORTAL_CONFIGURATION_ID) {
      params.configuration = env.STRIPE_PORTAL_CONFIGURATION_ID;
    }
    let session;
    try {
      session = await stripe.billingPortal.sessions.create(params);
    } catch {
      return jsonNoStore(502, { error: 'stripe error' });
    }
    if (!session || typeof session.url !== 'string' || !session.url.startsWith('https://')) {
      return jsonNoStore(502, { error: 'stripe error' });
    }
    if (stepUp) {
      const billingEvents = ['billing_accessed'];
      if (stepUp.method === 'recovery') billingEvents.push('recovery_code_used');
      await activity.record(account, billingEvents, clock());
    }
    return jsonNoStore(200, { url: session.url });
  }

  async function readSmallJsonBody(request, { allowEmpty = false } = {}) {
    const declared = request.headers.get('Content-Length');
    if (declared && Number(declared) > 4096) {
      return { error: jsonNoStore(413, { error: 'payload too large' }) };
    }
    let text;
    try {
      text = await request.text();
    } catch {
      return { error: jsonNoStore(400, { error: 'invalid body' }) };
    }
    if (text.length > 4096) {
      return { error: jsonNoStore(413, { error: 'payload too large' }) };
    }
    if (allowEmpty && text.trim() === '') return { body: {} };
    let body;
    try {
      body = JSON.parse(text);
    } catch {
      return { error: jsonNoStore(400, { error: 'invalid JSON' }) };
    }
    if (typeof body !== 'object' || body === null || Array.isArray(body)) {
      return { error: jsonNoStore(400, { error: 'invalid body' }) };
    }
    return { body };
  }

  async function handleAuthLogin(request) {
    if (request.method !== 'POST') return jsonNoStore(405, { error: 'method not allowed' });
    const auth = await authenticateAccount(request);
    if (auth.error) return jsonNoStore(401, { error: 'unauthorized' });
    try {
      const result = await mfa.startLogin({ account: auth.account, ip: clientIp(request) });
      return jsonNoStore(200, result);
    } catch (error) {
      return mfaErrorResponse(error);
    }
  }

  async function handleAuthVerify(request) {
    if (request.method !== 'POST') return jsonNoStore(405, { error: 'method not allowed' });
    const parsed = await readSmallJsonBody(request);
    if (parsed.error) return parsed.error;
    const { body } = parsed;
    try {
      const result = await mfa.completeLogin({
        challenge: body.challenge,
        code: body.code,
        kind: body.kind,
        name: body.name,
        ip: clientIp(request)
      });
      return jsonNoStore(200, result);
    } catch (error) {
      return mfaErrorResponse(error);
    }
  }

  async function handleAuthDevices(request) {
    if (request.method !== 'GET') return jsonNoStore(405, { error: 'method not allowed' });
    const auth = await authenticateDevice(request);
    if (auth.error) return jsonNoStore(auth.status || 401, { error: auth.error });
    try {
      const result = await mfa.listDevices({
        account: auth.account,
        currentDeviceId: auth.device.id
      });
      return jsonNoStore(200, result);
    } catch (error) {
      return mfaErrorResponse(error);
    }
  }

  async function handleAuthActivity(request) {
    try {
      if (request.method !== 'GET') return jsonNoStore(405, { error: 'method not allowed' });
      const auth = await authenticateDevice(request);
      if (auth.error) return jsonNoStore(auth.status || 401, { error: auth.error });
      const result = await mfa.listActivity({ account: auth.account });
      return jsonNoStore(200, { events: result.events });
    } catch {
      console.error('activity request failed');
      return jsonNoStore(500, { error: 'internal error' });
    }
  }

  async function handleAuthRevoke(request) {
    if (request.method !== 'POST') return jsonNoStore(405, { error: 'method not allowed' });
    const auth = await authenticateDevice(request);
    if (auth.error) return jsonNoStore(auth.status || 401, { error: auth.error });
    const parsed = await readSmallJsonBody(request);
    if (parsed.error) return parsed.error;
    try {
      const result = await mfa.revokeDevice({
        account: auth.account,
        deviceId: parsed.body.deviceId
      });
      return jsonNoStore(200, result);
    } catch (error) {
      return mfaErrorResponse(error);
    }
  }

  async function handleAuthRevokeOthers(request) {
    if (request.method !== 'POST') return jsonNoStore(405, { error: 'method not allowed' });
    const auth = await authenticateDevice(request);
    if (auth.error) return jsonNoStore(auth.status || 401, { error: auth.error });
    const parsed = await readSmallJsonBody(request, { allowEmpty: true });
    if (parsed.error) return parsed.error;
    try {
      const result = await mfa.revokeOtherDevices({
        account: auth.account,
        deviceId: auth.device.id
      });
      return jsonNoStore(200, { revoked: result.revoked });
    } catch (error) {
      return mfaErrorResponse(error);
    }
  }

  async function handleAuthMfaRecoveryCodes(request) {
    if (request.method !== 'POST') return jsonNoStore(405, { error: 'method not allowed' });
    const auth = await authenticateDevice(request);
    if (auth.error) return jsonNoStore(auth.status || 401, { error: auth.error });
    // Check MFA flags before reading the body so a closed deployment answers
    // 403 deterministically without touching codes or rate-limit state.
    try {
      mfa.assertEnabled();
    } catch (error) {
      return mfaErrorResponse(error);
    }
    const parsed = await readSmallJsonBody(request);
    if (parsed.error) return parsed.error;
    try {
      const result = await mfa.regenerateRecoveryCodes({
        account: auth.account,
        accountKey: parsed.body.accountKey,
        code: parsed.body.code,
        kind: parsed.body.kind,
        ip: clientIp(request)
      });
      return jsonNoStore(200, { recoveryCodes: result.recoveryCodes });
    } catch (error) {
      return mfaErrorResponse(error);
    }
  }

  async function handleAuthMfaDisable(request) {
    if (request.method !== 'POST') return jsonNoStore(405, { error: 'method not allowed' });
    const auth = await authenticateDevice(request);
    if (auth.error) return jsonNoStore(auth.status || 401, { error: auth.error });
    try {
      mfa.assertEnabled();
    } catch (error) {
      return mfaErrorResponse(error);
    }
    const parsed = await readSmallJsonBody(request);
    if (parsed.error) return parsed.error;
    try {
      const result = await mfa.disableMfa({
        account: auth.account,
        accountKey: parsed.body.accountKey,
        code: parsed.body.code,
        kind: parsed.body.kind,
        ip: clientIp(request)
      });
      return jsonNoStore(200, { ok: result.ok });
    } catch (error) {
      return mfaErrorResponse(error);
    }
  }

  async function handleAuthLogout(request) {
    if (request.method !== 'POST') return jsonNoStore(405, { error: 'method not allowed' });
    const auth = await authenticateDevice(request);
    if (auth.error) return jsonNoStore(auth.status || 401, { error: auth.error });
    try {
      const result = await mfa.logoutDevice({
        account: auth.account,
        deviceId: auth.device.id
      });
      return jsonNoStore(200, result);
    } catch (error) {
      return mfaErrorResponse(error);
    }
  }

  // Enrollment requests are authenticated with the account key only. The
  // feature flags are checked before any body is parsed, so a closed
  // deployment answers 403 deterministically and never touches pending state.
  async function authenticateEnrollment(request) {
    const auth = await authenticateAccount(request);
    if (auth.error) return { error: jsonNoStore(401, { error: 'unauthorized' }) };
    try {
      mfa.assertEnrollmentEnabled();
    } catch (error) {
      return { error: mfaErrorResponse(error) };
    }
    return { account: auth.account };
  }

  async function handleAuthEnrollStart(request) {
    if (request.method !== 'POST') return jsonNoStore(405, { error: 'method not allowed' });
    const auth = await authenticateEnrollment(request);
    if (auth.error) return auth.error;
    const parsed = await readSmallJsonBody(request, { allowEmpty: true });
    if (parsed.error) return parsed.error;
    try {
      const result = await mfa.beginEnrollment({
        account: auth.account,
        ip: clientIp(request)
      });
      // The authenticator secret is only released by /v1/auth/enroll/email
      // after the emailed confirmation code is exchanged.
      return jsonNoStore(200, { enrollmentId: result.enrollmentId });
    } catch (error) {
      return mfaErrorResponse(error);
    }
  }

  async function handleAuthEnrollEmail(request) {
    if (request.method !== 'POST') return jsonNoStore(405, { error: 'method not allowed' });
    const auth = await authenticateEnrollment(request);
    if (auth.error) return auth.error;
    const parsed = await readSmallJsonBody(request);
    if (parsed.error) return parsed.error;
    try {
      const result = await mfa.verifyEmailChallenge({
        account: auth.account,
        enrollmentId: parsed.body.enrollmentId,
        token: parsed.body.token,
        ip: clientIp(request)
      });
      return jsonNoStore(200, { secret: result.secret });
    } catch (error) {
      return mfaErrorResponse(error);
    }
  }

  async function handleAuthEnrollConfirm(request) {
    if (request.method !== 'POST') return jsonNoStore(405, { error: 'method not allowed' });
    const auth = await authenticateEnrollment(request);
    if (auth.error) return auth.error;
    const parsed = await readSmallJsonBody(request);
    if (parsed.error) return parsed.error;
    try {
      const result = await mfa.confirmEnrollment({
        account: auth.account,
        enrollmentId: parsed.body.enrollmentId,
        code: parsed.body.code,
        ip: clientIp(request)
      });
      // Confirmation never signs the caller in; the response only carries the
      // one-time recovery codes.
      return jsonNoStore(200, { recoveryCodes: result.recoveryCodes });
    } catch (error) {
      return mfaErrorResponse(error);
    }
  }

  async function route(request, url) {
    const path = url.pathname;

    if (path === '/health') return textResponse(200, 'ok');
    if (path === '/v1/doc') return handleDoc(request);
    if (path === '/v1/auth/login') return handleAuthLogin(request);
    if (path === '/v1/auth/login/verify') return handleAuthVerify(request);
    if (path === '/v1/auth/enroll/start') return handleAuthEnrollStart(request);
    if (path === '/v1/auth/enroll/email') return handleAuthEnrollEmail(request);
    if (path === '/v1/auth/enroll/confirm') return handleAuthEnrollConfirm(request);
    if (path === '/v1/auth/devices') return handleAuthDevices(request);
    if (path === '/v1/auth/activity') return handleAuthActivity(request);
    if (path === '/v1/auth/devices/revoke') return handleAuthRevoke(request);
    if (path === '/v1/auth/devices/revoke-others') return handleAuthRevokeOthers(request);
    if (path === '/v1/auth/mfa/recovery-codes') return handleAuthMfaRecoveryCodes(request);
    if (path === '/v1/auth/mfa/disable') return handleAuthMfaDisable(request);
    if (path === '/v1/auth/logout') return handleAuthLogout(request);
    if (path === '/v1/admin/accounts') return handleAdminAccounts(request);
    if (path === '/v1/checkout' && request.method === 'OPTIONS') return handleCheckoutPreflight(request);
    if (path === '/v1/checkout') return handleCheckout(request);
    if (path === '/v1/stripe/webhook') return handleStripeWebhook(request);
    if (path === '/v1/claim') return handleClaim(request, url);
    if (path === '/v1/account/recover') return handleRecover(request);
    if (path === '/v1/account/reset') return handleReset(request);
    if (path === '/v1/billing/portal') return handleBillingPortal(request);
    if (path === '/claim.html') return htmlResponse(200, CLAIM_HTML);
    if (path === '/recover.html') return htmlResponse(200, RECOVER_HTML);
    if (path === '/reset.html') return htmlResponse(200, RESET_HTML);
    if (path === '/billing.html') return htmlResponse(200, BILLING_HTML);
    return jsonResponse(404, { error: 'not found' });
  }

  async function handle(request) {
    let url;
    try {
      url = new URL(request.url);
    } catch {
      return withSecurityHeaders(jsonResponse(400, { error: 'bad request' }));
    }
    // Never process credentials or account traffic over cleartext: send every
    // plain-HTTP request to the same URL on HTTPS and pin HTTPS with HSTS.
    const redirect = plainHttpRedirect(url);
    if (redirect) return redirect;
    try {
      return withSecurityHeaders(await route(request, url));
    } catch {
      console.error('request failed');
      return withSecurityHeaders(jsonResponse(500, { error: 'internal error' }));
    }
  }

  return handle;
}

export default {
  async fetch(request, env, ctx) {
    let url;
    try {
      url = new URL(request.url);
    } catch {
      return withSecurityHeaders(
        new Response(JSON.stringify({ error: 'bad request' }), {
          status: 400,
          headers: { 'Content-Type': 'application/json' }
        })
      );
    }
    const redirect = plainHttpRedirect(url);
    if (redirect) return redirect;
    if (!env || !env.DB || typeof env.DB.prepare !== 'function') {
      return withSecurityHeaders(
        new Response(JSON.stringify({ error: 'D1 binding DB is not configured' }), {
          status: 500,
          headers: { 'Content-Type': 'application/json' }
        })
      );
    }
    const worker = createWorker({
      env,
      storage: createD1Storage(env.DB),
      stripe: createStripeClient(env),
      email: createEmailClient(env)
    });
    return worker(request);
  },
  async scheduled(event, env, ctx) {
    if (!env || !env.DB || typeof env.DB.prepare !== 'function') return;
    const now = event && Number.isFinite(event.scheduledTime) ? event.scheduledTime : Date.now();
    const storage = createD1Storage(env.DB);
    const task = (async () => {
      await storage.pruneActivity(now);
      await storage.pruneExpired(now);
    })();
    if (ctx && typeof ctx.waitUntil === 'function') ctx.waitUntil(task);
    await task;
  }
};
