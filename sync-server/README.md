# sync-server — Sungrazer Sync relay

A small Cloudflare Worker implementing the paid relay transport for the Sungrazer SSH desktop client's end-to-end encrypted device sync. The Worker only ever stores the client-encrypted JSON document; it has no key material and cannot read hostnames, usernames, automation, or passwords.

The $5/month subscription price only covers the cost of running this relay. The desktop app also ships two free sync options — a file in a cloud-synced folder and a WebDAV folder — that use the same encrypted document and the same merge rules. No sync feature is reserved for the paid relay.

## Quick start

From the repository root:

```bash
node --test sync-server/test/index.test.js
```

Or from `sync-server/`:

```bash
npm test
```

The Worker is plain ES modules and the test suite injects an in-memory storage adapter and fake Stripe client, so no network or Cloudflare account is needed.

## Files

| File | Purpose |
|------|---------|
| `wrangler.toml` | Worker configuration (`nodejs_compat` is required for `node:crypto`). |
| `schema.sql` | D1 tables: `accounts` (including `key_generation`), `documents`, `checkout_sessions`, `stripe_subscriptions`, `recovery_tokens`, `rate_limits`, the Phase 1 MFA tables, `device_login_challenges` and `authorized_devices`. |
| `migrations/0002-claim-token-and-rate-limits.sql` | Migration for existing D1 databases: adds `checkout_sessions.claim_token_hash` and creates `rate_limits`. |
| `migrations/0003-mfa-foundation.sql` | Migration for existing D1 databases: creates the Phase 1 MFA factor, email challenge and recovery code tables. |
| `migrations/0004-sync-mfa-devices.sql` | Migration for existing D1 databases: adds `accounts.key_generation`, `device_login_challenges` and `authorized_devices`. Apply once after 0003. |
| `src/index.js` | Request handler. Exports `createWorker({ env, storage, stripe, email })` for tests and a default `fetch(request, env)` for Cloudflare; the default refuses to serve without a D1 `DB` binding. |
| `src/util.js` | `sha256hex`, `computeEtag`, `secureEqual` (constant-time), `hmacHex`. |
| `src/storage.js` | `InMemoryStorage`, mirroring the D1 adapter for tests. |
| `src/d1storage.js` | `createD1Storage(db)` using `db.prepare().bind().first()/run()`. |
| `src/stripe.js` | Stripe Checkout session creation against `https://api.stripe.com/v1/checkout/sessions`. |
| `src/email.js` | Recovery, claim and MFA enrollment email delivery through Resend (`https://api.resend.com/emails`). |
| `src/mfa-factors.js` | TOTP, sealed authenticator secrets, recovery codes and account-scoped hashes built on Web Crypto. |
| `src/mfa.js` | MFA service: enrollment, TOTP/recovery verification, login challenges and authorized devices. |
| `test/index.test.js` | Core Worker test suite. |
| `test/mfa.test.js`, `test/mfa-factors.test.js` | Phase 1 MFA service and factor helper tests. |
| `test/mfa-devices.test.js` | Phase 2 device authorization integration tests (memory and D1 parity). |
| `test/mfa-enrollment.test.js` | Enrollment route integration tests (memory and D1 parity, fake email delivery). |

## Deployment

### Staged MFA and device authorization

Keep `MFA_ENABLED` and `MFA_ENROLLMENT_ENABLED` set to `"false"` by default. Login/verification and enrollment are separate switches: enrolling an authenticator app over HTTP requires **both** flags to be exactly `"true"` together with a valid `MFA_ENCRYPTION_KEY`, while already-enrolled accounts can still sign in whenever `MFA_ENABLED` is `"true"`. There is no enrollment web page and no identity-provider login; the `/v1/auth/enroll/*` routes are called by the desktop client.

When `MFA_ENABLED` is `"true"` and `MFA_ENCRYPTION_KEY` is valid, an enrolled account can use `POST /v1/auth/login` with its account key to obtain a short-lived single-use login challenge, then `POST /v1/auth/login/verify` with a TOTP code or one recovery code to receive a per-device token. The raw token is returned once; only its SHA-256 hash is stored. Authorized devices can list and revoke devices and log out. The flag being off disables login challenge issuance and verification (and keeps enrollment unavailable), but any account that already has an active MFA factor still rejects its account key on `/v1/doc` and continues to require an authorized device token. Existing valid device tokens remain usable and revocable so an operator can still manage them while the flag is off.

When both `MFA_ENABLED` and `MFA_ENROLLMENT_ENABLED` are `"true"`, an active account with an email address can enroll through three account-key-authenticated routes. `POST /v1/auth/enroll/start` creates a pending enrollment, emails a one-time copyable confirmation code to the account email and returns only the enrollment id; a new start supersedes any earlier pending enrollment. `POST /v1/auth/enroll/email` exchanges that emailed code for the authenticator secret (unpadded Base32) so the client can render a QR code locally. `POST /v1/auth/enroll/confirm` verifies a current TOTP code, activates the factor and returns ten recovery codes once. Confirmation does **not** sign the device in or issue a device token: the user then signs in through `POST /v1/auth/login` + `/v1/auth/login/verify` with the next fresh TOTP code. Turning `MFA_ENROLLMENT_ENABLED` off closes all three routes with `403` `mfa_enrollment_disabled` while leaving login, device management and existing device tokens working.

Legacy email recovery and billing fail closed for MFA-enabled accounts until a later phase: `POST /v1/account/recover` still returns its generic response but sends no email, `POST /v1/account/reset` returns `403`, and `POST /v1/billing/portal` returns `403`. Accounts without an active MFA factor keep their existing account-key, recovery, reset and billing behaviour. Rotating an account key increments `accounts.key_generation` and invalidates every authorized device and outstanding login challenge issued under the previous key.

For an existing database, apply `migrations/0004-sync-mfa-devices.sql` after 0003 (once) before testing the device flow. New databases include the key-generation column and device tables in `schema.sql`. For isolated service tests, set `MFA_ENABLED` and (to exercise enrollment) `MFA_ENROLLMENT_ENABLED` to `"true"` and supply `MFA_ENCRYPTION_KEY` as a dedicated secret (32 random bytes encoded as unpadded base64url). Never commit it or reuse an account key. Preserve this key: replacing it without re-encrypting stored authenticator secrets makes them unreadable.

The enrollment routes authenticate the account key, use the account email on file for delivery and take the client IP from Cloudflare's header for rate limiting. Store only sealed authenticator secrets and hashes of email challenges, recovery codes, login challenges and device tokens. Never log setup material or verification responses.

1. `wrangler d1 create sungrazer-sync`, then copy the database id into a `[[d1_databases]]` block in `wrangler.toml` with `binding = "DB"` and `database_name = "sungrazer-sync"`.
2. Apply the schema: `wrangler d1 execute sungrazer-sync --remote --file=schema.sql`. For an existing deployment created before claim-token and rate-limit support, apply the migration instead: `wrangler d1 execute sungrazer-sync --remote --file=migrations/0002-claim-token-and-rate-limits.sql`. Do this before deploying the updated Worker; the new code reads `checkout_sessions.claim_token_hash` and writes `rate_limits`.
3. Set secrets: `wrangler secret put ADMIN_TOKEN`, `STRIPE_API_KEY`, `STRIPE_WEBHOOK_SECRET`, `RESEND_API_KEY`.
4. Set `PUBLIC_URL` (for example `https://sync.sungrazer.dev`), `STRIPE_PRICE_ID` and optionally `MAIL_FROM` / `SITE_ORIGINS` as Worker vars in `wrangler.toml`.
5. `wrangler deploy`.

### Billing portal at `billing.sungrazer.dev`

Customers manage or cancel their subscription through Stripe's Customer Portal, served behind our own free Cloudflare custom domain (no Stripe custom-domain fee, which is $10/month; the actual portal pages stay on `billing.stripe.com`):

1. In the Stripe Dashboard open **Settings → Billing → Customer portal**: enable the portal, choose the actions customers may take (cancel subscription, update payment method, view invoice history, etc.), add your terms/privacy URLs if prompted, and save. Optionally copy the configuration id (`bpc_…`) into `STRIPE_PORTAL_CONFIGURATION_ID` as a Worker var; otherwise Stripe uses the default configuration.
2. Deploy the Worker, then in the Cloudflare Dashboard open **Workers & Pages → sungrazer-sync → Settings → Domains & Routes → Add → Custom domain** and enter `billing.sungrazer.dev`. Cloudflare creates the DNS record and certificate automatically on the `sungrazer.dev` zone; no CNAME has to be added by hand. The Worker keeps answering on `sync.sungrazer.dev` as before.
3. The claim page links to `/billing.html`; the marketing site and docs link to `https://billing.sungrazer.dev/billing.html`. A customer enters their account key there, the Worker finds their Stripe customer id from `stripe_subscriptions` and redirects them to a fresh portal session; inactive (lapsed) accounts can still open the portal to fix their card.
4. Test after deploying: subscribe with a Stripe test card, open `https://billing.sungrazer.dev/billing.html`, enter the test account key, confirm the portal loads, update/cancel and confirm the webhook flips the account to `inactive` and `/v1/doc` returns `402`.

If you already have a Stripe portal login link (`https://billing.stripe.com/p/login/…`), you can also link it on the website as a no-account-key fallback; the `/billing.html` flow above doesn't require the customer to log in by email because it identifies the Stripe customer from the account key.

### Resend (account-key recovery email)

Recovery links are sent from **`Sungrazer Sync <noreply@sungrazer.dev>`** (overridable with `MAIL_FROM`) through [Resend](https://resend.com):

1. Add `sungrazer.dev` as a sending domain in Resend and publish the SPF/DKIM records it gives you in Cloudflare DNS; wait until the domain shows verified.
2. Create an API key with sending permission and store it as `RESEND_API_KEY` (`wrangler secret put RESEND_API_KEY`).
3. Verify a real recovery email end to end in production before relying on it; the test suite injects a fake email client and never calls Resend.

The Worker collects the buyer's email from the Stripe `checkout.session.completed` event (`customer_details.email`, falling back to `customer_email`) and stores it on the account. On a completed checkout, the Worker generates a one-time claim token, stores only its SHA-256 hash as `checkout_sessions.claim_token_hash`, and emails the buyer the claim link (`<PUBLIC_URL>/claim.html?session_id=…&token=…`) through Resend. The claim token is never placed in Stripe's `success_url`: that URL carries only `session_id={CHECKOUT_SESSION_ID}`, and the claim page refuses to reveal the account key without the emailed `token`. Opening the link consumes the claim atomically and clears the pending account key from D1.

`POST /v1/account/recover` emails one single-use link (`<PUBLIC_URL>/reset.html?token=…`) that expires after 30 minutes; `POST /v1/account/reset` consumes the link, issues a new account key and replaces the stored hash, so the old key stops working immediately. Recovery requests are throttled by a per-account cooldown (default 300 seconds), a durable per-account limit (default 5 emails per hour), and a per-IP limit (default 5 requests per 15 minutes), and always answer with the same generic message so the endpoint cannot be used to enumerate accounts. If several accounts share one email address, recovery picks the active one, else the newest; ask buyers to use one address per account.

## Environment variables

| Variable | Description |
|----------|-------------|
| `ADMIN_TOKEN` | Bearer token for `POST /v1/admin/accounts`. When unset the route returns 404. |
| `PUBLIC_URL` | Public origin used for checkout success/cancel and emailed links. The Stripe success URL is `<PUBLIC_URL>/claim.html?session_id={CHECKOUT_SESSION_ID}`; it carries only the session id, and the claim token is sent separately by email. |
| `STRIPE_API_KEY` | Stripe secret key used to create Checkout sessions. |
| `STRIPE_WEBHOOK_SECRET` | Signing secret for `Stripe-Signature` verification. |
| `STRIPE_PRICE_ID` | Stripe price id for the $5/month subscription. |
| `STRIPE_PORTAL_CONFIGURATION_ID` | Optional Stripe Customer Portal configuration id (`bpc_…`). When unset, Stripe uses the account's default portal configuration. |
| `RESEND_API_KEY` | Resend API key used to send account-key recovery emails. |
| `MAIL_FROM` | Optional sender; defaults to `Sungrazer Sync <noreply@sungrazer.dev>`. |
| `SITE_ORIGINS` | Optional comma-separated browser origins allowed to call `POST /v1/checkout` cross-origin; defaults to `https://sungrazer.dev,https://www.sungrazer.dev`. |
| `RECOVERY_TOKEN_TTL_MINUTES` | Optional recovery-link lifetime; default 30, clamped to 240. |
| `RECOVERY_COOLDOWN_SECONDS` | Optional delay between recovery emails per account; default 300 (5 minutes). |
| `RECOVERY_IP_LIMIT` | Optional maximum recovery requests per IP per window; default 5. |
| `RECOVERY_IP_WINDOW_SECONDS` | Optional per-IP rate-limit window; default 900 (15 minutes). |
| `RECOVERY_ACCOUNT_LIMIT` | Optional maximum recovery emails per account per window; default 5. |
| `RECOVERY_ACCOUNT_WINDOW_SECONDS` | Optional per-account rate-limit window; default 3600 (1 hour). |
| `MFA_ENABLED` | Default `"false"`. Must be exactly `"true"` with a valid `MFA_ENCRYPTION_KEY` to issue or verify device login challenges and to enroll. An active MFA factor on an account is enforced on `/v1/doc` even when this is off. |
| `MFA_ENROLLMENT_ENABLED` | Default `"false"`. The `/v1/auth/enroll/*` routes require both this and `MFA_ENABLED` to be exactly `"true"`; otherwise they return `403` (`mfa_enrollment_disabled`, or `mfa_disabled` when `MFA_ENABLED` is off) after authenticating the account key. Turning it off leaves login and device management working for enrolled accounts. |
| `MFA_ENCRYPTION_KEY` | Worker secret (32 random bytes as canonical unpadded base64url) used to seal/open authenticator secrets. Required whenever `MFA_ENABLED` is `"true"`. |
| `MFA_ENROLLMENT_TTL_SECONDS` | Optional pending-enrollment lifetime; default 600, clamped to 3600. |
| `MFA_EMAIL_CHALLENGE_TTL_SECONDS` | Optional emailed enrollment-code lifetime; default 600, clamped to the enrollment lifetime. |
| `MFA_ENROLL_ACCOUNT_LIMIT` / `MFA_ENROLL_ACCOUNT_WINDOW_SECONDS` | Optional enrollment-start rate limit per account; default 5 per 3600 seconds. |
| `MFA_ENROLL_IP_LIMIT` / `MFA_ENROLL_IP_WINDOW_SECONDS` | Optional enrollment-start rate limit per IP; default 10 per 3600 seconds. |
| `MFA_VERIFY_ACCOUNT_LIMIT` / `MFA_VERIFY_ACCOUNT_WINDOW_SECONDS` | Optional limit shared by enrollment email-code exchanges, confirmation, TOTP and recovery verification per account; default 20 per 900 seconds. |
| `MFA_VERIFY_IP_LIMIT` / `MFA_VERIFY_IP_WINDOW_SECONDS` | Optional limit shared by the same verification attempts per IP; default 30 per 900 seconds. |
| `MFA_LOGIN_CHALLENGE_TTL_SECONDS` | Optional login-challenge lifetime; default 300, clamped to 3600. |
| `MFA_LOGIN_MAX_CHALLENGES` | Optional maximum active unconsumed login challenges per account; default 5. |
| `MFA_DEVICE_TTL_SECONDS` | Optional per-device token lifetime; default 30 days, clamped to 365 days. |
| `MFA_MAX_DEVICES` | Optional maximum active authorized devices per account; default 10. |
| `MFA_LOGIN_ACCOUNT_LIMIT` / `MFA_LOGIN_ACCOUNT_WINDOW_SECONDS` | Optional login-challenge issuance rate limit per account; default 10 per 900 seconds. |
| `MFA_LOGIN_IP_LIMIT` / `MFA_LOGIN_IP_WINDOW_SECONDS` | Optional login-challenge issuance rate limit per IP; default 20 per 900 seconds. |

## Stripe setup

Create a recurring price of `$5` per month and set `STRIPE_PRICE_ID`. Register a webhook for `https://<worker>/v1/stripe/webhook` subscribing to:

- `checkout.session.completed`
- `customer.subscription.updated`
- `customer.subscription.deleted`

The webhook verifies the `t=<timestamp>,v1=<hmac-sha256>` signature against the raw body, rejects timestamps older than five minutes, activates the account on a completed checkout, marks the account `active` or `inactive` from `customer.subscription.updated` (`active`/`trialing` vs anything else), and deactivates it on deletion. On a completed checkout it also generates the one-time claim token, stores only its hash, and emails the claim link to the buyer. The subscription's customer id and subscription id are recorded so later events find the account.

## API reference

All URLs are relative to `https://<worker>/`.

| Method | Path | Auth | Description |
|--------|------|------|-------------|
| GET | `/health` | none | `200` text `ok`. |
| GET | `/v1/doc` | Bearer account key or authorized device token | Return the stored document with an `ETag` header. `401` bad/missing credential, an account key for an MFA-enabled account, or a revoked/expired device token; `402` subscription inactive; `404` no document yet. |
| PUT | `/v1/doc` | Bearer account key or authorized device token, `Content-Type: application/json` | Store the document (`<= 1 MiB`, valid JSON) if the precondition holds: `If-Match: <etag>` requires a matching existing document (`412` on mismatch, `404` if missing); `If-None-Match: *` requires no document (`409` if one exists). Returns `204` with the new `ETag`. Missing preconditions are `400`. MFA-enabled accounts must use an authorized device token; their account key is rejected even when `MFA_ENABLED` is off. |
| POST | `/v1/auth/login` | `Authorization: Bearer <accountKey>` | Start a device login for an MFA-enabled account. Requires `MFA_ENABLED` to be `"true"` with a valid `MFA_ENCRYPTION_KEY` and an active subscription (`402` if inactive). Returns `200` `{"challenge","expiresAt"}` (`Cache-Control: no-store`) with a short-lived single-use account-bound challenge; only its SHA-256 hash is stored. `401` bad account key; `403` MFA disabled; `409` account has no active MFA factor; `429` rate-limited or too many outstanding challenges (`MFA_LOGIN_MAX_CHALLENGES`). |
| POST | `/v1/auth/login/verify` | challenge token in body | Body `{"challenge","code","kind"?,"name"?}`. `kind` is `auto` (default), `totp` or `recovery`. Verifies a TOTP code or one recovery code through the MFA service, consumes the challenge, and issues a random 32-byte per-device token returned once. Returns `200` `{"deviceId","deviceToken","name","createdAt","expiresAt"}` (`Cache-Control: no-store`); only the token hash is stored. The device name is sanitized (control characters removed, whitespace collapsed, max 64 characters, default `Sync device`). `400` invalid body/name; `401` invalid/expired challenge or code; `402` inactive subscription; `403` MFA disabled; `409` replay (`code_replayed`), no active factor, or `MFA_MAX_DEVICES` reached; `429` rate-limited. |
| POST | `/v1/auth/enroll/start` | `Authorization: Bearer <accountKey>` | Body `{}` (or empty). Requires `MFA_ENABLED` and `MFA_ENROLLMENT_ENABLED` both exactly `"true"` with a valid `MFA_ENCRYPTION_KEY`. Creates a pending enrollment, supersedes any earlier pending enrollment, emails a one-time confirmation code to the account email and returns `200` `{"enrollmentId"}` (`Cache-Control: no-store`). The authenticator secret is not in this response or the email. `400` `email_required`, `invalid JSON` or `invalid body`; `401` bad account key (device tokens are not accepted); `402` `account_inactive`; `403` `mfa_disabled` or `mfa_enrollment_disabled`; `409` `already_enrolled`; `413` body over 4096 bytes; `429` `rate_limited`; `500` `mfa_misconfigured`; `502` `delivery_failed` (pending state removed). |
| POST | `/v1/auth/enroll/email` | `Authorization: Bearer <accountKey>` | Body `{"enrollmentId","token"}` where `token` is the emailed confirmation code. Consumes the single-use code and returns `200` `{"secret"}` (unpadded Base32, `Cache-Control: no-store`) once so the client can render a local QR code. `400` `invalid_request` (missing fields), `invalid_challenge` (wrong, used or expired code) or bad body; `401` bad account key; `402` inactive subscription; `403` flags as above; `404` `enrollment_not_found` (unknown or another account's enrollment); `409` `already_enrolled` or `invalid_enrollment` (superseded); `410` `enrollment_expired`; `429` `rate_limited`; `500` `mfa_misconfigured`. |
| POST | `/v1/auth/enroll/confirm` | `Authorization: Bearer <accountKey>` | Body `{"enrollmentId","code"}` with a current six-digit TOTP code after `/enroll/email`. Activates the factor, consumes that TOTP step and returns `200` `{"recoveryCodes"}` (`Cache-Control: no-store`): ten unique one-time Base32 codes shown only once. It does not sign the device in or return a device token; the next sign-in must use `/v1/auth/login` and a fresh TOTP code. `400` `invalid_request` or `email_not_verified` (or bad body); `401` `invalid_code`; `402` inactive subscription; `403` flags as above; `404` `enrollment_not_found`; `409` `already_enrolled`, `invalid_enrollment` or `code_replayed`; `410` `enrollment_expired`; `429` `rate_limited`; `500` `mfa_misconfigured`. |
| GET | `/v1/auth/devices` | `Authorization: Bearer <deviceToken>` | List the calling account's active (unexpired, unrevoked) authorized devices: `200` `{"devices":[{"id","name","createdAt","expiresAt","lastUsedAt","current"}]}` (`Cache-Control: no-store`). Never returns token hashes or secrets. `401` invalid, expired or revoked device token. Works while `MFA_ENABLED` is off so devices can still be managed. |
| POST | `/v1/auth/devices/revoke` | `Authorization: Bearer <deviceToken>` | Body `{"deviceId"}`. Revoke another device belonging to the same account. Returns `200` `{"revoked":true,"deviceId"}` (`Cache-Control: no-store`); `404` `device_not_found` for unknown, other-account or already revoked devices; `400` invalid body/id; `401` bad device token. |
| POST | `/v1/auth/logout` | `Authorization: Bearer <deviceToken>` | Revoke the calling device. Returns `200` `{"loggedOut":true,"deviceId"}` (`Cache-Control: no-store`); `401` bad device token. |
| POST | `/v1/admin/accounts` | `Bearer <ADMIN_TOKEN>` | Create an account (`{"email"?: string, "status"?: "active"\|"inactive"}`; default status is `inactive`). Returns `201` `{"accountId", "accountKey", "status"}`; the key is shown once. |
| POST | `/v1/checkout` | none | Create a Stripe Checkout subscription session. Returns `200` `{"sessionId","url"}` where `url` is the hosted Checkout page. Applies Sungrazer branding (`display_name`, dark background, mint button, Inter, rounded borders) via `branding_settings`. Called cross-origin from the marketing site; origins in `SITE_ORIGINS` get CORS headers, and `OPTIONS` preflight returns `204` (not authenticated). |
| POST | `/v1/stripe/webhook` | Stripe signature | Verify and apply webhook events. `401` bad signature, `400` stale timestamp or bad event, `200` otherwise. |
| GET | `/v1/claim?session_id=&token=` | none | Return `{"accountKey"}` once for a paid, unclaimed session whose `token` matches the hash emailed at checkout completion. A `session_id` without the emailed token returns `404`; later calls, inactive accounts, and invalid/used tokens also return `404`. Does not activate accounts or create them. |
| GET | `/claim.html` | same-origin | Static page that reads `session_id` and the emailed `token`, claims the key through `/v1/claim`, and shows it once, plus the pricing disclosure and links to recovery and billing. Without the emailed token it only explains that the emailed link is required. |
| POST | `/v1/billing/portal` | `Authorization: Bearer <accountKey>` | Look up the account's Stripe customer from `stripe_subscriptions` and create a Stripe Customer Portal session (`return_url` = `<request origin>/billing.html`, optional `configuration` from `STRIPE_PORTAL_CONFIGURATION_ID`). Returns `200` `{"url"}`; `401` bad/missing key; `403` `mfa_billing_unavailable` for an MFA-enabled account until billing accepts device credentials; `404` no Stripe customer linked; `502` Stripe/config error. Works for inactive non-MFA accounts too so lapsed subscribers can update their card. |
| GET | `/billing.html` | same-origin | Page where a customer pastes their account key and is redirected to the Stripe Customer Portal to manage or cancel, update the card, or view invoices. |
| POST | `/v1/account/recover` | none | Body `{"email"}`. Emails a single-use reset link if an account matches; always returns `200` with the same generic message so accounts cannot be enumerated (`400` only for malformed email/JSON). MFA-enabled accounts receive the same generic response but no email (fail closed until MFA-aware recovery). Throttled by a per-account cooldown (default 300 seconds), per-account limit (default 5/hour), and per-IP limit (default 5/15 minutes), backed by the durable `rate_limits` table. |
| POST | `/v1/account/reset` | none | Body `{"token"}` from the emailed link. Consumes the single-use, 30-minute token, replaces the account key hash with a freshly generated key, bumps `accounts.key_generation`, invalidates outstanding device tokens and login challenges, invalidates other outstanding recovery tokens, and returns `200` `{"accountKey"}` once. Invalid/used/expired tokens return `400`. Returns `403` `mfa_reset_unavailable` for an MFA-enabled account and leaves its key unchanged until MFA-aware reset exists. |
| GET | `/recover.html` | same-origin | Form to request a recovery email. |
| GET | `/reset.html?token=` | same-origin | Page that exchanges the emailed token for a new account key on an explicit button click (so mail scanners opening the link do not consume it). |

### Security notes

- The Worker redirects every plain-HTTP request to the same path and query over HTTPS with a `308 Permanent Redirect` before any route runs, and sends `Strict-Transport-Security: max-age=31536000; includeSubDomains` on every response (both custom domains, `sync.sungrazer.dev` and `billing.sungrazer.dev`), so account keys, recovery requests, claim links and billing requests are never handled in clear text. The static marketing site and docs site send the same HSTS header from their `_headers` files. Enabling Cloudflare's zone-level "Always Use HTTPS" is optional defense in depth; the Worker does not depend on it.
- Account keys are 32 random bytes (base64url). The `accounts` table stores only the SHA-256 hex of the key; the raw key is never logged. A **pending `checkout_sessions` row holds the one-time account key and only the SHA-256 hash of its claim token (`claim_token_hash`)** until the buyer opens the emailed claim link, then the `account_key` column is cleared and only the `claimed` flag remains. The claim token is generated when `checkout.session.completed` arrives, delivered only by email, and never appears in Stripe's `success_url` or dashboard; the success URL carries only `session_id`. Protect D1 access accordingly.
- Recovery tokens are also stored only as SHA-256 hashes (`recovery_tokens`) and are single-use with a default 30-minute expiry. A new reset invalidates every outstanding recovery token for the account and the previous account key. The emailed link is only exchanged for a key by a `POST` from `reset.html` on a button click, so link scanners that `GET` the page cannot burn it.
- Recovery email addresses come from Stripe Checkout; Stripe and Resend both process the address. The Worker never emails the account key itself, only a one-time reset link or claim link, and returns the same response whether or not an account matches.
- Admin and signature comparisons are constant-time (`crypto.timingSafeEqual`); signature timestamps older than five minutes are rejected.
- Request bodies are limited to 1 MiB before JSON parsing (`413`).
- The Worker is stateless beyond D1. CORS is granted only on `POST /v1/checkout` (and its `OPTIONS` preflight) and only to origins listed in `SITE_ORIGINS` (default `https://sungrazer.dev,https://www.sungrazer.dev`) plus Cloudflare Pages preview origins under `*.sungrazer-site.pages.dev`, so the static marketing site can start Stripe Checkout without opening any other endpoint to browsers; `claim.html` and `reset.html`/`recover.html` call the Worker on the same origin. Set `SITE_ORIGINS` if the site moves to a preview domain or a `www` redirect you want to allow.
- ETags are the quoted SHA-256 hex of the stored body.
- `POST /v1/account/recover` enforces a per-account cooldown (default 300 seconds), a per-account email limit (default 5 per hour), and a per-IP request limit (default 5 per 15 minutes), with counters persisted in the `rate_limits` D1 table. This table and `checkout_sessions.claim_token_hash` are added to existing deployments by `migrations/0002-claim-token-and-rate-limits.sql`.
- There is no rate limiting on `/v1/checkout` or `/v1/claim`; put Cloudflare rate limiting or WAF rules in front of them if abuse becomes a problem.
- Device authorization stores only SHA-256 hashes of login challenges and per-device tokens (`device_login_challenges.token_hash`, `authorized_devices.token_hash`); the raw challenge is returned only by `/v1/auth/login` and the raw device token only by `/v1/auth/login/verify`. Device rows store a sanitized display name, account id, key generation, timestamps and optional revocation reason. Listing returns only id, sanitized name, timestamps and `current`.
- Challenges are single-use, expire after `MFA_LOGIN_CHALLENGE_TTL_SECONDS` (default 300), are bound to the account and key generation, and are limited by `MFA_LOGIN_MAX_CHALLENGES` and the `MFA_LOGIN_*` durable rate limits. Device tokens are independent random 32-byte values with `expiresAt`, default 30 days and maximum 365 days; each account is limited to `MFA_MAX_DEVICES` active devices. TOTP and recovery verification reuse the Phase 1 account/IP verification rate limits and single-use step/code checks.
- All `/v1/auth/*` responses, including errors and method rejections, send `Cache-Control: no-store`. Rotation via `storage.rotateAccountKey` (used by `/v1/account/reset`) increments the account key generation and revokes every device and unconsumed challenge; device and challenge authentication also compare the stored generation with the account's current generation.
- Enrollment is gated by two explicit switches and fails closed: without both flags the routes answer `403` after checking the account key and before parsing a body. They accept only the account key (never a device token), so a stale device or setup cannot start or finish an enrollment; a new `/start` supersedes the previous pending enrollment, so its id, emailed code and pending secret stop working. The emailed confirmation code is stored only as an account-scoped hash and consumed once; the authenticator secret is stored only sealed and is returned only by `/enroll/email` after that exchange, never by `/start`, the email itself, or logs. Ten recovery codes are stored only as account-scoped hashes and returned once by `/enroll/confirm`, which never issues a device token.
- MFA accounts fail closed on legacy email recovery, legacy account-key reset and billing until a later phase. There is no enrollment web page and no identity-provider sign-in. Device management is available with a valid device token even while `MFA_ENABLED` is off, so existing devices can still be revoked or logged out; new logins and verification return `403` while off. An active MFA factor is still enforced on `/v1/doc` when the flag is off.
- Known limitations for this phase: devices have full account sync scope (no per-device document restrictions); revoked/expired device rows and used challenges are not pruned; device list/revoke/logout rely on the device token without extra rate limiting; there is no device-token refresh or rotation other than logging in again; and device credentials are not accepted for billing until a later phase.

### Client expectations

The desktop client stores the `accountKey` in the operating system credential store and puts its already-encrypted sync document in the request bodies. It derives no key material on the server and the server never sees the sync passphrase. For MFA enrollment the client uses the account key only over HTTPS for `/v1/auth/enroll/*`, renders the authenticator QR code locally from the returned Base32 secret, shows the recovery codes once, and then signs in with the next fresh TOTP code to obtain a device token (which replaces the account key for sync). `401` means the account key is wrong, an account key was used for an MFA-enabled account, or a device token is invalid/revoked/expired, `402` means the subscription lapsed and the client pauses syncing while keeping its local library, and `412`/`409` mean another computer saved first so the client fetches, merges and retries.
