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
| `schema.sql` | D1 tables: `accounts`, `documents`, `checkout_sessions`, `stripe_subscriptions`, `recovery_tokens`, `rate_limits`. |
| `migrations/0002-claim-token-and-rate-limits.sql` | Migration for existing D1 databases: adds `checkout_sessions.claim_token_hash` and creates `rate_limits`. |
| `src/index.js` | Request handler. Exports `createWorker({ env, storage, stripe, email })` for tests and a default `fetch(request, env)` for Cloudflare; the default refuses to serve without a D1 `DB` binding. |
| `src/util.js` | `sha256hex`, `computeEtag`, `secureEqual` (constant-time), `hmacHex`. |
| `src/storage.js` | `InMemoryStorage`, mirroring the D1 adapter for tests. |
| `src/d1storage.js` | `createD1Storage(db)` using `db.prepare().bind().first()/run()`. |
| `src/stripe.js` | Stripe Checkout session creation against `https://api.stripe.com/v1/checkout/sessions`. |
| `src/email.js` | Recovery email delivery through Resend (`https://api.resend.com/emails`). |
| `test/index.test.js` | Test suite. |

## Deployment

### Staged MFA infrastructure

Keep `MFA_ENABLED` set to `"false"`. There are no public MFA routes yet. The flag alone does not secure document access, billing or account resets. No desktop update is required for this migration.

For an existing database, apply `migrations/0003-mfa-foundation.sql` after earlier migrations before testing the internal service. New databases include these tables in `schema.sql`. For isolated service tests, set `MFA_ENABLED` to `"true"` and supply `MFA_ENCRYPTION_KEY` as a dedicated secret (32 random bytes encoded as unpadded base64url). Never commit it or reuse an account key. Preserve this key: replacing it without re-encrypting stored authenticator secrets makes them unreadable.

The caller must authenticate the account, obtain its verified contact address and client IP from trusted sources, and supply email delivery. Store only encrypted authenticator secrets and hashes of email challenges and recovery codes. Never log setup material or verification responses.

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
| GET | `/v1/doc` | `Authorization: Bearer <accountKey>` | Return the stored document with an `ETag` header. `401` bad/missing key; `402` subscription inactive; `404` no document yet. |
| PUT | `/v1/doc` | Bearer key, `Content-Type: application/json` | Store the document (`<= 1 MiB`, valid JSON) if the precondition holds: `If-Match: <etag>` requires a matching existing document (`412` on mismatch, `404` if missing); `If-None-Match: *` requires no document (`409` if one exists). Returns `204` with the new `ETag`. Missing preconditions are `400`. |
| POST | `/v1/admin/accounts` | `Bearer <ADMIN_TOKEN>` | Create an account (`{"email"?: string, "status"?: "active"\|"inactive"}`; default status is `inactive`). Returns `201` `{"accountId", "accountKey", "status"}`; the key is shown once. |
| POST | `/v1/checkout` | none | Create a Stripe Checkout subscription session. Returns `200` `{"sessionId","url"}` where `url` is the hosted Checkout page. Applies Sungrazer branding (`display_name`, dark background, mint button, Inter, rounded borders) via `branding_settings`. Called cross-origin from the marketing site; origins in `SITE_ORIGINS` get CORS headers, and `OPTIONS` preflight returns `204` (not authenticated). |
| POST | `/v1/stripe/webhook` | Stripe signature | Verify and apply webhook events. `401` bad signature, `400` stale timestamp or bad event, `200` otherwise. |
| GET | `/v1/claim?session_id=&token=` | none | Return `{"accountKey"}` once for a paid, unclaimed session whose `token` matches the hash emailed at checkout completion. A `session_id` without the emailed token returns `404`; later calls, inactive accounts, and invalid/used tokens also return `404`. Does not activate accounts or create them. |
| GET | `/claim.html` | same-origin | Static page that reads `session_id` and the emailed `token`, claims the key through `/v1/claim`, and shows it once, plus the pricing disclosure and links to recovery and billing. Without the emailed token it only explains that the emailed link is required. |
| POST | `/v1/billing/portal` | `Authorization: Bearer <accountKey>` | Look up the account's Stripe customer from `stripe_subscriptions` and create a Stripe Customer Portal session (`return_url` = `<request origin>/billing.html`, optional `configuration` from `STRIPE_PORTAL_CONFIGURATION_ID`). Returns `200` `{"url"}`; `401` bad/missing key; `404` no Stripe customer linked; `502` Stripe/config error. Works for inactive accounts too so lapsed subscribers can update their card. |
| GET | `/billing.html` | same-origin | Page where a customer pastes their account key and is redirected to the Stripe Customer Portal to manage or cancel, update the card, or view invoices. |
| POST | `/v1/account/recover` | none | Body `{"email"}`. Emails a single-use reset link if an account matches; always returns `200` with the same generic message so accounts cannot be enumerated (`400` only for malformed email/JSON). Throttled by a per-account cooldown (default 300 seconds), per-account limit (default 5/hour), and per-IP limit (default 5/15 minutes), backed by the durable `rate_limits` table. |
| POST | `/v1/account/reset` | none | Body `{"token"}` from the emailed link. Consumes the single-use, 30-minute token, replaces the account key hash with a freshly generated key, invalidates other outstanding tokens, and returns `200` `{"accountKey"}` once. Invalid/used/expired tokens return `400`. |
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

### Client expectations

The desktop client stores the `accountKey` in the operating system credential store and puts its already-encrypted sync document in the request bodies. It derives no key material on the server and the server never sees the sync passphrase. `401` means the account key is wrong, `402` means the subscription lapsed and the client pauses syncing while keeping its local library, and `412`/`409` mean another computer saved first so the client fetches, merges and retries.
