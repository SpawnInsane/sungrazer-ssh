# Sungrazer Sync MFA rollout and rollback runbook

**Status: not yet executed.** No staging acceptance record or production rollout has been completed. The repository tests use in-memory storage and fake email/Stripe clients; they are regression coverage, not end-to-end acceptance evidence. Do not describe hosted Sync MFA as verified, approved or rolled out until every item below has a recorded outcome and the rollout is separately approved.

This runbook applies to hosted Sungrazer Sync only. Cloud-folder and WebDAV sync are unchanged and never ask for MFA. Identity-provider sign-in is not part of this release.

## Scope and safety rules

- Use an **isolated staging Worker and staging D1 database** with a Stripe test-mode account and a staging email destination. Never use production customer data, production account keys, production Stripe keys or a production account for acceptance.
- Use a **supported test desktop build prepared for the staging relay**. Do not edit the shipping desktop's production-only endpoint guard, and do not sign the production build in against staging: its MFA requests are fixed to `https://sync.sungrazer.dev` and that guard stays unchanged. If no supported staging test build exists, the staging gate is blocked; do not substitute a relaxed build.
- Keep production `MFA_ENABLED` and `MFA_ENROLLMENT_ENABLED` at `"false"` throughout this runbook. Enabling staging switches is a separate staging Worker change; it does not change production.
- Never record account keys, device tokens, TOTP secrets, recovery codes, emailed link tokens, Stripe portal URLs, full email addresses or other credentials in the acceptance record, docs, commits, screenshots or tickets. Record outcomes, timestamps, deployed version ids and generic notes only.
- Never print `MFA_ENCRYPTION_KEY` or other secret values. Read back secret **names** only (`wrangler secret list`) and effective variables from the deployed Worker.
- This runbook does not authorize commits, pushes, deploys or live calls by itself. Treat every command as an operator step to run in the approved environment.

## Preconditions

Record each item as Done / Blocked with an owner and date.

1. Approved backing change: schema migrations, Worker code and desktop build under review are in the candidate release; the desktop production relay guard is unchanged.
2. Separate staging Worker, staging D1 database, staging `PUBLIC_URL` and staging Resend sending configuration (or an approved staging recipient that cannot reach real customers).
3. Stripe test-mode keys and a test price on the staging Worker; no live-mode keys.
4. A supported staging test desktop build that can reach the staging relay. Note the build id and how it was configured; do not patch or weaken the production build.
5. Two isolated staging accounts with synthetic email addresses: one to enroll and manage MFA, one to test a second device/account and authorizations.
6. Team secret store entry location for `MFA_ENCRYPTION_KEY` (staging and production separately; never the same key across environments).
7. Protected storage outside the repository for the D1 backup export, with access restricted to the operator and reviewer.
8. A reviewer who does not perform the changes; the reviewer checks the record and the rollback rehearsal result before production approval.

## 1. Record the starting state

Before any change, record the staging Worker version, `wrangler.toml` checksum or commit, and the staging database schema:

```bash
wrangler d1 execute <staging-db> --remote --command="SELECT name FROM sqlite_master WHERE type='table' ORDER BY name"
wrangler d1 execute <staging-db> --remote --command="PRAGMA table_info(accounts)"
wrangler d1 execute <staging-db> --remote --command="PRAGMA table_info(checkout_sessions)"
```

Note which migrations are present: `checkout_sessions.claim_token_hash` (0002), `mfa_factors` (0003), `accounts.key_generation` (0004), `account_activity` (0005). Record the starting schema in the run record. Never run `schema.sql` over an existing database.

## 2. Back up before migration

```bash
wrangler d1 export <staging-db> --remote --output=sync-staging-backup-<date>.sql
```

- Store the export outside the repository with restricted access; it contains account emails, key and token hashes and sealed authenticator secrets. Never commit it or attach it to a ticket.
- Record the Cloudflare D1 Time Travel bookmark as a second recovery point if the plan supports it.
- Confirm the export is non-empty.
- Rehearse restore in a throwaway staging database (or Time Travel to a scratch database) and record that the restore worked. Do not restore over the database you are testing.
- Production gets its own backup and recorded recovery point before any production change; do not reuse the staging backup.

## 3. Apply migrations in order, 0004 once

Apply only the outstanding migrations, in ascending order, recording each command's result:

```bash
wrangler d1 execute <staging-db> --remote --file=migrations/0002-claim-token-and-rate-limits.sql
wrangler d1 execute <staging-db> --remote --file=migrations/0003-mfa-foundation.sql
wrangler d1 execute <staging-db> --remote --file=migrations/0004-sync-mfa-devices.sql
wrangler d1 execute <staging-db> --remote --file=migrations/0005-security-activity.sql
```

- Skip migrations already present; never re-apply them blindly.
- `0004-sync-mfa-devices.sql` runs **exactly once**. It adds `accounts.key_generation` with `ALTER TABLE accounts ADD COLUMN`; SQLite has no `ADD COLUMN IF NOT EXISTS`, so a second run fails once the column exists. If it fails partway, inspect what applied (the `CREATE TABLE IF NOT EXISTS` statements are idempotent) before doing anything else. Do not drop the column or table to "retry".
- `0005-security-activity.sql` is additive and safe to re-apply.
- Verify afterwards: `PRAGMA table_info(accounts)` shows `key_generation`; `device_login_challenges`, `authorized_devices` and `account_activity` exist. Record the result.

## 4. Deploy the staging Worker with MFA off first

1. Deploy the candidate Worker to staging with both `MFA_ENABLED` and `MFA_ENROLLMENT_ENABLED` at `"false"`. Verify the deployed version id.
2. Read back the **effective** variables from the deployed Worker (dashboard → Settings → Variables and Secrets; the repository `wrangler.toml` is not proof of deployed settings). Record both flag values.
3. Generate `MFA_ENCRYPTION_KEY` for staging: 32 random bytes as canonical unpadded base64url (43 characters), for example `openssl rand -base64 32 | tr '+/' '-_' | tr -d '='`. Store it in `wrangler secret put MFA_ENCRYPTION_KEY` and in the team secret store. Never print it, commit it, reuse an account key or another secret for it, or use the production key in staging.
4. Confirm `wrangler secret list` shows the key name without any value.
5. Deploy the staging Worker again if needed so the key is present, then confirm the running version still has both flags false.
6. Check the Cloudflare dashboard Cron Triggers entry for `23 4 * * *` and confirm a scheduled invocation succeeds. This handler prunes expired `account_activity` and also removes terminal device/MFA rows past a 24-hour cutoff from terminal timestamps; used challenges, recovery tokens and recovery codes are aged from `created_at` (at least 24 hours from creation, not guaranteed 24 hours after use). Active factors, current-batch unused recovery codes and usable devices/challenges/tokens are retained.

## 5. Rehearse rollback before enrolling any account

Do this while no staging account has an active MFA factor, then repeat the compatible-build check after enrollment.

1. Record the current staging build id (the MFA-aware candidate) and the last pre-MFA staging build id.
2. Confirm that rolling back the Worker to the candidate MFA-aware build with both flags false preserves schema and key. Keep `MFA_ENCRYPTION_KEY` in place; do not rotate or delete it.
3. Confirm that no rollback step restores the pre-MFA Worker after any account enrolls. Pre-MFA code does not enforce device credentials for enrolled accounts and would accept the account key on `/v1/doc` again. A pre-MFA rollback is only safe while zero accounts have an active factor; otherwise roll forward with a fix.
4. Confirm the desktop rollback path: a desktop build without MFA sign-in cannot sync an enrolled account once the factor is active, even with both server flags false. Record which desktop build is the supported fallback and which accounts remain non-MFA.
5. Confirm the backup restore drill from step 2 is usable and that everyone understands restore is break-glass (it discards enrollments/devices/activity created after the backup and makes those accounts account-key-only again).
6. Record the rehearsal result and the reviewer's name. Do not proceed to sustained staging enrollment until the rehearsal passes.

## 6. Staging acceptance with flags enabled on staging only

Set staging `MFA_ENABLED="true"`, keep `MFA_ENROLLMENT_ENABLED="false"` for the first check, deploy/reload the staging Worker, read back effective values, and record them. Use only the staging accounts and the supported staging test build.

| # | Acceptance item | Expected result | Outcome (Pass / Fail / Blocked) | Evidence note (no credentials) |
|---|---|---|---|---|
| 1 | Flags off: enrollment request with a valid staging account key | `403 mfa_disabled` when `MFA_ENABLED` is false; `403 mfa_enrollment_disabled` when MFA_ENABLED is true and enrollment false; unauthenticated request is `401` first | Not run | |
| 2 | Enrollment: `POST /v1/auth/enroll/start` | Email arrives at the staging account address with a one-time confirmation code; response carries only the enrollment id, no authenticator secret | Not run | |
| 3 | Enrollment: wrong email code | Rejected; the correct emailed code still works afterwards | Not run | |
| 4 | Enrollment: `POST /v1/auth/enroll/email` with correct code | Returns the Base32 secret once; the QR code renders locally; a second use of the same email code fails | Not run | |
| 5 | Enrollment: wrong TOTP code at confirm | Rejected without activating the factor; a correct current code still succeeds | Not run | |
| 6 | Enrollment: `POST /v1/auth/enroll/confirm` with correct TOTP | Factor activates; ten recovery codes returned once; no device token is issued; response is `Cache-Control: no-store` | Not run | |
| 7 | Enrolled account key on `/v1/doc` | `401` (account key no longer accepted) even when the staging flags are later false | Not run | |
| 8 | Sign in with MFA: account key plus fresh TOTP | Login challenge issued; verification returns device id and token once; no-store on both | Not run | |
| 9 | Sign in with MFA: one recovery code | Succeeds once; the same recovery code fails on reuse | Not run | |
| 10 | Sign in with MFA: wrong TOTP or wrong account | Rejected; nothing usable is issued | Not run | |
| 11 | Device credential persists across desktop restart | After restart, syncing works without entering a new code; credential is in the OS credential store, not in config files | Not run | |
| 12 | Second-device authorization | Second staging computer signs in with its own device name; both appear in the signed-in device list; current device marked | Not run | |
| 13 | Revoke one device from another | Revoked device gets `401` on its next sync; the other device keeps syncing; encrypted remote file is unchanged | Not run | |
| 14 | Sign out this device | This device is revoked and disconnects locally; the other device remains usable; local library and remote file are kept | Not run | |
| 15 | Revoke other devices | Other devices revoked, caller keeps working, response reports the revoked count | Not run | |
| 16 | Regenerate recovery codes | Requires device token plus account key plus fresh TOTP/recovery code; old batch stops working immediately; new codes shown once; wrong code or wrong key consumes nothing | Not run | |
| 17 | Disable MFA | Requires device token plus account key plus fresh factor; every device is signed out; pending enrollment, challenges, recovery codes and reset links invalidated; account key works again; account key unchanged | Not run | |
| 18 | Recovery request with MFA on | Generic response; staging email arrives with a reset link; the link is single-use and expires per configuration | Not run | |
| 19 | Reset with MFA: email alone (no code) | Rejected; the emailed link remains usable | Not run | |
| 20 | Reset with MFA: factor alone (no link token) | Rejected; no account key is returned | Not run | |
| 21 | Reset with MFA: wrong or replayed code | Rejected; the emailed link stays usable and the account key is unchanged | Not run | |
| 22 | Reset with MFA: correct TOTP or unused recovery code | New account key returned once; old key fails; every device and pending enrollment invalidated; MFA stays on and unused recovery codes remain; other reset links invalidated | Not run | |
| 23 | Reset link expiry and reuse | Expired or already-used link rejected | Not run | |
| 24 | Billing in Stripe test mode, MFA account | Hosted billing page requires account key plus fresh TOTP/recovery code; missing or wrong step-up fails without issuing a portal session; correct step-up opens Stripe test portal; inactive/lapsed MFA account can still step up to fix the card | Not run | |
| 25 | Hosted billing boundary | Record that Stripe's own portal pages and Stripe's emailed sign-in link are external to Sungrazer Sync and not covered by its MFA; no claim that Stripe sign-in is MFA-protected | Not run | |
| 26 | Security alert delivery | Enable, new device, revoke/sign-out, recovery-code regeneration/use, reset and disable each produce the expected generic email (related events coalesced; billing access alone sends none; no secrets or links) | Not run | |
| 27 | Activity list | Only fixed types and UTC timestamps; newest first; at most 50 within 30 days; billing event only after portal session is issued; no IDs, device names, IPs or emails | Not run | |
| 28 | Scheduled cleanup | Cron Trigger listed; scheduled invocation succeeds; expired activity rows are pruned and excess activity trimmed; terminal device/MFA rows past the 24-hour cutoff are pruned; active factors, current-batch unused recovery codes and usable devices/challenges/tokens remain; used challenges/tokens/recovery codes are aged from `created_at`, so no guarantee of 24 hours after use | Not run | |
| 29 | Backward compatibility | Non-MFA staging account still works with account key on old and new desktop builds; pre-MFA desktop build cannot sync an enrolled account | Not run | |
| 30 | Rollback after enrollment | Deploy the compatible MFA-aware staging build with both flags false: enrolled account still rejects account key on `/v1/doc`; existing device token still syncs; new enrollment returns `403 mfa_enrollment_disabled`; with `MFA_ENABLED` false new login/management returns `403 mfa_disabled` while existing device tokens still list/revoke; `MFA_ENCRYPTION_KEY` never changed | Not run | |

Failures: record what failed, the deployed version and approximate time, then fix and re-run the affected rows. A failure in rows 1–23 or 30 blocks enabling the switches for any account. Do not work around a failure by relaxing the desktop endpoint guard, reusing production keys, or editing the database by hand.

## 7. Exit criteria and approval

All rows must read Pass, with evidence notes that contain no credentials, before the rollout is proposed:

- staging acceptance table complete and reviewed;
- rollback rehearsal recorded, including compatible-build check after enrollment;
- backup taken and a restore drill recorded;
- effective flags, schema and cron cleanup verified in staging and again in production with both flags false;
- production desktop build still enforces the production-only relay guard unchanged;
- hosted billing boundary and Stripe test-mode limitation stated in the record.

Enabling the flags on production is a separate change with its own approval and rollback plan. This runbook does not approve it. After any production rollout, repeat the post-deploy verification (effective flags, secret names, schema, cron invocation) and keep the pre-change backup and recovery point until rollout is confirmed stable.

## 8. Retention notes for the record

- Activity retention (latest 50 events per account within 30 days) covers only `account_activity`; the scheduled handler physically prunes that table. Reads also filter by the window and limit if the trigger is missing.
- The same scheduled handler removes terminal device/MFA rows using a 24-hour cutoff from the row's terminal timestamp: revoked devices at `revoked_at`, expired devices/challenges/tokens/pending factors at `expires_at`, and superseded/disabled factors at `COALESCE(expires_at, confirmed_at, created_at)`. Used challenges, recovery tokens and used or non-current-batch recovery codes use `created_at` as the available timestamp, so they are retained at least 24 hours from creation but not guaranteed 24 hours after use, and a used row already older than 24 hours can be removed on the next daily run. Active factors, current-batch unused recovery codes and usable devices/challenges/tokens are never pruned. Do not describe the 30-day/50-event limit as applying to device/MFA tables, and do not promise 24 hours after use.
- Security alert delivery is best effort; delivery failures do not reverse completed account changes and are not proof that an event did not occur.
