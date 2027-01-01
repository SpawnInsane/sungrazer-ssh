---
title: Sync across computers
description: Keep the device library, saved logins, all workspace settings and data, and optionally AI agent settings in step across computers with end-to-end encryption — free cloud-folder or WebDAV sync, or the Sungrazer Sync subscription.
order: 35
section: Guide
---

Sync is off until you set it up. **Settings → Sync** keeps the same device library, the same saved logins — when you choose — and all workspace settings and data on every computer you use; it can also carry your AI agent settings and API keys when you tick the separate, off-by-default checkbox. Everything is encrypted on your computer before it is uploaded; the sync passphrase never leaves the device.

## Choose where the encrypted file lives

| Option | Cost | Where the encrypted file goes |
| --- | --- | --- |
| **Sync file in a cloud folder** | Free | A folder you pick, such as one inside a Dropbox, OneDrive, iCloud Drive, or Nextcloud folder. Your existing cloud client copies `sungrazer-sync.json` between computers. |
| **WebDAV server** | Free | A WebDAV folder URL you already run (for example Nextcloud or a NAS), using a username and password. |
| **Sungrazer Sync** | $5 per month | The Sungrazer Sync relay at `https://sync.sungrazer.dev`. [Subscribe on the website](https://sungrazer.dev/#sync); after checkout completes, open the one-time claim link emailed to your checkout address to reveal the account key, then paste it here. |

The $5/month price for Sungrazer Sync only covers the cost of running the relay server. The cloud-folder and WebDAV options are free and do the same sync with the same end-to-end encryption — no sync feature is held back for the paid option.

The file is a versioned JSON document (version 4) with a hard limit of 1 MiB and 5,000 records (devices, logins, and workspace settings combined). Versions 1, 2, and 3 remain readable with AI agent settings treated as off, and older clients cannot read a version-4 document. Each workspace asset is stored as valid JSON text up to 384 KiB; the terminal background image (up to 1.5 MB) is too large and stays local-only. All three options move the same encrypted document and use the same merge rules, so you can move a library between providers by disconnecting and setting sync up again.

## What syncs

- **Devices:** every field of a saved device — name, folder path (`group`), description, protocol, host, port, username, SSH options (including the per-device key exchange policy), terminal preferences, logon automation actions, and logging settings. A device's reference to a saved login stays local to each computer and is never synced, and so does whether logon automation is enabled: new or changed automation arrives disabled until you review and enable it on that computer.
- **Saved logins:** with **Sync saved logins and passwords** turned on, each login's label, username, scope, and password. Passwords are written into each computer's operating system credential store, never into the sync file or the app's own files.
- **Login index without passwords:** when saved-login syncing is off, logins are still matched by id and label so devices keep pointing at the right login; each computer keeps its own password.
- **AI agent settings and API keys (opt-in):** when **Sync AI agent settings and API keys** is turned on at setup, the provider profiles from `agent.json` (one sealed `agent` record), the `agent.md` text (one record), and one record per provider profile for its API key travel encrypted under the sync data key. API keys are written into each computer's operating system credential store and are never shown in the web view or written to `agent.json`. Conversations and terminal transcripts never travel. A synced `agent.md` policy block never arms itself: when the incoming policy block (the whole frontmatter, including all version 2 sections) differs from the locally approved one it is stored as pending, the agent refuses to run, and **Settings → AI Agent** shows a review banner with the differences and **Confirm policy** / **Discard** buttons; a prose-body change with the same policy applies normally, and keys are used only under the locally approved policy.
- **Workspace settings and data:** every synced workspace asset travels as its own encrypted workspace record:
    - terminal preferences — theme, font, cursor, contrast floor, padding, scroll behaviour, paste confirmation, reopen preference, and background opacity, blur, dim, and fit — everything except the background image;
    - workspace snapshots (session descriptors and layout; saved-login references are stripped and stay local), scratchpad notes, and connection defaults;
    - device-library folder list, order, collapsed state, and the sidebar layout (width, compact, and minimized state);
    - app theme, accent colour, and UI font, line height, and density;
    - keyword highlighting sets, update-check preferences, keyboard shortcuts, and custom terminal colour schemes;
    - Command Dock commands and panel state (folders, collapsed, width, visibility), the button bar, and Command window history.

Not synced and kept on each computer: session logs, the diagnostic log, the diagnostic Debug mode choice, the OpenSSH `known_hosts` file, saved-login references in devices and workspace snapshots (a snapshot's session `credentialId` is stripped before syncing and each computer's local snapshot binding is preserved when remote snapshots are applied), whether per-device logon automation is enabled, open tab and startup-tab (`reopen`) state, the terminal background image, and the agent conversations and terminal transcripts. Agent settings themselves stay local unless **Sync AI agent settings and API keys** was chosen when the sync was created; local scoped policies (`agent-scope.json`), MCP client records (`mcp-clients.json`), usage/spending data (`agent-usage.json`, `agent-spend.json`), live session sharing and the policy decision audit are never synced. Synced Command Dock entries can carry Run Script, Launch Application, or Credentials references, but they stay operator-initiated actions and never run automatically; settings arriving from another computer cannot arm logon automation. Deleting a synced workspace setting (for example resetting connection defaults) syncs a tombstone so the deletion reaches the other computers.

## Set up the first computer

1. Open **Settings → Sync**.
2. Pick where the encrypted file should live (cloud folder, WebDAV, or Sungrazer Sync) and fill in its fields.
3. Choose **Create a new sync**.
4. Enter a sync passphrase of at least 10 characters and confirm it. Decide whether to **Sync saved logins and passwords** and whether to **Sync AI agent settings and API keys** — both off by default and independent of each other. Each setting belongs to the sync itself: it is authenticated into the sync key and every computer that joins must confirm the same choice.
5. Select **Set up sync**. The recovery code is shown once. Store it somewhere safe (a password manager or printout): it is the only way back in if you forget the passphrase, and it is not stored by the app or by any server.
6. The first sync uploads the current device library, saved logins (if chosen), and workspace settings and data.

## Add another computer

1. On the new computer, open **Settings → Sync**, pick the same provider and point it at the same location.
2. Choose **Join an existing sync** and enter the sync passphrase, or tick **Use recovery code instead** and paste the recovery code.
3. Tick **Sync saved logins and passwords** and **Sync AI agent settings and API keys** to match the existing sync: each was fixed when the sync was created and the key envelope authenticates both, so the join refuses to continue when either choice does not match — tick or untick the boxes to match. The saved-login and AI agent choices are independent. This explicit confirmation also protects computers joining an older version-1 sync file, where the saved-login flag was not yet authenticated.
4. Select **Set up sync**. The new computer adopts the synced library and settings: devices, logins, and workspace settings from the sync replace local copies with the same id, and devices and settings that exist only on the new computer are added to the sync. A copy of the local `profiles.json`, `credentials.json`, and `workspace-sync.json` is saved under `sync/backups/` before anything is replaced.

## Authenticator-app MFA for Sungrazer Sync

Save the one-time recovery codes before continuing. Cancel and Escape cannot dismiss this step. Rotating the account key invalidates outstanding recovery links.

Authenticator-app MFA applies to the **Sungrazer Sync** relay only; cloud-folder and WebDAV sync are unchanged and never ask for an account key. Device management, MFA management, MFA-aware account-key reset, and hosted billing step-up also apply only to the hosted Sungrazer Sync relay. MFA is staged behind two server switches, both off by default (`MFA_ENABLED` and `MFA_ENROLLMENT_ENABLED`): the relay must have both enabled before enrollment works, and there is no production rollout yet — both switches remain off in production. Where they are off, **Set up MFA** reports that MFA is not available. MFA management, reset and billing step-up require `MFA_ENABLED` with a valid encryption key and fail closed otherwise; an MFA account also cannot receive a reset link while MFA is off or misconfigured. No web page is used for enrollment: the desktop app makes the enrollment requests directly.

### Turn on MFA

1. In **Settings → Sync → Sungrazer Sync**, select **Set up MFA**. If an account key is typed in the field it is carried into the dialog; otherwise enter the account key there. The dialog uses it only for these MFA requests and does not save it.
2. Select **Send email code**. The relay emails a one-time confirmation code to the account address on file; enter it and select **Continue**. Starting setup again supersedes any earlier pending enrollment.
3. Scan the QR code with your authenticator app, or enter the manual key shown below it. The QR code is rendered on this computer; no network request fetches it. Enter the six-digit authentication code and select **Turn on MFA**.
4. Save the ten single-use recovery codes shown next. They are displayed once and not stored by the app or server. Tick **I have saved these recovery codes** to continue.

Turning on MFA does not sign this computer in: confirmation never issues a device credential. After you acknowledge the recovery codes, select **Continue to sign in** and complete the sign-in step below with a fresh authenticator code, then create or join the sync using that authorization instead of the account key.

### Sign in with MFA

Select **Sign in with MFA** in **Settings → Sync → Sungrazer Sync** (or continue automatically after setting up MFA). Enter the account key when asked to start a short-lived sign-in challenge, then enter a code from the authenticator app and a device name for this computer. Tick **Use a recovery code instead** to enter one of the ten recovery codes if the authenticator app is unavailable. On success the dialog closes and the account-key field is cleared; a note confirms the authorization will be used for the next setup.

The authorization is kept in memory for this session only, is single-use, expires after five minutes, and is accepted only by the production Sungrazer Sync relay (`https://sync.sungrazer.dev`). Switching provider or typing an account key clears it. Choose **Create a new sync** or **Join an existing sync**, fill in the passphrase or sync recovery code as usual, and select **Set up sync**; the computer's authorized device token is stored in the operating system credential store in place of the account key. You can repeat **Sign in with MFA** to authorize another computer or again after disconnecting.

### Already connected with the account key

Once a factor is active, the relay rejects the account key for syncing. A computer that was already connected with its account key does not move over on its own: after you finish setting up MFA, the dialog says MFA is on and asks you to reconnect. Select **Disconnect**, then set up sync again at the same location with your passphrase or recovery code and choose **Sign in with MFA** to authorize this computer. Your local devices, logins, and settings are kept through disconnecting, and the encrypted file at the sync location is untouched.

### Manage signed-in devices

In **Settings → Sync → Sungrazer Sync**, **Signed-in devices** lists the computers authorized for the account and marks this computer. It is available for the hosted Sungrazer Sync service on a computer signed in with MFA; an account key cannot manage devices. **Refresh** reloads the list. **Revoke** on another device withdraws only that computer's authorization, so it must sign in with MFA again before it can sync again. **Sign out other devices** revokes every other device on the account and keeps only this computer signed in. **Sign out this device** revokes this computer's authorization and disconnects sync here, while local devices, saved logins, AI agent settings, workspace settings, and the encrypted file at the sync location are kept; to sync here again, set up sync and sign in with MFA. Revoking or signing out never deletes synced data or the remote encrypted file.

### Regenerate recovery codes or turn off MFA

In the same **Two-factor authentication** section, **Regenerate recovery codes** and **Turn off MFA** both require the account key and a fresh authenticator code or MFA recovery code. Regenerating replaces all ten recovery codes at once and immediately invalidates every earlier code; the new codes are shown once and are not stored by the app or the server. Turning off MFA removes the authenticator, invalidates every MFA recovery code, pending enrollment, and login challenge, and signs out every device including this computer, which also disconnects from sync. Local data and the encrypted file at the sync location are not deleted, the account key is unchanged, and this computer can sync again with that account key.

### Reset a lost account key with MFA on

Open `https://sync.sungrazer.dev/recover.html`, enter the email used at checkout, and follow the one-time link emailed from `noreply@sungrazer.dev`. For an MFA-enabled account, the reset page also requires a fresh authenticator code or one of the MFA recovery codes; the emailed link alone is not enough, and no old account key is needed. A wrong or replayed code, wrong code type, or rate limit leaves the emailed link unused and the account key unchanged. A successful reset issues a new account key, stops the old key from working, signs out every device and pending enrollment, and keeps MFA on with its unused MFA recovery codes; each computer must sign in again with MFA and the new account key. The encrypted file at the sync location and the sync passphrase or recovery code are unchanged. If both the authenticator app and every MFA recovery code are lost, the MFA-protected reset cannot be completed.

### Recovery codes are separate

The ten MFA recovery codes only authorize a device sign-in or MFA step-up when the authenticator app is unavailable; each works once. They are not the sync recovery code: the sync recovery code wraps the sync key at creation and is what lets you join or recover encrypted data without the passphrase. MFA recovery codes never decrypt workspace data, and the sync recovery code cannot be used in place of an authenticator or MFA recovery code for sign-in. Keep both sets of codes somewhere safe — losing the passphrase and the sync recovery code is still unrecoverable, and losing both the authenticator app and the ten MFA recovery codes leaves you unable to sign in, reset the account key, or manage MFA on Sungrazer Sync.

### Review security activity

On a computer signed in with MFA, open **Settings → Sync → Recent security activity**. Select **Refresh** to see the latest changes. The list shows up to 50 successful events from the past 30 days, newest first. Each entry shows what happened and when, not which device was involved. Only these security events are kept for the list; the service's daily cleanup removes activity older than 30 days. The same daily cleanup removes expired or revoked device and MFA records after a 24-hour cutoff from their terminal timestamp; records without a use timestamp (such as used login challenges and recovery codes) are aged from creation, so they are retained at least 24 hours from creation and not guaranteed to remain 24 hours after use. Active factors, current-batch unused recovery codes and still-valid devices, challenges and tokens are kept.

The service emails the account address when MFA changes, a device signs in or out, access is revoked, recovery codes are used or regenerated, or the account key is reset. Related events can share one email. Opening hosted billing appears in the list but does not by itself trigger email. Delivery is not guaranteed. If you do not recognize an event, open Settings directly and revoke unfamiliar devices.

## Running a sync

Select **Sync now** in **Settings → Sync** to exchange changes at once; a ring-style progress window shows the current stage (checking the location, syncing records, uploading, finishing), and the status line shows when the last sync ran, that **Workspace settings and data: synced**, and how many records were pulled and pushed. Setting up a sync shows the same progress window while keys are prepared or unlocked and records are exchanged. While Sungrazer SSH is open it also syncs in the background shortly after start and about every two minutes after that, refreshing the device list and applying another computer's workspace settings live to the open window when changes arrive. Sync sends the difference only: records unchanged since the last sync are not rewritten.

The webview mirrors each synced workspace asset into a local backend store (`workspace-sync.json` in the app data directory). On startup it hydrates local storage from that store before the UI reads settings. While the app runs, local setting changes are written to the store and included in the next background sync or **Sync now**. Remote settings are applied live to the open window — theme, terminal appearance, shortcuts, keyword sets, Command Dock, snapshots, notes, connection defaults, device-rail order, sidebar, update preferences, command history, and button bar — and a computer's local terminal background image is preserved when remote terminal preferences are applied. `workspace-sync.json` is local plaintext app data at the same trust level as the browser storage it mirrors; it is never uploaded in plaintext.

Each record (one device, one login, or one workspace setting) is compared against the last synced copy on this computer and against the remote file:

- **Changed on one side only:** the change is applied or uploaded.
- **Changed on both sides:** the edit already in the sync file (the remote record) wins and the local losing edit is kept encrypted under the sync key in `sync/conflicts/` (the newest 50 are kept) instead of being discarded. Per-record local edit times are not tracked, so syncing never lets an offline local copy overwrite a remote change on the strength of sync-time alone.
- **Deleted on one side:** the device, login, or workspace setting is removed everywhere. Deletions leave empty but cryptographically sealed tombstones, so whoever controls the storage cannot forge a deletion; if both sides changed, the remote record (including a deletion) wins and the local losing edit is archived. Deleting a synced workspace setting, for example by resetting connection defaults, syncs such a tombstone.

A device's saved-login binding stays local to each computer. When another computer changes a device's host, port, protocol, username, jump host, identity file, or certificate file, the local saved-login binding is cleared so the stored password is not sent to a different destination; cosmetic changes such as renaming or moving a device keep the binding. Saved-login references in workspace snapshots are also local: a snapshot session's `credentialId` is stripped before syncing, and each computer's local snapshot credential bindings are preserved when remote snapshots are applied. Logon automation actions sync, but whether they are enabled stays local to each computer: new or changed actions, or actions whose connection destination changed, arrive disabled until you review and enable them on that computer.

If another computer saves the file while this one is uploading, the save is rejected and the merge runs again against the newer file (up to three attempts). Before remote changes are applied, `profiles.json`, `credentials.json`, and `workspace-sync.json` are copied to `sync/backups/` (the newest ten backups are kept).

## Disconnect, reset, and forgotten passphrases

- **Disconnect** stops syncing on that computer, removes the stored sync key and provider secret, and keeps the device library, saved logins, workspace settings, backups, and conflict archives. The remote file is left alone.
- **Changing computers or starting over** at the same location requires an existing sync: create refuses to overwrite one so it cannot clobber another computer's data. Join the existing sync with its passphrase or recovery code, or remove the remote `sungrazer-sync.json` (cloud folder or WebDAV) before creating a new sync there.
- **Forgot the passphrase:** join a computer with the recovery code. Without the passphrase and without the recovery code the data cannot be decrypted by anyone — including the developer — because there is no key escrow or reset. Start a new sync at a fresh location (or with a new Sungrazer Sync account) to begin again.
- **New Sungrazer Sync subscription:** the hosted checkout returns to a page carrying only the Checkout session id. Sungrazer emails a one-time claim link (with its own token) to the checkout address; opening that link reveals the account key once. The session id alone cannot claim the key.
- **Lost the Sungrazer Sync account key:** open `https://sync.sungrazer.dev/recover.html`, enter the email used at checkout, and follow the one-time link emailed from `noreply@sungrazer.dev`. It issues a fresh account key and stops the old one from working; the encrypted file is unchanged, so the sync passphrase or recovery code is still needed to decrypt it on the new key. Only the reset-link token is stored on the server (hashed, single-use, 30-minute expiry), recovery requests have a 5-minute cooldown and rate limits (5 emails per account per hour and 5 requests per 15 minutes per IP), and the request always returns the same message whether or not an account matches. With MFA on, the link alone is not enough: the reset page also requires a fresh authenticator code or MFA recovery code and no old account key; the reset keeps MFA on and its unused recovery codes, and signs out every device. MFA accounts receive a reset link only while MFA is enabled and correctly configured.
- **Manage or cancel Sungrazer Sync billing:** open `https://billing.sungrazer.dev/billing.html` and enter the account key, or use the billing provider's emailed sign-in link with your checkout email; the billing portal opens to cancel, update the payment method, or view invoices. With MFA on, the hosted billing page also asks for a fresh authenticator code or MFA recovery code; this step-up gates only the portal session issued by Sungrazer Sync, and the billing provider's own portal pages and emailed sign-in link are outside Sungrazer Sync and are not protected by its MFA. A canceled or lapsed subscription pauses syncing (`402`) without touching local devices, logins, or settings, and an MFA account with a lapsed subscription can still step up to reach billing and update its card.

## Guarantees

- Device fields, saved passwords, AI agent records, and workspace settings JSON are encrypted with XChaCha20-Poly1305 under a random 256-bit sync key, each record sealed individually. The passphrase unlocks that key through Argon2id (64 MiB, 3 iterations) and the recovery code wraps it separately. Both key wraps authenticate whether saved logins and AI agent settings travel with the sync, so someone who can write to the storage cannot turn saved-login or agent sharing on (or off) behind the owner's back. Version-1 sync files created before this binding remain readable, but a joining computer must explicitly confirm their saved-login setting; versions 2 and 3 bind the saved-login flag, and version 4 binds both `includeCredentials` and `includeAgent` (`sungrazer-sync-key-v3|credentials=0|1|agent=0|1` and its recovery label).
- Remote workspace payloads are size-checked, must be valid UTF-8 JSON within the 384 KiB asset limit, and are keyed to a fixed workspace record id; frontend consumers still treat synced settings as untrusted input.
- The transport — cloud provider, WebDAV server, or sungrazer.dev — sees only opaque record ids, record kinds, timestamps, device ids, workspace record ids, and ciphertext. It never sees hostnames, usernames, automation, workspace settings, passwords, or AI agent settings and keys.
- WebDAV requires HTTPS and uses HTTPS Basic authentication; the password is kept in the operating system credential store. Sungrazer Sync uses HTTPS bearer authentication with the account key, or with an authorized device token once MFA is enabled; plain-HTTP requests to the relay and billing host redirect to HTTPS before any request is handled, and the sites send `Strict-Transport-Security` so browsers pin HTTPS.
- On an MFA-enabled account, regenerating recovery codes or turning off MFA requires a device token plus the current account key and a fresh authenticator or unused MFA recovery code; a wrong key or code, a replayed code, and rate-limited attempts consume nothing. Disabling MFA invalidates every device and pending MFA state. Resetting a lost account key requires the emailed link plus a fresh authenticator or unused MFA recovery code, no old account key, keeps MFA and its unused recovery codes, and signs out every device. Hosted billing step-up checks the account key plus a fresh authenticator or unused MFA recovery code only for issuing the billing portal session; external billing pages are outside Sungrazer Sync.
- A lapsed Sungrazer Sync subscription pauses syncing (the server answers `402`) and never touches your local devices, logins, or settings.

See the [security model](/security.html) for the full trust-boundary description.
