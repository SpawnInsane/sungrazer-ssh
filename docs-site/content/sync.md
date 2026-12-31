---
title: Sync across computers
description: Keep the device library, saved logins, and all workspace settings and data in step across computers with end-to-end encryption — free cloud-folder or WebDAV sync, or the Sungrazer Sync subscription.
order: 35
section: Guide
---

Sync is off until you set it up. **Settings → Sync** keeps the same device library, the same saved logins — when you choose — and all workspace settings and data on every computer you use. Everything is encrypted on your computer before it is uploaded; the sync passphrase never leaves the device.

## Choose where the encrypted file lives

| Option | Cost | Where the encrypted file goes |
| --- | --- | --- |
| **Sync file in a cloud folder** | Free | A folder you pick, such as one inside a Dropbox, OneDrive, iCloud Drive, or Nextcloud folder. Your existing cloud client copies `sungrazer-sync.json` between computers. |
| **WebDAV server** | Free | A WebDAV folder URL you already run (for example Nextcloud or a NAS), using a username and password. |
| **Sungrazer Sync** | $5 per month | The Sungrazer Sync relay at `https://sync.sungrazer.dev`. [Subscribe on the website](https://sungrazer.dev/#sync); after checkout completes, open the one-time claim link emailed to your checkout address to reveal the account key, then paste it here. |

The $5/month price for Sungrazer Sync only covers the cost of running the relay server. The cloud-folder and WebDAV options are free and do the same sync with the same end-to-end encryption — no sync feature is held back for the paid option.

The file is a versioned JSON document (version 3) with a hard limit of 1 MiB and 5,000 records (devices, logins, and workspace settings combined). Versions 1 and 2 remain readable, and older clients cannot read a version-3 document. Each workspace asset is stored as valid JSON text up to 384 KiB; the terminal background image (up to 1.5 MB) is too large and stays local-only. All three options move the same encrypted document and use the same merge rules, so you can move a library between providers by disconnecting and setting sync up again.

## What syncs

- **Devices:** every field of a saved device — name, folder path (`group`), description, protocol, host, port, username, SSH options (including the per-device key exchange policy), terminal preferences, logon automation actions, and logging settings. A device's reference to a saved login stays local to each computer and is never synced, and so does whether logon automation is enabled: new or changed automation arrives disabled until you review and enable it on that computer.
- **Saved logins:** with **Sync saved logins and passwords** turned on, each login's label, username, scope, and password. Passwords are written into each computer's operating system credential store, never into the sync file or the app's own files.
- **Login index without passwords:** when saved-login syncing is off, logins are still matched by id and label so devices keep pointing at the right login; each computer keeps its own password.
- **Workspace settings and data:** every synced workspace asset travels as its own encrypted workspace record:
    - terminal preferences — theme, font, cursor, contrast floor, padding, scroll behaviour, paste confirmation, reopen preference, and background opacity, blur, dim, and fit — everything except the background image;
    - workspace snapshots (session descriptors and layout; saved-login references are stripped and stay local), scratchpad notes, and connection defaults;
    - device-library folder list, order, collapsed state, and the sidebar layout (width, compact, and minimized state);
    - app theme, accent colour, and UI font, line height, and density;
    - keyword highlighting sets, update-check preferences, keyboard shortcuts, and custom terminal colour schemes;
    - Command Dock commands and panel state (folders, collapsed, width, visibility), the button bar, and Command window history.

Not synced and kept on each computer: session logs, the diagnostic log, the diagnostic Debug mode choice, the OpenSSH `known_hosts` file, saved-login references in devices and workspace snapshots (a snapshot's session `credentialId` is stripped before syncing and each computer's local snapshot binding is preserved when remote snapshots are applied), whether per-device logon automation is enabled, open tab and startup-tab (`reopen`) state, and the terminal background image. Synced Command Dock entries can carry Run Script, Launch Application, or Credentials references, but they stay operator-initiated actions and never run automatically; settings arriving from another computer cannot arm logon automation. Deleting a synced workspace setting (for example resetting connection defaults) syncs a tombstone so the deletion reaches the other computers.

## Set up the first computer

1. Open **Settings → Sync**.
2. Pick where the encrypted file should live (cloud folder, WebDAV, or Sungrazer Sync) and fill in its fields.
3. Choose **Create a new sync**.
4. Enter a sync passphrase of at least 10 characters and confirm it. Decide whether to **Sync saved logins and passwords** — this setting belongs to the sync itself: it is authenticated into the sync key and every computer that joins must confirm the same choice.
5. Select **Set up sync**. The recovery code is shown once. Store it somewhere safe (a password manager or printout): it is the only way back in if you forget the passphrase, and it is not stored by the app or by any server.
6. The first sync uploads the current device library, saved logins (if chosen), and workspace settings and data.

## Add another computer

1. On the new computer, open **Settings → Sync**, pick the same provider and point it at the same location.
2. Choose **Join an existing sync** and enter the sync passphrase, or tick **Use recovery code instead** and paste the recovery code.
3. Tick **Sync saved logins and passwords** if the existing sync shares them, or leave it unticked if it does not. The setting was fixed when the sync was created and the key envelope authenticates it, so the join refuses to continue when your choice does not match — tick or untick the box to match the existing sync. This explicit confirmation also protects computers joining an older version-1 sync file, where the flag was not yet authenticated.
4. Select **Set up sync**. The new computer adopts the synced library and settings: devices, logins, and workspace settings from the sync replace local copies with the same id, and devices and settings that exist only on the new computer are added to the sync. A copy of the local `profiles.json`, `credentials.json`, and `workspace-sync.json` is saved under `sync/backups/` before anything is replaced.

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
- **New Sungrazer Sync subscription:** Stripe returns to a page carrying only the Checkout session id. Sungrazer emails a one-time claim link (with its own token) to the checkout address; opening that link reveals the account key once. The session id alone cannot claim the key.
- **Lost the Sungrazer Sync account key:** open `https://sync.sungrazer.dev/recover.html`, enter the email used at Stripe Checkout, and follow the one-time link emailed from `noreply@sungrazer.dev`. It issues a fresh account key and stops the old one from working; the encrypted file is unchanged, so the sync passphrase or recovery code is still needed to decrypt it on the new key. Only the reset-link token is stored on the server (hashed, single-use, 30-minute expiry), recovery requests have a 5-minute cooldown and rate limits (5 emails per account per hour and 5 requests per 15 minutes per IP), and the request always returns the same message whether or not an account matches.
- **Manage or cancel Sungrazer Sync billing:** open `https://billing.sungrazer.dev/billing.html` and enter the account key, or use [Stripe's billing login link](https://billing.stripe.com/p/login/eVqdR9gGU7g1gVn0sH1Jm00) to sign in with your checkout email; Stripe's customer portal opens to cancel, update the payment method, or view invoices. A canceled or lapsed subscription pauses syncing (`402`) without touching local devices, logins, or settings.

## Guarantees

- Device fields, saved passwords, and workspace settings JSON are encrypted with XChaCha20-Poly1305 under a random 256-bit sync key. The passphrase unlocks that key through Argon2id (64 MiB, 3 iterations) and the recovery code wraps it separately. Both key wraps authenticate whether saved logins travel with the sync, so someone who can write to the storage cannot turn saved-login sharing on (or off) behind the owner's back. Version-1 sync files created before this binding remain readable, but a joining computer must explicitly confirm their saved-login setting; versions 2 and 3 bind the flag.
- Remote workspace payloads are size-checked, must be valid UTF-8 JSON within the 384 KiB asset limit, and are keyed to a fixed workspace record id; frontend consumers still treat synced settings as untrusted input.
- The transport — cloud provider, WebDAV server, or sungrazer.dev — sees only opaque record ids, record kinds, timestamps, device ids, workspace record ids, and ciphertext. It never sees hostnames, usernames, automation, workspace settings, or passwords.
- WebDAV requires HTTPS and uses HTTPS Basic authentication; the password is kept in the operating system credential store. Sungrazer Sync uses HTTPS bearer authentication with the account key; plain-HTTP requests to the relay and billing host redirect to HTTPS before any request is handled, and the sites send `Strict-Transport-Security` so browsers pin HTTPS.
- A lapsed Sungrazer Sync subscription pauses syncing (the server answers `402`) and never touches your local devices, logins, or settings.

See the [security model](/security.html) for the full trust-boundary description.
