---
title: Security model
description: Security boundaries, credential handling, post-quantum exchange, and vulnerability reporting for Sungrazer SSH
order: 40
section: Guide
---



Sungrazer SSH is a local Tauri desktop app that delegates SSH and SFTP sessions to the system OpenSSH binary. Telnet, raw TCP, and serial are unencrypted backend implementations built into the app and bypass OpenSSH entirely. Its frontend runs in a webview and its backend is Rust, with credentials stored in the operating system's native credential store; device backups are plain JSON unless the operator chooses a passphrase-protected export (version 2 adds an encrypted saved-login block, version 3 adds an encrypted AI agent block).

## Credential store and unlock requirement

Passwords are stored in the operating system credential store:

- **macOS**: Keychain. The vault plugin (`src-tauri/src/vault.rs:54`) creates a keyring entry under the service `dev.sungrazer.ssh.vault`. On first save, the user is prompted to unlock the keychain. If the keychain remains locked, subsequent reads fail with *"The credential store is locked or inaccessible. Unlock it and try again."*
- **Windows**: Credential Manager (also known as Windows Vault). Same service path; failure mode is *"The operating system no longer has this password. Update the saved login."*
- **Linux**: Secret Service (via the `keyring` crate). The default error is *"Could not access the system credential store. Check that an unlocked Secret Service is running."* A legacy service `com.spawninsane.sungrazer-ssh.vault` is supported for release candidates that shipped before the namespace moved to `dev.sungrazer.ssh.vault`.

Saved logins require an unlocked credential store at connect time. The app does not persist passwords in its own data files; they exist only zeroized in memory and are written directly to the OS store on save. On remove, the entry is deleted from the store.

## SSH_ASKPASS mechanism and its limits

Sungrazer SSH launches a local askpass helper (`src-tauri/src/askpass.rs`) for password authentication. **Saved logins** (a device login or **Express connect**) use direct password-only authentication under the strict askpass contract: `SSH_ASKPASS` is set to the app binary and `SSH_ASKPASS_REQUIRE=force` forces the client to use it. The askpass server receives a token-authenticated TCP connection, answers only the exact `username@host's password:` prompt or the exact `(user@host) Password:` PAM form of that direct account password prompt with no hint, and on confirmation writes the password to stdout for OpenSSH to consume; every other keyboard-interactive challenge, including verification codes and MFA, gets no answer. Saved logins remain **direct SSH and SFTP only**: public-key authentication is disabled, keyboard-interactive is enabled only for that exact PAM password prompt, a jump host is refused, and the saved-login selector is hidden for Telnet, Raw TCP, and the browser build.

**Manual SSH/SFTP terminal sessions and the File transfer pane** attach the same askpass broker to OpenSSH, including jump hosts and OpenSSH options, and forward OpenSSH's prompts to the in-app sign-in dialog titled **Sign in to `<host>`**:

- **Prompts covered**: the direct account password prompt, key passphrases, and keyboard-interactive/MFA prompts (including verification codes). When the prompt is exactly `(user@host) Password:` with no hint, it is treated as the direct account password prompt for remembering and saving; a bare `Password:` or other keyboard-interactive/MFA wording is not. The dialog shows the exact prompt text, a response field (masked for secret prompts, visible text for echo prompts such as a verification code), a hint, and **Cancel** and **Sign in** buttons. The response goes only to the askpass helper's stdout — it is never typed into the terminal PTY, logged, or written to disk unless the operator chooses **Save password for this session** or **Save to Saved logins**.
- **Host keys**: an unknown host key in a manual session is confirmed in the separate host-key confirmation dialog, matching saved logins and File transfer. The host-key prompt receives only a confirmation response; changed host keys are still rejected, and the password is reserved for the expected password prompt after host verification.
- **Remember for this session** (direct account password only, including the exact `(user@host) Password:` PAM form, unchecked by default): keeps the password in memory only, keyed to that tab/session, so a later matching prompt or reconnect in the same tab can use it without asking again. It is never written to disk, logs, exports, or sync; closing the tab clears it, and a remembered password OpenSSH rejects (a second direct prompt in the same connection) is cleared so the operator is asked again. Key passphrases and other keyboard-interactive/verification codes cannot be remembered.
- **Save password for this session** (saved device) and **Save to Saved logins** (one-off connection), for the same direct account password prompts only and only as an explicit, unchecked operator choice: writes the password to the operating system credential store as a credential-vault login. On a saved device, **Save password for this session** updates that device's login and binds the device's open tabs to it for reconnect; if the login is shared with other devices, the app creates a separate login for this device so the others keep their password. A one-off connection's **Save to Saved logins** saves a login named `<username>@<host>`. Not offered for devices with a jump host, because saved logins are direct SSH/SFTP only.
- **Cancel and timeout**: cancelling the sign-in dialog ends that sign-in (OpenSSH reports Permission denied). Prompts time out after 120 seconds, matching the host-key dialog.

Saved-login sessions skip the sign-in dialog and answer only the exact direct password prompt, including its `(user@host) Password:` PAM form; any other keyboard-interactive challenge is refused. The File transfer pane signs in separately from the terminal with its own sign-in dialog and in-memory answer cache, reused only by that connection's extra segmented-download workers; a manual terminal session's remembered password is keyed to its own tab.

- The askpass pipe can truncate at 1023 bytes (`src-tauri/src/vault.rs:400-408`). Passwords with newlines or null characters are rejected.

## Device backup export encryption

Device backups come in three format versions:

| Version | Contents | Encryption |
|---------|----------|------------|
| **1** (plain) | Devices only: no passwords, no vault references, no AI agent data. | None. |
| **2** (encrypted) | Devices + saved logins (shared vault entries + per-device credential references). | AES-256-CBC with bcrypt-pbkdf key derivation (16 rounds), HMAC-SHA256 over metadata and ciphertext. |
| **3** (encrypted) | Devices + optional saved logins + AI agent settings (provider profiles, `agent.md`, API keys), each encrypted block with its own export id and nonce. | Same construction as version 2. |

By default, exports omit passwords and AI agent data. **Include passwords and saved logins** and **Include AI agent settings and API keys** are independent checkboxes in the export dialog; ticking either requires a passphrase of **at least 8 characters** (`src-tauri/src/device_backup.rs`) and makes the backup encrypted, so API keys never appear in a plain version-1 backup. The passphrase is derived via `bcrypt-pbkdf` with 16 rounds into a 64-byte key (32-byte AES key + 32-byte HMAC key). The payload uses AES-256-CBC with PKCS7 padding and HMAC-SHA256 for authentication. A wrong passphrase or modified payload is rejected before import (`WRONG_PASSPHRASE` sentinel). Passwords never cross into the web view, are never logged, and are zeroized after encryption. Provider profiles in `agent.json` hold non-secret metadata only: the optional session header name (for example `x-opencode-session` on OpenCode Go) is recorded there, while its per-conversation value is generated by the app and never stored, and API keys remain in the operating system credential store.

Legacy release candidates used a different service name (`com.spawninsane.sungrazer-ssh.vault`); entries under that service are adopted on first read (`src-tauri/src/vault.rs:14-17`).

## Sync across computers

The optional sync feature (`Settings → Sync`, off by default) stores the device library, optionally saved logins, all workspace settings and data, and optionally AI agent settings (provider profiles, `agent.md`, API keys) as one encrypted document (`format: sungrazer-sync`, version 4, limit 1 MiB, 5,000 records) in a cloud-synced folder, a WebDAV folder, or the Sungrazer Sync relay. Versions 1–3 remain readable with the agent flag treated as off, and older clients cannot read a version-4 document. Each workspace asset is stored as valid JSON text up to 384 KiB; the terminal background image (up to 1.5 MB) stays local-only.

| Layer | Protection |
| --- | --- |
| Record payloads | Device and login fields, workspace settings JSON and AI agent records (profiles, instructions, keys) are encrypted with XChaCha20-Poly1305 under a random 256-bit data key; associated data binds each ciphertext to its kind, id, revision, device id, and deletion flag. |
| Passphrase | Argon2id (64 MiB, 3 iterations, parallelism 1) derives a key-encryption key that wraps the data key. KDF parameters in the document are bounded before use. Versions 2 and 3 bind the document's `includeCredentials` flag into the wrap AAD (`sungrazer-sync-key-v2` with a `credentials=0` or `credentials=1` suffix); version 4 binds both `includeCredentials` and `includeAgent` (`sungrazer-sync-key-v3|credentials=0|1|agent=0|1`), so a storage writer cannot flip either flag; version 1 uses the legacy constant AAD, and a downgraded envelope fails to unlock. |
| Recovery code | A one-time 256-bit hex code wraps the data key a second time with the flags bound into its AAD; shown once at setup, never stored. |
| Joining | A joining computer must send a saved-login choice and an AI agent choice matching the document, otherwise join fails with a message to tick or untick the matching box; the remote flags are never adopted silently. This explicit confirmation is also what protects joins of legacy version-1 documents whose flag is unauthenticated. |
| Local storage | Data key and the WebDAV password or relay account key — or the per-device token once an MFA factor is active — live in the OS credential store under `dev.sungrazer.ssh.sync`; `sync-config.json` holds only provider fields and the device name; `sync-state.json` holds per-record hashes and clock values. `workspace-sync.json` in the app data directory is the local plaintext mirror of synced workspace settings at the same trust level as browser storage; it is hydrated into local storage on startup and never uploaded in plaintext. |
| WebDAV | HTTPS only (plain http only for loopback), Basic authentication, conditional `PUT` with `If-Match` / `If-None-Match`. |
| Relay | HTTPS bearer account key; the Worker redirects plain-HTTP requests to HTTPS before handling them and sends `Strict-Transport-Security` on every response (the website and docs send the same HSTS header). The Worker stores the encrypted document, account email, Stripe ids, and a SHA-256 hash of the account key. A pending paid checkout also stores only the SHA-256 hash of its one-time claim token and keeps the pending account key until the buyer opens the claim link emailed at checkout completion once, then clears it — never plaintext library data or the passphrase. The claim token is never in Stripe's `success_url` (which carries only `session_id`) and the claim page requires the emailed token. Recovery emails go from `noreply@sungrazer.dev` via Resend to the Stripe Checkout address; only a single-use, 30-minute token hash is stored, requests have a default 300-second per-account cooldown plus per-account (5/hour) and per-IP (5/15 minutes) rate limits, responses are generic, and resetting replaces the key hash so the old key stops working. When the relay's staged authenticator-app MFA switches are enabled, an account can enroll an authenticator and then signs in with the account key plus a TOTP or MFA recovery code to receive a per-device token; document access and device management then require that unexpired, unrevoked device token instead of the account key, and the token lives in the OS credential store. Both MFA switches remain off in production until rollout is approved. For an MFA account, resetting a lost account key requires the emailed one-time link plus a fresh TOTP or MFA recovery code — email alone or the factor alone never resets, and the old key is not needed; a successful reset rotates the key, invalidates every device, pending enrollment and other reset link, and keeps the factor and unused recovery codes. Security activity records only a fixed event type and UTC timestamp, at most 50 events per account within 30 days; the Worker's daily scheduled job prunes expired activity and trims excess events, and also deletes terminal device and MFA rows after a 24-hour cutoff from the row's terminal timestamp (revoked devices at `revoked_at`, expired rows at `expires_at`, superseded/disabled factors at their last known timestamp). Used challenges, recovery tokens and recovery codes are aged from creation because no use timestamp is stored, so they last at least 24 hours from creation and not necessarily 24 hours after use; active factors, current-batch unused recovery codes and usable devices, challenges and tokens are kept. Hosted billing step-up requires the account key plus a fresh TOTP or MFA recovery code only for issuing the relay's portal session; the billing provider's own portal pages and emailed sign-in link are outside the relay and are not protected by Sungrazer Sync MFA. |
| Local changes from remote | Records are validated (schema, size, id) before decryption and re-validated like a device import. Decrypted workspace records must be valid UTF-8 JSON within the 384 KiB asset limit and keyed to a known fixed workspace record id; the frontend still treats synced settings as untrusted input. Passwords are written straight into the OS credential store and never enter the webview or logs. AI agent keys do the same. A synced `agent.md` whose policy block differs from the locally approved one is held as `agent.pending.md`; the agent refuses to run until the operator confirms or discards it in Settings → AI Agent, while prose-only body updates with the same policy apply directly. A device update that changes the connection destination (host, port, protocol, username, jump host, identity or certificate file) clears the local saved-login binding, while cosmetic updates keep it. Saved-login references in workspace snapshots stay local too: a snapshot session's `credentialId` is stripped before syncing, and each computer's local snapshot credential binding is preserved when remote snapshots apply. Synced logon automation is stored disabled until the operator reviews it on this computer; only an existing local enabled state with the same destination and unchanged actions is kept, and the enabled flag never syncs. Settings arriving from another computer cannot arm logon automation, and synced Command Dock entries that reference Run Script, Launch Application, or Credentials remain operator-initiated actions that never run automatically. A computer's local terminal background image is preserved when remote terminal preferences apply. Local `profiles.json`, `credentials.json`, and `workspace-sync.json` are backed up to `sync/backups/` (ten kept) before remote changes apply. |
| Conflicts | Last-write-wins on a hybrid logical clock per record; the record already in the sync file wins and the losing local plaintext is archived encrypted under the data key in `sync/conflicts/` (owner-only where supported, fifty kept). Deleting a synced asset, including a workspace setting, syncs a sealed tombstone. |

The transport can observe record ids, record kind, timestamps, device ids, workspace record ids, and ciphertext sizes, but not hostnames, usernames, automation, workspace settings, or passwords. Losing both the passphrase and the recovery code is unrecoverable by design; no key is escrowed. Disconnecting removes the config, state, and stored keys while keeping the local library, logins, and workspace settings.

## Host key verification flow

When a new host is connected:

1. OpenSSH connects and presents the host key.
2. If **StrictHostKeyChecking=ask** (saved logins and manual SSH/SFTP terminal sessions), the app shows the separate host-key confirmation dialog; manual sessions route the prompt through the askpass broker instead of the terminal.
3. The operator compares the fingerprint with a trusted source. If trusted, **Trust host key** is selected, and OpenSSH records the key into `~/.ssh/known_hosts`.
4. The password is then sent only after host key verification succeeds. A changed host key causes the connection to abort.
5. Legacy devices that offer only `ssh-rsa` (SHA-1 signed RSA) trigger a **single retry** with `HostKeyAlgorithms=+ssh-rsa` added (`src-tauri/src/ssh.rs:400-401`). If the server also offers modern algorithms, the retry is skipped — only truly legacy-only devices fall back to `ssh-rsa`.
6. **DSA (`ssh-dss`)** keys are **refused entirely** — current OpenSSH no longer supports them, and the app does not re-enable them (`SECURITY.md:498-499`).

## Server authentication (host signatures)

Each SSH device can constrain the host-key algorithms OpenSSH negotiates, stored as `options.hostKeyPolicy` (`default`, `post-quantum`, or `post-quantum-only`) under **SSH options → Server authentication**:

| Policy | Behavior |
| --- | --- |
| **OpenSSH default** (`default`) | Leaves host-key algorithm selection to the local OpenSSH client. |
| **Post-quantum preferred** (`post-quantum`) | Places the destination's effective supported composite ML-DSA host signatures first, then keeps the destination's full effective host-key list as fallback, even when no supported composite is available. |
| **Post-quantum only** (`post-quantum-only`) | Passes only those supported composite ML-DSA algorithms and refuses to connect when the destination's effective configuration offers none. |

The qualifying composite signatures are exactly `ssh-mldsa44-ed25519`, `ssh-mldsa44-ed25519-cert-v01@openssh.com`, `ssh-mldsa87-p384`, and `ssh-mldsa87-p384-cert-v01@openssh.com`; standalone ML-DSA names and other combinations are excluded. The app resolves an explicit policy with `ssh -G` for the exact destination (host, port, user, identity, certificate, and connection options), so destination-specific `Host`/`Match` configuration and the local client's effective view are respected; the list never comes from the server. It applies to SSH and SFTP sessions and File transfer connections for the final destination. It does not cover explicit jump hosts or user login.

The policy chooses which host-signature algorithms may be negotiated; it does not change host-key trust. The first-use host-key confirmation dialog, changed-host-key rejection, and `~/.ssh/known_hosts` behavior remain unchanged, and OpenSSH still verifies the negotiated key. The app does not itself verify a signature, add, pin, or trust a host key, or relax host-key verification, and requiring ML-DSA host signatures is not a compliance claim.

## Post-quantum key exchange

Per-device key exchange policy is set under **SSH options → Key exchange**:

| Policy | Behavior |
|--------|----------|
| **OpenSSH default** | Leaves order to the client (already prefers a post-quantum hybrid if the installed client supports one). |
| **Post-quantum preferred** | Places every post-quantum method the client offers first, with classical methods as fallback. |
| **Post-quantum only** | Refuses to connect unless a post-quantum method is negotiated. |

The installed OpenSSH client determines which methods are available. The app asks the local client with `ssh -G` for that destination's effective configuration (host, port, user, and connection options), on both SSH and SFTP connections, so destination-specific OpenSSH configuration is respected. The device editor shows a generic hint about what the local client offers; it is not definitive about the destination server, and every key-exchange option remains available as a per-destination override. ML-KEM (for example `mlkem768x25519-sha256`) and SNTRUP (`sntrup761x25519-sha512`) are distinct post-quantum hybrids, and the badge displays whichever one appears in OpenSSH's `debug1:` telemetry (display-only, not trustworthy attestation).

When OpenSSH's `debug1:` telemetry reports a post-quantum hybrid key exchange, the status bar badge turns **teal with a "PQ Key Exchange"** line. That telemetry is read through the session PTY; it is display-only, not trustworthy attestation because remote output can imitate `debug1:` lines. The line reports the displayed key exchange only — not the host signature or user authentication. Its tooltip reports key exchange and server authentication (the displayed host key algorithm, including ML-DSA) separately, with advisory text but without verifying the signature, and marks user authentication as unverified; neither the host key nor user keys become post-quantum because the key exchange is hybrid.

Amber legacy warnings (CBC, 3DES, RC4, MD5, SHA-1, legacy key exchange, `ssh-rsa`, `ssh-dss`) are separate from migration guidance for classical key exchange and authentication. Other classical algorithms receive a generic migration advisory, the tooltip adds a NIST deprecation advisory for standalone Ed25519 and P-256 host signatures (including certificate and security-key variants) and P-256 ECDH but not hybrids, P-384, P-521, RSA-SHA2, ML-DSA, or ML-KEM; unknown algorithms are marked unverified. See the [NIST Crypto Transitions project](https://csrc.nist.gov/projects/crypto-transitions). These advisories are guidance, not a compliance claim.

**What the app controls**: the per-device key exchange policy, the per-device server-authentication host-signature policy, and an optional process-wide `SUNGRAZER_SSH_POLICY=require-mlkem` launch policy for the final SSH/SFTP destination (not jump hosts, host signatures, or user authentication). **What the app does not control**: the actual cipher, key exchange, or host key negotiated — that is decided by the system OpenSSH client based on its own build and the server's offerings, and OpenSSH performs the host-signature verification. The badge and dashboard only display OpenSSH `debug1:` telemetry from the session PTY; that is not trustworthy attestation because remote output can imitate those lines.

## Cryptographic readiness dashboard

**Tools → Cryptographic readiness** is a passive, in-memory dashboard of this run's last observations. It summarizes the local OpenSSH client (version and its post-quantum key-exchange and ML-DSA host-key offers), then lists saved SSH and SFTP devices with the displayed key exchange, the server-authentication host-key algorithm, last-observed time, observation and rekey counts, explicit jump hops marked unverified, and user authentication always marked unverified because transport observations do not show how the operator signed in. Saved SSH/SFTP devices with no observation from this run appear as **Unseen** rather than inferred from configured policy; active SSH/SFTP sessions are listed separately.

The dashboard opens no connections and runs no probes; it reads only OpenSSH `debug1:` telemetry the app already received through session PTYs during SSH/SFTP sessions in this run. That telemetry is local debug output for display only, not trustworthy attestation: remote output can imitate `debug1:` lines, so the dashboard is not proof of what was negotiated. It keeps only the latest observation per device in memory until the app exits and does not write observations to disk, logs, backups, or sync. Rekey observations are best-effort, and explicit jump hops are listed as unverified and not independently observed. Export CSV and Export JSON write the filtered rows shown (which can include unseen devices) to a file the operator chooses; exports carry device names, groups, protocols, findings, statuses, jump-hop statuses, counts, and timestamps, and omit host addresses, usernames, jump-host names, descriptions, credentials, identity paths, and session labels. The dashboard reports algorithms and migration advisories; it is not a signature verifier, audit, certification, or compliance report.

See [Cryptographic inventory and migration](crypto-transition.md) for the exact algorithm registry, OS matrix, data-at-rest inventory, and the opt-in compile-time `SUNGRAZER_UPDATE_MLDSA65_PUBLIC_KEY` update bridge.

## Keyword highlighting and regular-expression safety

Keyword rules marked as regular expressions run in the webview UI thread against every printable run of remote terminal output. A pattern with nested unbounded quantifiers (for example `(a+)+` or `(a{1,3})+`), overlapping quantified alternatives (`(a|aa)+`), or backreferences (`\1`, `\k<name>`) can take exponential time on crafted remote output. Before compiling a rule, the app runs a conservative static safety check that rejects those shapes: the keyword editor refuses to save them with a line-numbered error, `.ini` import skips and counts them, and the highlighter ignores any such rules already stored in local settings. Bounded patterns with a finite repetition count, such as the IPv4 shape `(\d{1,3}\.){3}\d{1,3}`, remain accepted. Patterns are capped at 2048 characters, and `.ini` files at 1 MB and 500 records. The check rejects known dangerous constructs rather than proving a pattern is linear-time, so treat imported keyword files as trusted configuration and import only files you trust.

## Update signing and verification

Sungrazer SSH uses in-place, signed updates:

- The Tauri updater plugin carries a **minisign public key** compiled into the binary (`tauri.conf.json:plugins.updater.pubkey`). On every update check, the app verifies the downloaded installer's signature against this key before running it.
- Each release publishes a signed `latest.json` manifest alongside the installer assets. The update flow downloads and verifies the manifest before downloading the installer.
- In-place updates require **explicit operator confirmation** in the updates dialog. After confirmation, the signed installer is downloaded over HTTPS and verified against the compiled public key; execution aborts on any signature mismatch.
- The updater private key exists only as a release secret, never in the repository or frontend.
- **Optional ML-DSA-65 bridge:** a build compiled with `SUNGRAZER_UPDATE_MLDSA65_PUBLIC_KEY` also requires an ML-DSA-65 signature in a sibling `latest-v2.json` alongside the existing Tauri minisign check, and fails closed if the v2 manifest is missing or invalid. It is off unless set at compile time and is not part of a production rollout. See [Cryptographic inventory and migration](crypto-transition.md#compile-time-update-verification-sungrazerupdatemldsa65publickey).

## Log redaction of credential-shaped values

The diagnostic log (`logs/sungrazer.log`) redacts credential-shaped values before writing. The marker list is: `password`, `passphrase`, `secret`, `token` (case-insensitive). Any assignment like `password=demo-one` or `passphrase: two words` is replaced with `[redacted]` (`src-tauri/src/diagnostics.rs:362-417`, SECURITY.md:22). The log also caps records at 4000 characters, replaces control characters with spaces, and keeps only the newest five rotated archives.

**Debug mode** (Settings → Diagnostics) is opt-in per installation and stored in `logs/diagnostics.json`, never synced. It adds detailed DEBUG records — connection setup and host-key trial, authentication prompts, saved-login lookups by id, sync stages and counts, and update checks — through the same redaction, single-line, 4,000-character cap, and control-character handling as every other record. Debug records never include passwords, key material, or terminal output, and `SUNGRAZER_LOG=off` still disables the log.

## Transcript temp-file lifecycle

Printed transcripts are written to a **private file in the app's own cache directory**, not the system temporary directory. The page is removed about ten minutes after the viewer opens it. A page left from an earlier run is cleared the next time a transcript is printed. Transcripts can contain sensitive terminal output, so the private file and cleanup guard against lingering reads by other local accounts (`README:260-262`, SECURITY.md:29-30).

**What is NOT protected**: log files, terminal output (on unencrypted transports), and any data written to unencrypted sessions.

## File transfer channel

The **File transfer** pane runs the system OpenSSH client as `ssh -s <destination> sftp` with piped stdin and stdout carrying the binary SFTP v3 protocol; no PTY is used and no extra network listener is opened. The main window capability grants only Tauri event listening (`core:event:allow-listen`, `core:event:allow-unlisten`) for session and transfer sign-in prompts and sync progress events, with no dialog, opener, or filesystem permissions in the web view. Authentication follows the session rules: a saved login resolves its password from the operating system credential store, answers only the exact direct password prompt or its `(user@host) Password:` PAM form with no hint, uses the same saved-login options as vault sessions (`ProxyJump=none`, no public-key authentication, keyboard-interactive enabled only for that exact prompt), reuses the askpass broker with the host-key confirmation dialog, and refuses devices with a jump host; a manual connection uses its key, agent, or certificate and forwards OpenSSH's password, key-passphrase, and keyboard-interactive prompts to an in-app dialog that shows the exact prompt and returns the answer only to the askpass helper (see [SSH_ASKPASS mechanism and its limits](#sshaskpass-mechanism-and-its-limits); answers are never written to disk or logged and are reused only in memory by the extra worker connections of an active segmented download, cleared when the connection closes; cancelling ends the sign-in; confirmation prompts are answered only by the host-key dialog; the transfer dialog's **Sign in** answers are not added to Saved logins), and a first-use host key is still confirmed in the app dialog. OpenSSH tries modern host keys first and retries at most once with legacy `ssh-rsa` under the same verification rules. Paths with control characters are rejected; local destinations come from the native file or folder picker and downloads are written to a `.part` file beside the chosen destination before being renamed into place; downloads of 1 MB and larger may split into up to the configured Download connections setting (default 4, at most 8) segments read over separate `ssh -s … sftp` worker connections built from the same endpoint and auth rules (a manual worker only reuses answers already remembered in memory for the active connection and never opens a new prompt; any worker that cannot sign in makes the download fall back to one connection), each written to `<destination>.part.<n>` beside it, kept for piecewise resume after cancellation, and assembled, hashed, and removed after the final rename; remote edits live in the app cache directory under `remote-edits/<id>/`, and the command that opens the local copy with the default application only accepts paths inside a live remote-edit directory. Saving a remote edit back overwrites the same remote path and is refused, asking the operator to confirm, when the remote file changed since it was opened. Diagnostics records connection and transfer outcomes, never file contents or passwords.

## Unprotected data

- **Log files**: `logs/sungrazer.log` contains connection attempts, negotiated algorithms, and errors, but credential values are redacted. Raw session logs (operator-chosen) may contain sensitive text echoed by the remote host.
- **Terminal output**: On SSH and SFTP, the badge displays the cipher and MAC from `debug1:` telemetry (display-only, not trustworthy attestation); however, the terminal display itself is not redacted. On Telnet, raw TCP, and serial consoles, the badge labels the session **Unencrypted** — all data, including any credentials echoed by the remote host, crosses the network in clear text.
- **Unencrypted transports**: Telnet, raw TCP, and serial sessions have no encryption. The status bar badge labels these **Unencrypted**.

## Agent reply rendering boundary

Agent replies in the dock are rendered as Markdown by a small built-in renderer (`src/markdown.ts`) with no third-party Markdown or HTML dependency. Model output is untrusted: every text run and attribute value is HTML-escaped, generated tags come only from fixed templates, raw HTML and script-like text stay escaped text, images are rendered as links and never fetched, and code blocks and inline code are emitted as text. Only absolute `http://` and `https://` URLs (no whitespace, control characters, or quotes) become `<a data-agent-link>` elements; clicking one prevents web-view navigation and calls the `open_external_url` Rust command (`src-tauri/src/external_links.rs`), which re-validates the scheme and target and hands it to the system browser through the opener plugin. Every other scheme stays plain text. User messages, error banners, and tool output are not rendered as Markdown.

## MCP server boundary

The optional MCP server (`Settings → MCP Server`) is off by default. When enabled it is a loopback-only listener bound to `127.0.0.1` (default port 47125) that speaks Streamable HTTP with plain JSON responses on `POST /mcp`, and it is stateless.

- **Authentication:** every request must send `Authorization: Bearer <token>`, compared in constant time. The bearer token is random 64 hex held in the OS credential store under the service `dev.sungrazer.ssh.mcp` (account `token`) and is never returned to the web view. The HTTP client configuration that includes the token is assembled and copied to the clipboard in Rust, so the token never enters the web view.
- **Request checks:** requests carrying an `Origin` header or a mismatched `Host` are rejected. Request bodies are capped at 64 KiB.
- **Exposure:** only the open SSH session terminal tools are exposed (`list_sessions`, `read_terminal`, `device_identity`, and `run_command`). No provider keys, prompts, instructions, conversations, saved logins, or terminal transcripts beyond `read_terminal` output are exposed, and no model provider is required for MCP tools.
- **Policy and approvals:** `run_command` goes through the same Rust `agent.md` policy and approval registry as the in-app agent. A pending synced policy blocks it; a missing or invalid `agent.md`, or one that does not list `run_command` in `tools`, blocks it; `deny` and unmatched refusals follow the autonomy mode. Approval requests appear in the agent dock as MCP approval cards, and a 120 s timeout, a cancel, or a closed session fails closed as deny. **Allow for this run** shares the in-memory per-session allowance with the in-app agent. MCP approval events flow only from the backend to the web view.
- **Diagnostics:** record lifecycle outcomes only — never tokens, commands, or terminal output.
- **Stdio bridge:** `sungrazer-ssh --mcp` reads the same saved configuration and the token from the credential store and proxies stdio JSON-RPC to the running loopback server; it exposes nothing when the server is not enabled.

## CSP / Tauri capabilities

The app enforces a restrictive Content Security Policy (`tauri.conf.json:app.security.csp`):

```json
{
  "csp": "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self' ipc: http://ipc.localhost; frame-src 'none'; object-src 'none'; base-uri 'none'"
}
```

This CSP blocks external scripts, frames, and object sources while allowing inline styles and self-hosted resources. It is applied via the Tauri app config and restricts cross-process communication to the IPC channel (`connect-src ipc:`). The capability surface is defined by the Tauri framework; the Rust side exposes session kinds (`SessionKind::Ssh`, `Sftp`, `Local`, `Telnet`, `Raw`), command builders, and endpoint validation. Known-hosts editing (`Settings → Known hosts`) rewrites `~/.ssh/known_hosts` through a temporary file and leaves an audit comment; the app never removes entries automatically.

## Reporting vulnerabilities

Report suspected vulnerabilities privately using GitHub's [private vulnerability reporting](https://github.com/SpawnInsane/sungrazer-ssh/security/advisories/new) flow on the repository. Include the affected version or commit, your operating system, the conditions needed to reproduce the issue, and the security impact. Redact passwords, private keys, tokens, and sensitive terminal output from attachments. Keep reports private while the issue is investigated.

Sungrazer SSH is released under the [MPL-2.0](https://github.com/SpawnInsane/sungrazer-ssh/blob/main/LICENSE.md). The name and logo are covered by the separate [trademark policy](https://github.com/SpawnInsane/sungrazer-ssh/blob/main/TRADEMARK.md).
