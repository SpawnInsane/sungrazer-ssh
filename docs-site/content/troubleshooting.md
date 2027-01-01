---
title: Troubleshooting
description: Practical fixes for common issues in Sungrazer SSH, grounded in code and README
order: 80
section: Reference
---



This page covers practical fixes for common issues in Sungrazer SSH. All fixes are grounded in the codebase and README.

## SSH/SFTP not found or too old

- **`ssh` or `sftp` not on `PATH`**: Install the OpenSSH client and ensure `ssh` and `sftp` binaries are on PATH. On macOS: `brew install openssh`. On Linux: `apt-get install openssh` (or your distro's OpenSSH client package). On Windows, enable the **OpenSSH Client** optional feature (Settings → Apps → Optional Features → Add an optional feature → OpenSSH Client), or install [Win32-OpenSSH](https://github.com/PowerShell/Win32-OpenSSH/releases). On all platforms, verify with `ssh -V`.
- **OpenSSH client too old for post-quantum**: The **Post-quantum preferred** and **Post-quantum only** policies require a local OpenSSH client that advertises a post-quantum key-exchange method. The device editor gives a hint about what that local client offers, not what the destination server supports; older clients such as the Windows inbox 9.5p2 offer none. Every key-exchange option remains available as a per-destination override. Install a client build with post-quantum support or leave the key-exchange policy as **OpenSSH default**.
- **Build from source**: Run `npm ci && npm run tauri build` with a stable Rust toolchain and Node.js 24+.

## OpenSSH client offers no post-quantum key exchange

- Some clients, such as OpenSSH 9.5p2 (the Windows inbox variant), offer no post-quantum hybrid key exchange. To use **Post-quantum preferred** or **Post-quantum only**, install an OpenSSH build that advertises one and make sure it is on `PATH` before the old client; the device editor's hint reflects only the local client, not the destination server. Alternatively, set each device's key exchange policy to **OpenSSH default** and rely on the client's own preference.
- The badge's **PQ Key Exchange** line appears for either negotiated family — ML-KEM (`mlkem768x...`) or SNTRUP (`sntrup761x25519-sha512`). Key exchange is reported separately from server authentication (host key algorithm) and user authentication, which the badge marks unverified. Amber legacy warnings concern old algorithms, not this migration guidance; the tooltip's NIST deprecation advisory covers standalone Ed25519 and P-256 host signatures and P-256 ECDH, not hybrid components or P-384/P-521/RSA-SHA2/ML-DSA/ML-KEM, following the [NIST Crypto Transitions project](https://csrc.nist.gov/projects/crypto-transitions).

## Secret service unavailable on Linux

- If the diagnostic log shows *"Could not access the system credential store. Check that an unlocked Secret Service is running"* or the vault cannot read saved logins, start and unlock a real Secret Service provider such as GNOME Keyring or KWallet with Secret Service enabled. Do not use `xdg-desktop-portal`, `ssh-keyring`, or `GNOME_KEYRING` environment variables — none of these provide a Secret Service implementation.

## Saved password options greyed / askpass limitations

- **Vault-unavailable**: If the credential store is locked (Keychain on macOS, Secret Service on Linux, Credential Manager on Windows), the saved-login UI may appear disabled. Unlock the store and retry.
- **Askpass pipe limit**: Passwords longer than 1023 bytes or containing newlines/nulls are rejected by the askpass helper (`vault.rs:402-406`).
- **No vault on headless CLI**: `--import` never restores saved logins. Use the desktop export dialog with a passphrase if logins are needed.

## Host key mismatch

- If the app reports that the host key has changed, OpenSSH detected a fingerprint difference from the stored entry in `~/.ssh/known_hosts`. This often occurs after a device is re-imaged or a firewall changes the server's fingerprint. Select **Don't trust** to abort, or **Trust** only if you confirm the new fingerprint from a trusted source. The known-hosts editor allows removing or auditing entries.

## Legacy device only offers ssh-rsa / ssh-dss

- **ssh-rsa (SHA-1 RSA)**: The app retries once with `HostKeyAlgorithms=+ssh-rsa` when the server offers nothing newer. If the connection still fails, the device is legacy-only and requires an SSH client that still accepts `ssh-rsa`. Consider upgrading the device's SSH server.
- **ssh-dss (DSA)**: **Refused entirely**. Current OpenSSH no longer supports DSA, and the app does not re-enable it. Such devices cannot be reached with Sungrazer SSH.

## Telnet/raw/serial unencrypted notice

- The status bar badge labels Telnet, raw TCP, and serial sessions **Unencrypted**. No encryption is negotiated for these transports. If confidentiality is required, use SSH or SFTP instead. The app does not provide a setting to encrypt these transports.

## Serial port permissions

- On Linux, the serial port must be accessible to the current user. Add the user to the `dialout` group (`usermod -aG dialout $USER`) or adjust `chmod`/`chown` on the device node. On macOS, ensure the port is not exclusively held by another process. On Windows, confirm the COM port is not in use by another application and that the user has read/write access.

## Multiline paste / bracketed paste behavior

- When pasting text containing line breaks, a **Confirm multi-line paste** dialog appears showing the destination and clipboard contents, how many lines the paste would run, and a **"Do not show this dialog again"** choice. Tick **Override line send delay** to send the clipboard one line at a time at a chosen interval so slow consoles keep up; pressing any key during paced paste stops the remaining lines.
- If the remote terminal has **bracketed paste mode** enabled, the clipboard is sent as one block with framing sequences. The app respects the "Override line send delay" choice: with it ticked, lines are sent one at a time without bracketed framing; unticked, the full block is sent.

## Logs and Diagnostics location

- The application log is at `logs/sungrazer.log` inside the app data directory. On first run, the directory is created automatically. The log rotates by size (1 MB per file, 5 archives kept). Credential-shaped values (`password=`, `passphrase:`, `secret=`, `token=`) are replaced with `[redacted]`. To reveal the log folder, use **Settings → Diagnostics → Reveal in file manager**, or run `sungrazer-ssh` with the Diagnostics window open.
- Diagnostic records capture startup, connection attempts with host/user names, negotiated algorithms, update outcomes, and errors, plus front-end errors forwarded as one-line messages. They never record key material or terminal output. Values assigned to credential markers are replaced with `[redacted]`.
- **Debug mode** in **Settings → Diagnostics** is off by default and adds detailed DEBUG records to the same log while you troubleshoot: connection setup, the host-key trial, authentication prompt handling, saved-login lookups by id, sync stages and record counts, and update check details. The choice is stored on this computer (`logs/diagnostics.json`) and is not synced. DEBUG records go through the same redaction, single-line, and length limits, so credential-shaped values stay redacted and passwords, key material, and terminal output are never logged. Turn it off when troubleshooting is done.
- The `SUNGRAZER_LOG` environment variable overrides the level: `debug` forces debug records without the toggle, `info`, `warn`, and `error` set the threshold, and `off` disables the log entirely.

## Updates check/install failures

- **GitHub rate limited (403/429)**: Wait a few minutes and retry. The update check hits `api.github.com/repos/SpawnInsane/sungrazer-ssh/releases?per_page=50` with a 15-second timeout.
- **No newer release**: The app compares the running version against published GitHub releases. If you are on the latest stable, no update is available. Turn on **Include pre-release and release-candidate versions** in Settings → Updates to see `vX.Y.Z-rc.N` builds.
- **Install abort**: The in-place installer is verified against the minisign public key compiled into the app. If verification fails, the install aborts and an error is logged. This must not happen under normal circumstances; if it does, contact maintainers.

## Transcript cleanup

- Printed transcripts are written to a private cache file and deleted about ten minutes after the viewer closes. If a transcript page appears stuck, closing and reprinting it should clear the previous page. Transcripts are never written to the system temporary directory.

## High-DPI / terminal rendering basics

- The terminal uses **xterm.js** with 256-colour mode (default). If rendering appears blurry on high-DPI displays, ensure the app is not being scaled by the window manager. On Windows, right-click the executable → **Properties → Compatibility → Disable display scaling on high DPI setting**. On macOS/Linux, the Tauri window scales automatically per platform conventions.

## How to report bugs

Report bugs via the [GitHub Issues](https://github.com/SpawnInsane/sungrazer-ssh/issues) form. The app pre-fills the form with the installed version, operating system, and a template. Include:

- The affected version or commit.
- Your operating system and version.
- Steps to reproduce the issue.
- Error messages or diagnostic log excerpts (sensitive values already redacted).
- For connection issues, the host/IP, port, and protocol (SSH/SFTP/Telnet/raw/serial).
- For UI bugs, a screenshot or recording is helpful.

Under **Affected area**, select every choice that applies (for example, AI Agent and MCP Server), or **Other** if none apply.

Do not include passwords, private keys, or sensitive terminal output in bug reports. Use the [Security Advisory](https://github.com/SpawnInsane/sungrazer-ssh/security) flow for issues that could expose credentials or bypass host verification.

## Post-quantum badge not teal

- Confirm the installed client advertises a post-quantum key-exchange method; the device editor's hint reflects only that local client, not the destination server, and every key-exchange option remains available as a per-destination override.
- For an explicit policy, the app resolves the list with `ssh -G` for that specific destination on SSH and SFTP connections, so host-specific OpenSSH configuration is honored. Check that the destination's configuration does not exclude the method.
- Confirm the device's key exchange policy is **Post-quantum preferred** or **Post-quantum only**, not **OpenSSH default** (which still negotiates a hybrid when available).
- If the client advertises no post-quantum method, the app refuses **Post-quantum only** rather than downgrading; switch the policy back to **OpenSSH default**.
- The badge reports displayed OpenSSH `debug1:` telemetry — the app runs the system `ssh` binary and reads algorithms from its verbose debug output (`-v -E`). That output comes through the session PTY and is for display only, not trustworthy attestation: remote output can imitate `debug1:` lines, so treat the badge as a best-effort indicator. A **PQ Key Exchange** line appears when the displayed key exchange is ML-KEM or SNTRUP. It reports key exchange only; server authentication (host key algorithm) is shown separately without verifying the signature, and user authentication is marked unverified. Legacy amber warnings are separate from the tooltip's NIST deprecation advisory for standalone Ed25519 and P-256 host signatures and P-256 ECDH (not hybrid components, P-384/P-521, RSA-SHA2, ML-DSA, or ML-KEM); unknown algorithms are marked unverified.

## Cryptographic readiness shows Unseen or missing devices

- The dashboard is passive: it starts empty each run and only shows the OpenSSH `debug1:` telemetry the app already received through session PTYs during SSH/SFTP sessions. It opens no connections and runs no probes; connect to the device in this run to populate its row. That telemetry is display-only and not trustworthy attestation because remote output can imitate debug lines. Only saved SSH and SFTP devices are listed; local shells, Telnet, raw TCP, and serial are not part of the readiness list.
- Saved SSH/SFTP devices with no observation from this run stay listed as **Unseen** rather than inheriting a policy guess. Observations are kept in memory only and are cleared when the app exits; they are not saved to logs, backups, or sync.
- Rekey observations are best-effort, and explicit jump hops are listed as unverified and not independently observed or verified by the dashboard. User authentication is always marked unverified because transport details do not show how you signed in.
- **Export CSV** and **Export JSON** write the filtered rows currently shown (which can include unseen devices) to a file you choose. The export carries device names, groups, protocols, findings, statuses, jump-hop statuses, counts, and timestamps, and omits host addresses, usernames, jump-host names, descriptions, credentials, identity paths, and session labels. The dashboard reports algorithms and migration guidance, not signature verification or a compliance report.

## ML-DSA server host-signature policy fails or has no effect

- **Post-quantum preferred** and **Post-quantum only** recognize exactly these composite host signatures: `ssh-mldsa44-ed25519`, `ssh-mldsa44-ed25519-cert-v01@openssh.com`, `ssh-mldsa87-p384`, and `ssh-mldsa87-p384-cert-v01@openssh.com`. Check the effective list with `ssh -G <destination> | grep -i '^hostkeyalgorithms '` and confirm the destination's `ssh_config` does not remove them. Standalone ML-DSA names such as `ssh-mldsa44` do not qualify.
- **Post-quantum only** refuses to connect when the effective list offers no qualifying composite; return that device to **Post-quantum preferred** or **OpenSSH default** until the client or destination supports one. **Post-quantum preferred** keeps the destination's full effective list as fallback even when no qualifying composite is available.
- The policy applies to SSH/SFTP sessions and File transfer connections for the final destination, not explicit jump hosts or user login. It does not change host-key trust: first-use confirmation, changed-host-key rejection, and `known_hosts` stay in force, and OpenSSH still verifies the key. The app does not itself verify the signature, and the policy is not a compliance claim.

## Corrupted or missing credential store

- If read_password reports *"The operating system no longer has this password. Update the saved login"*, the OS store entry is gone (e.g. after OS reinstall or keychain reset). Edit the saved login in **Settings → Credential vault** to restore it.
- The vault stores `credentials.json` inside the vault directory (see the `Vault` struct in `src-tauri/src/vault.rs`). Do not edit it by hand — use the vault UI so the keyring entry stays in sync.
- Legacy service `com.spawninsane.sungrazer-ssh.vault` is still read on upgrade; adopt happens on first read (`vault.rs:426-459`).

## Network device unreachable at all

- Confirm the host is reachable with `ssh user@host` from a terminal. Sungrazer SSH uses the same `ssh`/`sftp` binaries, so anything that fails there fails here too.
- For Telnet/raw TCP, Telnet negotiates terminal type and window size; raw TCP is a byte pipe. If neither connects, check the host, port, and any firewall between client and device.

## SSH and SFTP session sign-in

- **A manual SSH or SFTP connection shows a Sign in to `<host>` dialog** for the account password, a key passphrase, or a keyboard-interactive/MFA prompt such as a verification code; the prompt is no longer shown in the terminal. Saved-login sessions skip the dialog and answer only the exact direct password prompt or its `(user@host) Password:` PAM form; any other keyboard-interactive challenge is refused. An unknown host key for a manual connection is confirmed in the separate host-key dialog first, and changed host keys are still rejected.
- **Cancelling the dialog causes Permission denied**: cancelling ends that sign-in. Enter the password or passphrase again by reconnecting; prompts time out after 120 seconds.
- **A remembered password is rejected**: with **Remember for this session** ticked, the app clears the rejected password on the second direct prompt and asks again, so enter the correct password (or untick the option). Remember is offered for the exact `user@host's password:` and `(user@host) Password:` prompts only, never for generic keyboard-interactive/MFA prompts, key passphrases, or verification codes.
- **Save password for this session or Save to Saved logins is unavailable or fails**: saving requires an unlocked operating system credential store (Keychain, Credential Manager, or Secret Service), and it is offered only for the direct account password prompt (including the exact `(user@host) Password:` PAM form), never for key passphrases, verification codes, or other keyboard-interactive/MFA prompts. On a saved device the checkbox is **Save password for this session**: it updates the device's login and binds the device's open tabs for reconnect, and creates a separate login if the device's login is shared with other devices so they keep their password. A saved login created from a one-off connection is named `<username>@<host>`.
- **A saved login does not answer an MFA or other keyboard-interactive prompt**: saved logins only answer the exact `user@host's password:` or `(user@host) Password:` PAM prompt; verification codes, MFA, and other keyboard-interactive challenges are refused. Connect manually without a saved login and use the sign-in dialog.
- **A device with a jump host cannot use a saved login**: saved logins are direct SSH/SFTP only, so a saved login on a jump-host device is refused. Connect manually so OpenSSH uses the jump host and the sign-in dialog handles the prompt.

## File transfer pane

- **A manual connection shows a sign-in dialog** for the password, key passphrase, or keyboard-interactive/MFA prompt OpenSSH asks for; the answer goes only to the OpenSSH client and is not written to disk or logged (it is reused only in memory by that connection's extra download channels). Cancelling the dialog ends the sign-in and the pane reports *Permission denied*.
- **A manual connection fails with Permission denied** after answering: the password or passphrase was rejected. Save a login on the device for direct password authentication, or load the key into `ssh-agent`. A device with a jump host and a saved login stays direct-only; manual connections support jump hosts through OpenSSH options.
- **Saving a remote edit reports a conflict**: the remote file changed after it was opened for editing. Review the diff and confirm **Save back** again to overwrite the remote file with the local copy.
- **A search stops early** (*stopped early — refine the query*): the folder tree reached the search limits of 200 matches, 500 folders, 20,000 entries, 10 levels, or 8 seconds. Narrow the query or open a subfolder to search from there. Symlinked folders are not followed.
- **A large download runs at single-connection speed**: downloads of 1 MB and larger use up to the **Download connections** set in **Settings → File transfer** (default 4, range 1–8) parallel segment connections, and only when the extra connections can sign in without a new prompt. A manual password or passphrase sign-in reuses the answer from the connection's sign-in dialog; a one-time keyboard-interactive code cannot be reused, so the download falls back to one connection. Saved logins always allow the extra connections.

## Not covered

- Telnet/raw/serial session encryption: none exists. Use SSH for confidentiality.
- Command-line import of saved logins: not supported. Use the desktop export dialog instead.

