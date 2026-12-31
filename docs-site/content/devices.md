---
title: Device library
description: How to manage saved SSH devices — folders, adding/connecting, searching, importing/exporting CSV/JSON/XML, credentials, defaults, key exchange, and server host-signature policy.
order: 20
section: Guide
---


Sungrazer SSH keeps a whole network reachable from one window. The **Device Manager** is the left rail of the desktop view; it lists every saved device as a folder or session, lets you expand/collapse branches, drag items between tabs, and create new top-level folders via right-click on the blank space. Double-clicking a saved device or pressing **Enter** connects it immediately. Right-click menus offer connect, open SFTP, edit settings, move, or export redacted profiles (`Shift+F10`).

## Folders

- Create a top-level folder by right-clicking the **Device Manager** heading or an empty area.
- Expand or collapse any folder with its arrow; add subfolders, rename it, or move it. **Cut folder** and **Paste folder** move a branch across folders.
- Delete a folder asks for confirmation before removing the folder and the saved devices inside it.

The saved order persists between launches. Width, compact list mode, and minimized state are remembered while search is active.

## Selecting and arranging

- Click a session or folder to select it. **Shift-click** selects the visible range; **Alt-click**, **Ctrl-click**, or **Command-click** toggles single items.
- Drag the selection onto a folder, or onto the **Device Manager** heading, to move it to the top level.
- Drag sessions above or below a sibling, or drop folders along the top or bottom edge of a sibling, to reorder them. Move up and down in the right-click menu do the same from the keyboard.
- Resize the Device Manager width by dragging its right edge; double-click or press **Enter** on it, or use arrow keys.

Toolbar buttons expand or collapse every folder at once, switch the list to **compact** mode (names only), and minimize the panel to a narrow rail. All actions are disabled while a search is active because search shows every match open.

## Search

Search matches name, folder, host, username, description, or protocol. End a search with `/` to match folders recursively. Use the terminal search bar (**Find**, `Ctrl+F`) for live output queries.

## Importing and exporting devices

### Import / export formats

Settings → Import and export reads three formats:

1. A Sungrazer SSH JSON backup,
2. CSV/TSV with a header row,
3. Another SSH client's settings export XML.

### Export dialog

Opens an export dialog that writes a JSON backup. By default the backup holds devices only — no passwords and no local vault references. Check **Include passwords and saved logins** to add the passwords saved for the exported devices and every login in the credential store, or **Include AI agent settings and API keys** under it to add the agent provider profiles, `agent.md`, and each provider profile's API key. Ticking either checkbox reveals the passphrase fields (at least 8 characters) and encrypts the backup, so API keys never appear in a plain version-1 backup. Skipping the passphrase imports devices only and leaves local agent settings and keys untouched. Re-importing the same backup refreshes those logins instead of duplicating them.

An agent block carries the provider profiles, `agent.md`, and API keys — never conversations or terminal transcripts — and is encrypted with the same construction as saved logins (bcrypt-pbkdf, AES-256-CBC, HMAC-SHA256, its own export id and nonce, same passphrase). A backup that carries an agent block is version 3 and may also carry a saved-logins block. Older readers — the command-line import path and earlier app builds — reject a version-3 backup with a clear message instead of dropping the data. Importing a version-3 backup in the desktop app asks for the passphrase once and, before anything agent-related is applied, shows a confirmation naming what will be restored and which local agent configuration it replaces; restored keys go straight to the credential store and are never displayed.

A backup written from the desktop app also carries the appearance settings — app theme, accent colour, UI font size, line height, and density — and importing it applies them. The appearance block is validated strictly: unknown keys, unknown themes, invalid colours, or out-of-range values reject the file with a clear message rather than falling back silently, and appearance never affects credentials or connections. Older backups without an appearance block leave the current appearance unchanged.

From a settings export (JSON or XML) also carries over:

- Session and folder names
- SSH, SFTP, Telnet, raw TCP transports
- Hosts, usernames, ports, descriptions, identity file paths, and jump hosts
- Saved logins become vault entries; session-only passwords stay bound to that session

### CSV and TSV

Use a header row. Required column:

| Column | Required | Meaning |
| --- | --- | --- |
| `host` | Yes | Hostname or IP address of the device. |
| `name` | No | Name shown in the device library. |
| `username` | No | Login name for the device. |
| `port` | No | Port to connect to. |
| `group` | No | Folder path, e.g. `Lab / Switches`. |
| `description` | No | Free-text note for the device. |
| `protocol` | No | One of `ssh`, `sftp`, `telnet`, or `raw`. |

Manage multiple profiles at once, change description/folder/username/port in bulk, or share selected profiles via **Export selected**. Exports up to 32 MB import in one step.

### From another client's settings export (XML)

An XML export can carry over folders, transports, jump hosts, identity paths, and the saved logins themselves. Each password is decrypted in the app and written straight to the OS credential store, never to the device library. If the export was protected with a configuration passphrase, the import asks for it once and lets you skip the logins it cannot unlock. Passwords are encrypted with a user-chosen passphrase when included.

### Bulk edits & limits

- RDP, serial, local shell, and template sessions are skipped.
- Empty folders are not created.
- Folder paths longer than 60 characters keep their deepest folders.
- Progress during export shows each stage with a filling ring; large exports may show a progress window.

## Connection defaults

**Settings → Connection defaults** prefills SSH options and terminal preferences in Express connect and new profiles. Leave **Username** and **Port** blank to use OpenSSH configuration or the client defaults.

Profiles can specify:

- Identity and certificate paths.
- Jump hosts, including a comma-separated chain.
- Keepalives, compression, agent forwarding, and X11 forwarding.
- A SOCKS port and TCP forwards. App-configured forward listeners request loopback binding; OpenSSH configuration can supply additional rules.

Telnet and raw TCP are built into Sungrazer SSH. Telnet negotiates terminal type and window size, so resizing the window reaches the device.

Verify unknown host fingerprints against a trusted source before accepting them in the terminal.

## Credentials (vault basics)

Open **Settings → Credential vault**, then select a saved login in the device editor or in **Express connect** (SSH and SFTP in the desktop app only). A username on the saved login takes precedence over the device username.

Passwords are stored in the operating system credential store:
- Linux: Secret Service
- macOS: Keychain
- Windows: Credential Manager

To save a password you need a direct SSH or SFTP connection and an OpenSSH client with `SSH_ASKPASS` support; a saved login answers only the direct account password prompt (`user@host's password:` or the exact `(user@host) Password:` PAM prompt). On the first connection compare the fingerprint in the host key dialog with a trusted source before selecting **Trust host key**. OpenSSH records the accepted key and continues the connection with the saved password. In the desktop app, **Express connect** can also use a saved login for direct SSH or SFTP password authentication, with the same `SSH_ASKPASS` limits; ticking **Save to device library** also stores the binding on the new device. From a saved device's sign-in dialog, **Save password for this session** stores the typed password in the credential store, updates that device's login, and binds its open tabs for reconnect; if the login is shared with other devices, a separate login is created for this device so they keep their password. Jump hosts, other keyboard-interactive challenges, and MFA still require **Connect manually** or **Express connect** without a saved login.

## SSH options per device / connection

- Identity file path and certificate path.
- Jump hosts (comma-separated chain).
- Keepalives, compression, agent forwarding, and X11 forwarding.
- SOCKS port and TCP forwards.

## Key exchange (SSH options → Key exchange)

Each SSH device can set its key exchange under **SSH options → Key exchange**:

| Option | Behavior |
| --- | --- |
| **OpenSSH default** | Leaves the order to the local OpenSSH client. |
| **Post-quantum preferred** | Puts every post-quantum method the local client offers first and keeps its classical methods as fallback. |
| **Post-quantum only** | Refuses to connect unless a post-quantum method is negotiated. |

The editor shows a hint about what the installed local OpenSSH client offers; the hint is not definitive about the destination server, and every key-exchange option stays available as a per-destination override. For an explicit policy, the app resolves the algorithm list with `ssh -G` for that specific destination on SSH and SFTP connections, honoring the local OpenSSH configuration for that host. The server is never asked for the list.

The status bar turns the badge teal with a soft glow and adds a smaller **PQ Key Exchange** line when OpenSSH's `debug1:` telemetry reports a post-quantum hybrid key exchange. That telemetry is read through the session PTY and is display-only, not trustworthy attestation — remote output can imitate those lines. The line names only the displayed key-exchange family — ML-KEM (for example `mlkem768x25519-sha256`) or SNTRUP (`sntrup761x25519-sha512`) — not the host signature or user authentication. The tooltip reports key exchange and server authentication (the displayed host key algorithm, including ML-DSA) separately, with advisory text but without verifying the signature, and marks user authentication as unverified.

Amber legacy warnings are separate from classical migration guidance: amber marks legacy cipher, MAC, key-exchange, or host-key algorithms (for example CBC, 3DES, RC4, MD5, SHA-1, group14-sha1, `ssh-rsa`), while the tooltip adds a NIST deprecation advisory for standalone Ed25519 and P-256 host signatures (including certificate and security-key variants) and P-256 ECDH — not hybrid components, P-384, P-521, RSA-SHA2, ML-DSA, or ML-KEM — following the [NIST Crypto Transitions project](https://csrc.nist.gov/projects/crypto-transitions). Other classical algorithms get a generic migration advisory, and unknown algorithms are marked unverified. These advisories are migration guidance, not a compliance claim.

## Server authentication (host signatures)

Each SSH device can also choose which server host-key algorithms OpenSSH negotiates under **SSH options → Server authentication** (`options.hostKeyPolicy`, stored as `default`, `post-quantum`, or `post-quantum-only`):

| Option | Behavior |
| --- | --- |
| **OpenSSH default** (`default`) | Leaves host-key algorithm selection to the local OpenSSH client. |
| **Post-quantum preferred** (`post-quantum`) | Places the destination's effective supported composite ML-DSA host signatures first, then keeps the destination's full effective host-key list as fallback, even when no supported composite is available. |
| **Post-quantum only** (`post-quantum-only`) | Passes only those supported composite ML-DSA algorithms and refuses to connect when the destination's effective configuration offers none. |

The qualifying composite signatures are exactly `ssh-mldsa44-ed25519`, `ssh-mldsa44-ed25519-cert-v01@openssh.com`, `ssh-mldsa87-p384`, and `ssh-mldsa87-p384-cert-v01@openssh.com`; standalone ML-DSA names and other combinations are excluded. For an explicit policy the app resolves `HostKeyAlgorithms` with `ssh -G` for that destination (host, port, user, identity, certificate, and connection options), so destination-specific OpenSSH configuration is respected; the list comes from the local client, never the server. **Post-quantum only** fails closed when the effective list has no qualifying composite; **Post-quantum preferred** keeps the resolved effective list as its fallback.

The policy covers SSH and SFTP sessions and File transfer connections for the final destination, not explicit jump hosts or user login. It does not change host-key trust: first-use confirmation, changed-host-key rejection, and `known_hosts` behavior are unchanged, and OpenSSH still verifies the key. The app chooses the algorithms; it does not itself verify a signature or add, pin, or trust a host key.

The **Tools → Cryptographic readiness** dashboard lists this run's last displayed OpenSSH telemetry (key exchange, server-authentication algorithm, and local OpenSSH client) per saved SSH/SFTP device, including **Unseen** devices. That telemetry comes from `debug1:` lines read through the session PTY and is for display only, not trustworthy attestation: remote output can imitate those lines. See [Cryptographic readiness dashboard](crypto-transition.md#cryptographic-readiness-dashboard).

## Legacy host keys

Some older network devices present only an RSA host key signed with SHA-1 (`ssh-rsa`). Sungrazer SSH tries modern algorithms first and, only when the device offers nothing newer, retries offering `ssh-rsa`. The host key fingerprint is still verified before any password is sent. Devices presenting only DSA (`ssh-dss`) keys cannot be reached, because current OpenSSH no longer supports DSA.

## Command-line backup

The `sungrazer-ssh` binary also operates on the same device library headlessly:

```sh
sungrazer-ssh --list-sessions
sungrazer-ssh --export devices.json --include 'Lab/*' --exclude '*scratch*'
sungrazer-ssh --import devices.json
```

The command-line `--export` never includes passwords or local vault references; use the desktop export dialog to include saved logins protected by a passphrase. The command-line `--import` reads a version-1 backup only: version-2 backups with a credentials block and version-3 backups are rejected with a message to use the desktop app, and no agent data is silently dropped. Filters match a device name, folder, or `folder/name` and support `*` and `?`. See the [Command-line reference](cli.md) for all switches and the `SUNGRAZER_SSH_CONFIG_DIR` environment variable.