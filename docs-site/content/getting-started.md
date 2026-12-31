---
title: Getting started
description: Install Sungrazer SSH, add your first devices, connect, and learn the workspace layout.
order: 10
section: Guide
---

Sungrazer SSH is a desktop workspace for routers, switches, firewalls, and other hosts. It keeps a whole network reachable from one window: a device library organised in folders, SSH, SFTP, Telnet, raw TCP and serial consoles, many sessions at once in tabs, columns or rows, broadcast commands, logon automation, a live security badge that displays OpenSSH debug telemetry, and a passive **Tools → Cryptographic readiness** dashboard of this run's last observations. The backend is Rust with Tauri 2, the terminal front end is xterm.js, and passwords live in the operating system credential store instead of in a spreadsheet.

## Requirements

| Requirement | Notes |
| --- | --- |
| OS | Any modern OS supported by SSH. |
| OpenSSH client | `ssh` and `sftp` must be on your `PATH`. On Windows, enable the **OpenSSH Client** optional feature if `ssh -V` fails. Post-quantum key exchange depends on what the installed OpenSSH client supports; the device editor gives a hint about that local client, not the destination server, and leaves the per-destination key-exchange options available as an override. |
| Build from source | Node.js 24 with npm, a stable Rust toolchain, and the platform-specific [Tauri prerequisites](https://v2.tauri.app/start/prerequisites/). |

## Install from GitHub Releases

Download the signed installer for your platform from the [releases page](https://github.com/SpawnInsane/sungrazer-ssh/releases):

| Platform | Artifact |
| --- | --- |
| Windows | `.exe` setup |
| macOS | `.dmg` bundle |
| Linux | `.AppImage` |

After installation, open the app and pick **Express connect**, or save the device first with **Add device** so it appears in the library next time. Saving a password needs an unlocked credential store; see [Credentials](devices.md#credentials-vault-basics).

### Build and run from source

After `npm ci` and `npm run tauri build`, the build finishes without launching the app. Start the release binary with `./src-tauri/target/release/sungrazer-ssh`, or run the AppImage under `src-tauri/target/release/bundle/appimage/` (make it executable first; on Linux it needs FUSE 2 or `--appimage-extract-and-run`). For a development build that opens the window automatically, use `npm run tauri dev`. If a Linux build exits or opens a blank window under Wayland/NVIDIA, try `WEBKIT_DISABLE_DMABUF_RENDERER=1` or `GDK_BACKEND=x11`.

## First connection

1. Put `ssh` and `sftp` on your `PATH`.
2. Open the app.
3. Run **Express connect**, or choose **Add device** to save a named connection.
4. Choose the transport: **SSH**, **SFTP**, **Telnet**, or **Raw TCP**.
5. Enter a hostname, IP address, or an OpenSSH config alias.
6. Click **Save to device library** to create a profile and connect in one step.

If you choose **Add device** without connecting, connect later by double-clicking the entry or pressing **Enter** on it in the device library. See [Device library](devices.md) for folders and search.

### Express connect

**Express connect** opens a one-time connection using a hostname, IP address, or OpenSSH config alias. Choose **SSH**, **SFTP**, **Telnet**, or **Raw TCP**. Select **Save to device library** to create a profile and connect in one step. For SSH and SFTP in the desktop app, choose a **Saved login** from the credential vault to use it for that one connection; ticking **Save to device library** also stores the saved-login binding on the new device. The selector is hidden for Telnet and Raw TCP and in the browser build.

### Add device

**Add device** saves a named connection. Type a folder path such as `Lab / Switches`, or create the folder from the sidebar first.

### Verify the host key

Verify unknown host fingerprints against a trusted source before accepting them in the terminal. On the first connection, compare the fingerprint in the host key dialog with a trusted source before selecting **Trust host key**; OpenSSH records the accepted key and continues the connection.

## Workspace overview

The window is organized as follows:

- **Device Manager** — the left rail listing saved devices, folders, and terminals.
- **Workspace header** — shows the selected device, the layout picker, and the **Find**, **Tools**, and gear buttons.
- **Status bar** — displays OpenSSH `debug1:` telemetry read through the session PTY: cipher, MAC, key exchange, and host key algorithm, and a **PQ Key Exchange** badge when the displayed key exchange is a post-quantum hybrid. That telemetry is display-only, not trustworthy attestation because remote output can imitate those lines; it reports key exchange only and does not verify the host signature or user authentication.
- **Tools / Find / gear** — the **gear** opens Settings (terminal settings, shortcuts, connection defaults, Command Dock, keyword highlighting, credential vault, known hosts, import/export, diagnostics, updates). **Tools** holds local shells, serial consoles, the command window, the Cryptographic readiness dashboard, the byte inspector, the input composer, session logs, transcripts, and the scratchpad. **Find** (`Ctrl+F`) opens the terminal search bar.
- **Save / disconnect** — right-click the tab to save, disconnect, reconnect, or close a session.

### Device Manager

The Device Manager lists saved devices in folders. Right-click a folder to add subfolders, rename, move, or delete it. Drag-and-drop ordering persists between launches; toolbar buttons expand/collapse all folders, switch to compact list mode, and minimize the panel to a narrow rail.

### Header

The header holds the **gear** (Settings) button, the **Tools** menu, and **Find** (`Ctrl+F`). Settings opens with `Ctrl+,`.

### Status bar

The status bar displays OpenSSH `debug1:` telemetry read through the session PTY: cipher, MAC or key-exchange hash, key exchange, and host key algorithm, an amber warning on legacy algorithms (CBC, 3DES, RC4, MD5, or SHA-1), and **Unencrypted** on Telnet, raw TCP, and serial. That telemetry is for display only, not trustworthy attestation — remote output can imitate `debug1:` lines, so treat it as a best-effort indicator rather than proof of what was negotiated. Hover it to see per-direction encryption, key exchange, server authentication (the host key algorithm), and a **PQ Key Exchange** line when the displayed key exchange is a post-quantum hybrid — ML-KEM or SNTRUP. That line covers key exchange only; host signatures are shown separately without verification, and user authentication is marked unverified. Legacy amber warnings are separate from migration guidance: the tooltip adds a NIST deprecation advisory for standalone Ed25519 and P-256 host signatures and P-256 ECDH, but not for hybrids, P-384, P-521, RSA-SHA2, ML-DSA, or ML-KEM (see the [NIST Crypto Transitions project](https://csrc.nist.gov/projects/crypto-transitions)). Unknown algorithms are marked unverified.

Each SSH device can also set **SSH options → Server authentication** (`options.hostKeyPolicy`) to **OpenSSH default**, **Post-quantum preferred**, or **Post-quantum only**. The explicit policies recognize exactly the composite ML-DSA host signatures `ssh-mldsa44-ed25519`, `ssh-mldsa44-ed25519-cert-v01@openssh.com`, `ssh-mldsa87-p384`, and `ssh-mldsa87-p384-cert-v01@openssh.com` — standalone ML-DSA names do not qualify. **Post-quantum preferred** puts available qualifying composites first and keeps the destination's full effective host-key list as fallback even when none is available; **Post-quantum only** fails closed when none is available. The policy applies to SSH/SFTP sessions and File transfer connections for the final destination, not jump hosts or user login, and does not change host trust or `known_hosts`. **Tools → Cryptographic readiness** lists this run's last displayed telemetry per saved SSH/SFTP device, including **Unseen** devices, with user authentication unverified and filtered CSV/JSON exports that carry only device names, groups, protocols, findings, statuses, jump-hop statuses, counts, and timestamps; see [Cryptographic inventory and migration](crypto-transition.md) for details.

## Keyboard shortcuts

Every command has an editable key. The defaults cover sessions and tabs, the terminal, the workspace, the command window, Command Dock, and Settings itself. A few of the most-used defaults:

| Action | Default keys |
| --- | --- |
| New device (add and connect) | Alt+C |
| Express connect | Alt+Q |
| Local shell | Alt+Shift+L |
| SFTP session for the active tab | Alt+P |
| Reconnect active tab | Alt+Shift+R |
| Disconnect active tab | Alt+D |
| Active sessions | Alt+Z |
| Next tab / Previous tab | Ctrl+Tab / Ctrl+Shift+Tab |
| Find in terminal | Ctrl+F |
| Copy selection | Ctrl+Shift+C, Ctrl+Insert |
| Paste | Ctrl+Shift+V, Shift+Insert |
| Toggle the Device Manager | Alt+M |
| Command Dock | Alt+J |
| Settings | Ctrl+, |

The full table and the editor live in [Sessions & Tabs](sessions.md#keyboard-shortcuts).

## Build from source

With Node.js 24 and npm installed:

```sh
npm ci
npm run tauri build
```

This pulls a stable Rust toolchain and builds the Tauri application for the current platform. See the [Tauri packaging guide](https://v2.tauri.app/distribute/) for platform requirements.

## Keeping the app updated

The status bar shows the installed version in the bottom-right corner. Select it, or use **Settings → Updates** and select **Check now**, to ask GitHub for the newest published release. Update checks are on by default and only read release metadata from `api.github.com`; **Install update** downloads the signed installer, verifies it against the update key built into the app, installs it in place, and restarts Sungrazer SSH — nothing is downloaded or executed before you confirm. See [Sessions & Tabs](sessions.md#updates) for the full list of options.

## Where to go next

- [Device library](devices.md) — folders, import/export, credentials, connection defaults, key exchange.
- [Sessions & Tabs](sessions.md) — tabs, layouts, snapshots, command window, logging, keyword highlighting, known hosts, logon automation, and terminal emulations.
- [Security model](security.md) — credential handling, post-quantum exchange, and vulnerability reporting.
- [Command-line reference](cli.md) — headless export and import.

## Getting help

Report vulnerabilities privately using the [security policy](https://github.com/SpawnInsane/sungrazer-ssh/blob/main/SECURITY.md). The app is released under the Mozilla Public License 2.0; see [LICENSE.md](https://github.com/SpawnInsane/sungrazer-ssh/blob/main/LICENSE.md) on GitHub.
