---
title: Architecture
description: Technical reference for the Sungrazer SSH desktop client (Tauri 2 + Rust + TypeScript + xterm.js), covering data flow, module map, session lifecycle, credential store, update signing, and build/test flow.
order: 50
section: Reference
---

## High-level data flow

Sungrazer SSH is a Tauri 2 desktop app that delegates **SSH and SFTP** sessions to the system OpenSSH binary; Telnet, raw TCP, and serial are unencrypted backend implementations built into the app and bypass OpenSSH entirely (see the transport table below). Its frontend runs in an xterm.js webview (`http://127.0.0.1:1420`); the backend is Rust with Tauri IPC channels. Credentials live in the operating system's native credential store (Keychain / Credential Manager / Secret Service), while device backups are plain JSON by default, a version-2 backup encrypts its saved-login credentials block, and a version-3 backup adds an encrypted AI agent block (AES-256-CBC with bcrypt-pbkdf passphrase derivation and HMAC-SHA256). Post‑quantum hybrid key exchange (`mlkem768x25519-sha256`, `sntrup761x25519-sha512`) is negotiated per device via `KexAlgorithms`, with an explicit policy resolved against the local OpenSSH client using destination-specific `ssh -G` for SSH and SFTP connections. Server authentication has a parallel per-device `options.hostKeyPolicy` (`default`, `post-quantum`, or `post-quantum-only`) that can leave OpenSSH default, prefer, or require composite ML-DSA host signatures via destination-specific `HostKeyAlgorithms` for SSH, SFTP, and File transfer. The **Tools → Cryptographic readiness** dashboard reads the app's last in-memory OpenSSH `debug1:` telemetry and never opens its own connections; that telemetry is display-only, not trustworthy attestation, because remote output can imitate the lines.

```
[Web UI] (src/main.ts / src/desktop.ts)
    └─→ Tauri IPC Channel<SessionEvent>
            └─→ Rust handler (main.rs invoke_handler)
                 ├─ start_session() → spawn_pty()
                 │       ├─ OpenSSH / sftp / telnet / raw TCP child process
                 │       ├─ stream bytes via mpsc output channel
                 │       ├─ send_output() → SessionEvent::Output (base64 bytes)
                 │       └─ pump thread → xterm.js transcript viewer
                 └─→ write_session() / resize_session() / close_session()
```

Terminal output is captured in a background thread (`ssh-output`), chunked into `Chunk::Data` messages, forwarded through an MPSC receiver, and sent as `SessionEvent::Output { data: STANDARD.encode(bytes) }`. Input bytes are written directly to the session writer via `write_session()`. Resizing updates the PTY via `master.resize(cols, rows)` and re-frames the Telnet codec. Host-key verification prompts appear in the dialog before any password is sent. On the frontend, `desktop.startSession()` passes an event callback: `event.type === "output"` decodes base64 data and feeds it to the `Terminal.write()` method. Typing in xterm.js is handled by `terminal.onData()`, which queues input to the session writer; resize is forwarded via `desktop.resizeSession()`.

## Transports

| Transport | Implementation |
|---|---|
| **SSH** | System `ssh` binary on a PTY; `spawn_pty` in `src-tauri/src/ssh.rs` creates a PTY and launches the OpenSSH binary with arguments derived from `Endpoint` |
| **SFTP** | System `sftp` binary on a PTY; same `start_session` path; port flag `-P` |
| **File transfer** | System `ssh -s <destination> sftp` over pipes (no PTY) speaking SFTP v3; `src-tauri/src/sftp.rs` implements the client, transfer queue, and remote edits, threaded through `src/transfer-panel.ts` and `src/transfer-queue.ts` |
| **Telnet** | RFC‑854 option negotiation via `TelnetCodec` (`src-tauri/src/telnet.rs`); bypasses OpenSSH entirely, driven by `start_network_session` over `TcpStream` |
| **Raw TCP** | Plain byte pipe over `TcpStream`; bypasses OpenSSH, also via `start_network_session` |
| **Serial** | `serial2` + native `tty` paths (`/dev/tty*` / `COM*`); `start_serial_session` in `src-tauri/src/ssh.rs` |
| **Local shell** | `COMSPEC`/`SHELL` via PTY; `local_shell()` in `src-tauri/src/ssh.rs` |

## Module map

| File | Responsibility |
|---|---|
| `src-tauri/src/main.rs` | App bootstrap, Tauri builder, `setup` (diagnostics, legacy adoption, profiles, vault), `invoke_handler!` registration |
| `src-tauri/src/cli.rs` | Headless CLI (`--list-sessions`, `--export`, `--import`, `--mcp`, `--help`, `--version`), `config_dir()`, `run_from_args()` |
| `src-tauri/src/mcp.rs` | Optional loopback MCP server (Streamable HTTP on `127.0.0.1`, bearer token, terminal tools and opt-in saved-device lifecycle tools) plus the `--mcp` stdio bridge target; `mcp.json` holds `{version, enabled, port}` only, and the default token lives in the OS credential store under `dev.sungrazer.ssh.mcp` |
| `src-tauri/src/agent_connection.rs` | In-memory ownership and reservation state for MCP-opened saved-device sessions: per-client concurrent caps, pending-open slots, desktop connect handoff, ownership checks and reconnect replacement; cleaned when sessions end or the app exits |
| `src-tauri/src/mcp_clients.rs` | Named MCP clients: local `mcp-clients.json` store of salted SHA-256 token hashes, names and permissions (terminal tools plus opt-in lifecycle tools, all off by default); create, regenerate, update and revoke; legacy default token maps to a client with the original four tools |
| `src-tauri/src/agent_policy.rs` / `agent_policy/policy_v2.rs` / `agent_policy/classify.rs` | Fail-closed `agent.md` parser and evaluator for version 1 and version 2 policies, including the optional `connections` lifecycle section, command capability classification and explainable decisions |
| `src-tauri/src/agent_policy_editor.rs` | Policy presets, version 1 migration preview and offline policy simulator (no writes or execution) |
| `src-tauri/src/agent_scope.rs` | Local device/folder restriction store (`agent-scope.json`) including optional local `connections` grants, strictest-verdict chain evaluation and live session sharing IPC |
| `src-tauri/src/agent_usage.rs` | Local provider usage accounting (`agent-usage.json`), spending gate and pause/increase state (`agent-spend.json`) |
| `src-tauri/src/agent/gate.rs` | Version 2 runtime gates: tool/command/session/MCP decisions, approval lifetimes, limits, and the output privacy pipeline |
| `src-tauri/src/ssh.rs` | Core session logic: `Endpoint`, `validate_endpoint`, `start_session`, `start_network_session`, `start_serial_session`, `spawn_pty`, `classify_host_key_trial`, `send_output`, `DebugStream` |
| `src-tauri/src/askpass.rs` | Local token-authenticated helper attached to saved-login and manual terminal sessions and the File transfer channel: binds `SSH_ASKPASS`, `SSH_ASKPASS_REQUIRE=force`, answers the saved-login password prompt (exact `user@host's password:` or `(user@host) Password:` PAM form only) over TCP (`SUNGRAZER_ASKPASS_PORT`), delegates host-key confirmation to the app host-key dialog, and forwards manual session and transfer prompts (password, key passphrase, keyboard-interactive) to the in-app sign-in dialog through the backend prompt event and answer command; responses go only to the askpass helper |
| `src-tauri/src/vault.rs` | Shared credential vault: `Vault::new(dir)`, `read/resolve/import_login/save/remove/prune`, legacy service `com.spawninsane.sungrazer-ssh.vault` |
| `src-tauri/src/profiles.rs` | `Profile`, `Profiles` (JSON store), folder-grouped device tree, import/export/backup, references tracking |
| `src-tauri/src/known_hosts.rs` | Parses/edits `~/.ssh/known_hosts` (one entry per line, `hashed` flag for `|1|…` format) |
| `src-tauri/src/settings_export.rs` | Decodes `03:`/`02:` hex secrets via bcrypt‑pbkdf + AES‑256‑CBC, decrypts into OS credential store |
| `src-tauri/src/exports.rs` | Printable transcripts (`sungrazer-ssh-transcript-*.html`), printable page handling |
| `src-tauri/src/cipher.rs` | Parses OpenSSH `-v -E` `debug1:` telemetry (display-only, not trustworthy attestation) for the status bar badge and readiness observations |
| `src-tauri/src/device_backup.rs` | Version‑1 plain backup, version‑2 encrypted backup (saved logins), version‑3 encrypted backup (adds the AI agent block), AES‑256‑CBC + HMAC‑SHA256 + bcrypt KDF, `WRONG_PASSPHRASE` rejection |
| `src-tauri/src/sync.rs` / `sync_transport.rs` | Optional encrypted sync: transports, merge, backups, conflicts, and `sync_*` / `workspace_sync_*` IPC commands |
| `src-tauri/src/sync_model.rs` / `sync_crypto.rs` | Sync document format (version 4; versions 1–3 remain readable), `includeCredentials`/`includeAgent` flags bound into the v3 wrap AAD, record kinds (device, credential, workspace, agent, tombstone), XChaCha20-Poly1305 sealing and Argon2id key wraps |
| `src-tauri/src/sync_workspace.rs` | Workspace settings store (`workspace-sync.json`), fixed logical workspace keys, UTF-8 JSON validation up to 384 KiB |
| `src-tauri/src/telnet.rs` | Telnet negotiation codec (`TelnetCodec`) for RFC‑854 option negotiation |
| `src-tauri/src/sftp.rs` | File transfer channel: `ssh -s … sftp` over pipes, SFTP v3 client, browse/queue/edit IPC commands (`sftp_*`) |
| `src-tauri/capabilities/default.json` | Main-window Tauri capability: Tauri event listen/unlisten only (session and transfer sign-in prompts and sync progress) |
| `src-tauri/src/logging.rs` | Per-session log writers (`LogWriter`), stamped filenames, redacted credential values |
| `src-tauri/src/updates.rs` | In-place signed releases: `manifest_endpoint()`, `check_for_update()`, `install_update()`, `restart_app()` |
| `src/main.ts` / `src/workspace.ts` | Webview preferences in `localStorage` — `keys.settings` (`sungrazer-ssh-terminal-v1`), `keys.snapshots`, `keys.notes`, `keys.reopen`, `keys.defaults`, `keys.deviceLibrary`, `keys.sidebar`, `keys.appTheme`, `keys.appAccent`, `keys.ui`, `keys.keywords`, `keys.updates`, `keys.shortcuts`, `keys.customSchemes`, `keys.commands`, `keys.commandDock`, `keys.buttonBar`, `keys.commandHistory` |
| `src/workspace-sync.ts` | Mirrors every syncable `localStorage` key to the backend `workspace-sync.json` store, hydrates before the UI reads settings, and applies remote workspace settings live; strips the local terminal `backgroundImage` and snapshot `credentialId` references and preserves each computer's local values on apply |
| `src/desktop.ts` | Webview preferences in `localStorage`, `invoke` wrappers for `start_session`, `write_session`, `resize_session`, `close_session`, `set_session_logging`, and the `sftp_*` file transfer commands |
| `src/mcp-settings.ts` | MCP Server settings section in the Settings rail (its own section immediately after AI Agent): enable checkbox, port (default 47125), Save MCP settings, status line, copy HTTP and stdio client config, regenerate token |
| `src/markdown.ts` | Dependency-free sanitized Markdown renderer for AI agent replies (escaping, fences, lists, tables, blockquotes, emphasis, links restricted to http/https, images as links) |
| `src-tauri/src/external_links.rs` | `open_external_url` command: validates an http/https link target and hands it to the system browser via the opener plugin |
| `src/transfer-panel.ts` / `src/transfer-queue.ts` | File transfer pane UI bound to the active SSH/SFTP session, remote-edit polling and dialogs, and the pure transfer queue model |

## Session spawn, output, and input

1. **`start_session(...)`**: resolves the endpoint (host/port/username), validates via `Endpoint::validated()`, resolves any explicit post-quantum key-exchange and ML-DSA host-signature policy for that destination with `ssh -G` via `post_quantum` (the client's effective view for that destination, on SSH and SFTP, and the same host-signature policy on File transfer), and attaches the askpass broker with the host-key dialog. A saved-login session builds the SSH command with `-o StrictHostKeyChecking=ask … PasswordAuthentication=yes … PreferredAuthentications=password,keyboard-interactive … BatchMode=no … ControlPath=none …` and answers only the expected direct password prompt or its exact `(user@host) Password:` PAM form (other keyboard-interactive challenges are refused); a manual SSH/SFTP terminal session keeps the endpoint's OpenSSH options and forwards password, key-passphrase, and keyboard-interactive prompts to the in-app sign-in dialog. Both set `TERM=xterm-256color`, env `SSH_ASKPASS=<binary>`, `SSH_ASKPASS_REQUIRE=force`, remove `SSH_ASKPASS_PROMPT`, then call `start_process(...)`.
2. **`start_process(...)`**: enforces session limit (<16), spawns PTY via `native_pty_system().openpty(size)`, inserts `{id}` into the `Sessions` map, launches `spawn_pty(command, size, askpass)`.
3. **`spawn_pty`**: creates a PTY pair, spawns `command.get_argv()[0]` (e.g. `ssh -p 22 -J jump_host -tt -v …`), pipes stdout to a reader thread feeding `Chunk::Data`, drops the slave after spawn.
4. **Legacy fallback**: if the first probe finds only legacy host keys, kills the modern child, re-runs with `legacy=true` (adds `+ssh-rsa`). Servers offering modern algorithms are never downgraded.
5. **Command building** (`command_with_vault`): adds `-o` flags for authentication modes, compression, forwards, keepalive, X11, SOCKS, exit-on-forward-failure. Vault sessions pass `-o StrictHostKeyChecking=ask -o PasswordAuthentication=yes -o KbdInteractiveAuthentication=yes -o PubkeyAuthentication=no -o PreferredAuthentications=password,keyboard-interactive -o NumberOfPasswordPrompts=1 -o BatchMode=no -o ControlMaster=no -o ControlPath=none -o PermitLocalCommand=no -o ProxyCommand=none -o ProxyJump=none`; the askpass broker answers only the exact direct password prompt or its `(user@host) Password:` PAM form and refuses every other keyboard-interactive challenge.
6. **Output pipeline**: pump thread feeds `DebugStream` → `send_output()` → `SessionEvent::Output { data }` → `sink.send(...)` → waiter thread sends `SessionEvent::Exit { status }` when the child exits.
7. **Input**: `write_session(state, id, bytes)` spawns a blocking thread that writes `bytes` to the session writer (max 16 KB per call).

## Askpass / Vault injection

- **Askpass** (`src-tauri/src/askpass.rs`): binds a local TCP listener on port `SUNGRAZER_ASKPASS_PORT`, sends a random UUID token, then the expected prompt `username@host's password:` (or its exact `(user@host) Password:` PAM form), waits for correct password, then asks host-key confirmation via `confirm_host_key`. Both saved-login sessions and manual SSH/SFTP terminal sessions attach it (manual sessions and File transfer forward password, key-passphrase, and keyboard-interactive prompts through the backend prompt event to the in-app sign-in dialog and answer through the matching command; host-key confirmation goes to the app host-key dialog). Uses `Zeroizing<String>` so the token never appears in memory logs.
- **Vault** (`src-tauri/src/vault.rs`): `Vault::new(dir)` creates `dir/credentials.json` plus `credentials.lock`. Entries keyed by UUID, stored as JSON with fields `id, name, username, scope, import_source, import_key`. Legacy service `com.spawninsane.sungrazer-ssh.vault` is adopted on first read. `resolve(id)` returns `(username, password)` reading from keyring (`SERVICE` or `LEGACY_SERVICE`); `import_login(...)` upserts; `save(...)` persists the encrypted payload; `export_credentials(...)` exports shared vault entries plus referenced session logins.

## Data storage per OS

| Layer | Path | Description |
|---|---|---|
| Config / app data dir | `SUNGRAZER_SSH_CONFIG_DIR` override or per-OS base joined with identifier `dev.sungrazer.ssh`: Windows `%APPDATA%\dev.sungrazer.ssh`, macOS `$HOME/Library/Application Support/dev.sungrazer.ssh`, Linux `$XDG_DATA_HOME/dev.sungrazer.ssh` or `~/.local/share/dev.sungrazer.ssh` | Holds `profiles.json`, `settings.json`, `snapshots`, `logs/` subdirectory, `credentials.lock` |
| Device library | `<config_dir>/profiles.json` | Device definitions: `name, group, protocol, host, username, port, credentialId, options`; groups map to subfolders |
| Diagnostic log | `<config_dir>/logs/sungrazer.log` (`CURRENT_FILE`) | Size-rotated (1 MB limit, 5 archives) app log |
| Debug mode preference | `<config_dir>/logs/diagnostics.json` | Per-installation `{ "debug": true\|false }` choice; never synced |
| Session logs | `<config_dir>/logs/` (via `app_log_dir()`) | `sungrazer-ssh-session-{YYYYMMDD-HHMMSS}.log` or `sungrazer-ssh-{host}-{YYYYMMDD-HHMMSS}.log` |
| MCP config | `<config_dir>/mcp.json` | Optional loopback MCP server settings: `{version, enabled, port}` only; the default random 64-hex bearer token lives in the OS credential store under `dev.sungrazer.ssh.mcp` |
| MCP clients | `<config_dir>/mcp-clients.json` | Named MCP client identities and permissions (terminal tools and opt-in saved-device lifecycle tools) with salted SHA-256 token hashes only; local-only, never synced or exported |
| Agent local policy and usage | `<config_dir>/agent-scope.json`, `<config_dir>/agent-usage.json`, `<config_dir>/agent-spend.json` | Local device/folder restriction policies and optional connection grants, persisted UTC day/month usage totals, and pause/critical-confirm/budget increases; local-only and never synced or exported |
| Vault | `<config_dir>/credentials.json` | `Vault.file = directory.join("credentials.json")`; service `dev.sungrazer.ssh.vault` |
| Workspace sync store | `<config_dir>/workspace-sync.json` | Local plaintext mirror of synced workspace settings (`terminal`, `snapshots`, `notes`, `connection-defaults`, `device-library`, `sidebar`, `app-theme`, `app-accent`, `ui-appearance`, `keywords`, `updates`, `shortcuts`, `custom-schemes`, `commands`, `command-dock`, `button-bar`, `command-history`); hydrated into `localStorage` on startup and never uploaded in plaintext |
| Sync backups / conflicts | `<config_dir>/sync/backups/`, `<config_dir>/sync/conflicts/` | Pre-apply copies of `profiles.json`, `credentials.json`, `workspace-sync.json`, `agent.json`, `agent.md`, and `agent.pending.md` (ten kept); losing local edits archived encrypted under the sync key (fifty kept) |
| Known hosts | `~/.ssh/known_hosts` (absolute path from `path()`) | One entry per line: `host,key_type,key`, hashed flag for `|1|…` format |
| Device backups | User-chosen export target folder | Version‑1 plain JSON; version‑2 encrypted JSON (saved logins); version‑3 encrypted JSON (adds the AI agent block); `export_backup(path, filter)` in `profiles.rs` |
| LocalStorage (web view) | `sungrazer-ssh-terminal-v1`, `sungrazer-ssh-snapshots-v1`, `sungrazer-ssh-notes-v1`, `sungrazer-ssh-reopen-devices-v1`, `sungrazer-ssh-connection-defaults-v1`, `sungrazer-ssh-device-library-v1`, `sungrazer-ssh-sidebar-v1`, `sungrazer-ssh-app-theme-v1`, `sungrazer-ssh-app-accent-v1`, `sungrazer-ssh-ui-appearance-v1`, `sungrazer-ssh-keywords-v1`, `sungrazer-ssh-updates-v1`, `sungrazer-ssh-shortcuts-v1`, `sungrazer-ssh-custom-schemes-v1`, `sungrazer-ssh-commands-v1`, `sungrazer-ssh-command-dock-v1`, `sungrazer-ssh-button-bar-v1`, `sungrazer-ssh-command-history-v1` | Persisted UI state: settings, snapshots, notes, connection defaults, device library, sidebar, appearance, keywords, updates, shortcuts, custom schemes, commands, Command Dock, button bar, command history. All except `sungrazer-ssh-reopen-devices-v1` are mirrored to `workspace-sync.json` and synced as workspace records when Sync is on; the terminal background image stays local |

## Tauri capabilities & CSP

The app defines **only** a CSP in `tauri.conf.json > app.security.csp`:

```css
default-src 'self';
script-src 'self';
style-src 'self' 'unsafe-inline';
img-src 'self' data:;
connect-src 'self' ipc: http://ipc.localhost;
frame-src 'none';
object-src 'none';
base-uri 'none'
```

No explicit capability declarations exist; all plugin invocations (dialog, opener, updater) happen from the Rust side via `invoke_handler!` and `setup`, so they are not exposed to the webview. The updater plugin's `pubkey` (`dW50cnVzdGVk...`) signs installers; the private key lives only as a repository secret (`TAURI_SIGNING_PRIVATE_KEY`).

## Update mechanism

- Endpoints published by `updates.rs`: `manifest_endpoint(tag)` → `https://github.com/SpawnInsane/sungrazer-ssh/releases/download/{tag}/latest.json`. The updater plugin verifies the downloaded installer's signature against the embedded minisign public key before execution.
- Each release publishes a signed `latest.json` manifest alongside assets. Flow: `check_for_update` → `open_release_page` → `install_update` → user confirmation → download → verify manifest → execute.
- In-place updates require operator confirmation in the updates dialog; after confirmation the signed installer is fetched over HTTPS and verified against the compiled public key.

## Build / test commands

```sh
npm ci
npm run check          # tsc --noEmit
npm test               # vitest run
npm run build          # check + vite build

cd src-tauri && cargo test   # unit + integration tests; tests requiring a running Secret Service (dbus) may need to be skipped on headless Linux

npm run tauri build      # produces dist/
npm run dev             # Vite on 127.0.0.1:1420 (or SUNGRAZER_DEV_PORT)
```


## IPC command surface

The following functions are registered via `invoke_handler!` in `src-tauri/src/main.rs`:

| Function | Category |
|---|---|
| `profiles::list_profiles` | Profile management |
| `profiles::rename_profile_folder` | Profile folder rename |
| `profiles::move_profile_entries` | Move profile entries between folders |
| `profiles::delete_profile_folders` | Delete profile folders |
| `profiles::save_profile` | Persist profile JSON |
| `profiles::update_profiles` | Update profile fields |
| `profiles::delete_profile` | Delete a single profile |
| `profiles::import_profiles` | Import profiles from another source |
| `vault::list_credentials` | List vault credentials |
| `vault::save_credential` | Save credential to vault |
| `vault::delete_credential` | Remove credential from vault |
| `sync::sync_status` / `sync_setup` / `sync_now` / `sync_disconnect` / `sync_pick_folder` | Configure, run, disconnect, and report status for encrypted sync |
| `sync::workspace_sync_bootstrap` | Hydrate the local workspace store from `localStorage` at startup |
| `sync::workspace_sync_update` | Record local workspace setting changes and deletions for the next sync |
| `sync::workspace_sync_snapshot` | Read the managed workspace settings snapshot for live apply |
| `settings_export::import_settings_logins` | Export settings logins |
| `device_backup::export_device_backup` | Export device backup |
| `device_backup::import_backup_credentials` | Import backups into vault |
| `exports::save_text` | Printable text export |
| `exports::open_printable` | Open printable page |
| `clipboard::read_clipboard_text` | Read clipboard text |
| `known_hosts::list_known_hosts` | List known hosts |
| `known_hosts::remove_known_host` | Remove a known host entry |
| `post_quantum::ssh_capabilities` | Probe system SSH for PQ support |
| `ssh::validate_endpoint` | Validate endpoint URL/port/username |
| `ssh::start_session` | Start a session (PTY + child process) |
| `ssh::start_network_session` | Start network-only session (Telnet/TCP/raw) |
| `ssh::list_serial_ports` | List available serial ports |
| `ssh::start_serial_session` | Start a serial console session |
| `ssh::write_session` | Write input bytes to session writer |
| `ssh::resize_session` | Resize PTY window |
| `ssh::close_session` | Close session and clean up |
| `ssh::set_session_logging` | Configure per-session logging level |
| `diagnostics::diagnostic_log` | Log diagnostic events |
| `diagnostics::reveal_diagnostic_log` | Reveal logged diagnostics |
| `diagnostics::log_ui_error` | Log UI errors |
| `diagnostics::set_debug_logging` | Enable or disable Debug mode and return the log info |
| `diagnostics::log_ui_debug` | Forward a front-end DEBUG record when Debug mode is on |
| `updates::check_for_update` | Check for newer release |
| `updates::open_release_page` | Open release page in browser |
| `updates::open_issue_page` | Open issue tracker page |
| `updates::install_update` | Install update installer |
| `updates::restart_app` | Restart app on update |

## Release flow

Changes flow `develop` → `pre-release` → `main`. Commits must be **signed**; force pushes are rejected. Branch flow enforced by CI (`ai-review.yml` triggers an **AI review** when the `OPENROUTER_API_KEY` repo secret is set; blocking findings arrive as **changes requested** and fail the required `AI review` check). Releasable paths counted by `.github/scripts/detect-program-changes.cjs` (everything except frontend/Rust/build inputs counts as program change). `RELEASE_SYNC_TOKEN` and `RELEASE_GPG_KEY` push version commits; `TAURI_SIGNING_PRIVATE_KEY` signs installers. Conventional commits (`fix:`, `feat:`) compute the next version; the project never auto-bumps to a new major version — a major release requires an explicit maintainer request. `body.md` notes accumulate between `pre-release` and `main` merges.

## Relative links

- [Security model](security.md) — credential store, export encryption, host keys, PQ exchange.
- [Guide for AI agents](ai-agents.md) — invariants, repository map, safe commands, machine-readable entry points.
- Repository: https://github.com/SpawnInsane/sungrazer-ssh/blob/develop/src-tauri/src/*.rs, tauri.conf.json, README.md, AGENTS.md, RELEASES.md.
