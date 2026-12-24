---
title: Architecture
description: Technical reference for the Sungrazer SSH desktop client (Tauri 2 + Rust + TypeScript + xterm.js), covering data flow, module map, session lifecycle, credential store, update signing, and build/test flow.
order: 50
section: Reference
---

## High-level data flow

Sungrazer SSH is a Tauri 2 desktop app. It delegates **SSH and SFTP** sessions to the system OpenSSH binaries (`ssh` and `sftp`) and implements **Telnet, raw TCP, and serial** consoles in Rust; the frontend is an xterm.js webview (Vite dev server at `http://127.0.0.1:1420`, bundled in production) and the backend is Rust with Tauri IPC channels. Credentials live in the operating system's native credential store (Keychain / Credential Manager / Secret Service), while device backups can be AES‑256‑CBC encrypted with bcrypt‑pbkdf passphrase derivation. Post‑quantum hybrid key exchange (`mlkem768x25519-sha256`, `sntrup761x25519-sha512`) is negotiated per device via `KexAlgorithms`.

```text
[Web UI] (main.ts / workspace.ts)
    └─→ Tauri IPC Channel<SessionEvent>
            └─→ Rust handler (main.rs invoke_handler)
                 ├─ start_session() → spawn_pty()
                 │       ├─ OpenSSH ssh / sftp child process in a PTY
                 │       ├─ Telnet, raw TCP and serial handled by Rust codecs (no child process)
                 │       ├─ stream bytes via mpsc output channel
                 │       ├─ send_output() → SessionEvent::Output (base64 bytes)
                 │       └─ pump thread → xterm.js transcript viewer
                 └─→ write_session() / resize_session() / close_session()
```

Terminal output is captured in a background thread (`ssh-output`), chunked into `Chunk::Data` messages, forwarded through an MPSC receiver, and sent as `SessionEvent::Output { data: STANDARD.encode(bytes) }`. Input bytes are written directly to the session writer via `write_session()`. Resizing updates the terminal window size via `master.resize(cols, rows)` and re-frames the Telnet codec. Host-key verification prompts appear in the dialog before any password is sent.

## Module map

| File | Responsibility |
|---|---|
| `src/main.rs` | App bootstrap, Tauri builder, event listeners, handler registration |
| `src/cli.rs` | Headless CLI (`--list-sessions`, `--export`, `--import`, `--help`, `--version`), `config_dir()`, `run_from_args()` |
| `src/ssh.rs` | Core session logic: `Endpoint`, `validate_endpoint`, `start_session`, `start_network_session`, `start_serial_session`, `spawn_pty`, `classify_host_key_trial`, `send_output`, `DebugStream` |
| `src/askpass.rs` | Local token-auth helper: binds `SSH_ASKPASS`, `SSH_ASKPASS_REQUIRE=force`, token-based password prompt over TCP (`SUNGRAZER_ASKPASS_PORT`) |
| `src/vault.rs` | Shared credential vault: `Vault::new(dir)`, `read/resolve/import_login/save/remove/prune`, legacy service `com.spawninsane.sungrazer-ssh.vault` |
| `profiles.rs` | `Profile`, `Profiles` (JSON store), folder-grouped device tree, import/export/backup, references tracking |
| `src/known_hosts.rs` | Parses/edits `~/.ssh/known_hosts` (one entry per line, `hashed` flag for `|1|…` format) |
| `src/settings_export.rs` | Decodes `03:`/`02:` hex secrets via bcrypt‑pbkdf + AES‑256‑CBC, decrypts into OS credential store |
| `src/exports.rs` | Printable transcripts (`sungrazer-ssh-transcript-*.html`), printable page handling |
| `src/cipher.rs` | `parse_debug_cipher()` extracts negotiated algorithms from OpenSSH `-v -E` logs → status bar badge |
| `src-tauri/src/desktop.ts` → `src/workspace.ts` | Webview preferences in `localStorage`: `keys.settings`, `keys.defaults`, `keys.snapshots`, sidebar state, shortcuts |
| `src/device_backup.rs` | Version‑1 plain backup, version‑2 encrypted backup (AES‑256‑CBC + HMAC‑SHA256 + bcrypt KDF), `WRONG_PASSPHRASE` rejection |
| `src/telnet.rs` | Telnet negotiation codec (`TelnetCodec`) for RFC‑854 option negotiation |
| `src/logging.rs` | Per-session log writers (`LogWriter`), stamped filenames, redacted credential values |
| `src/session-cipher.ts` | `describeCipher()` displays cipher/MAC/kex/host-key in the status bar |
| `src/updates.rs` | In-place signed releases: `manifest_endpoint()`, `check_for_update()`, `install_update()`, `restart_app()` |

## Session spawn, output, and input

1. **`start_session(...)`**: resolves the endpoint (host/port/username), validates via `Endpoint::validated()`, probes post-quantum policy via `post_quantum::capabilities()`, opens host-key dialog when `use_vault` and a saved login exist, builds command with `-o StrictHostKeyChecking=ask … PasswordAuthentication=yes … PreferredAuthentications=password … BatchMode=no … ControlPath=none …`, sets `TERM=xterm-256color`, env `SSH_ASKPASS=<binary>`, `SSH_ASKPASS_REQUIRE=force`, removes `SSH_ASKPASS_PROMPT`, then calls `start_process(...)`.
2. **`start_process(...)`**: enforces session limit (<16), spawns PTY via `native_pty_system().openpty(size)`, inserts `{id}` into the `Sessions` map, launches `spawn_pty(command, size, askpass)`.
3. **`spawn_pty`**: creates a PTY pair, spawns `command.get_argv()[0]` (e.g. `ssh -p 22 -J jump_host -tt -v …`), pipes stdout to a reader thread feeding `Chunk::Data`, drops the slave after spawn.
4. **Legacy fallback**: if the first probe finds only legacy host keys, kills the modern child, re-runs with `legacy=true` (adds `+ssh-rsa`). Servers offering modern algorithms are never downgraded.
5. **Command building** (`command_with_vault`): adds `-o` flags for authentication modes, compression, forwards, keepalive, X11, SOCKS, exit-on-forward-failure. Vault sessions pass `-o StrictHostKeyChecking=ask -o PasswordAuthentication=yes -o KbdInteractiveAuthentication=no -o PubkeyAuthentication=no -o PreferredAuthentications=password -o NumberOfPasswordPrompts=1 -o BatchMode=no -o ControlMaster=no -o ControlPath=none -o PermitLocalCommand=no -o ProxyCommand=none -o ProxyJump=none`.
6. **Output pipeline**: pump thread feeds `DebugStream` → `send_output()` → `SessionEvent::Output { data }` → `sink.send(...)` → waiter thread sends `SessionEvent::Exit { status }` when the child exits.
7. **Input**: `write_session(state, id, bytes)` spawns a blocking thread that writes `bytes` to the session writer (max 16 KB per call).

## Askpass / Vault injection

- **Askpass** (`src/askpass.rs`): binds a local TCP listener on port `SUNGRAZER_ASKPASS_PORT`, sends a random UUID token, then the expected prompt `username@host's password:`, waits for correct password, then asks host-key confirmation via `confirm_host_key`. Uses `Zeroizing<String>` so the token never appears in memory logs.
- **Vault** (`src/vault.rs`): `Vault::new(dir)` creates `dir/credentials.json` plus `credentials.lock`. Entries keyed by UUID, stored as JSON with fields `id, name, username, scope, import_source, import_key`. Legacy service `com.spawninsane.sungrazer-ssh.vault` is adopted on first read. `resolve(id)` returns `(username, password)` reading from keyring (`SERVICE` or `LEGACY_SERVICE`); `import_login(...)` upserts; `save(...)` persists the encrypted payload; `export_credentials(...)` exports shared vault entries plus referenced session logins.

## Data storage per OS

| Layer | Path | Description |
|---|---|---|
| Config / app data dir | `SUNGRAZER_SSH_CONFIG_DIR` override or per-OS base joined with identifier `dev.sungrazer.ssh`: Windows `%APPDATA%\dev.sungrazer.ssh`, macOS `$HOME/Library/Application Support/dev.sungrazer.ssh`, Linux `$XDG_DATA_HOME/dev.sungrazer.ssh` or `~/.local/share/dev.sungrazer.ssh` | Holds `profiles.json`, `credentials.json`, `credentials.lock`, and the `logs` subdirectory |
| Webview preferences | Tauri webview `localStorage` (not under the config dir) | Terminal settings, snapshots, notes, reopen list, connection defaults, keywords, updates, shortcuts — keys from `src/workspace.ts` (`sungrazer-ssh-*-v1`) |
| Device library | `<config_dir>/profiles.json` | Device definitions: `name, group, protocol, host, username, port, credentialId, options`; groups map to subfolders |
| Diagnostic log | `<config_dir>/logs/sungrazer.log` (`CURRENT_FILE`) | Size-rotated (1 MB limit, 5 archives) app log |
| Session logs | `<config_dir>/logs/` (via `app_log_dir()`) | `sungrazer-ssh-session-{YYYYMMDD-HHMMSS}.log` or `sungrazer-ssh-{host}-{YYYYMMDD-HHMMSS}.log` |
| Vault | `<config_dir>/credentials.json` | `Vault.file = directory.join("credentials.json")`; service `dev.sungrazer.ssh.vault` |
| Known hosts | `~/.ssh/known_hosts` (absolute path from `path()`) | One entry per line: `host,key_type,key`, hashed flag for `|1|…` format |
| Device backups | User-chosen export target folder | Version‑1 plain JSON; version‑2 encrypted JSON; `export_backup(path, filter)` in `profiles.rs` |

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

No explicit capability declarations exist; all plugin invocations (dialog, opener, updater) happen from the Rust side via `invoke_handler!` and `setup`, so they are not exposed to the webview. Plugins carry their own private keys: the updater plugin's `pubkey` (`dW50cnVzdGVk...`) signs installers; the private key lives only as a repository secret (`TAURI_SIGNING_PRIVATE_KEY`).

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

cd src-tauri && cargo test   # unit + integration tests; tests requiring a running
                             # Secret Service may need to be skipped on headless Linux

npm run tauri build      # produces dist/
npm run dev             # vite --host 127.0.0.1:1420 --strictPort
```

## Release flow

Changes flow `develop` → `pre-release` → `main`. Commits must be **signed**; force pushes are rejected. Branch flow enforced by CI (`ai-review.yml` triggers an **AI review** when the `OPENROUTER_API_KEY` repo secret is set). Releasable paths counted by `.github/scripts/detect-program-changes.cjs`. `RELEASE_SYNC_TOKEN` and `RELEASE_GPG_KEY` push version commits; `TAURI_SIGNING_PRIVATE_KEY` signs installers.

## Relative links

- [Security model](security.md) — credential store, export encryption, host keys, PQ exchange.
- [Guide for AI agents](ai-agents.md) — invariants, repository map, safe commands, machine-readable entry points.
- Repository: https://github.com/SpawnInsane/sungrazer-ssh/blob/develop/src-tauri/src/*.rs, tauri.conf.json, README.md, AGENTS.md, RELEASES.md.
