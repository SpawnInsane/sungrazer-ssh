---
title: Guide for AI agents
description: A machine-oriented operating guide for AI agents working with Sungrazer SSH, covering invariants, commands, data locations, and safe-change checklists.
order: 60
section: Reference
---

Sungrazer SSH is a Tauri 2 desktop client for SSH, SFTP, Telnet, raw TCP, and serial consoles, with a Rust backend and TypeScript frontend. It manages a device library of saved connections and operates across Windows, macOS, and Linux. The project follows conventional commits, GPG-signed commits, signed installers, and a three-branch flow (develop → pre-release → main). AI agents must treat the repository as the single source of truth for all behaviour, configuration, and automation.

## Canonical sources of truth

- `README.md` — installation, configuration, usage, operator guidance
- `AGENTS.md` — repository instructions for AI agents
- `SECURITY.md` — credential handling, trust boundaries, vulnerability reporting
- `body.md` — release-note accumulation
- `roadmap.json` — source of truth for the public roadmap, generated into `ROADMAP.md` and `docs-site/content/roadmap.md`
- `llms.txt` and `llms-full.txt` — site-published machine-readable docs at `https://docs.sungrazer.dev`
- Raw markdown under `https://docs.sungrazer.dev/content/<page>.md` for every published page

## Repository map

| Path | Purpose |
|---|---|
| `docs-site/content/` | Published Markdown pages (agent.md, ai-agents.md, architecture.md, changelog.md, contributing.md, cli.md, devices.md, getting-started.md, index.md, roadmap.md, security.md, sessions.md, troubleshooting.md) |
| `src/` | TypeScript frontend source + `*.test.ts` unit tests |
| `src-tauri/` | Rust backend (Cargo.toml, cli.rs, vault.rs, ssh.rs, diagnostics.rs, mcp.rs, etc.) |
| `.github/workflows/` | CI: `ai-review.yml`, `branch-flow.yml`, `build-installers.yml`, `bumpversion.yml`, `codeql.yml`, `crypto-bridge-tests.yml`, `deploy-website.yml`, `pre-release.yml`, `pr-ci.yml`, `sync-release-version.yml`, `website.yml` |
| `.github/scripts/` | `detect-program-changes.cjs`, `check-branch-flow.sh`, release automation helpers |
| `.github/actions/sign-commits` | GPG-signing action imported from `RELEASE_GPG_KEY` secret |
| `renovate.json` | Dependency update config for npm, Cargo, and GitHub Actions (base branch: `develop`; the only dependency-update automation) |
| `body.md` | Release notes, accumulated between merges from `pre-release` into `main` |
| `package.json` / `tsconfig.json` / `vitest.config.ts` | Tooling config |

PR CI (`.github/workflows/pr-ci.yml`) is read-only and runs the frontend, Rust sync, sync-server, and docs jobs selected from the complete pull request diff, running every affected job for mixed changes and falling back to all jobs when selection fails. Draft pull requests defer Rust checks until marked ready for review. The docs job includes the website checks, and `.github/workflows/website.yml` is manual-dispatch only. Crypto bridge tests are path-filtered to relevant native, update, signing, and shared build inputs, defer their platform matrix on draft pull requests, and always run all three platforms for manual or prerelease calls.

## Hard invariants and constraints an agent must respect

| Invariant | Detail |
|---|---|
| **Saved passwords never stored in device library** | Passwords exist only in the OS credential store (Keychain on macOS, Credential Manager on Windows, Secret Service on Linux). Device exports omit passwords by default. |
| **Sync destination changes drop the local saved-login binding** | A synced device update that changes host, port, protocol, username, jump host, identity file, or certificate file clears the local `credentialId`; cosmetic updates such as renaming keep it (`src-tauri/src/profiles.rs`). |
| **Synced logon automation never arms a device** | A synced device record cannot enable logon automation: new or changed actions, or actions for a changed destination, are stored disabled, the enabled flag is never synced, and only an existing local enabled state with the same destination and actions is kept (`src-tauri/src/profiles.rs`, `src-tauri/src/ssh.rs`). |
| **Synced workspace settings are untrusted and never arm automation** | Workspace records travel encrypted with devices and logins; decrypted payloads must be valid UTF-8 JSON within 384 KiB and keyed to a fixed workspace id, and frontend consumers still treat them as untrusted input. Synced Command Dock entries with Run Script, Launch Application, or Credentials references are operator-initiated and never run automatically (`src-tauri/src/sync_workspace.rs`, `src/workspace-sync.ts`). |
| **Exports redact by default; passphrase >= 8 chars required for saved logins and AI agent settings** | `--export` never includes passwords, vault references, or agent settings. The desktop export dialog includes saved logins only when **Include passwords and saved logins** is checked and agent settings only when **Include AI agent settings and API keys** is checked; ticking either requires a passphrase >= 8 chars (`bcrypt-pbkdf` + `AES-256-CBC` + `HMAC-SHA256`). A backup that carries an agent block is version 3, and older readers (the CLI and earlier builds) reject version 3 instead of dropping data. |
| **Agent settings and keys travel only opt-in; synced policy never arms itself** | Sync and backups include agent settings only through separate default-off checkboxes; the sync choice is fixed at creation and authenticated into the key-wrap AAD (`includeAgent` with `includeCredentials`), and a join mismatch is refused. Pulled keys go only to the OS credential store. A synced `agent.md` policy block different from the locally approved one is held pending and the agent refuses to run until the operator confirms it in Settings; conversations and transcripts never travel. Local scoped policies (`agent-scope.json`), MCP client records (`mcp-clients.json`), usage/spending data (`agent-usage.json`, `agent-spend.json`), live session sharing and the policy decision audit are never synced or exported. |
| **Agent policies fail closed; local scopes only restrict** | `agent.md` frontmatter is parsed strictly in Rust; version 1 keeps legacy rules and version 2 validates tools, capabilities, commands, sessions, approvals, limits, privacy, MCP, optional `connections` lifecycle grants, audit and usage. Device/folder policies are local restriction layers evaluated outermost folder → device; the strictest verdict wins, invalid local policies fail closed, and a local policy cannot relax the global policy. Saved-device MCP lifecycle also requires an explicit local `connections` grant and denies every omitted action. Unclassified commands and unknown platforms never auto-run in v2. |
| **Agent surfaces require explicit session sharing; approvals never cross surfaces** | Live SSH sessions default to unshared for both the built-in agent and MCP; attaching to the built-in agent shares only the built-in surface, and MCP needs its own explicit share for discovery and every session tool call. Turning a share off revokes grants and pending approvals. Approval grants are memory-only, bound to surface (and authenticated MCP client), command/tool, session, policy/profile revision and lifetime cap; MCP offers only Run once / Allow for 15 minutes / Deny, and connection lifecycle approvals are one-shot Run once/Deny. MCP-opened sessions are owned in memory by the opening client, hidden from other MCP clients, and can be closed or reconnected only by that client. |
| **MCP saved-device lifecycle is opt-in at every layer** | Each lifecycle tool (`list_devices`, `open_session`, `close_session`, `reconnect_session`) needs the per-client permission (default off, never on the default token), a version 2 `connections` policy allowing the action, and an explicit local folder or device grant; omitted actions deny, local denies win, the lowest concurrent cap wins, and only existing saved SSH devices can be opened. `open_session`/`reconnect_session` always require one-shot approval; ownership and pending slots live only in memory and the per-client cap counts both. |
| **Agent output privacy is heuristic, v2 only** | Redaction/anonymisation/sensitive-output filtering runs in Rust before v2 tool output reaches the model or MCP client. Only loopback provider URLs count as local; LAN and MCP count as leaving the computer. The filter is not a guarantee or DLP control and does not cover terminal display, logs, prompts, instructions or command text. |
| **Agent spending is provider-reported and local; audit is metadata-only** | Usage totals use only provider-reported tokens/costs/headers or exact supported preset budget endpoints; missing values stay unknown, local accounting may differ from billing, MCP harness traffic is not metered, and limits cannot stop spending outside Sungrazer. The bounded local policy decision audit under Settings → AI access records metadata only (no commands or output), rejects `audit.record_output: true`, and is not tamper-evident or compliance-grade. |
| **Never log credential-shaped values** | Diagnostic log redacts `password=`, `passphrase:`, `secret=`, `token=` (case-insensitive) before writing (`src-tauri/src/diagnostics.rs:362-417`). Debug mode adds opt-in DEBUG records through the same redaction, single-line, and 4,000-character pipeline, stored per installation in `logs/diagnostics.json` (not synced); passwords, key material, and terminal output are never logged, and `SUNGRAZER_LOG=off` still disables the log. |
| **PRs target `develop` and never push to `develop`/`pre-release`/`main`** | All changes flow through pull requests against `develop`. Force pushes are rejected; automated dependency updates target `develop` only. |
| **Commits must be signed with GPG** | Required on all three protected branches. Commits are signed via `.github/actions/sign-commits` using `RELEASE_GPG_KEY` repository secret. |
| **Conventional commits** | `fix:`, `feat:`, `chore:` etc. Versioning is automated from Conventional Commits; never mark a commit as breaking to request a major version. |
| **Never let automation pick a major version** | Only the maintainer may create/update `.github/release-major-version`; otherwise the project refuses a new major version via automated versioning. |
| **body.md release-note accumulation rule** | Release notes accumulate in `body.md` for all changes between `pre-release` → `main` merges. Reset only after a `pre-release` → `main` merge, beginning notes for the next cycle. |
| **Update AGENTS.md instructions** | When repository instructions change (branch flow, release automation, screenshot rules, docs conventions), update `AGENTS.md` in the same pull request so agent guidance stays current. |
| **Screenshot refresh rule when UI changes** | Capture at 1440x900 viewport, crop to the element (dialog, panel, or sidebar rail), use demo data only, blur any surviving address/hostname. Refresh every affected image in `docs/media/` and hero.png when any UI control, label, hint, tooltip, colour, icon, layout, or empty/loading/error/warning state changes. |
| **Security-boundary changes update SECURITY.md** | Any change that affects trust boundaries, credential handling, deployment security, or workflow security must update `SECURITY.md` in the same PR. |

## Commands to check, build, and test

| Action | Command |
|---|---|
| Install dependencies | `npm ci` |
| TypeScript type check | `npm run check` |
| Frontend unit tests | `npm test` |
| Build Tauri app | `npm run tauri build` |
| Backend tests (cargo) | `cd src-tauri && cargo test` |
| Backend tests with vault | `cd src-tauri && cargo test` — vault-related tests require an unlocked Secret Service (Linux), Keychain (macOS), or Credential Manager (Windows) to pass. |
| Release gate classifier | `node .github/scripts/detect-program-changes.cjs <changed-paths-file>` |

## Where app data lives per OS

| OS | Default device library path |
|---|---|
| **Windows** | `%APPDATA%\dev.sungrazer.ssh` |
| **macOS** | `~/Library/Application Support/dev.sungrazer.ssh` |
| **Linux (XDG)** | `$XDG_DATA_HOME/dev.sungrazer.ssh` or `~/.local/share/dev.sungrazer.ssh` |

The `SUNGRAZER_SSH_CONFIG_DIR` environment variable points the headless CLI switches (`--list-sessions`, `--export`, `--import`) at another device library. The desktop app always uses its platform application-data directory. Synced workspace settings are mirrored in `workspace-sync.json` in that directory; pre-apply backups live in `sync/backups/` and conflict archives in `sync/conflicts/`.

## Operating the device library headlessly via CLI switches

```sh
# List saved devices
sungrazer-ssh --list-sessions

# Export devices matching a folder pattern, excluding scratch devices
sungrazer-ssh --export devices.json --include 'Lab/*' --exclude '*scratch*'

# Import a previously exported backup (devices only; logins not restored)
sungrazer-ssh --import backup.json
```

### CLI switch reference

| Switch | Purpose |
|---|---|
| `--list-sessions` | Print saved devices in the library. Exits after listing. |
| `--export FILE` | Write JSON backup of saved devices to `FILE`. Never includes saved logins or vault references. |
| `--import FILE` | Read devices from a JSON backup into the library. Does not import saved logins. |
| `--include PATTERN` | Export only matching devices (repeatable; effective only with `--export`). Pattern matches device name, folder, or `folder/name`; supports `*` and `?`. |
| `--exclude PATTERN` | Leave out matching devices (repeatable; effective only with `--export`). |
| `--mcp` | Run the headless stdio MCP bridge to the running desktop app's loopback MCP server (requires the MCP server enabled in the app). |
| `SUNGRAZER_SSH_CONFIG_DIR` | Override default device library path per OS. |

Filters match a device name, folder path, or `folder/name` and support `*` (any sequence) and `?` (single character). Empty patterns or patterns exceeding 120 characters are rejected.

## Safe-change checklist for common tasks

### Add a setting

1. Define the setting in the appropriate Rust struct (for example `src-tauri/src/profiles.rs` for device-stored settings) and expose it over IPC.
2. Add the UI control in the Settings window (TypeScript `src/settings-window.ts`).
3. Document the setting in the relevant `docs-site/content/*.md` page.
4. Run `npm run check && npm test && cargo test`; update `SECURITY.md` if a trust boundary is affected.
5. Add a release-note entry to `body.md`; capture a 1440x900 screenshot cropped to the new control; refresh any affected images per the screenshot refresh rule.

### Add a feature

1. Implement the feature in Rust or TypeScript, adding `#[test]` / `vitest` tests alongside existing `src/*.test.ts` files.
2. Ensure branch flow: create a feature branch from `develop`, open a PR targeting `develop`.
3. Ensure Conventional Commits subject (e.g., `feat: add a serial baud picker`).
4. Ensure GPG-signed commits.
5. Run the full check suite: `npm ci && npm run check && npm test && cargo test`.
6. If the feature touches security boundaries, update `SECURITY.md`.
7. Add a release-note entry to `body.md` and a documentation update to the relevant docs page.
8. Capture UI screenshot at 1440x900, crop to element, demo data only, blur addresses.

### Change UI

1. Modify the TypeScript UI component; update any associated CSS.
2. Verify the change against the screenshot refresh rule — any altered control, label, hint, tooltip, colour, icon, layout, or empty/loading/error/warning state requires a new 1440x900 cropped capture.
3. Run the full check suite.
4. If the change affects security or credential handling, update `SECURITY.md`.
5. Add release-note entry to `body.md`; link to the updated docs page.
6. Ensure branch flow: `develop` → `pre-release` → `main`.

### Change storage (device library format, export version, credential store)

1. Modify the Rust on-disk format or vault integration (`src-tauri/src/device_backup.rs`, `src-tauri/src/vault.rs`).
2. Update the format-version detection logic if needed (v1 = plain JSON; v2 = encrypted credentials block; v3 = adds encrypted agent block).
3. Run `cargo test`; vault tests require an unlocked Secret Service/Keychain/Credential Manager.
4. If the change affects exported backup format, update `SECURITY.md` regarding encryption and passphrase requirements.
5. Add/update docs in `docs-site/content/` for any new format or config dir behaviour.
6. Run the full check suite and add release-note entry to `body.md`.

## Links to other docs pages

- [Architecture](architecture.md) — project architecture overview
- [Security model](security.md) — credential vault, export encryption, host keys, post-quantum key exchange, signed updates
- [Command-line reference](cli.md) — headless export and import switches
- [Device library](devices.md) — folders, import/export, credentials, connection defaults, key exchange
- [Sessions & Tabs](sessions.md) — tabs, layouts, snapshots, command window, logging, keyword highlighting, known hosts, logon automation, terminal emulations
- [AI agent](agent.md) — provider profiles, agent.md policy and instructions, device identification, autonomy modes, approval cards, the agent dock, and the optional loopback MCP server
- [Getting started](getting-started.md) — install, add first devices, connect, workspace layout
- [Troubleshooting](troubleshooting.md) — common fixes grounded in code and README
- [Contributing](contributing.md) — branch flow, commit signing, release-note rules, CI workflows, how to report issues
- [Roadmap](roadmap.md) — generated public roadmap for 1.0, Sync MFA and authorized devices, 1.x exploration, and 2.0 native Rust frontend research
- [Index](index.md) — manual and internals reference