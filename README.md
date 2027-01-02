<p align="center">
  <img src="docs/logo.svg" width="112" height="112" alt="Sungrazer SSH logo">
</p>

<h1 align="center">Sungrazer SSH</h1>

<p align="center">
  A desktop workspace for routers, switches, firewalls, and other hosts.<br>
  SSH, SFTP, Telnet, and raw TCP on Windows, macOS, and Linux.
</p>

<p align="center">
  <a href="https://sungrazer.dev">Website</a> ·
  <a href="https://docs.sungrazer.dev">Docs</a> ·
  <a href="https://sungrazer.dev/roadmap">Roadmap</a> ·
  <a href="https://github.com/SpawnInsane/sungrazer-ssh/releases">Download</a> ·
  <a href="#quick-start">Quick start</a> ·
  <a href="#command-line">Command line</a>
</p>

<p align="center">
  <a href="https://github.com/SpawnInsane/sungrazer-ssh/releases/latest"><img src="https://img.shields.io/github/v/release/SpawnInsane/sungrazer-ssh?display_name=tag&amp;sort=semver&amp;label=stable&amp;color=1f6feb" alt="Latest stable release version"></a>
  <a href="https://github.com/SpawnInsane/sungrazer-ssh/releases"><img src="https://img.shields.io/github/v/release/SpawnInsane/sungrazer-ssh?include_prereleases&amp;display_name=tag&amp;sort=semver&amp;label=pre-release&amp;color=orange" alt="Latest pre-release version"></a>
  <a href="https://github.com/SpawnInsane/sungrazer-ssh/actions/workflows/bumpversion.yml?query=branch%3Amain"><img src="https://img.shields.io/github/actions/workflow/status/SpawnInsane/sungrazer-ssh/installer-status-windows.yml?branch=main&amp;label=Windows%20x64&amp;logo=windows&amp;logoColor=white" alt="Windows x64 installer build status on main"></a>
  <a href="https://github.com/SpawnInsane/sungrazer-ssh/actions/workflows/bumpversion.yml?query=branch%3Amain"><img src="https://img.shields.io/github/actions/workflow/status/SpawnInsane/sungrazer-ssh/installer-status-macos.yml?branch=main&amp;label=macOS%20universal&amp;logo=apple&amp;logoColor=white" alt="macOS universal installer build status on main"></a>
  <a href="https://github.com/SpawnInsane/sungrazer-ssh/actions/workflows/bumpversion.yml?query=branch%3Amain"><img src="https://img.shields.io/github/actions/workflow/status/SpawnInsane/sungrazer-ssh/installer-status-linux.yml?branch=main&amp;label=Linux%20x64&amp;logo=linux&amp;logoColor=black" alt="Linux x64 installer build status on main"></a>
</p>

---

Sungrazer SSH keeps a whole network reachable from one window. Save devices in
folders, connect or open SFTP in a click, run commands across many sessions at
once, and keep passwords in the operating system credential store. SSH and SFTP
use the system OpenSSH client; Telnet, raw TCP, and serial are built in. An
optional, policy-gated AI agent can watch an open session and run only the
commands your `agent.md` allows, and an optional loopback MCP server shares the
same terminal tools with external AI agent harnesses. The backend is Rust with
Tauri 2 and the terminal front end is xterm.js.

<p align="center"><img src="docs/media/hero.png" alt="Sungrazer SSH workspace: the device library on the left, a live SSH session to a lab server on the right, the workspace header with the layout picker, Active sessions, AI agent, Find, Tools and settings buttons, the Commands and Files rail on the right edge, and the PQ Key Exchange security badge in the status bar" width="900"></p>

## Contents

- [Quick start](#quick-start)
- [Settings and workspace](#settings-and-workspace)
- [AI agent](#ai-agent)
- [MCP server](#mcp-server)
- [Device library and connections](#device-library-and-connections)
- [Sessions, terminal, and logging](#sessions-terminal-and-logging)
- [File transfer](#file-transfer)
- [Security and credentials](#security-and-credentials)
- [Sync and backups](#sync-and-backups)
- [Updates](#updates)
- [Command line](#command-line)
- [Roadmap](#roadmap)
- [Security and license](#security-and-license)

## Quick start

1. Download the signed installer for your platform from the
   [releases page](https://github.com/SpawnInsane/sungrazer-ssh/releases): a
   setup `.exe` on Windows, a `.dmg` on macOS, an `.AppImage` on Linux.
2. Put `ssh` and `sftp` on your `PATH`; on Windows enable the **OpenSSH Client**
   optional feature if `ssh -V` fails. Post-quantum key exchange depends on
   what the installed OpenSSH client supports; the device editor shows the
   available methods in a hint about the local client, not the destination
   server, and every key-exchange option remains available as a per-destination
   override.
3. Open the app and pick **Express connect**, or save the device first with
   **Add device** so it appears in the library next time.

Saving a password needs an unlocked credential store; see
[Security and credentials](#security-and-credentials).

### Build from source

Install Node.js 24 with npm, a stable Rust toolchain, the platform-specific
[Tauri prerequisites](https://v2.tauri.app/start/prerequisites/), and `ssh` and
`sftp` on your `PATH`, then:

```sh
npm ci
npm run tauri build
```

That packages the app without opening it; run the binary or AppImage under
`src-tauri/target/release/`. `npm run tauri dev` builds and starts it.

## Settings and workspace

The workspace header carries the layout picker, **Active sessions**, the **AI
agent** button, **gear**, **Tools**, and **Find**. The gear opens Settings (also
`Ctrl+,`) with a search field and
sections for Appearance, Colour schemes, Terminal, Keyboard shortcuts,
Connection defaults, AI Agent, MCP Server, AI access, File transfer, Command Dock, Keyword
highlighting, Credential vault, Known hosts, Sync, Import and export,
Diagnostics, and Updates. **Tools** holds local shells, serial consoles, the
File transfer pane, the Cryptographic readiness dashboard, byte inspector,
input composer, logs, transcripts, and the scratchpad; **Find** (`Ctrl+F`)
searches terminal output. The right-edge rail
switches between the **Commands** and **Files** panels.

<p align="center"><img src="docs/media/settings-window.png" alt="The gear button opens the Settings window: a left rail lists settings sections with File transfer selected, a search field pinned at the top, and the File transfer pane showing the Download connections control set to 4" width="900"></p>

Every command has an editable key in **Settings → Keyboard shortcuts**; a
chord already in use moves to the action being edited, and bindings sync with
the workspace when Sync is on. Common defaults:

| Action | Default keys |
| --- | --- |
| New device / Express connect / Active sessions | Alt+C / Alt+Q / Alt+Z |
| SFTP / Reconnect active / Disconnect active | Alt+P / Alt+Shift+R / Alt+D |
| Next or previous tab / Close tab | Ctrl+Tab / Ctrl+Shift+Tab / Ctrl+F4 |
| Copy / Paste / Find | Ctrl+Shift+C, Ctrl+Insert / Ctrl+Shift+V, Shift+Insert / Ctrl+F |
| Zoom in / out / reset / Full screen | Ctrl+= / Ctrl+- / Ctrl+0 / Alt+Enter |
| Device Manager / Command window / Command Dock | Alt+M / Alt+G / Alt+J |
| Send to active / visible / all sessions | Ctrl+Shift+T / Ctrl+Shift+B / Ctrl+Shift+S |
| Settings | Ctrl+, |

The full list and editing rules are in the
[sessions guide](https://docs.sungrazer.dev/sessions#keyboard-shortcuts).

## AI agent

Open **Settings → AI Agent** to configure an optional assistant for one or more
open SSH sessions. Nothing is sent until you save a profile and send a message.

<p align="center"><img src="docs/media/agent-settings.png" alt="Settings → AI Agent: the endpoint data notice, the Show the usage bar above the AI Agent composer checkbox and note, the Provider dropdown with Lab gateway marked active, Name and Base URL fields, API key and Model fields, and Fetch models and Test connection buttons" width="722"></p>

- **Providers.** Choose a built-in preset, a saved custom provider, or **Custom
  provider…** to enter a **Name** and **Base URL**. **Fetch models**, **Test
  connection**, and **Set active** work from the form. The API key is stored in
  the operating system credential store, is write-only in the pane, never
  appears in `agent.json` or logs, and is reused when left blank on a saved
  provider; **Clear key** removes it and **Delete** removes the provider.
- **Instructions and policy.** `agent.md` sits beside `agent.json` in the app
  config directory. Its frontmatter is a policy the Rust backend validates
  fail-closed. Version 1 keeps its original `tools` list and `commands` globs;
  version 2 adds per-tool permissions, command capability classification
  (`diagnostics`, `configuration_read`, `configuration_write`,
  `filesystem_read`, `filesystem_write`, `service_control`, `destructive`),
  session targets, approval scope, limits, privacy, MCP, optional
  `connections` lifecycle grants, audit and usage budgets. Unknown keys or
  unsafe values are errors. In v2, explicit `deny`
  wins, the strictest verdict across rules and capabilities wins, and an
  unclassified command or unknown platform never runs automatically. The
  Markdown body guides the model.
- **Policy editor, presets and simulator.** **Settings → AI Agent → Policy
  editor** edits v2 settings visually without changing the Markdown body,
  offers six presets (Observer, Diagnostics, Network operator, Restricted
  production, Lab automation, Custom), and previews a version 1 migration
  before you apply it to the editor. Nothing is written until you save and
  confirm. The simulator evaluates a draft or saved policy for the built-in
  agent or MCP, a command and platform, a tool, or session/MCP access, and can
  include one saved device's inherited folder and device restrictions; it
  never executes a command or writes a file.
- **Device and folder policies, sharing and audit.** **Settings → AI access**
  stores local device/folder restriction policies, MCP client identities and
  the bounded policy decision audit; these stay local and are never synced or
  exported. Folder policies apply from the outermost folder to the device and
  only add restrictions to `agent.md`; invalid local policies fail closed.
  A local policy can also carry an optional `connections` block that grants
  agent-managed session lifecycle for that device or folder (see [MCP
  server](#mcp-server)); no grant exists until one is saved locally.
  **Active sessions** has independent **Built-in AI** and **MCP** checkboxes
  per open SSH session, both off by default: attaching to the built-in agent
  shares only that surface, and MCP requires its own explicit share for
  discovery and every tool call. Turning a share off revokes pending
  approvals and allowances. With a v2 policy, the audit records bounded local
  decision metadata only (never commands or output), has **Refresh** and
  **Clear**, and is controlled by `audit.enabled`.
- **Tools.** The in-app model is offered `read_terminal` and `run_command`; the MCP server additionally exposes `device_identity` for shared sessions and, for clients explicitly granted them, four saved-device lifecycle tools (`list_devices`, `open_session`, `close_session`, `reconnect_session`). `read_terminal` returns recent ANSI-stripped output; `run_command` types into the attached sessions' existing writers and returns their output. Both take an optional `session` name or id, or `"all"`; when several sessions are attached, `session` is required so commands never broadcast implicitly.
  Every `run_command` is evaluated in Rust before anything is written.
  `read-only` runs only inspection commands and refuses approvals;
  `confirm` runs `allow` and pauses `ask` or permitted unmatched commands;
  `auto` runs `allow`, pauses `ask`, and refuses unmatched or `deny` commands.
  No command runs on this computer and no new connection is opened.
- **Approval cards.** Each card shows the exact command or tool call, target
  session, source, category, rule, reason and expiry. The built-in agent
  offers **Run once**, **Allow for this task**, **Allow for this
  conversation**, **Allow for 15 minutes**, **Allow for this session**, and
  **Deny**; MCP offers only **Run once**, **Allow for 15 minutes**, and
  **Deny**. Approvals are never shared between the built-in agent and MCP or
  between MCP clients. A multi-session command raises one card per target
  session, each approved or denied separately. Grants live in memory only and
  are bound to the exact command/tool, session, surface (and MCP client),
  policy/profile revision and a lifetime capped by
  `approvals.max_lifetime_minutes`. Timeouts use
  `approvals.timeout_seconds` (default 120 s); **Stop**, a closed session or a
  policy change denies. Commands time out after 5–120 s (default 20 s), reject
  control characters, and return output capped by `limits.max_output_bytes`
  in v2 (16 KiB default; 16 KiB in v1).
- **Output privacy and spending.** Version 2 `privacy` filters tool output
  before it reaches the model or MCP client: optional secret redaction,
  network/hostname anonymisation, and `sensitive_output` (`redact`, `ask` for
  one-shot preview approval when output leaves for a hosted provider or MCP,
  or `allow`). Only loopback provider URLs count as local; LAN addresses do
  not. The filter is heuristic, not a guarantee, and does not cover terminal
  display, logs, prompts, instructions or command text. The usage bar above
  the composer shows the lowest provider-reported key balance, request/token
  rate or subscription window with warning badges, reset countdowns in the
  expandable details, and **Refresh**; **Settings → AI
  Agent** can hide the bar without stopping local metering. Version 2
  `usage.limits` sets cost limits per turn/conversation/day/month and
  token/request limits per turn; a reached limit stops the next provider
  request, missing usage pauses for `ask` or stops, and provider-reported
  exhaustion also stops requests. Subscription-only usage windows warn by
  remaining percent and reset time instead of dollar low-credit alerts or
  critical confirmations, and local budgets at or below the credit threshold
  do not warn before any spend. **Pause agent** blocks new provider requests;
  explicit budget increases add a one-time allowance for the current window.
  Missing provider values are shown as **Not reported**, never estimated or
  treated as zero; local totals persist only day/month values in local
  `agent-usage.json` and never sync. Spending controls cannot cap usage
  outside Sungrazer or meter MCP harness traffic.
- **The dock.** Open it from the workspace header. The dock sits beside the
  terminals rather than covering them: opening it reflows every visible pane,
  including split columns and rows, and closing it restores their width. Drag
  its left edge to resize it, or focus the separator and use the arrow keys;
  double-click or press Enter resets the width, and the terminal's columns and
  remote session size follow the pane. Each SSH tab keeps its own
  chat thread, so switching tabs shows that tab's history and attaching to a
  tab that already has a thread resumes it; **New conversation** resets the
  current thread. **Attach to active tab**, **Attach to all open**, or the
  session picker lets the dock work across several SSH sessions at once
  (selected sessions are snapshotted; tabs opened later do not join). The dock
  shows the autonomy badge, an identity line and platform override per
  attached session, and a card per tool call; **Stop** cancels the active
  thread's turn. Closing a tab removes only that session's attachment, and
  conversations stay in memory only. Replies render Markdown (headings, lists,
  tables, code, emphasis, links) with all model text escaped, raw HTML never
  injected, images shown as links, and only http/https links opened in the
  system browser.
- **Platform detection.** The agent identifies each attached session's platform
  from the SSH server banner, login banner or prompt, or a policy-checked
  version probe, and shows an identity line with a **Platform: auto** override
  in the dock; identity and override stay in memory and never widen the policy.
- **Sync and backups.** Agent settings, `agent.md`, and API keys stay out of
  sync and backups unless you tick the separate opt-in checkbox; keys then
  travel encrypted to the credential store. A synced policy change waits for
  review in **Settings → AI Agent**, and conversations and transcripts never
  travel. Local scoped policies, MCP client records, usage/spending data,
  session sharing and the decision audit never travel.

Using the agent sends your messages, `agent.md`, and terminal and command
output from the Rust backend to your configured provider; version 2 applies
the configurable output privacy filter to tool output first, but the filter is
heuristic and does not cover prompts, instructions or command text. Do not put
credentials in `agent.md`. See the [AI agent guide](https://docs.sungrazer.dev/agent) and
the [security model](https://docs.sungrazer.dev/security#agent-policy-privacy-spending-and-audit-boundary).

<p align="center"><img src="docs/media/agent-approval.png" alt="Agent approval card with the target, command, policy reason, expiry and approval scopes above the spending and usage bars" width="440"></p>

<p align="center"><img src="docs/media/agent-dock.png" alt="The AI agent dock after an approved command: a run_command tool card marked Done, a Markdown reply with a heading, inline code, a numbered list and a fenced code block, the spending policy bar, the provider usage summary, and the message composer" width="440"></p>

## MCP server

An optional Model Context Protocol (MCP) server lets external agent harnesses
use the app's terminal tools on SSH sessions you explicitly share with MCP and,
when you grant it, list and manage sessions for saved SSH devices. It
is off by default in **Settings → MCP Server**, after **AI Agent**; session
sharing, MCP client identities and the policy decision audit are in
**Settings → AI access**.

<p align="center"><img src="docs/media/mcp-server-settings.png" alt="Settings → MCP Server: the Expose an MCP server on this computer checkbox, Port 47125, Save MCP settings, the MCP server is off status, and buttons to copy HTTP and stdio client configuration and regenerate the token" width="722"></p>

- **Loopback and authentication.** When enabled, the server listens only on
  `127.0.0.1` (default port `47125`) at `/mcp`, and every request must send
  `Authorization: Bearer <token>`. The default random 64-hex token lives in the
  operating system credential store under `dev.sungrazer.ssh.mcp` and is never
  shown in the window; **Regenerate token** replaces it, and **Copy HTTP/stdio
  client config** puts ready entries on the clipboard. The default token is a
  **Default token client** kept for existing configurations; it has only the
  original four terminal tools and no session lifecycle permissions.
- **Per-client identities and permissions.** **Settings → AI access → MCP
  clients** lets you create named clients with their own token and tool
  permissions (`list_sessions`, `read_terminal`, `device_identity`,
  `run_command`, plus opt-in `list_devices`, `open_session`, `close_session`,
  `reconnect_session`); new clients default to the first three read-only tools
  with **Run commands** and all lifecycle tools off. Existing clients and the
  default token keep only the original four tools. The token is shown once;
  only a salted SHA-256 hash, name, id and permissions are stored locally in
  `mcp-clients.json`. Regenerate a token or revoke a client at any time;
  changes take effect immediately, including for waiting approvals.
- **Explicit sharing and policy.** MCP discovery and every session tool call
  require the session to be shared with MCP in **Active sessions**; attaching
  a session to the built-in agent never shares it with MCP. Every call passes
  the same `agent.md` policy, local device/folder scope and v2 privacy filter
  as the in-app agent: a pending, missing or invalid policy blocks calls, and
  `mcp.enabled`/`mcp.shared_sessions_only` can further restrict v2 access.
  Approvals appear as dock cards (**Run once**, **Allow for 15 minutes**,
  **Deny**), bound to the authenticated client and never shared with the
  built-in agent or another client. MCP needs no model provider; the external
  harness brings its own.
- **Saved-device session management.** An opted-in client may list and manage
  sessions for saved SSH devices only when a v2 `connections` section allows
  the action and an explicit local folder or device grant permits that device.
  `list_devices` returns only locally granted saved SSH devices in the
  requested folder. `open_session` and `reconnect_session` always show a
  one-shot **Run once**/**Deny** desktop approval card, use the app's existing
  saved-device connection and sign-in flow, and return the session id only
  after authentication. Sessions opened this way are owned by the requesting
  client: other MCP clients cannot list, read, run commands in, close or
  reconnect them, and the tab shows an **Agent** badge. Manual sessions keep
  their existing sharing rules, and an MCP-opened session still needs the
  explicit MCP share for `read_terminal` and `run_command`. `close_session`
  and `reconnect_session` act only on sessions owned by the same client;
  reconnect replaces the old session only after the new connection succeeds.
  The per-client concurrent session cap (1–32, default 1) is the strictest
  value across the global and local grants, counts pending requests and
  reconnect slots, and ownership exists only in memory until the session or
  app ends.
- **Stdio bridge.** `sungrazer-ssh --mcp` reads the saved configuration and
  default token and proxies newline-delimited JSON-RPC to the loopback server;
  the desktop app must be running with the MCP server enabled.

Client configuration examples, the tool table, approval choices and the
security notes are in the
[AI agent guide](https://docs.sungrazer.dev/agent#mcp-server).

## Device library and connections

<p align="center"><img src="docs/media/device-library.png" alt="The Device Manager showing nested folders of saved devices" width="280"></p>

- **Devices and folders.** **Add device** saves a named connection into a folder
  such as `Lab / Switches`; **Express connect** opens a one-time connection to
  a hostname, IP address, or OpenSSH config alias as SSH, SFTP, Telnet, or raw
  TCP. Double-click or press **Enter** to connect, drag to reorder or move
  between folders, search by any field, and right-click (or `Shift+F10`) for
  connect, SFTP, edit, move, and export. Width, compact mode, and minimized
  state are remembered.
- **Import and export.** **Settings → Import and export** reads a Sungrazer SSH
  JSON backup, CSV/TSV with a `host` column, or another SSH client's settings
  export XML (up to 32 MB). Exports hold devices only by default. **Include
  passwords and saved logins** and **Include AI agent settings and API keys**
  are independent; ticking either requires a passphrase of at least 8
  characters and encrypts the backup. Agent backups are version 3, which older
  readers and `--import` refuse clearly; the desktop app confirms before
  replacing local agent configuration.
- **Connection defaults and SSH options.** **Settings → Connection defaults**
  prefills express and new profiles, letting OpenSSH configuration supply the
  username, port, identity and certificate paths, jump hosts, keepalives,
  compression, agent and X11 forwarding, and SOCKS or TCP forwards
  (app-configured listeners request loopback binding). Telnet negotiates
  terminal type and window size, so resizing reaches the device. Verify
  unknown host fingerprints against a trusted source before accepting them.
- **Terminal emulation.** Choose xterm with 256 colours (default), xterm,
  VT100, VT102, VT220, VT320, ANSI, SCO ANSI, the Linux console, or a dumb
  terminal; this sets the SSH `TERM` and Telnet terminal type. TN3270, Wyse,
  and TVI are not implemented.

See the [device library guide](https://docs.sungrazer.dev/devices) for import fields and options.

## Sessions, terminal, and logging

<p align="center"><img src="docs/media/command-dock.png" alt="The Command Dock panel with a folder tree of colour-coded commands, a selected command, and the send, new, cut, copy, paste, delete, properties and new-folder toolbar above the filter field" width="360"></p>

- **Many sessions.** Use tabs, columns, or rows; save workspace snapshots with
  session definitions and layout; and use **Active sessions** to filter,
  disconnect, reconnect, close, clone, or reorder sessions in bulk. Right-click
  a tab for clone, disconnect, reconnect, rename, save, edit, and close actions;
  press **Enter** in a disconnected tab to reconnect. **Settings → Terminal**
  can reopen saved SSH and SFTP tabs at startup (off by default) and controls
  colour schemes, fonts, cursor, contrast floor, padding, scrollback, terminal
  size, and the optional background image.
- **Broadcast and automation.** The **Command window** sends text or a saved
  command to the active, visible, or every open session and keeps local
  history. The **Command Dock** (`Alt+J`) stores folders of commands with
  multiple functions, sends to the same scopes, and imports or exports JSON
  backups; the **Button bar** holds reusable send buttons. Per-device automation
  supports an initial command, expect/send steps with timeouts, and raw or
  screen-text logging with midnight rollover. Imported or synced automation
  stays disabled until you review and enable it on that computer.
- **Logging and transcripts.** **Tools → Start session log** records terminal
  output on demand; logs can contain sensitive output. **Tools → Print
  transcript** opens the active transcript as a printable page written to a
  private file in the app's cache folder, removed about ten minutes after it
  opens, with any earlier page cleared on the next print. **Settings →
  Diagnostics** shows the application log, which redacts credential-shaped
  values (`password=`, `passphrase:`, `secret=`, `token=`) before writing.
  **Debug mode** is off by default, stays on that computer, never syncs, and
  never logs passwords, key material, or terminal output; `SUNGRAZER_LOG=debug`
  forces it and `SUNGRAZER_LOG=off` disables the log.
- **Keyword highlighting and known hosts.** **Settings → Keyword highlighting**
  keeps named sets with colour, style, case sensitivity, and regular-expression
  rules. Five built-in device profiles work without importing any files.
  For other devices, import an `.ini` list named for the vendor or operating system.
  Remote sessions automatically match the SSH software identifier or login
  banner against set names and detection terms, regardless of folder.
  Right-click a device or folder and choose **Edit keywords…** only to
  override detection. Export individual lists from Settings. Unsafe regular expressions are
  rejected before saving. **Settings → Known hosts** lists
  `~/.ssh/known_hosts` with key type and SHA-256 fingerprint, and removal
  leaves an audit comment.
- **Multiline paste.** Pasting text with line breaks opens **Confirm multi-line
  paste** showing the destination, contents, and line count, with an optional
  per-line delay any keypress can stop.

See the [sessions guide](https://docs.sungrazer.dev/sessions) for layout, Command Dock, logging, and terminal details.

## File transfer

<p align="center"><img src="docs/media/file-transfer.png" alt="The File transfer pane: a recursive folder search with two selected results (one in a subfolder) and a selection bar offering Download selected (2), the transfer queue with a completed download and a running upload, and a remote-edit entry with local changes ready to save back" width="380"></p>

Open **Tools → File transfer** or the **Files** rail to browse the active SSH
or SFTP session's remote folders; the pane follows the active session and
reconnects when you switch sessions. Upload one or more files, download into a
remembered local folder, or select several files with **Shift-click** /
**Alt-click** (also **Ctrl/Cmd-click**) for **Download selected**. **Search**
filters the current folder and its subfolders (bounded traversal; symlinks are
never followed).

The **Queue** runs one transfer at a time with progress, **Cancel**, **Retry**,
and **Remove**; interrupted transfers keep partial data and resume where they
stopped, existing destinations offer **Overwrite** instead of being replaced
silently, and finished transfers show a SHA-256 checksum. Downloads of 1 MB and
larger split into up to the **Download connections** set in **Settings → File
transfer** (default 4, range 1–8; 1 turns segmented downloads off); workers
start together and a download falls back to one connection if a worker cannot
sign in. **Edit** downloads a remote file to a private temporary folder, opens
it in your default application, and offers **Diff**, **Save back**, and
**Discard**; saving asks for confirmation if the remote file changed in the
meantime. Transfers use a separate system `ssh` SFTP channel with the same
host-key checks and saved-login rules as sessions. See the
[security model](https://docs.sungrazer.dev/security#file-transfer-channel) for
the transfer trust boundary.

## Security and credentials

<p align="center"><img src="docs/media/pq-badge.png" alt="The status bar showing an open SSH session, the negotiated SHA2-256 hash algorithm with the teal PQ Key Exchange badge, the disconnect action, and the open session count" width="820"></p>

- **Transport and the security badge.** SSH and SFTP delegate to the system
  OpenSSH client; Telnet, raw TCP, and serial consoles are built in and labelled
  **Unencrypted**. The badge and the Cryptographic readiness dashboard read
  OpenSSH `debug1:` telemetry emitted through the session PTY. That is local
  debug output for display only, not trustworthy attestation: remote output can
  imitate those lines, so treat the displayed algorithms as best-effort
  indicators rather than proof of what was negotiated. For SSH and SFTP the
  badge displays the SHA from OpenSSH debug telemetry
  (the per-packet MAC digest such as `SHA2-256-ETM`, otherwise the key exchange
  hash such as `SHA2-256`). Hover it for the encryption in each direction, key
  exchange, and host key algorithm. It turns amber for legacy algorithms (CBC,
  3DES, RC4, MD5, or SHA-1) and teal with a **PQ Key Exchange** line when a
  post-quantum hybrid key exchange is negotiated. That line reports the
  negotiated key-exchange method — ML-KEM (for example
  `mlkem768x25519-sha256`) or SNTRUP (`sntrup761x25519-sha512`) — not the
  host signature or user authentication: the badge does not verify the host
  signature, marks user authentication as unverified, and does not make either
  one post-quantum. The tooltip reports key exchange and server authentication
  (the negotiated host key algorithm, including ML-DSA) separately without
  verifying the signature, and marks user authentication unverified.
- **Post-quantum key exchange.** Each SSH device chooses **OpenSSH default**,
  **Post-quantum preferred** (the client's post-quantum methods first, classical
  fallback), or **Post-quantum only** (refuse anything weaker). The installed
  local OpenSSH client decides which methods exist; the editor hint reflects
  only that local client, not the destination server, and leaves every option
  available as a per-destination override. For an explicit
  policy, the app resolves the list with `ssh -G` for that specific destination
  on SSH and SFTP connections, so the local OpenSSH configuration and `ssh -G`
  view for that host are respected; the server is never asked for the list.
  ML-KEM (`mlkem768x25519-sha256`) and SNTRUP
  (`sntrup761x25519-sha512`) are distinct post-quantum hybrids, and the badge
  displays whichever one appears in OpenSSH's debug output (display-only
  telemetry, not trustworthy attestation). Legacy warnings (amber for CBC,
  3DES, RC4, MD5, SHA-1) are separate from migration guidance for classical
  key exchange and authentication. The tooltip adds a NIST deprecation
  advisory for standalone Ed25519 and P-256 host signatures (including
  certificate and security-key variants) and P-256 ECDH key exchange — not
  their use as hybrid components, and not P-384, P-521, RSA-SHA2, ML-DSA, or
  ML-KEM; see the
  [NIST Crypto Transitions project](https://csrc.nist.gov/projects/crypto-transitions).
  These advisories are migration guidance, not a compliance claim.
- **Server authentication (host signatures).** Each SSH device also chooses a
  server-authentication policy (`options.hostKeyPolicy`): **OpenSSH default**
  (`default`), **Post-quantum preferred** (`post-quantum`), or
  **Post-quantum only** (`post-quantum-only`). The explicit policies recognize
  exactly these composite ML-DSA host signatures:
  `ssh-mldsa44-ed25519`, `ssh-mldsa44-ed25519-cert-v01@openssh.com`,
  `ssh-mldsa87-p384`, and `ssh-mldsa87-p384-cert-v01@openssh.com`; standalone
  ML-DSA names such as `ssh-mldsa44` and `ssh-mldsa65` do not qualify. The list
  is resolved with `ssh -G` from the destination's effective OpenSSH
  configuration, so host-specific `Host`/`Match` rules and the local client's
  view are respected. **Post-quantum preferred** puts any supported composite
  signatures first and then keeps the destination's full effective host-key
  list as fallback, even when no composite signature is available.
  **Post-quantum only** passes only those supported composite signature
  methods and fails closed when the destination's effective list offers none.
  They apply to SSH and SFTP sessions and File transfer connections for the
  final destination, not to jump hosts or user login. They choose which
  host-key algorithms may be negotiated; they do not add, trust, or change
  host keys, bypass the first-use dialog, relax `known_hosts`, or verify a
  signature outside OpenSSH. See the
  [security model](https://docs.sungrazer.dev/security#server-authentication-host-signatures).
- **Cryptographic readiness dashboard.** **Tools → Cryptographic readiness**
  opens a passive, in-memory view of this run's last observations for saved SSH
  and SFTP devices: the local OpenSSH client and its post-quantum offers, the
  displayed key exchange, the server-authentication algorithm, observation and
  rekey counts, and user authentication marked unverified. Saved devices with no
  observation from this run are listed as **Unseen** (unobserved) instead of
  being guessed from configuration, and active SSH/SFTP sessions are shown
  separately. The dashboard opens no connections and runs no extra probes; it
  uses only the debug telemetry the app already read from OpenSSH during SSH/SFTP sessions, keeps the latest observation
  in memory until the app exits, and never writes it to disk, logs, backups,
  or sync. That telemetry is for display only and is not trustworthy
  attestation: remote output can imitate OpenSSH debug lines, and the app does
  not independently verify the negotiated algorithms. Rekey observations are
  best-effort, explicit jump hosts are listed as unverified and not
  independently observed, and the filtered view exports as CSV or JSON.
  Exports carry device names, groups, protocols, findings, statuses, jump-hop
  statuses, counts, and timestamps only; they omit host addresses, usernames,
  jump-host names, descriptions, credentials, identity paths, and session
  labels. It reports algorithms and migration advisories, not a signature
  verification or compliance report.

- **AI agent and MCP boundaries.** `agent.md` policies are validated
  fail-closed; local device/folder restrictions apply only on this computer
  and can only tighten the global policy. Sessions must be explicitly shared
  with the built-in agent or MCP (both off by default), and MCP clients each
  have their own token and tool permissions; MCP saved-device session
  management additionally needs the `connections` policy, a local folder or
  device grant, one-shot approval for opening or reconnecting, and keeps each
  opened session exclusive to its owning client. Version 2 output privacy filters
  tool output with heuristic redaction/anonymisation only — it is not a
  guarantee and does not cover prompts, instructions, command text, terminal
  display or logs. Spending budgets use provider-reported usage, apply only to
  in-app provider requests, cannot limit spending outside Sungrazer or meter
  MCP traffic, and may differ from provider billing. The policy decision audit
  records bounded local decision metadata (never commands or output) and is
  not tamper-evident or a compliance log.
- **Credentials.** Saved logins live in the operating system credential store:
  Keychain on macOS, Credential Manager on Windows, an unlocked Secret Service
  on Linux. A saved password works only for direct SSH or SFTP with an OpenSSH
  client supporting `SSH_ASKPASS`, and answers only the direct account password
  prompt (`user@host's password:` or the exact `(user@host) Password:` PAM
  prompt); jump hosts, other keyboard-interactive challenges, and MFA still
  use **Connect manually** or Express connect without a saved login. Manual
  connections ask for the account password, a key passphrase, or a
  verification code in a **Sign in to `<host>`** dialog instead of in the
  terminal. **Remember for this session** (unchecked by default, memory only,
  tied to the tab and cleared when it closes) is offered for the direct account
  password prompt, including the exact `(user@host) Password:` PAM form; other
  keyboard-interactive prompts and verification codes cannot be remembered.
  For the same direct password prompts, a saved device offers **Save password
  for this session**, which stores the password in the operating system
  credential store, updates that device's login, and binds its open tabs to the
  saved login for reconnect; a one-off connection offers **Save to Saved
  logins** and saves a login named `<username>@<host>`. If the device's login is
  shared with other devices, saving from the session creates a separate login
  so the others keep their password. Backups omit passwords and vault
  references unless you opt in with a passphrase.
- **Host keys.** Unknown host keys for saved logins and manual connections are
  confirmed in the host key dialog rather than the terminal. Compare the
  fingerprint with a trusted source before selecting **Trust host key**. Legacy
  devices offering only SHA-1 `ssh-rsa` get one retry with
  `HostKeyAlgorithms=+ssh-rsa`; DSA (`ssh-dss`) keys are refused.
- **Updates.** In-place updates download a signed installer over HTTPS, verify
  it against the update key built into the app, and run only after you confirm;
  a signature mismatch aborts execution.

<p align="center"><img src="docs/media/crypto-readiness.png" alt="The Cryptographic readiness dialog showing the local OpenSSH client summary, readiness counts, saved SSH and SFTP devices including unseen rows, and active session observations" width="880"></p>

Read the full [security model](https://docs.sungrazer.dev/security) and [SECURITY.md](SECURITY.md). For algorithm details, the per-device ML-DSA host-signature policy, the passive Cryptographic readiness dashboard, the optional `SUNGRAZER_SSH_POLICY=require-mlkem` launch policy, the opt-in build-time ML-DSA-65 update bridge, OS support, and migration steps, see [Cryptographic inventory and migration](https://docs.sungrazer.dev/crypto-transition).

## Sync and backups

On a computer authorized with hosted Sync MFA, open **Settings → Sync → Recent security activity** to review the last 30 days of changes (up to 50 events). Security alerts go to the account email address. These features are staged with the MFA rollout.

**Settings → Sync** is off until you set it up. It keeps devices, optionally
saved logins, workspace settings and data, and optionally AI agent settings and
API keys in step across computers. Everything is encrypted before upload.
Local scoped policies, MCP client records, usage and spending data, session
sharing and the policy decision audit are never synced.
Choose a free sync file in a cloud folder you already sync, a free WebDAV server
over HTTPS, or the $5/month Sungrazer Sync relay; both free options do the same
end-to-end encrypted sync.

Creating a sync asks for a passphrase of at least 10 characters and shows a
one-time recovery code; joining needs that passphrase or code and the same
saved-login and AI agent choices, or the join is refused. Workspace settings
apply live to open windows. Remote changes cannot arm logon automation, and a
changed `agent.md` policy waits in **Settings → AI Agent**. Local backups of
`profiles.json`, `credentials.json`, and `workspace-sync.json` are kept under
`sync/backups/`; conflicting local edits stay encrypted under `sync/conflicts/`.
Losing both passphrase and recovery code is unrecoverable. **Disconnect**
removes sync keys while keeping the local library, logins, and settings.

Sungrazer Sync accounts can also enable authenticator-app MFA where the relay
turns it on. MFA is staged behind two server switches that are off by default;
there is no production rollout yet and both remain off in production. Before
the service enables them, MFA must pass end-to-end staging acceptance and a
rollback rehearsal on an isolated staging account; the production desktop
build continues to send MFA requests only to the Sungrazer Sync server. In
**Settings → Sync**, **Set up MFA** asks for the account key, emails a
confirmation code to the account address, renders a QR code locally (plus a
manual key), verifies a six-digit code, and shows ten one-time recovery codes
once. Confirmation does not sign the computer in: use **Sign in with MFA** with
an authenticator or recovery code to authorize it, then create or join the
sync with that authorization instead of the account key. The authorization is
kept in memory, is single-use, expires after five minutes, and only works with
the Sungrazer Sync server. MFA applies to Sungrazer Sync only; cloud-folder and
WebDAV sync are unchanged. If this computer is already connected with the
account key when MFA is turned on, the relay stops accepting that key for sync:
disconnect sync, then set up sync again and choose **Sign in with MFA**. MFA
recovery codes only authorize a sign-in; they are separate from the sync
recovery code and cannot decrypt data.

On the hosted Sungrazer Sync service, a computer signed in with MFA can manage
**Signed-in devices**: revoke one computer, sign out every other device, or
sign out this device and disconnect sync here. Revoking stops a computer from
syncing but deletes no synced data or encrypted file. **Regenerate recovery
codes** and **Turn off MFA** need the account key plus a fresh authenticator or
MFA recovery code; turning off MFA signs out every device including this
computer and disconnects sync while leaving the account key unchanged. If the
account key is lost with MFA on, reset it at
`https://sync.sungrazer.dev/recover.html` with the emailed link plus a fresh
authenticator or MFA recovery code — no old account key is needed — and the
reset keeps MFA on and signs out every device. Opening the hosted billing
portal with MFA on also needs a fresh authenticator or MFA recovery code; the
billing provider's own portal pages and emailed sign-in link are outside
Sungrazer Sync and not protected by its MFA. Device and MFA management, reset
and hosted billing step-up fail closed while the server switches are off.

See the [sync guide](https://docs.sungrazer.dev/sync) and
[SECURITY.md](SECURITY.md) for the encryption and merge details.

## Updates

The status bar shows the installed version; select it, or use **Settings →
Updates → Check now**, to ask GitHub for the newest release. The check contacts
only the releases API, and startup checks are on by default. **Include
pre-release and release-candidate versions** opts into release candidates.
**Install update** downloads the signed installer, verifies it against the key
built into the app, installs in place, and restarts after your confirmation;
**Release page** opens the GitHub release for a manual download.

## Command line

The desktop app starts with no arguments. Headless switches operate on the same
device library:

```sh
sungrazer-ssh --list-sessions
sungrazer-ssh --export devices.json --include 'Lab/*' --exclude '*scratch*'
sungrazer-ssh --import devices.json
sungrazer-ssh --mcp
```

| Switch | Purpose |
| --- | --- |
| `--list-sessions` | Print the saved devices in the library. |
| `--export FILE` | Write a JSON backup of saved devices to `FILE`. |
| `--import FILE` | Read devices from a version-1 JSON backup into the library. |
| `--include PATTERN` | Export only matching devices; repeatable, `--export` only. |
| `--exclude PATTERN` | Leave out matching devices; repeatable, `--export` only. |
| `--mcp` | Run the headless stdio MCP bridge to the running desktop app's loopback server. |

Filters match a device name, folder, or `folder/name` and support `*` and `?`.
`--export` never includes passwords, vault references, or AI agent settings;
`--import` does not restore saved logins and rejects version-2 and version-3
backups with a message to use the desktop app. Set `SUNGRAZER_SSH_CONFIG_DIR`
to point the switches at another library. See the
[command-line reference](https://docs.sungrazer.dev/cli).

## Roadmap

Follow current work on the [project board](https://github.com/users/SpawnInsane/projects/2),
[website](https://sungrazer.dev/roadmap) or [documentation roadmap](https://docs.sungrazer.dev/roadmap).
Browse [roadmap issues](https://github.com/SpawnInsane/sungrazer-ssh/issues?q=is%3Aissue+label%3Aroadmap)
for the issues behind the items and their category labels. Progress can change
between releases. [ROADMAP.md](ROADMAP.md) is a snapshot, not a delivery
schedule.

## Security and license

Report vulnerabilities privately using the [security policy](SECURITY.md).
Sungrazer SSH is released under the [MPL-2.0](https://github.com/SpawnInsane/sungrazer-ssh/blob/main/LICENSE.md).
You can use it at work, modify it, and ship it inside a commercial or closed
product; the condition is that changes you make to Sungrazer SSH's own files
have to be published under the same license, so a fork cannot be closed off.
The name and logo are covered separately by the
[trademark policy](https://github.com/SpawnInsane/sungrazer-ssh/blob/main/TRADEMARK.md).
