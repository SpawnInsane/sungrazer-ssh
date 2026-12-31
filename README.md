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

Sungrazer SSH keeps a whole network reachable from one window. Save devices
into folders, connect or open SFTP in a click, run the same command across many
sessions at once, and keep credentials in the operating system credential store
instead of in a spreadsheet. An optional, policy-gated AI agent can watch an
open session with you and run only the commands your `agent.md` rules allow —
every wider action pauses on an approval card — and an optional loopback MCP
server shares the same terminal tools with external AI agent harnesses. SSH and
SFTP use the system OpenSSH client. The
backend is Rust with Tauri 2 and the terminal front end is xterm.js.

<p align="center"><img src="docs/media/hero.png" alt="Sungrazer SSH workspace: the device library on the left, a live SSH session to a lab server on the right, the workspace header with the layout picker, Active sessions, AI agent, Find, Tools and settings buttons, the Commands and Files rail on the right edge, and the PQ Safe security badge in the status bar" width="900"></p>

## Contents

- [Quick start](#quick-start)
- [Prominent features](#prominent-features)
- [Finding everything else](#finding-everything-else)
- [Keyboard shortcuts](#keyboard-shortcuts)
- [Device library](#device-library)
- [Import and export devices](#import-and-export-devices)
- [Connection defaults](#connection-defaults)
- [Sessions and workspaces](#sessions-and-workspaces)
- [Terminal security badge](#terminal-security-badge)
- [Command Dock and button bar](#command-dock-and-button-bar)
- [File transfer](#file-transfer)
- [Logging and transcripts](#logging-and-transcripts)
- [Keyword highlighting and known hosts](#keyword-highlighting-and-known-hosts)
- [Automate logon and logging](#automate-logon-and-logging)
- [Terminal emulation](#terminal-emulation)
- [Credentials](#credentials)
- [Sync across computers](#sync-across-computers)
- [AI agent](#ai-agent)
- [Legacy host keys](#legacy-host-keys)
- [Post-quantum key exchange](#post-quantum-key-exchange)
- [Updates](#updates)
- [Command line](#command-line)
- [Security and license](#security-and-license)

## Quick start

1. Download the signed installer for your platform from the
   [releases page](https://github.com/SpawnInsane/sungrazer-ssh/releases): a
   setup `.exe` on Windows, a `.dmg` on macOS, an `.AppImage` on Linux.
2. Put `ssh` and `sftp` on your `PATH`. On Windows, enable the **OpenSSH
   Client** optional feature if `ssh -V` fails.
3. Open the app and pick **Express connect**, or save the device first with
   **Add device** so it appears in the library next time.

Saving a password needs an unlocked credential store; see
[Credentials](#credentials).

### Build from source

Install Node.js 24 with npm, a stable Rust toolchain, and the platform-specific
[Tauri prerequisites](https://v2.tauri.app/start/prerequisites/). Put `ssh` and
`sftp` on your `PATH`.

```sh
npm ci
npm run tauri build
```

That packages the app for the current platform; it does **not** open it. Launch
the built binary or bundle yourself:

```sh
./src-tauri/target/release/sungrazer-ssh
# or the AppImage that `tauri build` wrote:
chmod +x src-tauri/target/release/bundle/appimage/*.AppImage
./src-tauri/target/release/bundle/appimage/*.AppImage
```

For a development build that starts the app automatically, run
`npm run tauri dev` (it serves the frontend on port 1420 and launches the
window). On Linux, if the binary exits or shows a blank window under Wayland or
NVIDIA, try `WEBKIT_DISABLE_DMABUF_RENDERER=1 ./src-tauri/target/release/sungrazer-ssh`
or `GDK_BACKEND=x11 ./src-tauri/target/release/sungrazer-ssh`; an AppImage needs
FUSE 2 or can be run with `--appimage-extract-and-run`. See the
[Tauri packaging and signing guide](https://v2.tauri.app/distribute/) for
platform requirements.

## Prominent features

- **Post-quantum key exchange.** Prefer or require ML-KEM hybrids such as
  `mlkem768x25519-sha256` per device, with **Post-quantum only** to refuse
  anything weaker. See [Post-quantum key exchange](#post-quantum-key-exchange).
- **A live security badge for every session.** The status bar names the cipher,
  MAC or key-exchange hash, key exchange, and host key algorithm in use, turns
  amber on CBC, 3DES, RC4, MD5, or SHA-1, and labels Telnet, raw TCP, and serial
  as **Unencrypted**. See [Terminal security badge](#terminal-security-badge).
- **Passwords in the operating system vault.** Saved logins live in Keychain,
  Credential Manager, or Secret Service. Device backups omit them by default;
  an export can include them only when protected with a passphrase you choose.
  See [Credentials](#credentials).
- **End-to-end encrypted sync.** Keep devices, saved logins, and all workspace
  settings and data in step across computers with a free sync file in your
  cloud folder or a free WebDAV server, or the $5/month Sungrazer Sync
  subscription. Everything is encrypted before it leaves your computer. See
  [Sync across computers](#sync-across-computers).
- **A policy-gated AI agent.** Attach the built-in agent to an open SSH session
  to read the terminal, identify the platform, and run commands only inside the
  `agent.md` policy you write — read-only, confirm each change with approval
  cards (**Run once**, **Allow for this run**, **Deny**), or allow-listed
  `auto`. Model keys stay in the OS credential store, conversations stay in
  memory, and sync or backups include agent settings only when you opt in. See
  [AI agent](#ai-agent).
- **An MCP server for external agent harnesses.** Optionally expose the same
  terminal tools to any MCP client on a loopback endpoint with its own bearer
  token, or bridge a stdio client with `sungrazer-ssh --mcp`; commands follow
  the same `agent.md` policy and approval cards. See [MCP server](#mcp-server).
- **Migration from another SSH client.** One import carries over folders,
  transports, jump hosts, identity paths, and the saved logins themselves — each
  password decrypted once and written straight to the vault.
- **A device library built for real networks.** Nested folders, drag-and-drop
  ordering that persists, search across every field, bulk edits, and imports of
  CSV, JSON, or a settings export up to 32 MB in one step.
- **Many sessions at once.** Tabs, columns, or rows, workspace snapshots that
  restore a whole layout, and a command window or button bar that broadcasts to
  the active, visible, or every open session.
- **Visual file transfer.** A **File transfer** pane beside the terminal
  browses any SSH or SFTP session's remote folders, queues uploads and
  downloads with progress, cancel, resume, and retry, and edits remote files
  locally with a diff and checksum-verified save-back. See
  [File transfer](#file-transfer).
- **Logon automation and logging.** Expect/send steps with per-step timeouts,
  initial commands, timestamped logs with midnight rollover, and transcripts
  printed to a private file that is cleaned up afterwards.
- **More than SSH.** SFTP, Telnet with window-size negotiation, raw TCP, and
  serial consoles in the same window, across ten terminal emulations.
- **Signed in-place updates.** The installer is verified against the update key
  built into the app before it runs. See [Updates](#updates).
- **And many more:** Command Dock, button bar, keyword highlighting,
  known-hosts editor, scratchpad, port forwards, jump hosts, and SOCKS proxies —
  each has its own section below.

## Finding everything else

The workspace header carries a **gear** button, a **Tools** menu, and a **Find**
button. The gear opens a Settings window with a scrollable list of sections and a
search field pinned at the top of that list; the sections are Appearance, Colour schemes, Terminal,
Keyboard shortcuts, Connection defaults, AI Agent, MCP Server, File transfer, Command Dock, Keyword highlighting,
Credential vault, Known hosts, Sync, Import and export, Diagnostics, and Updates. Open it with the gear button or
**Ctrl+,**; terminal settings apply immediately. **Tools** holds the actions that
work on the current workspace: local shells, serial consoles, the command
window, the File transfer pane, the byte inspector, the input composer, session
logs, transcripts, and the scratchpad. **Find**, or **Ctrl+F**, opens the
terminal search bar.

<p align="center"><img src="docs/media/settings-window.png" alt="The gear button opens the Settings window: a left rail lists settings sections with File transfer selected, a search field pinned at the top, and the File transfer pane showing the Download connections control set to 4" width="900"></p>

## Keyboard shortcuts

Every command has an editable key. The defaults cover sessions and tabs, the
terminal, the workspace, the command window, the Command Dock, and Settings
itself, using the accelerators a terminal operator expects.

<p align="center"><img src="docs/media/keyboard-shortcuts.png" alt="The Keyboard shortcuts settings pane: grouped actions with their key capsules, a filter field, and Reset all" width="722"></p>

**Sessions**

| Action | Default keys |
| --- | --- |
| New device (add and connect) | Alt+C |
| Express connect | Alt+Q |
| Local shell | Alt+Shift+L |
| SFTP session for the active tab | Alt+P |
| Reconnect active tab | Alt+Shift+R |
| Reconnect all ended tabs | Alt+A |
| Disconnect active tab | Alt+D |
| Disconnect all tabs | Alt+Shift+D |
| Clone active tab | Alt+Shift+C |
| Active sessions | Alt+Z |

**Tabs**

| Action | Default keys |
| --- | --- |
| Next tab | Ctrl+Tab |
| Previous tab | Ctrl+Shift+Tab |
| Close tab | Ctrl+F4 |
| Select tab 1 to 9 | Alt+1 to Alt+9 |
| Select tab 10 | Alt+0 |

**Terminal**

| Action | Default keys |
| --- | --- |
| Copy selection | Ctrl+Shift+C, Ctrl+Insert |
| Paste | Ctrl+Shift+V, Shift+Insert |
| Select all output | Ctrl+Shift+A |
| Find in terminal | Ctrl+F |
| Clear screen | Ctrl+Shift+K |
| Reset terminal | Not assigned |

**View**

| Action | Default keys |
| --- | --- |
| Zoom in | Ctrl+= |
| Zoom out | Ctrl+- |
| Zoom reset | Ctrl+0 |
| Full screen | Alt+Enter |
| Toggle the Device Manager | Alt+M |
| Command window | Alt+G |
| Command Dock | Alt+J |

**Command window**

| Action | Default keys |
| --- | --- |
| Send to the active session | Ctrl+Shift+T |
| Send to visible sessions | Ctrl+Shift+B |
| Send to all sessions | Ctrl+Shift+S |

**Command Dock**

| Action | Default keys |
| --- | --- |
| Focus the command filter | Alt+Y |

**Application**

| Action | Default keys |
| --- | --- |
| Settings | Ctrl+, |

To change one, open **Settings → Keyboard shortcuts** and click a key capsule,
then press the replacement chord. **Backspace** clears the binding, **Esc**
cancels, and **+** adds another binding to the same action. A chord that another
action already uses moves to the action you are editing, so two commands never
fire together. **Reset** restores one action and **Reset all** restores every
default. Bindings are stored in the local workspace settings and sync when Sync
is on.

Shortcuts stay out of the way while you type: copy, paste, and select-all keep
their normal behaviour in text fields, and a modal dialog owns the keyboard
while it is open.

## Device library

<p align="center"><img src="docs/media/device-library.png" alt="The device manager showing nested folders of saved devices" width="280"></p>

- **Add device** saves a named connection. Type a folder path such as
  `Lab / Switches`, or create the folder from the sidebar first.
- **Express connect** opens a one-time connection using a hostname, IP address, or
  OpenSSH config alias. Choose **SSH**, **SFTP**, **Telnet**, or **Raw TCP**.
  For SSH and SFTP in the desktop app, pick a **Saved login** from the credential
  vault to use it for that connection. Select **Save to device library** to create
  a profile and connect in one step; ticking it also stores the saved-login
  binding.
- **Double-click** a saved device, or press **Enter** on it, to connect. A
  folder's arrow expands or collapses it, and folder actions can connect every
  device in a folder and its subfolders.
- **Right-click menu** on a saved device or selection: connect, open SFTP, edit
  settings, move, or export redacted profiles. **Shift+F10** opens it from the
  keyboard.
- **Search** matches name, folder, host, username, description, or protocol. End
  a search with `/` to match folders.

### Folders

- Right-click the **Device Manager** heading or blank space to create a
  top-level folder.
- Right-click any folder to expand or collapse it, add a subfolder, rename it,
  or move it. **Cut folder** and **Paste folder** move a branch.
- **Delete folder** asks for confirmation before removing the folder and the
  saved devices inside it.

### Selecting and arranging

- Click a session or folder to select it. **Shift-click** selects the visible
  range; **Alt-click**, **Ctrl-click**, or **Command-click** toggles single
  items.
- Drag the selection onto a folder, or onto the **Device Manager** heading, to
  move it to the top level.
- Drag sessions above or below a sibling, or drop folders along the top or
  bottom edge of a sibling, to reorder them. The saved order is yours and is
  remembered between launches. **Move up** and **Move down** in the right-click
  menu do the same from the keyboard.
- Drag the right edge of the **Device Manager** to set its width. Double-click
  the edge, or press **Enter** on it, to return to the default; arrow keys
  resize it from the keyboard.
- The toolbar buttons expand or collapse every folder at once, switch the list
  to **compact** mode (names only), and **minimize** the panel to a narrow rail.
  Width, compact list, and minimized state are remembered. Expand and collapse
  all are disabled while a search is active, because search shows every match
  open.

> The desktop window turns off the operating system file-drop handler so that
> in-app drags reach the webview on Windows. Use
> **Settings → Import and export** rather than dropping files on the window.

## Import and export devices

- **Settings → Import and export** reads three formats: a Sungrazer SSH JSON
  backup, CSV/TSV with a header row, and another SSH client's settings export
  XML.
- **Settings → Import and export** (and **Export selected** in the device
  manager or the session list) opens an export dialog that writes a JSON
  backup. By default the backup holds devices only: no passwords and no local
  vault references. Check **Include passwords and saved logins** to add the
  passwords saved for the exported devices and every login in the credential
  vault, or **Include AI agent settings and API keys** to add the agent
  provider profiles, `agent.md`, and each profile's API key. Ticking either
  checkbox requires a passphrase of at least 8 characters and encrypts the
  backup, so API keys never appear in a plain backup.
- A backup that includes AI agent settings is a version-3 backup (it may also
  carry a saved-logins block). Older readers — the command-line import path and
  earlier app builds — reject a version-3 backup with a clear message instead
  of dropping the data.
- Importing a backup that carries saved logins asks for that passphrase,
  restores the logins into the credential store, and relinks each device to its
  saved login. A version-3 backup with an agent block asks for the passphrase
  once and, before anything agent-related is applied, shows a confirmation
  naming what will be restored and which local agent configuration it replaces;
  the keys go straight to the credential store and are never displayed.
  Skipping the passphrase imports the devices without saved logins and leaves
  local agent settings and keys untouched. Re-importing the same backup
  refreshes its logins instead of duplicating them.
- A backup written from the desktop app also carries the appearance settings —
  the app theme, accent colour, UI font size, line height, and density — and
  importing it applies them. An appearance block is validated strictly: unknown
  keys, unknown themes, invalid colours, or out-of-range values reject the file
  with a clear message instead of falling back silently, and appearance never
  touches credentials or connections. Backups without an appearance block leave
  the current appearance alone.

### From a settings export

- Session and folder names, SSH, SFTP, Telnet, and raw TCP transports, hosts,
  usernames, ports, descriptions, identity file paths, and session jump hosts
  carry over. Identity paths written as `${VDS_SSH_DATA_PATH}` become `~/`.
- Saved logins come across too: an entry in the export's **Credentials** folder
  becomes a vault login, while a password that only one session stored stays
  with that session and is not added to the vault. Every session is linked to
  the login it used.
- If the export was protected with a configuration passphrase, the import asks
  for it once and lets you skip the logins it cannot unlock.
- Passwords are decrypted in the app and written to the system credential
  store, never to the device library. Re-importing the same export refreshes
  those logins instead of duplicating them.
- RDP, serial, local shell, and template sessions are skipped, empty folders are
  not created, and folder paths longer than 60 characters keep their deepest
  folders.
- A progress window shows each stage (reading the file, reading the sessions,
  storing saved logins, saving the devices) with the percentage inside a filling
  ring, so a large export never looks stalled. Exports up to 32 MB import in one
  step.

### CSV and TSV

Use a header row. The `host` column is required.

| Column | Required | Meaning |
| --- | --- | --- |
| `host` | Yes | Hostname or IP address of the device. |
| `name` | No | Name shown in the device library. |
| `username` | No | Login name for the device. |
| `port` | No | Port to connect to. |
| `group` | No | Folder path, for example `Lab / Switches`. |
| `description` | No | Free-text note for the device. |
| `protocol` | No | One of `ssh`, `sftp`, `telnet`, or `raw`. |

**Manage devices** opens multiple profiles at once, or changes their
description, folder, username, or port in bulk. **Export selected** shares just
the selected profiles and omits usernames, key paths, and jump hosts by default.
It opens the same export dialog, so saved logins and AI agent settings can be
included with a passphrase there too.

## Connection defaults

<p align="center"><img src="docs/media/connection-defaults.png" alt="The Connection defaults settings pane, with the username and port fields above the collapsible SSH options, terminal preferences, logon actions and logging sections, and Reset and Save defaults actions" width="722"></p>

**Settings → Connection defaults** prefills SSH options and terminal
preferences in Express connect and new profiles. Leave **Username** and
**Port** blank to use OpenSSH configuration or the client defaults.

Profiles can specify:

- Identity and certificate paths.
- Jump hosts, including a comma-separated chain.
- Keepalives, compression, agent forwarding, and X11 forwarding.
- A SOCKS port and TCP forwards. App-configured forward listeners request
  loopback binding; OpenSSH configuration can supply additional forwarding
  rules.

Telnet and raw TCP are built into Sungrazer SSH. Telnet negotiates terminal
type and window size, so resizing the window reaches the device.

Verify unknown host fingerprints against a trusted source before accepting them
in the terminal.

## Sessions and workspaces

<p align="center"><img src="docs/media/active-sessions.png" alt="The active sessions dialog listing open sessions with disconnect and reconnect actions" width="475"></p>

- Right-click a tab to clone, disconnect, reconnect, rename, save, or edit the
  session, or to close the tab, other tabs, tabs to its right, disconnected
  tabs, or all tabs; the menu also opens the Command Dock for that session.
  Right-click terminal output to copy, review a clipboard paste, find text, or
  open the Command Dock for that terminal.
- **Layout** switches between tabs, columns, and rows.
- **Active sessions** filters sessions, disconnects, reconnects, or closes them
  in bulk, and clones or reorders a selected session. Disconnecting keeps the
  output visible; reconnecting or cloning starts a fresh terminal. Press
  **Enter** in a disconnected tab to reconnect it.
- **Workspace snapshots** save session definitions plus the tab or tile layout.
  Enter a new name to save, rename, or duplicate a snapshot. **Replace from
  current** captures the current sessions and layout under the selected
  snapshot name. **Open on startup** makes that snapshot take precedence over
  reopening the last saved device tabs.
- **Settings → Appearance** picks a named window theme (Midnight, Graphite,
  Paper, or High contrast), follows the system, or matches the terminal colour
  scheme, and sets an accent colour from presets or a custom colour. Button and
  focus colours are derived to stay readable, and a warning appears when a
  custom accent has too little contrast against the background. UI font size
  (12–18 px), line height, and a Comfortable or Compact density are set in the
  same pane; compact density tightens list rows, dialog padding, and toolbar
  heights across the window, and the native window title bar and background
  follow the active theme. Changes apply immediately.
- **Settings → Terminal** reopens saved SSH and SFTP device tabs at startup;
  this is off by default. It also chooses a terminal colour scheme (including
  following the system), enforces a minimum text contrast ratio (off, WCAG AA,
  or WCAG AAA), picks the font family, weight, bold weight, line height and
  letter spacing, sets the cursor style, blink, width and inactive look, adjusts
  the padding around the terminal, toggles bright bold text, chooses whether
  the bundled JetBrains Mono face (SIL OFL) leads the font stack, enables
  programming ligatures (off by default; needs a font with ligatures and can
  affect column alignment), selects Unicode 11 character widths, turns on the
  WebGL renderer (off by default; falls back to the DOM renderer if the
  context is lost), and can stop the app from confirming a multiline paste.
  Background opacity (20–100%), blur
  radius, and an optional PNG, JPEG, WebP, or GIF image (up to 1.5 MB) with
  cover, contain, stretch, or tile fit and a dim level soften the terminal;
  while either is active the app automatically enforces at least WCAG AA text
  contrast and keeps the text background from sitting at full brightness over
  an image. On Windows the window is made transparent while a translucent
  background is active; other platforms keep the opaque shell. Device and
  Express connect terminal
  preferences can override the colour scheme, font family, weights, line
  height, letter spacing, padding, cursor style, blink, width and inactive
  look, contrast floor, scrollback, terminal size, and the SSH `TERM` value —
  leaving any field blank inherits the app default.
- **Settings → Colour schemes** imports a palette from an iTerm2
  `.itermcolors` file, a Windows Terminal scheme JSON, plain ANSI-slot JSON, or
  a scheme copied from this app, by paste or file. Edit any custom scheme per
  colour (with a reset on each slot), duplicate a built-in scheme, copy a
  scheme as JSON to share, or delete it. Custom schemes join the terminal
  colour scheme list and travel in device backups.
- Pasting text with line breaks opens **Confirm multi-line paste**, which shows
  the destination and the clipboard contents, how many lines the paste would
  run, and a **Do not show this dialog again** choice. Tick **Override line
  send delay** to send the clipboard one line at a time at the chosen interval,
  so a slow or busy console keeps up; pressing any key during that paced paste
  stops the lines that are left. The dialog appears for every multiline paste,
  including into an application that has enabled bracketed paste; there the
  clipboard is sent as one block unless a line delay is set, which sends it
  line by line without bracketed framing.
- The **Command window** sends typed text or a saved command to the active
  session, the visible sessions, or every open session, and keeps a local
  history of what was sent.
- **Tools** opens local shells, serial consoles, the byte inspector, the File
  transfer pane, and the scratchpad, and starts session logs. **Find**, beside
  it, searches terminal output. The serial console needs operating-system
  access to the selected port.

## Terminal security badge

<p align="center"><img src="docs/media/pq-badge.png" alt="The status bar showing an open SSH session, the negotiated AEAD hash algorithm with the teal PQ Safe badge, the disconnect action, and the open session count" width="820"></p>

The status bar shows how the session you are viewing is protected.

- For SSH and SFTP the badge names the SHA algorithm the connection uses: the
  per-packet MAC digest when it has one (`SHA2-256-ETM`), otherwise the hash of
  the key exchange (`SHA2-256` for `curve25519-sha256`), because an AEAD cipher
  authenticates its own packets and has no separate MAC.
- Hover it to see the encryption used in each direction, the key exchange, and
  the host key algorithm.
- It turns amber when a legacy cipher or MAC is in use (CBC, 3DES, RC4, MD5,
  SHA-1).
- Telnet, raw TCP, and serial consoles are labelled **Unencrypted**, because
  those transports have no encryption at all.

## Command Dock and button bar

<p align="center"><img src="docs/media/command-dock.png" alt="The Command Dock panel: a minimize button beside the title, a folder tree with colour-coded commands, a selected command, and the send, new, cut, copy, paste, delete, properties, and new-folder toolbar above the filter field" width="360"></p>

- **Command Dock** sits on the right, with a narrow **Commands** rail always
  available on the right edge while the panel is closed. Click the rail or
  press **Alt+J** to open the panel; the header's minimize button collapses it
  back to the rail. Drag its left edge to resize it, or focus the separator and
  use the arrow keys; double-click or press **Enter** to reset it. Width and
  open state are remembered and sync with the rest of the workspace settings.
- The toolbar has Send, New command, Cut, Copy, Paste, Delete, Properties, and
  New folder. The tree shows nested folders and commands with optional coloured
  terminal icons, and empty folders persist. Top-level commands come first,
  then folders sorted naturally; commands sort naturally inside folders. Click
  a folder's chevron, or double-click its name, to collapse or expand it.
- **Double-click** a command to run or send it to the active session, or
  **Shift+double-click** to target every open session. Press **Enter** on a
  focused command row to send to the active session, or **Shift+Enter** for all.
  Right-click a command for **Send to active session**, **Send to visible
  sessions**, **Send to all sessions**, **Review in command window**, Cut, Copy,
  Duplicate, Delete, and Properties. Visible sessions are those currently shown:
  the active tab in tabs layout, or every open session in columns and rows.
- Right-click a folder for New command, New folder, Paste, Rename folder, and
  Delete folder; right-click blank tree space for new commands and folders,
  Paste, Import commands, and Export commands. Cut, copy, and paste work on
  commands and folders, including nested folder paths; a folder cannot be
  pasted into itself, and deleting a folder removes its commands after
  confirmation.
- The **filter** field matches command labels, descriptions, command text, and
  folders. End the query with `/` to filter folders by substring and show their
  commands. **Esc** clears the filter, then hides the panel.
- **Properties** sets the Function, Folder, function detail, Label, Icon
  colour (Default or Red, Orange, Yellow, Green, Teal, Blue, Purple, or Pink),
  and Description. **Send String** and **Send String to Command Window** use
  Command text; **Append Enter** applies to Send String only (on by default,
  including legacy commands). Send String accepts `\r` (carriage return),
  `\n` (newline), `\t` (tab), `\e` (escape), `\b` (backspace), `\\` (backslash), `\p` (one-second pause), `\v` (paste the clipboard), and octal codes such as `\033`; literal
  line breaks also send Enter, and **Append Enter** adds a trailing carriage
  return without doubling one trailing newline. A command that uses `\v` shows
  the destinations and clipboard contents and asks for confirmation before
  sending.
- **Functions** besides Send String are **Send String to Command Window**
  (loads editable text into the command window), **Credentials** (sends a
  username, password, or both from a saved login to the active session after a
  confirmation that does not reveal the password), **Menu Function** (runs an
  application menu action), **Scroll Bar Function** (vertical terminal
  scrolling), **Telnet Function** (AO, AYT, break, interrupt, and synch on
  Telnet sessions), **TN3270 Function** (reported unavailable because this app
  does not emulate TN3270), **VT Function** (VT key codes and print screen;
  auto print and hold screen report unavailable), **SSH Function** (break,
  close, new, next or previous session, and agent status), **Button Bar
  Function** (show, hide, or toggle the user button bar), **Run Script**
  (starts a local script or executable with arguments, without a shell), and
  **Launch Application** (starts a local application from an absolute path,
  without a shell). Session actions use the chosen scope; Credentials and local
  actions run once for the active session.
- **Settings → Command Dock** has Import commands and Export commands for JSON
  backups (version 2; version 1 command backups still import). Backups include
  folders, function, detail, arguments, credential field choice, icon colour,
  description, and Append Enter; Credentials commands store only the saved-login
  id, never a password. Commands and panel state sync with the rest of the
  workspace settings when Sync is on, and local JSON backups remain available.
- **Button bar** holds reusable buttons that send text to a chosen scope. Add,
  edit, or remove buttons from the button bar editor; Button Bar Function
  commands can show, hide, or toggle the bar.

## File transfer

<p align="center"><img src="docs/media/file-transfer.png" alt="The File transfer pane: a recursive folder search with two selected results (one in a subfolder) and a selection bar offering Download selected (2), the transfer queue with a completed download and a running upload, and a remote-edit entry with local changes ready to save back" width="380"></p>

- Open **Tools → File transfer**, or the **Files** rail on the right edge, to
  open the File transfer pane for the active SSH or SFTP session. The pane
  follows the active session: selecting another SSH or SFTP session reconnects
  it, and a session that is not SSH or SFTP, or has ended, shows a prompt to
  select one.
- The pane opens in the remote account's home folder. Type a path and press
  **Enter** to go there, use **Up** or **Refresh**, or create a folder with
  **New folder**. Each row shows the name, size, and modification time, with
  **Rename** and **Delete** actions; folders sort before files and open when
  selected. Renaming and deleting ask for confirmation, and a folder can only
  be deleted when it is empty.
- **Search** the folder on screen and its subfolders: type in the search box
  and matching file and folder names appear with their path relative to the
  current folder. A folder result opens that folder; file rows keep
  **Download**, **Edit**, **Rename**, and **Delete** on their full path, and a
  rename or delete refreshes the search. Clearing the search box, pressing
  **Esc**, or navigating returns to the folder listing. A large tree stops
  after 200 matches, 500 folders, 20,000 entries, 10 levels, or 8 seconds and
  says when it stopped early; symlinks are listed but never followed.
- **Upload** picks one or more local files and queues them into the folder on
  screen. **Download** asks for a local destination folder the first time and
  remembers it for the session. The **Queue** runs one transfer at a time with
  a progress bar, transferred and total sizes, and **Cancel**, **Retry**, and
  **Remove** actions. A cancelled or interrupted transfer keeps its partial
  data and continues where it stopped when retried; an existing destination
  offers **Overwrite** instead of being replaced silently. Finished transfers
  show the file's SHA-256 checksum. Downloads of 1 MB and larger are split into
  up to the **Download connections** set in **Settings → File transfer**
  (default 4, range 1–8; 1 turns segmented downloads off) parallel segments
  read over separate connections, opened together so high-latency links do not
  pay one handshake per worker: each segment is kept beside the destination
  while it runs, a cancelled segmented download resumes piece by piece, and
  when the extra connections cannot sign in the download falls back to one
  connection. More connections help most on slow or high-latency links; on a
  fast local network four workers already saturate a limited server, and the
  setting applies to downloads started after the change.
- **Select several files** for batch download: click a file to select it,
  **Shift-click** another to select the range between them, and **Alt-click**
  (or **Ctrl/Cmd-click**) to add or remove single files. Folder rows and
  modifier clicks behave like a file manager; search results can be selected
  the same way. The selection bar shows the count with **Download selected**
  and **Clear**. Files with the same name from different subfolders keep their
  folder path in the saved name (for example
  `backups_2026-11-30_edge-fw-01.cfg`). Navigating, searching, or refreshing
  clears the selection.
- **Edit** downloads a remote file to a private temporary folder and opens it
  in your default application. The pane watches the local copy and the remote
  file: **Diff** shows a line diff, **Save back** uploads the local copy to the
  same remote path, and **Discard** deletes the temporary copy. When the remote
  file changed since it was opened, saving asks for confirmation before
  overwriting it. Save or discard changes before closing the pane or switching
  sessions.
- Transfers use a separate `ssh` SFTP channel with the same system OpenSSH
  client, host-key checks, and legacy host-key retry as sessions. A saved login
  uses the credential vault for direct password authentication; a manual
  connection uses its key, agent, or certificate and asks for a password, key
  passphrase, or verification code in an in-app dialog when OpenSSH requests
  one. The connection signs in separately from the terminal session. Jump hosts
  work on manual connections. See [Credentials](#credentials).

## Logging and transcripts

<p align="center"><img src="docs/media/diagnostics.png" alt="The Diagnostics settings pane showing the log file path, Show in folder, and the Debug mode checkbox" width="722"></p>

- **Tools → Start session log** records terminal output on demand. Select
  **Log file** in the status bar to see its path. Logs can contain commands or
  sensitive values echoed by the remote terminal.
- **Tools → Print transcript** opens the active transcript as a printable page
  in your default viewer. The page is written to a private file in the app's
  cache folder, removed about ten minutes after it opens, and any page left from
  an earlier run is cleared the next time you print.
- **Settings → Diagnostics** shows the application log and can reveal it in your
  file manager. It records startup, connection attempts and their errors, update
  checks, and crashes, so you can attach it to a bug report. The log keeps the
  newest records in `logs/sungrazer.log` inside the app data directory and rolls
  older ones aside. Credential-shaped values (`password=`, `passphrase:`,
  `secret=`, `token=`) are replaced with `[redacted]` before a record is written.
- **Debug mode** in **Settings → Diagnostics** adds detailed records to the same
  log while you troubleshoot: the connection handshake and host-key trial,
  session options and authentication steps, saved-login lookups by id, sync
  stages and record counts, and update check details. It is off by default and
  stored on this computer only, never synced. DEBUG records go through the same
  redaction and length limits as other records, so credential-shaped values stay
  redacted and passwords, key material, and terminal output are never logged.
  Turn it off when troubleshooting is done. Setting `SUNGRAZER_LOG=debug` forces
  debug records without the toggle, and `SUNGRAZER_LOG=off` disables the log
  entirely.

## Keyword highlighting and known hosts

<p align="center"><img src="docs/media/keyword-highlighting.png" alt="The Keyword highlighting settings pane, listing named keyword sets above the editor for colours, styles and regular expressions" width="722"></p>

<p align="center"><img src="docs/media/known-hosts.png" alt="The Known hosts settings pane listing host keys with their key type and SHA-256 fingerprint, each with a Remove action" width="722"></p>

- **Settings → Keyword highlighting** keeps named keyword sets. Enabled sets
  colour matched text in every open terminal. Each rule can set a colour, bold,
  reverse video, underline, blink, case sensitivity, and whether it is a
  regular expression. **Import .ini file** reads a keyword list from a `.ini`
  file, including its colours, styles, and regular expressions.
- **Settings → Known hosts** lists `~/.ssh/known_hosts` with key type and
  SHA-256 fingerprint, and can remove an entry. Removal leaves an audit comment
  instead of silently dropping the line.

## Automate logon and logging

Each saved device can carry logon actions and logging settings.

- **Initial command** is sent after the session connects. Enable **Send a
  carriage return after connecting** when the device needs an extra Enter first.
- **Expect / send steps** run in order against incoming output. Write one step
  per line as `expect => send`, optionally followed by `:: milliseconds` for the
  step timeout (100–60000, default 30 seconds). `\r` and `\n` are accepted in
  responses. Steps stop at the first timeout and report it in the terminal.
- **Logging** selects raw bytes or screen text, an optional file-name template
  (`%h` is the host; date tokens such as `%Y%m%d` work), timestamping, midnight
  rollover, unique names, and append mode. File names cannot contain folders or
  control characters; logs are written to the app log directory with owner-only
  permissions where the platform supports it. Logging starts automatically when
  **Start logging on connect** is enabled.

Automation carried by an imported device file, or new or changed automation from
a synced device record, stays disabled until you review and enable it in the
device editor on that computer; a cosmetic sync update with the same destination
and actions keeps the local enable switch.

## Terminal emulation

Devices and express connections can select an emulation: xterm with 256 colours
(default), xterm, VT100, VT102, VT220, VT320, ANSI, SCO ANSI, the Linux console,
and a dumb terminal. The selection sets the `TERM` value for SSH and the
negotiated terminal type for Telnet.

TN3270, Wyse, and TVI emulations are not implemented; use a client that supports
them for those devices.

## Credentials

Open **Settings → Credential vault**, then select a saved login in the device
editor or in **Express connect** (SSH and SFTP, desktop app only). A username on
the saved login takes precedence over the device username.
Passwords are stored in the operating system credential store: an unlocked
Secret Service on Linux, Keychain on macOS, Credential Manager on Windows.
Device backups omit passwords and local vault references unless you choose
**Include passwords and saved logins** in the export dialog, which requires a
passphrase and encrypts them.

Saved passwords require a direct SSH or SFTP connection and an OpenSSH client
with `SSH_ASKPASS` support. On the first connection, compare the fingerprint in
the host key dialog with a trusted source before selecting **Trust host key**.
OpenSSH records the accepted key and continues the connection with the saved
password. In the desktop app, **Express connect** can also use a saved login for
direct SSH or SFTP password authentication, with the same `SSH_ASKPASS` limits;
ticking **Save to device library** also stores the binding on the new device.
Jump hosts, keyboard-interactive authentication, and MFA still require **Connect
manually** or **Express connect** without a saved login.

## Sync across computers

Open **Settings → Sync** to keep the device library, optionally the saved
logins, and all workspace settings and data in step across computers. Sync is
off until you set it up and every record is encrypted on your computer before
it is uploaded. Choose one of three providers:

| Provider | Cost | What it needs |
| --- | --- | --- |
| **Sync file in a cloud folder** | Free | A folder inside a cloud drive you already sync (Dropbox, OneDrive, iCloud Drive, Nextcloud, …). |
| **WebDAV server** | Free | A WebDAV folder URL, username, and password over HTTPS. |
| **Sungrazer Sync** | $5/month | An account key from the Sungrazer Sync subscription ([subscribe on the website](https://sungrazer.dev/#sync)). After checkout completes, Sungrazer emails a one-time claim link to the checkout address; open it to reveal the key once, then paste it here. The server stores the encrypted file plus account metadata (checkout email, Stripe customer/subscription ids, account-key hash, claim-token hash, and a pending account key until first claim). |

The $5/month Sungrazer Sync price only covers the cost of running the sync
relay server. Two free options — a cloud folder or your own WebDAV server —
are available and do the same sync with the same encryption; no sync feature is
reserved for the paid option.

To start, pick a provider, choose **Create a new sync**, enter a sync passphrase
of at least 10 characters, and choose whether to **Sync saved logins and
passwords** and whether to **Sync AI agent settings and API keys** (both
checkboxes are off by default and independent). The one-time recovery code is
shown once; store it safely, because it is the only way to join another
computer if you forget the passphrase. On the next computer, choose **Join an
existing sync** at the same location and enter the passphrase, or the recovery
code, and tick the same saved-login and AI agent choices — the join refuses a
mismatch. Select **Sync now** to exchange
changes; a ring-style progress window shows the current stage (checking the
location, syncing records, uploading, finishing) and the pane shows the last
result and how many records moved. The status line also shows **Workspace
settings and data: synced**. Setting up a sync shows the same progress window
while keys are prepared or unlocked and records are exchanged. While Sungrazer
SSH is open it also checks the sync location about every two minutes, refreshes
the device list, and applies another computer's workspace settings live to the
open window when changes arrive.

After checkout, the Stripe success page only carries the Checkout session id; the account key is revealed only through the one-time claim link emailed to the address used at checkout (the link works once and includes a separate emailed claim token, so the session id alone cannot claim the key).

Lost the Sungrazer Sync account key? Enter the email used at checkout at `https://sync.sungrazer.dev/recover.html` and follow the one-time link emailed from `noreply@sungrazer.dev`. It issues a new account key and stops the old one from working; the encrypted sync file and your sync passphrase or recovery code are unchanged, so you still need that passphrase or recovery code to decrypt the library on the new key. To manage or cancel the subscription, update the payment card, or view invoices, open `https://billing.sungrazer.dev/billing.html` and enter the account key, or sign in with your checkout email using Stripe's [billing login link](https://billing.stripe.com/p/login/eVqdR9gGU7g1gVn0sH1Jm00).

Each device, login, and workspace setting is a separate encrypted record in the
same sync document. A change made on one computer is pushed and pulled on the
next sync; when the same record changed on two computers, the edit already in
the sync file wins and the local losing edit is kept encrypted under
`sync/conflicts/` in the app data folder. Deleting a device or login removes it
from the other computers; deleting a synced workspace setting (for example
resetting connection defaults) syncs a tombstone so the deletion reaches the
other computers too. Before remote changes are applied, copies of
`profiles.json`, `credentials.json`, and `workspace-sync.json` are saved under
`sync/backups/` (the ten newest are kept).

The sync document is version 4. Versions 1, 2, and 3 remain readable with AI
agent settings treated as off; older clients cannot read a version-4 document.
Both setup choices — saved logins and AI agent settings — are authenticated
into the sync key and fixed when the sync is created, and a computer joining
the sync must confirm the same choices. The limits stay at 1 MiB total and
5,000 records, and each workspace asset is stored as valid JSON text up to
384 KiB.

Workspace settings and data synced as their own encrypted records:

- Terminal preferences — theme, font, cursor, contrast floor, padding, scroll
  behaviour, paste confirmation, reopen preference, and background opacity,
  blur, dim, and fit — everything except the background image.
- Workspace snapshots (session descriptors and layout; saved-login references
  are stripped and stay local), scratchpad notes, and connection defaults.
- Device-library folder list, order, collapsed state, and the sidebar layout
  (width, compact, and minimized state).
- App theme, accent colour, and UI font, line height, and density.
- Keyword highlighting sets, update-check preferences, keyboard shortcuts, and
  custom terminal colour schemes.
- Command Dock commands and panel state (folders, collapsed, width,
  visibility), the button bar, and Command window history.

While the app runs, the webview mirrors each synced workspace asset into a
local backend store (`workspace-sync.json` in the app data directory) and
hydrates settings from that store on startup before the UI reads them. Local
setting changes are written to the store, and the next background sync or
**Sync now** includes them. When another computer's settings arrive they are
applied live to the open window: theme, terminal appearance, shortcuts, keyword
sets, Command Dock, snapshots, notes, connection defaults, device-rail order,
sidebar, update preferences, command history, and button bar. A computer's own
terminal background image is preserved when remote terminal preferences are
applied. `workspace-sync.json` is local plaintext app data at the same trust
level as the browser storage it mirrors; it is never uploaded in plaintext.

Not synced and kept on this computer: session logs, the diagnostic log, the
diagnostic Debug mode choice, the OpenSSH `known_hosts` file, saved-login
references in devices and workspace snapshots (a snapshot's session
`credentialId` is stripped before syncing and each computer's local snapshot
binding is preserved when remote snapshots are applied), whether per-device
logon automation is enabled, open tab and startup-tab (`reopen`) state, and the
terminal background image (up to 1.5 MB, while each synced workspace asset is
capped at 384 KiB). Synced Command Dock entries can carry Run Script, Launch
Application, or Credentials references, but they remain operator-initiated
actions and never run automatically, and settings arriving from another
computer cannot arm logon automation.

When **Sync AI agent settings and API keys** is chosen when the sync is created,
the agent provider profiles from `agent.json` (one record), the `agent.md` text
(one record), and each provider profile's API key (one record each) travel as
sealed agent records encrypted under the sync data key. Pulled keys are written
straight to the operating system credential store and are never shown in the
app or written to `agent.json`. Conversations and terminal transcripts never
travel. A synced `agent.md` policy block never arms itself: when it differs
from the policy approved on this computer it is held pending, the agent refuses
to run, and **Settings → AI Agent** shows a review banner with the differences
and **Confirm policy** and **Discard** buttons; a prose-body change with the
same policy applies normally, and keys are used only under the locally
approved policy.
**Disconnect** stops syncing on that computer and removes its sync key while
keeping the local device library, saved logins, and workspace settings. Losing
both the passphrase and the recovery code is unrecoverable; no key is stored
on the server. The [security model](SECURITY.md) describes the encryption and
transport checks.

## AI agent

Open **Settings → AI Agent** to configure an optional assistant that works
alongside an open SSH session.

- **Providers.** Choose a provider from the **Provider** dropdown: **OpenAI**
  (chat-completions), **Anthropic** (messages), **OpenRouter**
  (chat-completions, default base URL `https://openrouter.ai/api/v1`), and
  **OpenCode Go** (chat-completions, default base URL
  `https://opencode.ai/inference/go/openai/v1`), any saved custom providers by
  name, or the final **Custom provider…** option. Choosing any of the four
  built-in presets hides the Name and Base URL fields because Sungrazer fills
  in the default endpoint itself, so the **API key** sits directly under the
  Provider dropdown, followed by **Model**. Each preset binds to its own saved
  profile (distinguished by base URL), so an OpenAI profile and an OpenRouter
  profile can coexist; the active one is marked **(active)**. Choosing
  **Custom provider…** reveals **Name** and **Base URL** in that order,
  followed by the API key; after **Save provider** the custom provider appears
  in the dropdown by its name alongside the presets. Saving a leftover legacy
  profile keeps its stored label and base URL. **Fetch models** queries the
  endpoint's model list, **Test connection** sends one minimal request, and
  **Set active** chooses the provider the agent uses. Both buttons also work
  before saving, using the values currently in the form; when you edit a saved
  provider, a blank API key field reuses the key already in the credential
  store, so you can list models, test, or change the model and save without
  re-entering it. The API key is saved to the operating system credential
  store under the agent service, is write-only from the settings pane and is
  never shown again after saving; **Clear key** removes it and **Delete**
  removes the provider.
- **OpenCode Go session header.** OpenCode Go rejects requests that omit its
  required `x-opencode-session` header (HTTP 400 MissingSessionID, shown as a
  generic rejected-request error). Sungrazer sets this header automatically
  for OpenCode Go profiles: a stable per-conversation value is sent with
  **Test connection**, **Fetch models**, and agent chat requests. Only the
  header name is stored in the non-secret profile metadata in `agent.json`;
  the value is generated by the app and never stored, and API keys still live
  only in the credential store. Custom providers do not get this header
  automatically.
- **Instructions.** The instructions file `agent.md` lives in the app config
  directory beside `agent.json`. Create a template, open the file, or edit it
  in Settings and select **Save instructions**. Its frontmatter is a policy the
  Rust backend validates fail-closed: `version: 1`, `autonomy` (`read-only`,
  `confirm`, or `auto`), `tools`, and `commands` with `allow`, `ask`, and `deny`
  glob-command patterns. A command matching any `deny` pattern is refused even
  when an `allow` pattern also matches. The Markdown body is guidance for the
  model.
- **Agent dock.** Open the dock from the workspace header. It attaches to the
  open SSH tab only on an explicit action — sending the first message or
  choosing **Attach to active tab** — and starting an attachment begins a fresh
  conversation. The dock shows the policy autonomy badge and a card for each
  tool call, and **Stop** cancels the current turn. Switching tabs does not
  retarget the conversation; closing the attached session ends it, and
  conversations are kept in memory only. Agent replies render Markdown —
  headings, lists, tables, fenced and inline code, emphasis, strikethrough and
  links — with all model text escaped, raw HTML never injected, images shown as
  links instead of loaded, and links opened in the system browser only for
  http/https URLs.
- **Tools and policy.** The `tools` list in `agent.md` chooses the tools the
  model may request: `read_terminal` returns recent output from the attached
  session, and `run_command` types a command into the attached session and
  returns its output. Every `run_command` request is evaluated in Rust against
  the policy before anything is written. A command matching any `deny` pattern
  is refused. In `read-only` autonomy only commands matching `allow` run; in
  `confirm` mode `allow` matches run while `ask` matches and unmatched commands
  pause for approval; in `auto` mode `allow` matches run, `ask` matches pause
  for approval, and unmatched and `deny` matches are refused. Any other tool
  request is refused in Rust.
- **Approval cards.** An approval card shows the exact command and the attached
  session with **Run once**, **Allow for this run**, and **Deny**. **Allow for
  this run** remembers only that exact normalised command for the attached
  session in memory, until `agent.md` is saved or reloaded, the active provider
  changes, the session closes, or the app exits. A 120 s timeout, **Stop**, or a
  closed session denies.
- **Command limits.** Commands go only into the attached open SSH session's
  existing writer; commands containing control characters are rejected, a
  session still receiving output is refused as busy, each command has a 5–120 s
  timeout (default 20 s), and output is returned ANSI-stripped and capped at
  16 KiB with a note when it timed out or the session closed. No command runs
  on this computer and no new connection is opened.

Using the agent sends your messages, the `agent.md` instructions, terminal
output returned by `read_terminal`, and command output returned by
`run_command` from the Rust backend to the provider endpoint you configured. Do not put credentials in `agent.md`. The
[AI agent guide](https://docs.sungrazer.dev/agent) covers autonomy modes,
matching rules, and the dock in more detail.

### Device identification

The agent identifies the attached platform and adapts its guidance to it:

- **SSH server banner.** The server software string captured from OpenSSH
  verbose output is matched locally against a signature table into show-style
  CLI, display-style CLI, or shell (`detected by banner`, medium confidence).
- **Login banner or prompt.** If the server string is missing or inconclusive,
  the last 8 KiB of terminal text is matched the same way (`guessed from
  prompt`, low confidence).
- **Version probe.** If the platform is still unknown, the system prompt
  instructs the agent to run one harmless version probe through the normal
  `run_command` policy and approval path, trying `show version`, `display
  version`, `get system status`, `/system resource print`, `uname -s`, and
  `cat /etc/os-release` in order. A reply that matches a signature is
  authoritative (`confirmed by probe`, high confidence) and replaces earlier
  guesses for later calls.

The system prompt then carries the platform label, the version when extracted,
the method and confidence, and fixed platform guidance: pager off (`terminal
length 0` for show-style CLI, `screen-length 0 temporary` for display-style
CLI, or `PAGER=cat` and non-interactive flags in a shell), configuration mode
(`configure terminal` or `system-view`; none in a shell), and preferred
read-only commands. Raw banner/MOTD text and the signature evidence never
enter the model prompt; only the controlled platform label, a sanitized
version token, the method, and the fixed guidance do.

The dock shows an identity line such as `Show-style CLI 15.2 · detected by
banner` (or `Platform: unknown`) and a **Platform: auto** select to override
the platform as show-style CLI, display-style CLI, or shell. The override
always wins over detection. Identity and override are held in memory per
session and are never written to disk or synced, and detection never widens
the agent policy.

### Sync and backups

AI agent settings are off in sync and backups by default and travel only when
you tick a separate checkbox. In **Settings → Sync** the second checkbox
**Sync AI agent settings and API keys** sits beside **Sync saved logins and
passwords** in create and join modes. Its choice is fixed when the sync is
created and a joining computer must tick the same box or the join is refused
with the same style of message as saved logins; the saved-login and agent
choices are independent. In the export dialog, **Include AI agent settings and
API keys** sits under **Include passwords and saved logins**; ticking either
checkbox reveals the passphrase fields and encrypts the backup, so API keys
never appear in a plain backup.

- **What travels:** the provider profiles from `agent.json` (one record), the
  `agent.md` text (one record), and one record per provider profile for its
  API key. In sync each record is sealed with XChaCha20-Poly1305 under the sync
  data key; in a backup the agent block is encrypted under the backup
  passphrase (bcrypt-pbkdf, AES-256-CBC, HMAC-SHA256) alongside any
  saved-logins block. Pulled or restored keys are written straight to the OS
  credential store and are never shown in the app or written to `agent.json`.
- **Conversations never travel:** conversations and terminal transcripts are
  never included in sync or backups.
- **Pending policy review:** a synced `agent.md` policy block (version,
  autonomy, tools, command lists) never arms itself. When the incoming policy
  differs from the policy approved on this computer it is stored pending, the
  agent refuses to run, and **Settings → AI Agent** shows a review banner with
  the differences and **Confirm policy** / **Discard** buttons. A prose-body
  change with the same policy applies normally, and keys are used only under
  the locally approved policy.
- **Version-3 backups and restore confirmation:** a backup that includes AI
  agent settings is version 3. Older readers — the command-line `--import`
  path and earlier app builds — reject version 3 with a clear message instead
  of dropping the data. Importing in the desktop app asks for the passphrase
  once and, before anything agent-related is applied, shows a confirmation
  naming what will be restored and which local agent configuration it
  replaces; skipping the passphrase imports devices only and leaves local
  agent settings and keys untouched.

### MCP server

An optional Model Context Protocol (MCP) server lets an external AI agent
harness — any MCP client — use the app's terminal tools on the SSH sessions you
have open. It is off by default. Enable it in **Settings → MCP Server** — its own
section in the Settings rail, immediately after **AI Agent** — set the
port (default `47125`), and select **Save MCP settings**. The status line shows the loopback URL `http://127.0.0.1:<port>/mcp`;
**Copy HTTP client config** and **Copy stdio client config** put a ready client
entry on the clipboard, and **Regenerate token** issues a new bearer token. The
server listens only on `127.0.0.1` and every request needs `Authorization:
Bearer <token>`. The random 64-hex token lives in the operating system
credential store under the service `dev.sungrazer.ssh.mcp` and is never shown in
the window.

The server exposes four tools: `list_sessions` lists open SSH sessions with
their id, name, and detected platform identity; `read_terminal` returns recent
ANSI-stripped output (lines 1–400, default 120, capped at 16 KiB);
`device_identity` reports the detected platform, version, confidence, and
method; and `run_command` types a command into an open session with a 5–120 s
timeout (default 20 s). Every `run_command` goes through the same `agent.md`
policy as the in-app agent: a pending synced policy blocks it, a missing or
invalid `agent.md` or one that does not list `run_command` blocks it, and
`deny` and unmatched refusals follow the autonomy mode. Commands that need your
decision appear as approval cards in the agent dock (**Run once**, **Allow for
this run**, **Deny**, 120 s timeout), and **Allow for this run** shares the same
in-memory per-session allowance as the in-app agent.

MCP tools need no model provider profile; the external harness brings its own
model. For a client that only speaks stdio, `sungrazer-ssh --mcp` runs a
headless bridge that reads the saved config and token from the credential store
and proxies newline-delimited JSON-RPC to the running loopback server; the
desktop app must be running with the MCP server enabled. See the
[AI agent guide](https://docs.sungrazer.dev/agent) for client configuration
examples, the tool table, and the security notes.

**Connecting your AI agent:** the easiest way is to paste this prompt into an
MCP-capable agent (it uses the stdio bridge, so the client entry contains no
secret):

```text
Add the Sungrazer SSH MCP server to your own MCP configuration: use the entry {"mcpServers":{"sungrazer-ssh":{"command":"sungrazer-ssh","args":["--mcp"]}}}, reload your MCP connections, then call list_sessions and tell me which SSH sessions are visible. Sungrazer SSH must be running on this computer with the MCP server enabled in Settings → MCP Server; do not change the app's settings. Use only Sungrazer's four tools on session ids returned by list_sessions. run_command follows the app's agent.md policy; if a call needs approval, tell me to approve the card in the Sungrazer SSH agent dock. Never print or log bearer tokens.
```

For an HTTP-capable client, paste the entry copied with **Copy HTTP client
config** and ask the agent to add it to its MCP configuration and verify it
with `list_sessions`. The
[AI agent guide](https://docs.sungrazer.dev/agent) has both prompts in full.

## Legacy host keys

Some older network devices present only an RSA host key signed with SHA-1
(`ssh-rsa`). Sungrazer SSH tries the modern host-key algorithms first and, only
when the device offers nothing newer, retries once offering `ssh-rsa` so the
connection can still be made; the host key fingerprint is still verified before
any password is sent.

Devices that present only DSA (`ssh-dss`) keys cannot be reached, because
current OpenSSH no longer supports DSA.

## Post-quantum key exchange

<p align="center"><img src="docs/media/ssh-key-exchange.png" alt="The device editor with SSH options expanded and the key exchange set to Post-quantum preferred" width="442"></p>

The OpenSSH client you have installed decides which key exchange a session can
use. OpenSSH 9.9 and newer prefer `mlkem768x25519-sha256`, a hybrid that combines
ML-KEM-768 with X25519, whenever the device supports it too.

Each SSH device can set its key exchange under **SSH options → Key exchange**:

| Option | Behavior |
| --- | --- |
| **OpenSSH default** | Leaves the order to the client, which already prefers a post-quantum hybrid. |
| **Post-quantum preferred** | Puts every post-quantum method the client offers first and keeps its classical methods as a fallback. |
| **Post-quantum only** | Refuses to connect unless a post-quantum method is negotiated. |

The editor shows what the installed client supports and disables the
post-quantum choices when it supports none. The Windows inbox client (9.5p2)
supports none; install Win32-OpenSSH 9.9 or newer to enable this.

The status bar turns the badge teal with a soft glow and adds a smaller
**PQ Safe** line when the negotiated key exchange is a post-quantum hybrid. Its
tooltip marks a host key as post-quantum when the server proves an ML-DSA key.
Key agreement and authentication are reported separately: a hybrid key exchange
protects recorded traffic from later decryption, while the host key algorithm
says how the device proved its identity.

## Updates

<p align="center"><img src="docs/media/updates.png" alt="The Updates settings pane, showing the installed version, a Check now button, the startup and pre-release options, and the release and install actions" width="722"></p>

The status bar shows the installed version in the bottom-right corner. Select
it, or use **Settings → Updates** and select **Check now**, to ask GitHub for
the newest published release. **New version available** appears under the
version when a newer release exists.

- Update checks contact
  `https://api.github.com/repos/SpawnInsane/sungrazer-ssh/releases`. Nothing
  else is sent, and only release metadata is read.
- **Check for updates when Sungrazer SSH starts** is on by default. Turn it off
  in the Updates section to check only on demand.
- **Include pre-release and release-candidate versions** opts into `vX.Y.Z-rc.N`
  builds. Leave it off to follow stable releases only.
- **Install update** downloads the signed installer for your platform, verifies
  it against the update key built into the app, installs it in place, and
  restarts Sungrazer SSH. It only runs after you confirm the download; nothing
  is downloaded or executed before that.
- **Release page** opens the GitHub release for a manual download instead.
- Each release publishes a signed `latest.json` next to the installers. Releases
  published before in-place updates existed have no manifest, so those builds
  offer only the release page.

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
| `--export FILE` | Write a JSON backup of the saved devices to `FILE`. |
| `--import FILE` | Read devices from a JSON backup into the library. |
| `--include PATTERN` | Export only matching devices; repeatable, `--export` only. |
| `--exclude PATTERN` | Leave out matching devices; repeatable, `--export` only. |
| `--mcp` | Run the headless stdio MCP bridge to the running desktop app's loopback MCP server. |

Filters match a device name, folder, or `folder/name` and support `*` and `?`.
The `--mcp` bridge requires the desktop app to be running with the MCP server
enabled in **Settings → MCP Server**; otherwise it exits with a clear error.
The command-line `--export` never includes passwords or local vault references;
use the desktop export dialog to include saved logins protected by a passphrase.
`--import` reads the devices from a version-1 backup and does not import saved
logins. Version-2 and version-3 (encrypted) backups are rejected with a message
to use the desktop app. Set `SUNGRAZER_SSH_CONFIG_DIR` to point the headless
switches at another device library. On Windows, run the executable from a
terminal to see output.

## Security and license

Report vulnerabilities privately using the [security policy](SECURITY.md).
Sungrazer SSH is released under the [MPL-2.0](https://github.com/SpawnInsane/sungrazer-ssh/blob/main/LICENSE.md).
You can use it at work, modify it, and ship it inside a commercial or closed
product; the condition is that changes you make to Sungrazer SSH's own files
have to be published under the same license, so a fork cannot be closed off.
The name and logo are covered separately by the [trademark policy](https://github.com/SpawnInsane/sungrazer-ssh/blob/main/TRADEMARK.md).
