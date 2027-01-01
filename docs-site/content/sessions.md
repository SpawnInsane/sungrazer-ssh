---
title: Sessions & Tabs
description: Managing multiple terminal sessions — tabs, columns/rows layouts, active sessions dialog, snapshots, command windows, logging, Cryptographic readiness, keyword highlighting, known hosts, logon automation, and terminal emulations.
order: 30
section: Guide
---

Sungrazer SSH can run many terminals at once. Each **session** is a separate terminal where you connect to a host or run commands; each **tab** is a view of one session's output. Right-clicking a tab lets you clone, disconnect, reconnect, rename, save, or edit the session, close it, move other tabs around, or delete all tabs. The layout picker switches between **tabs**, **columns**, and **rows**. Workspace snapshots save the full session definitions plus the current tab/tile layout so they can be restored on startup.

## Signing in to SSH and SFTP sessions

Manual SSH and SFTP terminal sessions (connections that do not use a saved login) show OpenSSH's prompts in an in-app **Sign in to `<host>`** dialog instead of in the terminal. You do not need to switch to the terminal tab.

- **What it covers**: the account password, a key passphrase, and keyboard-interactive/MFA prompts such as a verification code. The dialog shows the exact prompt OpenSSH asked, a response field (masked for secret prompts, visible text for echo prompts such as a code), a hint, and **Cancel** and **Sign in** buttons. The response goes only to OpenSSH's askpass helper; it is never typed into the terminal, logged, or written to disk.
- **Exact `(user@host) Password:` prompt**: when OpenSSH asks the exact `(user@host) Password:` PAM wording with no hint, it is treated as the direct account password prompt, so it can be remembered or saved. Bare `Password:` or other keyboard-interactive/MFA prompts are not.
- **Unknown host keys**: a first-use host key for a manual connection is confirmed in the separate host-key dialog, like saved logins and File transfer. Changed host keys are still rejected.
- **Remember for this session**: offered for the direct account password prompt, including the exact `(user@host) Password:` PAM form. It is unchecked by default and keeps the password in memory only, tied to that tab/session, so a later matching prompt or reconnect in the same tab can use it without asking again. Nothing is written to disk, logs, exports, or sync; closing the tab clears it, and if the server rejects the remembered password the app clears it and asks again. Key passphrases and other keyboard-interactive/verification prompts cannot be remembered.
- **Save password for this session** (saved device) and **Save to Saved logins** (one-off connection): offered only for the same direct account password prompts, and only as an explicit, unchecked choice. Both store the password in the operating system credential store. On a saved device, **Save password for this session** updates the device's login and binds the device's open tabs to it for reconnect; if the login is shared with other devices, the app creates a separate login for this device so the others keep their password. A one-off connection's **Save to Saved logins** creates a login named `<username>@<host>`. Not offered for devices with a jump host, because saved logins are direct SSH/SFTP only.
- **Cancel and timeout**: cancelling ends that sign-in (OpenSSH reports Permission denied). Prompts time out after 120 seconds.

Saved-login sessions skip this dialog and answer only the exact direct account password prompt, including its `(user@host) Password:` PAM form; any other keyboard-interactive challenge is refused. File transfer signs in separately with its own dialog; see [File transfer](#file-transfer) and the [security model](security.md#sshaskpass-mechanism-and-its-limits).

## Layouts

Switch between:

| Layout | What it shows |
| --- | --- |
| **Tabs** | One tab per open session. |
| **Columns** | Multiple sessions side by side in a single column. |
| **Rows** | A vertical list of sessions stacked above each other. |

Enter a new name to save, rename, or duplicate a snapshot. **Replace from current** captures the current sessions and layout under the selected snapshot name. **Open on startup** makes that snapshot take precedence over reopening the last saved device tabs.

## Active sessions dialog

The active sessions dialog lists every open session with actions: **Disconnect**, **Reconnect**, **Clone**, **Rename**, **Save**, **Edit**, etc. You can right-click a tab to perform any of these, or use keyboard shortcuts (Alt+Z to close, Alt+Shift+C to clone, Ctrl+Tab for next tab). Sessions opened for an MCP client carry an **Agent** badge and show the owning client in their title and detail; they are excluded from startup tab restore and can be closed by the operator, which ends the client's ownership, or by the owning client when its policy permits. The dialog's per-session **Built-in AI** and **MCP** share checkboxes control the AI surfaces separately, and an MCP-opened session still needs **MCP** checked before any MCP client can read its terminal or run commands in it.

- **Close tab**: `Ctrl+F4`
- **Next tab**: `Ctrl+Tab`
- **Previous tab**: `Ctrl+Shift+Tab`
- **Select tab N**: `Alt+1` … `Alt+9`; `Alt+0` for tab 10
- **Active sessions filter**: filters, disconnects, reconnects, closes in bulk, clones or reorders selected sessions.

Disconnecting keeps the output visible; reconnecting or cloning starts a fresh terminal. Press **Enter** in a disconnected tab to reconnect it. An "Open on startup" snapshot takes precedence over reopening the last saved device tabs.

## Terminal settings and reopening tabs

**Settings → Appearance** picks a named window theme (Midnight, Graphite, Paper, or High contrast), follows the system, or matches the active terminal colour scheme (tinting panels and borders from the scheme with computed readable text and an accent from the scheme's cursor), and sets an accent colour from presets or a custom colour, warning when a custom accent has too little contrast against the background; the same pane sets the UI font size (12–18 px), line height, and Comfortable or Compact density, where compact tightens rows, dialogs, and toolbars across the window, and the native window title bar and background follow the active theme. The choice applies immediately. **Settings → Terminal** reopens saved SSH and SFTP device tabs at startup. This is off by default. The same pane chooses the colour scheme (including following the system), sets a minimum contrast ratio so low-contrast text is adjusted to stay readable (off, WCAG AA 4.5:1, or WCAG AAA 7:1), picks the font family, weight, bold weight, line height, and letter spacing, sets the cursor style, blink, width, and inactive look, adjusts the padding around the terminal, toggles drawing bold text in the bright ANSI colours, chooses whether a bundled JetBrains Mono face (OFL) leads the font stack, enables programming ligatures, selects Unicode 11 character widths, turns on the WebGL renderer (with automatic DOM fallback), and stops the app from confirming multiline paste. Background opacity (20–100%), blur radius, and an optional PNG, JPEG, WebP, or GIF image with fit modes and a dim level soften the terminal, while any translucency or image automatically enforces at least WCAG AA text contrast; on Windows the window becomes transparent while a translucent background is active, and other platforms keep the opaque shell. Device and Express connect terminal preferences can override the colour scheme, font family, weights, line height, letter spacing, padding, cursor style, blink, width and inactive look, co... [truncated]

## Multiline paste confirmation

Pasting text containing line breaks opens **Confirm multi-line paste**, which shows the destination, the clipboard contents, how many lines the paste would run, and a **"Do not show this dialog again"** choice. To send the clipboard one line at a time without bracketed framing, check **Override line send delay** (`pasteSkipConfirm`). Pressing any key during the paced paste stops the remaining lines. The dialog appears for every multiline paste, including into applications that enable bracketed paste; there the clipboard is sent as one block unless line delay is set, which sends it line by line.

## Command window and button bar

The **Command window** sends typed text or a saved command to the active session, the visible sessions, or every open session, keeps a history of what was sent, and can be prefilled by a Send String to Command Window command. The **Button bar** holds reusable buttons that send text to a chosen scope (e.g., send to the active session, visible sessions, or all sessions). Buttons can be added, edited, or removed via the button bar editor; Button Bar Function commands can show, hide, or toggle the bar.

## Command Dock

Click the **Commands** rail on the right edge (or press `Alt+J`) to open the **Command Dock** panel. The header's minimize button collapses it back to the rail, and `Alt+J` opens or closes the panel. Drag the panel's left edge to resize it, or focus the separator and use the arrow keys; double-click or press Enter to reset it. Width and open state are remembered and sync with the rest of the workspace settings. The toolbar has Send, New command, Cut, Copy, Paste, Delete, Properties, and New folder. The tree shows nested folders and commands with optional coloured terminal icons, empty folders persist, top-level commands come first and then folders sorted naturally, and commands sort naturally inside folders; click a folder's chevron, or double-click its name, to collapse or expand it.

- **Sending:** double-click a command to run or send it to the active session, or **Shift+double-click** to target all open sessions. Press **Enter** on a focused command row to send to the active session, or **Shift+Enter** for all. Right-click a command for **Send to active session**, **Send to visible sessions**, **Send to all sessions**, **Review in command window**, Cut, Copy, Duplicate, Delete, and Properties. Visible sessions are the sessions currently shown: the active tab in tabs layout, or every open session in columns and rows.
- **Folders and clipboard:** right-click a folder for New command, New folder, Paste, Rename folder, and Delete folder; right-click blank tree space for new commands and folders, Paste, Import commands, and Export commands. Cut, copy, and paste work on commands and folders, including nested folder paths; a folder cannot be pasted into itself, and deleting a folder removes its commands after confirmation.
- **Filter:** matches command labels, descriptions, command text, and folders. End the query with `/` to filter folders by substring and show their commands; **Esc** clears the filter, then hides the panel.
- **Properties:** Function, Folder, function detail, Label, Icon colour (Default or Red, Orange, Yellow, Green, Teal, Blue, Purple, or Pink), and Description. **Send String** and **Send String to Command Window** use Command text; **Append Enter** applies to Send String only (on by default, including legacy commands). Send String accepts `\r` (carriage return), `\n` (newline), `\t` (tab), `\e` (escape), `\b` (backspace), `\\` (backslash), `\p` (one-second pause), `\v` (paste the clipboard), and octal codes such as `\033`; literal line breaks also send Enter, and **Append Enter** adds a trailing carriage return without doubling one trailing newline. A command that uses `\v` shows the destinations and clipboard contents and asks for confirmation before sending.
- **Functions:** besides Send String, a command can be **Send String to Command Window** (loads editable text into the command window), **Credentials** (sends a username, password, or both from a saved login to the active session after a confirmation that does not reveal the password), **Menu Function** (runs an application menu action), **Scroll Bar Function** (vertical terminal scrolling), **Telnet Function** (AO, AYT, break, interrupt, and synch on Telnet sessions), **TN3270 Function** (reported unavailable because this app does not emulate TN3270), **VT Function** (VT key codes and print screen; auto print and hold screen report unavailable), **SSH Function** (break, close, new, next or previous session, and agent status), **Button Bar Function** (show, hide, or toggle the user button bar), **Run Script** (starts a local script or executable with arguments, without a shell), and **Launch Application** (starts a local application from an absolute path, without a shell). Session actions use the chosen scope; Credentials and local actions run once for the active session.
- **Settings → Command Dock** has Import commands and Export commands for JSON backups (version 2; version 1 command backups still import). Backups include folders, function, detail, arguments, credential field choice, icon colour, description, and Append Enter; Credentials commands store only the saved-login id, never a password. Commands and panel state sync with the rest of the workspace settings when Sync is on, and local JSON backups remain available.

## File transfer

**Tools → File transfer**, or the **Files** rail on the right edge, opens the **File transfer** pane for the active SSH or SFTP session. The pane follows the active session: selecting another SSH or SFTP session reconnects it, and a session that is not SSH or SFTP, or has ended, shows a prompt to select one.

- The pane opens in the remote account's home folder. Type a path and press **Enter** to go there, use **Up** or **Refresh**, or create a folder with **New folder**. Each row shows the name, size, and modification time, with **Rename** and **Delete** actions; folders sort before files and open when selected. Renaming and deleting ask for confirmation, and a folder can only be deleted when it is empty.
- **Search** the folder on screen and its subfolders: type in the search box and matching file and folder names appear with their path relative to the current folder. A folder result opens that folder; file rows keep **Download**, **Edit**, **Rename**, and **Delete** on their full path, and a rename or delete refreshes the search. Clearing the search box, pressing **Esc**, or navigating returns to the folder listing. A large tree stops after 200 matches, 500 folders, 20,000 entries, 10 levels, or 8 seconds and says when it stopped early; symlinks are listed but never followed.
- **Upload** picks one or more local files and queues them into the folder on screen. **Download** asks for a local destination folder the first time and remembers it for the session. The **Queue** runs one transfer at a time with a progress bar, transferred and total sizes, and **Cancel**, **Retry**, and **Remove** actions. A cancelled or interrupted transfer keeps its partial data and continues where it stopped when retried; an existing destination offers **Overwrite** instead of being replaced silently. Finished transfers show the file's SHA-256 checksum. Downloads of 1 MB and larger are split into up to the **Download connections** set in **Settings → File transfer** (default 4, range 1–8; 1 turns segmented downloads off) parallel segments read over separate connections, opened together so high-latency links do not pay one handshake per worker, so they finish faster: each segment is kept beside the destination while it runs, a cancelled segmented download resumes piece by piece, and when the extra connections cannot sign in the download falls back to one connection. More connections help most on slow or high-latency links; on a fast local network four workers already saturate a limited server, and the setting applies to downloads started after the change.
- **Select several files** for batch download: click a file to select it, **Shift-click** another to select the range between them, and **Alt-click** (or **Ctrl/Cmd-click**) to add or remove single files. Folder rows and modifier clicks behave like a file manager; search results can be selected the same way. The selection bar shows the count with **Download selected** and **Clear**. Files with the same name from different subfolders keep their folder path in the saved name (for example `backups_2026-11-30_edge-fw-01.cfg`). Navigating, searching, or refreshing clears the selection.
- **Edit** downloads a remote file to a private temporary folder and opens it in your default application. The pane watches the local copy and the remote file: **Diff** shows a line diff, **Save back** uploads the local copy to the same remote path, and **Discard** deletes the temporary copy. When the remote file changed since it was opened, saving asks for confirmation before overwriting it. Save or discard changes before closing the pane or switching sessions.
- Transfers use a separate `ssh` SFTP channel with the same system OpenSSH client, host-key checks, and legacy host-key retry as sessions. A saved login uses the credential vault for direct password authentication and answers only the exact direct password prompt, including its `(user@host) Password:` PAM form; a manual connection uses its key, agent, or certificate and asks for a password, key passphrase, or verification code in an in-app dialog when OpenSSH requests one. The connection signs in separately from the terminal session; a segmented download may open up to seven extra channels (one fewer than the **Download connections** setting, default 4, maximum 8), built from the same device and sign-in rules, reusing only in-memory answers from that connection's dialog and falling back to one channel when a prompt cannot be reused. Jump hosts work on manual connections. See the [security model](security.md) for the trust boundaries.

## Logging and transcripts

- **Tools → Start session log** records terminal output on demand. Select **Log file** in the status bar to see its path. Logs may contain commands or sensitive values echoed by the remote terminal.
- **Tools → Print transcript** opens the active transcript as a printable page in your default viewer. The page is written to a private file in the app's cache folder, removed about ten minutes after it opens, and any earlier print pages are cleared the next time you print.
- **Settings → Diagnostics** shows the application log and can reveal startup, connection attempts and errors, update checks, and crashes. Credential-shaped values (`password=`, `passphrase:`, `secret=`, `token=`) are replaced with `[redacted]` before writing. The log lives in `logs/sungrazer.log` inside the app data directory and rolls older records aside.

## Cryptographic readiness dashboard

**Tools → Cryptographic readiness** opens a passive, in-memory dashboard of this run's last observations. It summarizes the local OpenSSH client, then lists saved SSH and SFTP devices with the displayed key exchange, server-authentication host-key algorithm, observation and rekey counts, explicit jump hops marked unverified, and user authentication always marked unverified. Saved SSH/SFTP devices with no observation from this run appear as **Unseen** rather than inferred from their configured policies; active SSH/SFTP sessions are shown separately. The displayed values come from OpenSSH `debug1:` telemetry read through the session PTY — display-only, not trustworthy attestation, because remote output can imitate those lines.

The dashboard opens no connections and runs no probes; it uses only the OpenSSH telemetry the app already received during SSH/SFTP sessions. Observations stay in memory until the app exits and are not written to logs, backups, or sync. Rekey observations are best-effort, and explicit jump hops are listed as unverified and not independently observed. **Export CSV** and **Export JSON** write the filtered rows shown (which can include unseen devices) to a file you choose; exports carry device names, groups, protocols, findings, statuses, jump-hop statuses, counts, and timestamps, and omit host addresses, usernames, jump-host names, descriptions, credentials, identity paths, and session labels. The dashboard reports algorithms and migration guidance, not a signature verification or compliance report; see [Cryptographic readiness dashboard](crypto-transition.md#cryptographic-readiness-dashboard).

## Keyword highlighting and known hosts

**Automatic detection is the default.** Keep devices grouped by customer, site or role. Five built-in profiles are ready to use: Juniper, Nokia, Adtran, Cisco and Arista. Under **Settings → Keyword highlighting**, edit their detection aliases or import a separate `.ini` list for another device family. Use a distinctive vendor or operating system name for each set. If the device advertises a different software name, add it as a detection term. Leave these sets out of the global defaults; enable only shared rules such as warnings globally.

On connection, Sungrazer checks the SSH software identifier when available and early terminal output for a matching banner. It sends no discovery commands. A match adds the selected set ahead of global rules. If the device hides its identity or the evidence is ambiguous, global rules remain in effect. Detection is independent for each connection and starts over on reconnect. Local shells use global rules. The SSH software identifier is matched even when its first word is also a command name, while commands and prompts in terminal output are not used as detection evidence.

**Optional overrides.** Right-click a saved device or folder and choose **Edit keywords…**. The device takes precedence over the nearest configured folder. Choose **Custom** for specific sets with optional global rules, **Global default** to bypass detection, or **Disabled** to suppress all highlighting. **Inherit** follows the nearest folder setting or returns to automatic detection if none is configured. Changes affect new output, not existing scrollback. Folder assignments follow a renamed or moved folder; if the destination already has a keyword assignment, the change is refused instead of replacing either assignment.

The workspace stores imported rules and assignments, not links to files. Reimporting a list updates its rules. Export individual sets to share them; split mixed case sensitivities before exporting because the format has one case setting per list. Unsafe regular expressions are refused by the editor or skipped on import.

- **Settings → Known hosts** lists `~/.ssh/known_hosts` with key type and SHA-256 fingerprint, and can remove an entry. Removal leaves an audit comment instead of silently dropping the line.

## Logon automation

Each saved device can carry logon actions and logging settings:

- **Initial command** is sent after the session connects. Enable **Send a carriage return after connecting** when the device needs an extra Enter first.
- **Expect / send steps** run in order against incoming output.  Write one step per line as `expect => send`, optionally followed by `:: milliseconds` for the step timeout (allowed range 100–60000; default 30 seconds). `\r` and `\n` are accepted in responses.
- **Logging** selects raw bytes or screen text, an optional file-name template (`%h` = host; date tokens such as `%Y%m%d` work), timestamping, midnight rollover, unique names, and append mode. File names cannot contain folders or control characters; logs are written to the app log directory with owner-only permissions where the platform supports it. Logging starts automatically when **Start logging on connect** is enabled.
- Automation carried by an imported device file, or new or changed automation from a synced device record, stays disabled until you review and enable it in the device editor on that computer; a cosmetic sync update with the same destination and actions keeps the local enable switch.

## Terminal emulation

Devices and express connections can select an emulation: xterm with 256 colours (default), plain xterm, VT100, VT102, VT220, VT320, ANSI, SCO ANSI, Linux console, and a dumb terminal. The selection sets the `TERM` value for SSH and the negotiated terminal type for Telnet. TN3270, Wyse, and TVI emulations are not implemented; use a client that supports them for those devices.

## Keyboard shortcuts

Key bindings cover sessions, tabs, terminal, view, command window, Command Dock, and Settings. The defaults below are the starting point; you can add or replace bindings via **Settings → Keyboard shortcuts**.

### Sessions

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

### Tabs

| Action | Default keys |
| --- | --- |
| Next tab | Ctrl+Tab |
| Previous tab | Ctrl+Shift+Tab |
| Close tab | Ctrl+F4 |
| Select tab 1 to 9 | Alt+1 to Alt+9 |
| Select tab 10 | Alt+0 |

### Terminal

| Action | Default keys |
| --- | --- |
| Copy selection | Ctrl+Shift+C, Ctrl+Insert |
| Paste | Ctrl+Shift+V, Shift+Insert |
| Select all output | Ctrl+Shift+A |
| Find in terminal | Ctrl+F |
| Clear screen | Ctrl+Shift+K |
| Reset terminal | Not assigned |

### View

| Action | Default keys |
| --- | --- |
| Zoom in | Ctrl+= |
| Zoom out | Ctrl+- |
| Zoom reset | Ctrl+0 |
| Full screen | Alt+Enter |
| Toggle Device Manager | Alt+M |
| Command window | Alt+G |
| Command Dock | Alt+J |

### Command window

| Action | Default keys |
| --- | --- |
| Send to active session | Ctrl+Shift+T |
| Send to visible sessions | Ctrl+Shift+B |
| Send to all sessions | Ctrl+Shift+S |

### Command Dock

| Action | Default keys |
| --- | --- |
| Focus the command filter | Alt+Y |

### Application

| Action | Default keys |
| --- | --- |
| Settings | Ctrl+, |

To change a binding, open **Settings → Keyboard shortcuts**, click the capsule, then press the replacement chord. **Backspace** clears the binding, **Esc** cancels, and **+** adds another binding to the same action. A chord that another action already uses moves to the action you are editing, so two commands never fire together. **Reset** restores one action and **Reset all** restores every default.

## SFTP, Telnet, raw TCP, serial

- **SFTP** session for the active tab: `Alt+P`.
- **Telnet** negotiates terminal type and window size, so resizing the window reaches the device.
- **Raw TCP** and **serial** consoles are built into the main window; the serial console needs operating-system access to the selected port (available via **Tools**).
- Ten terminal emulations are supported across devices and express connections.

## Updates

The status bar shows the installed version in the bottom-right corner. Select it, or go to **Settings → Updates** and choose **Check now** to ask GitHub for the newest published release. **New version available** appears under the version when a newer release exists.

- Check contacts `https://api.github.com/repos/SpawnInsane/sungrazer-ssh/releases` only for metadata; nothing else is fetched.
- **Check for updates when Sungrazer SSH starts** is on by default. Turn it off to check only on demand.
- Include pre-release and release-candidate versions opts into `vX.Y.Z-rc.N` builds. Leave off to follow stable releases only.
- Install update downloads the signed installer for your platform, verifies it against the update key built into the app, installs it in place, and restarts Sungrazer SSH. It only runs after you confirm the download; nothing is downloaded or executed beforehand.
- Release page opens the GitHub release for a manual download instead. Older releases published before in-place updates existed have no manifest, offering only the release page.
- Each release publishes a signed `latest.json` next to the installers. Releases published before in-place updates had no manifest.