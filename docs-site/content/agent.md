---
title: AI agent
description: Configure model provider profiles, write the agent.md instructions and policy file, use the agent dock to read terminal output and run policy-checked commands with approval cards, optionally expose the terminal tools to external harnesses over a loopback MCP server, and optionally include agent settings in sync and encrypted backups.
order: 36
section: Guide
---

The AI agent is an optional assistant that sits in a dock in the workspace and works alongside one open SSH session. You ask questions in the dock and the agent reads recent terminal output from that session and can run commands through the policy. Nothing is sent anywhere until you save a provider profile and send a message.

## Tools

The `tools` list in `agent.md` decides which tools the model may request. Any other tool request is refused in the Rust backend before anything can be typed into the session.

| Tool | Arguments | Behaviour |
| --- | --- | --- |
| `read_terminal` | `lines` (1–400, default 120) | Returns the most recent complete lines of the attached session's transcript, ANSI-stripped, capped at 16 KiB with a truncation marker when capped. |
| `run_command` | `command` (up to 4,096 characters), optional `timeout_s` (5–120, default 20) | Evaluated against the policy in Rust, then typed into the attached session and its output captured. |

There is no raw shell, no file access, no session management, and no local action. `run_command` writes only into the attached open SSH session's existing session writer, never runs a program on this computer, and never opens another connection.

## Configure a provider

Open **Settings → AI Agent**. The **Provider** dropdown lists **OpenAI**, **Anthropic**, any custom providers you have saved by name, and a final **Custom provider…** option:

- **OpenAI** and **Anthropic** are the two built-in provider options. Choosing either hides the Name and Base URL fields because Sungrazer fills in the built-in default endpoint itself, so the **API key** field sits directly under the Provider dropdown, followed by the **Model** field.
- **Custom provider…** reveals a **Name** field and a **Base URL** field, in that order, followed by the API key. **Save provider** stores the custom provider, and it then appears in the Provider dropdown by its name alongside OpenAI and Anthropic. The saved profile in `agent.json` beside the other app config is non-secret metadata only: profile id, label, protocol schema, base URL, and model.
- **Fetch models** queries the endpoint's model list into the model field when the provider supports it. **Test connection** sends one minimal request and reports the result. Both buttons work on the values currently in the form, even before the provider is saved. When you are editing a saved provider, leave the API key field blank to reuse the key already in the credential store — listing models, testing, changing the model and saving all keep that key — or type a new key to override it for the request (and save it when you save the provider).
- **Clear key**, **Set active**, **Delete**, and **Save provider** stay in the action row. **Set active** chooses the provider the agent uses. **Delete** removes a provider and its saved key.
- The **API key** is written to the operating system credential store under the dedicated agent service and is write-only from the page: it is never shown again after saving and never appears in `agent.json`, logs, or error messages. It leaves the computer only through the encrypted sync or device backup you opt in to below. **Clear key** removes it. The Rust backend reads it from the credential store only when a request is being made, and the web view never contacts the provider.

## The instructions file

The instructions file `agent.md` lives in the app config directory beside `agent.json`. **Settings → AI Agent** shows its path and can create a template, open the file, reload it, and save edits. A missing or invalid file blocks the agent rather than falling back to a default; validation errors include the line number.

The file is a Markdown document with an optional YAML-style frontmatter block. The frontmatter is the **policy** parsed and enforced in Rust; the Markdown after the closing `---` is **guidance** for the model.

```markdown
---
version: 1
autonomy: confirm
tools: [read_terminal, run_command]
commands:
  allow:
    - "show *"
    - "display *"
    - "get *"
    - "ping *"
    - "traceroute *"
    - "ls *"
    - "cat *"
  ask:
    - "set *"
    - "edit *"
    - "delete *"
  deny:
    - "commit *"
    - "commit"
    - "write memory"
    - "rm *"
    - "format *"
    - "reload *"
    - "reboot"
    - "reboot *"
---
You are a network operations assistant working on the device in the attached
session. Inspect before you change anything, prefer read-only commands, and
explain each proposed change before running it. Do not commit or save
configuration; the operator does that.
```

| Field | Meaning |
| --- | --- |
| `version` | Required; must be `1`. |
| `autonomy` | Required; `read-only`, `confirm`, or `auto`. The ceiling for what may run unattended. |
| `tools` | Optional list of tool names; defaults to `[read_terminal]`. Unknown names are errors. |
| `commands.allow` / `commands.ask` / `commands.deny` | Optional lists of glob patterns for `run_command`. |

Command patterns are matched against the whole normalised command, case-insensitively, where `*` matches any run of characters and `?` matches one character. Precedence is **deny → ask → allow → unmatched**: a command matching any `deny` pattern is refused even when an `allow` pattern also matches. Empty lists are allowed. The file is capped at 64 KiB, the frontmatter at 16 KiB, with at most 200 patterns per list and 200 characters per pattern.

## Autonomy modes

Every `run_command` request is evaluated in Rust against the policy before anything is written to the session. A command containing a control character or longer than 4,096 characters is rejected, whitespace is collapsed, and the result is matched against the lists:

| Match | `read-only` | `confirm` | `auto` |
| --- | --- | --- | --- |
| `deny` | refuse | refuse | refuse |
| `ask` | refuse | approval card | approval card |
| `allow` | run | run | run |
| unmatched | refuse | approval card | refuse |

- **Refuse** means the backend returns `blocked by policy` (naming the matching list) to the model as the tool result and the dock card shows it; no input reaches the session.
- `read-only` is the strictest form: only commands matching an `allow` pattern ever run, and a typo in the allow list fails closed.
- `confirm` lets `allow` matches run and pauses for your decision on `ask` matches and unmatched commands.
- `auto` runs `allow` matches and pauses for `ask` matches; both unmatched and `deny` matches are refused. Switching to `auto` is a visible change in the policy file, not a hidden setting.

## Approval cards

In `confirm` and `auto` autonomy, a command that needs your decision pauses the turn and raises an approval card. The card shows the exact command and the attached session; it never shows a summary or a "similar command".

The three actions are **Run once**, **Allow for this run**, and **Deny**. **Allow for this run** adds the exact normalised command for the attached session to an in-memory set: it is never written to disk and is cleared when `agent.md` is saved or reloaded, the active provider changes, the session closes, or the app exits. A 120 s timeout, **Stop**, a cancelled turn, or a closed session counts as **Deny**. The model is told only the final decision.

## Running a command

1. The backend confirms the attached session is still open and is an SSH session that belongs to this conversation.
2. It waits for the session to be idle first; if the session is still receiving output it refuses with "session is busy" and returns that to the model instead of injecting input.
3. It writes `<command>` with a carriage return through the existing session writer. Commands containing control characters are rejected.
4. It waits until output has arrived and gone quiet, the session exits, the operator cancels, or the timeout elapses. Each command has a timeout of 5–120 s, default 20 s, from the tool's optional `timeout_s`.
5. The output is read back from the in-memory transcript tap, ANSI-stripped, and capped at 16 KiB. A timeout returns the partial output with a `timed out` note; a closed session returns the output with a `session closed` note. The result is returned to the model and shown in the dock tool card.

Interactive programs, pagers, and prompts that never print a newline will hit the timeout and return partial output, devices that redraw the screen with cursor control produce messy text after ANSI stripping, and your own typing during a pending command interleaves with its output. Prefer non-interactive forms (disable paging first, use `show` or `display` commands) and escalate to the operator when a command needs an interactive session; the approval card remains the backstop for anything that changes state.

## Autonomy badge and tool cards

The dock header shows an autonomy badge for the loaded policy: `read-only` and `confirm` are neutral, and `auto` is an amber warning badge. Each tool call appears as a card with the tool name, its arguments, a status (`running`, `blocked by policy`, `denied`, `done`, or `failed`), and the output truncated to a collapsible preview. A `read_terminal` call shows the lines it returned; a `run_command` call shows the command and its captured output, or why it was refused or denied.

## Using the dock

1. Open the agent dock from the workspace header.
2. Attach it to an open SSH tab. Attachment happens only on an explicit operator action: sending the first message in the dock, or choosing **Attach to active tab**. Starting an attachment begins a fresh conversation.
3. Ask a question in the composer. The agent can call `read_terminal` to read recent output from the attached session and, when `run_command` is listed in `tools`, propose a command that is checked against the policy and shown as an approval card when your decision is needed.
4. Select **Stop** to cancel the current turn. A cancelled turn is discarded and is never stored in the conversation; a pending approval card is denied by **Stop**, a closed session, or its 120 s timeout.

The dock belongs to one conversation and one attached session. Switching tabs does not silently retarget it; attaching to another tab starts a fresh conversation. Closing the attached session ends the attachment. Conversations and the per-session transcript tap live in memory only, are never written to disk, logs, exports, or sync, and are cleared when the app exits.

## What leaves your computer

When you send a message, the operator messages, the `agent.md` instructions, terminal output returned by `read_terminal`, and command output returned by `run_command` are sent from the Rust backend to the provider endpoint you configured. Provider requests go directly from the backend to that endpoint, with redirects disabled so a key cannot be forwarded to another host; there is no relay or vendor-hosted middle layer. The settings page shows the egress notice, and nothing is sent until you send a message or choose **Test connection**. Diagnostics record only lifecycle outcomes and never prompts, instructions text, model output, command text, command output, or keys.

`agent.md` is operator-authored configuration and is stored unencrypted on this computer, like logon automation text; when you opt in to sync or a device backup it is encrypted with the rest of the agent block. It is not a secret; do not put credentials in it.

## Device identification

The agent identifies the attached platform locally and adapts the guidance in its system prompt to it. Detection tries three sources in order:

1. **SSH server banner** — the server software string captured from OpenSSH verbose output is matched locally against a signature table into one of three controlled platform classes: show-style CLI, display-style CLI, or shell. Reported as `detected by banner`, medium confidence.
2. **Login banner or prompt** — if the server string is missing or inconclusive, the last 8 KiB of terminal text (the login banner or prompt) is matched the same way. Reported as `guessed from prompt`, low confidence.
3. **Version probe** — if the platform is still unknown, the system prompt instructs the agent to run one harmless version probe through the normal `run_command` tool, policy, and approval path. It tries these candidates in order: `show version`, `display version`, `get system status`, `/system resource print`, `uname -s`, `cat /etc/os-release`. A reply that matches a signature is authoritative (`confirmed by probe`, high confidence) and replaces earlier banner or prompt guesses for later calls.

Because the probe is an ordinary `run_command`, it is evaluated against `agent.md` policy and delayed by an approval card whenever policy requires approval; it grants the agent no extra capability.

The system prompt receives a device identity line with the platform label, the version when one was extracted, the method, the confidence, and fixed platform guidance:

| Platform | Pager off | Configuration mode | Example read-only commands |
| --- | --- | --- | --- |
| Show-style CLI | `terminal length 0` | `configure terminal` | `show version`, `show interfaces`, `show running-config` |
| Display-style CLI | `screen-length 0 temporary` | `system-view` | `display version`, `display interfaces`, `display current-configuration` |
| Shell | No pager — use `PAGER=cat` or non-interactive flags | None | `uname -a`, `cat /etc/os-release`, `ip addr` |

Raw banner/MOTD text and the signature evidence that produced the match never enter the model prompt; only the controlled platform label, a sanitized version token, the method, and the fixed guidance do.

The dock shows an identity line such as `Show-style CLI 15.2 · detected by banner` or `Platform: unknown`, and a **Platform: auto** select that overrides the platform as **Show-style CLI**, **Display-style CLI**, or **Shell**. The operator's override always wins over detection. Identity and override are held in memory per session and are never written to disk, logged, exported, or synced. Detection only shapes the guidance text; it never widens what the policy allows.

## Sync and backups

Agent settings are off in sync and device backups by default. They travel only when you tick a separate checkbox, and the two channels are independent of the saved-login choices:

- **Sync:** the Sync settings pane adds a second default-off checkbox, **Sync AI agent settings and API keys**, beside **Sync saved logins and passwords** in both create and join modes. The choice is fixed when the sync is created and authenticated into the sync key; a joining computer must tick the same box, and the join is refused with the same style of message as a saved-login mismatch. In the sync file the agent data is encrypted, and when you opt in the data travels as sealed `agent` records under the sync data key: one record for the provider profiles from `agent.json`, one for the `agent.md` text, and one record per provider profile for its API key.
- **Export devices:** the export dialog adds a second default-off checkbox, **Include AI agent settings and API keys**, under **Include passwords and saved logins**. Ticking either checkbox reveals the passphrase fields and encrypts the backup, so API keys never appear in a plain version-1 backup. An agent block is encrypted with the same passphrase construction as saved logins (bcrypt-pbkdf, AES-256-CBC, HMAC-SHA256, its own export id and nonce); a backup that carries an agent block is version 3 and may also carry a saved-logins block.

What travels is the provider profiles, the `agent.md` text, and the API keys; each key is written straight to each computer's operating system credential store and is never shown in the app or written to `agent.json`. Conversations and terminal transcripts never travel in sync or backups.

### Pending policy review

A synced `agent.md` policy block never arms itself. The policy block is the frontmatter — `version`, `autonomy`, `tools`, and the command lists. When an incoming policy block differs from the policy you approved on this computer, the synced file is stored as pending instead of being applied: the agent refuses to run, and **Settings → AI Agent** shows a review banner listing the differences with **Confirm policy** and **Discard** buttons. Confirm policy adopts the incoming policy; Discard keeps the local approved policy. A change to the prose body with the same policy block applies normally. API keys pulled from sync are used only under the locally approved policy.

### Restoring a backup

Importing a version-3 backup in the desktop app asks for the passphrase once. Before anything agent-related is applied it shows a confirmation naming what will be restored and which local agent configuration it replaces; restored keys go straight to the credential store and are never displayed. Skipping the passphrase imports devices only and leaves local agent settings and keys untouched. Older readers — the command-line `--import` path and earlier app builds — reject a version-3 backup with a clear message instead of dropping the data.

## MCP server

Sungrazer SSH can optionally expose a loopback [Model Context Protocol](https://modelcontextprotocol.io/) (MCP) server so an external AI agent harness — any MCP client — can use the app's terminal tools on the SSH sessions the operator has open. It is off by default and needs no configured provider profile: the external harness brings its own model.

### Enabling

Open **Settings → MCP Server** — a separate section in the Settings left rail, immediately after **AI Agent** — and tick the checkbox, set the port (default `47125`), and select **Save MCP settings**. The status line shows the loopback URL `http://127.0.0.1:<port>/mcp` once the server is listening. **Copy HTTP client config** and **Copy stdio client config** put a ready client entry on the clipboard, and **Regenerate token** issues a new bearer token.

The random 64-hex token lives in the operating system credential store under the service `dev.sungrazer.ssh.mcp` (account `token`) and is never returned to the web view; the HTTP client snippet that contains it is assembled and copied to the clipboard from Rust.

### Client configuration

An HTTP client entry copied from the settings pane has this shape, with the token the app copied to your clipboard in place of `<token>`:

```json
{
  "mcpServers": {
    "sungrazer-ssh": {
      "type": "http",
      "url": "http://127.0.0.1:47125/mcp",
      "headers": {
        "Authorization": "Bearer <token>"
      }
    }
  }
}
```

A client that only speaks stdio uses the `sungrazer-ssh` binary as a bridge:

```json
{"mcpServers":{"sungrazer-ssh":{"command":"sungrazer-ssh","args":["--mcp"]}}}
```

`sungrazer-ssh --mcp` runs a headless stdio MCP bridge. It reads the app's saved config and the token from the credential store and proxies newline-delimited JSON-RPC messages to the running loopback server. The desktop app must be running with the MCP server enabled; otherwise the bridge exits with a clear error. See the [command-line reference](cli.md) for `--mcp`.

### Connecting your AI agent

Any MCP-capable agent can add the server to its own configuration. The easiest route is the stdio bridge, because its client entry contains no secret: `sungrazer-ssh --mcp` reads the token from the operating system credential store itself. Paste this prompt into your agent:

```text
Add the Sungrazer SSH MCP server to your own MCP configuration and connect to it.

1. Add this server entry to your MCP configuration:
   {"mcpServers":{"sungrazer-ssh":{"command":"sungrazer-ssh","args":["--mcp"]}}}
2. Reload or restart your MCP connections so the server is picked up.
3. Call the list_sessions tool and tell me which SSH sessions are visible.

The Sungrazer SSH desktop app must be running on this computer with the MCP server enabled in Settings → MCP Server; do not change the app's settings. If the bridge exits with "The MCP server is not enabled", tell me to enable it in the app. Use only the four Sungrazer tools (list_sessions, read_terminal, device_identity, run_command) on session ids returned by list_sessions. run_command follows the app's agent.md policy; if a call needs operator approval, tell me to approve the card in the Sungrazer SSH agent dock instead of retrying. Never print or log bearer tokens.
```

For a client that speaks HTTP, paste the entry you copied with **Copy HTTP client config** together with this prompt:

```text
Add the Sungrazer SSH MCP server entry below to your own MCP configuration, reload your MCP connections, then call list_sessions and tell me what you see.

- The URL is a loopback address on this computer and the Authorization header is a local bearer token; keep both in your MCP configuration only and never print the token in chat or logs.
- If the connection fails, tell me what is missing (the Sungrazer SSH app must be running with the MCP server enabled in Settings → MCP Server).
- Sungrazer exposes only list_sessions, read_terminal, device_identity, and run_command; run_command follows the app's agent.md policy and may need me to approve a card in the Sungrazer SSH agent dock.

<paste the HTTP entry copied from Settings → MCP Server>
```

Either way the agent should discover sessions with `list_sessions` and act only on the ids it returns; a call that needs approval waits in the agent dock for up to 120 seconds before it is denied.

### Tools

The server exposes four tools over the open SSH sessions and offers no others.

| Tool | Arguments | Behaviour |
| --- | --- | --- |
| `list_sessions` | none | Lists the open SSH sessions: id, name, and detected platform identity. |
| `read_terminal` | session id; `lines` (1–400, default 120) | Returns recent output from that session, ANSI-stripped, capped at 16 KiB. |
| `device_identity` | session id | Returns the detected platform, version, confidence, and detection method. |
| `run_command` | session id; `command` (1–4,096 bytes, no control characters); optional `timeout_s` (5–120, default 20) | Evaluated against the `agent.md` policy in Rust, then typed into the open session with its output captured. |

### Policy and approvals

`run_command` goes through the same Rust `agent.md` policy as the in-app agent. A synced policy that is pending review blocks it, as does a missing or invalid `agent.md` or one whose `tools` list does not name `run_command`. A command matching any `deny` pattern is refused, and `deny` and unmatched refusals follow the autonomy mode exactly as in the [autonomy table](#autonomy-modes). `ask` matches, and unmatched commands in `confirm` mode, create an approval request that is surfaced in the app's agent dock as an **MCP approval card** showing the exact command and session, with **Run once**, **Allow for this run**, and **Deny**. The request times out after 120 s; a timeout, a cancel, or a closed session counts as deny. **Allow for this run** reuses the in-memory per-session allowance shared with the in-app agent, with the same lifetime: it is cleared when `agent.md` is saved or reloaded, the active provider changes, the session closes, or the app exits.

### Security notes

- The server is off by default and binds only to `127.0.0.1`.
- Every request needs `Authorization: Bearer <token>`, compared in constant time. The token is random 64-hex and stored in the OS credential store under `dev.sungrazer.ssh.mcp`; it is never shown in the web view.
- Requests carrying an `Origin` header or a mismatched `Host` are rejected. Request bodies are capped at 64 KiB. The server is stateless and returns plain JSON responses on `POST /mcp`.
- Only the four terminal tools are exposed. No prompts, instructions, provider keys, saved logins, conversations, or terminal transcripts beyond `read_terminal` output are exposed, and no model provider profile is needed for MCP tools.
- MCP approval events flow only from the backend to the web view, and diagnostics log lifecycle events only — never tokens, commands, or terminal output.

### Limitations

- MCP exposes SSH terminal tools only; SFTP, Telnet, raw TCP, serial, local shell, and session management are not available through it.
- There is no in-app agent chat or prompt tool over MCP; the external harness supplies the model and conversation.
- The app-enforced limit for a connected agent is the `agent.md` command policy. The prose instructions in `agent.md` are for the in-app model and are not sent to external agents.
- The stdio bridge needs the desktop app running with the MCP server enabled.

## What this version does not do

- The in-app agent cannot execute programs on this computer, write files, edit the device library or settings, or act on a session other than the one it is attached to; `run_command` types only into the attached open SSH session.
- Only an open SSH session can be attached to the in-app agent. Local shell, serial, Telnet, and raw TCP sessions are not offered, and the in-app agent cannot list sessions; the MCP server's `list_sessions` tool can list open SSH sessions for an external harness.
- Agent settings (`agent.json`, `agent.md`, and API keys) travel only when you opt in to the separate, default-off checkboxes in Sync settings or Export devices; otherwise they stay on this computer. Conversations never travel.
- Conversations and terminal output reads stay in memory only; there is no saved conversation history.

See the [Security model](security.md) for how keys and policy checks are handled, [Sessions & Tabs](sessions.md) for the workspace and Command Dock, [Sync across computers](sync.md) for what sync carries and the AI agent checkbox, and [Device library](devices.md) for the export dialog and restore confirmation.
