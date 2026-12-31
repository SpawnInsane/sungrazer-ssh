---
title: AI agent
description: Configure model provider profiles, write the agent.md instructions and policy file, and use the agent dock to ask questions about an attached SSH session.
order: 36
section: Guide
---

The AI agent is an optional assistant that sits in a dock in the workspace and works alongside one open SSH session. You ask questions in the dock and the agent reads recent terminal output from that session to answer them. Nothing is sent anywhere until you save a provider profile and send a message.

**This version is read-only.** The only tool exposed to the model is the policy-checked `read_terminal` tool, which returns recent output from the attached session. Commands, approvals, and `run_command` are not available yet: every other tool request is refused in the Rust backend before anything can be typed into the session.

## Configure a provider

Open **Settings → AI agent**. A provider profile holds a label, a profile type, a base URL, and a model:

| Profile type | Wire schema | Base URL |
| --- | --- | --- |
| **Chat completions** | chat-completions | Built-in default, editable |
| **Messages** | messages | Built-in default, editable |
| **Custom endpoint** | chat-completions | Operator supplied |

- **Fetch models** queries the endpoint's model list into the model field when the profile type supports it. **Test connection** sends one minimal request and reports the result.
- **Save provider** stores the profile in `agent.json` beside the other app config as non-secret metadata: profile id, label, protocol schema, base URL, and model.
- **Set active** chooses the profile the agent uses. **Delete** removes a profile and its saved key.
- The **API key** is written to the operating system credential store under the dedicated agent service and is write-only from the page: it is never shown again after saving and never appears in `agent.json`, logs, exports, or error messages. **Clear key** removes it. The Rust backend reads it from the credential store only when a request is being made, and the web view never contacts the provider.

## The instructions file

The instructions file `agent.md` lives in the app config directory beside `agent.json`. **Settings → AI agent** shows its path and can create a template, open the file, reload it, and save edits. A missing or invalid file blocks the agent rather than falling back to a default; validation errors include the line number.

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

In this version `run_command` is not exposed and its requests are refused in Rust, so the command lists do not yet let anything run, but the policy block is still parsed and validated as above and the template includes it ready for commands and approvals.

## Autonomy badge and tool cards

The dock header shows an autonomy badge for the loaded policy: `read-only` and `confirm` are neutral, and `auto` is an amber warning badge. Each tool call appears as a card with the tool name, its arguments, a status (`running`, `blocked by policy`, `denied`, `done`, or `failed`), and the output truncated to a collapsible preview. In the read-only scope, a `read_terminal` call shows the lines it returned; any other tool call is shown as refused.

## Using the dock

1. Open the agent dock from the workspace header.
2. Attach it to an open SSH tab. Attachment happens only on an explicit operator action: sending the first message in the dock, or choosing **Attach to active tab**. Starting an attachment begins a fresh conversation.
3. Ask a question in the composer. The agent can call `read_terminal` to read recent output from the attached session.
4. Select **Stop** to cancel the current turn. A cancelled turn is discarded and is never stored in the conversation.

The dock belongs to one conversation and one attached session. Switching tabs does not silently retarget it; attaching to another tab starts a fresh conversation. Closing the attached session ends the attachment. Conversations and the per-session transcript tap live in memory only, are never written to disk, logs, exports, or sync, and are cleared when the app exits.

## What leaves your computer

When you send a message, the operator messages, the `agent.md` instructions, and terminal output returned by `read_terminal` are sent from the Rust backend to the provider endpoint you configured. Provider requests go directly from the backend to that endpoint, with redirects disabled so a key cannot be forwarded to another host; there is no relay or vendor-hosted middle layer. The settings page shows the egress notice, and nothing is sent until you send a message or choose **Test connection**.

`agent.md` is operator-authored configuration and is stored unencrypted, like logon automation text. It is not a secret; do not put credentials in it.

## What this version does not do

- No `run_command` and no approval cards yet. The agent cannot type into the session, execute programs on this computer, write files, edit the device library or settings, or act on a session other than the one it is attached to.
- Only an open SSH session can be attached. Local shell, serial, Telnet, and raw TCP sessions are not offered.
- Agent settings (`agent.json`, `agent.md`, and API keys) are not yet included in sync or device backups; they stay on this computer. Conversations never travel.
- Conversations and terminal output reads stay in memory only; there is no saved conversation history.

See the [Security model](security.md) for how keys and policy checks are handled, [Sessions & Tabs](sessions.md) for the workspace and Command Dock, and [Sync across computers](sync.md) for what sync carries today.
