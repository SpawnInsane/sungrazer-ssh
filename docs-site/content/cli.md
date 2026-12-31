---
title: Command-line reference
description: Binary name, headless switches, environment config, and backup format for Sungrazer SSH
order: 70
section: Guide
---



The `sungrazer-ssh` binary operates headlessly on the same device library the desktop app uses. When launched with no arguments, the desktop workspace opens. Headless switches share the same `profiles.json` the desktop app consumes, making configuration migration scriptable.

## Binary name

| Command | Effect |
|---|---|
| `sungrazer-ssh` | Open the desktop app. |
| `sungrazer-ssh --list-sessions` | Print saved devices. Exits after listing. |
| `sungrazer-ssh --export FILE [--include PATTERN] [--exclude PATTERN]` | Write JSON backup of saved devices to `FILE`. Never includes saved logins, vault references, or AI agent settings. |
| `sungrazer-ssh --import FILE` | Read devices from a version-1 JSON backup into the library. Does **not** import saved logins or AI agent settings; version-2 and version-3 backups are rejected with a message to use the desktop app. |
| `sungrazer-ssh --mcp` | Run the headless stdio MCP bridge to the running desktop app's loopback MCP server. |
| `sungrazer-ssh --help` | Show usage text. |
| `sungrazer-ssh --version` | Show the app version. |

## Headless switches

| Switch | Purpose |
|---|---|
| `--list-sessions` | Print saved devices. Only effective without `--export`. |
| `--export FILE` | Export devices to `FILE` as JSON. Never includes saved logins or vault refs. |
| `--include PATTERN` | Export only matching devices (repeatable). Effective only with `--export`. Pattern matches device name, folder, or `folder/name`; supports `*` and `?`. |
| `--exclude PATTERN` | Leave out matching devices (repeatable). Effective only with `--export`. |
| `--import FILE` | Import devices from a version-1 backup. Does not restore saved logins or AI agent settings; version-2 and version-3 backups must be imported in the desktop app. |
| `--mcp` | Run a headless stdio MCP bridge that proxies newline-delimited JSON-RPC to the running desktop app's loopback MCP server. Requires the MCP server to be enabled in the app; exits with a clear error otherwise. |
| `--help` / `--version` | Display help or version. |

Filter patterns match a device name, folder path, or `folder/name` and support `*` (any sequence) and `?` (single character). Patterns must be 1–120 characters long. Empty patterns or patterns exceeding 120 characters are rejected.

**Examples**:

```sh
# List all saved devices
sungrazer-ssh --list-sessions

# Export devices matching a folder pattern, excluding scratch devices
sungrazer-ssh --export devices.json --include 'Lab/*' --exclude '*scratch*'

# Export only devices whose name contains "core"
sungrazer-ssh --export core-backup.json --include '*core*'

# Import a previously exported backup (devices only, logins not restored)
sungrazer-ssh --import backup.json

# Bridge a stdio MCP client to the running desktop app
sungrazer-ssh --mcp
```

## MCP stdio bridge (`--mcp`)

`sungrazer-ssh --mcp` runs a headless Model Context Protocol stdio bridge. It reads the app's saved MCP configuration and the bearer token from the operating system credential store (service `dev.sungrazer.ssh.mcp`) and proxies newline-delimited JSON-RPC between standard input/output and the desktop app's loopback MCP server (`http://127.0.0.1:<port>/mcp`).

The desktop app must be running with **Settings → AI agent → MCP server** enabled. If the app is not running or the MCP server is not enabled, the bridge exits with a clear error and a non-zero exit code. The bridge starts no server of its own and exposes no tools without the running app.

Client entry for a stdio MCP client:

```json
{"mcpServers":{"sungrazer-ssh":{"command":"sungrazer-ssh","args":["--mcp"]}}}
```

## `SUNGRAZER_SSH_CONFIG_DIR` environment variable

The `SUNGRAZER_SSH_CONFIG_DIR` env var overrides the default device library location:

```sh
export SUNGRAZER_SSH_CONFIG_DIR=/path/to/library
sungrazer-ssh --list-sessions
```

If unset, the app uses per-platform app-data directories:

- **Windows**: `%APPDATA%\dev.sungrazer.ssh`
- **macOS**: `~/Library/Application Support/dev.sungrazer.ssh`
- **Linux (XDG)**: `$XDG_DATA_HOME/dev.sungrazer.ssh` or `~/.local/share/dev.sungrazer.ssh`
- **Linux (macOS-compatible)**: `~/Library/Application Support/dev.sungrazer.ssh`

A legacy identifier `com.spawninsane.sungrazer-ssh` is adopted on first launch if a library exists under that name adjacent to the current one (`src-tauri/src/cli.rs:158-198`).

## Backup format versions

| Format version | Description |
|---|---|
| **1** | Plain JSON. Contains only device fields. No passwords, no credential references, no AI agent data. |
| **2** | JSON with embedded encrypted credentials block (version 2). Saved logins are encrypted under an operator-chosen passphrase using `bcrypt-pbkdf` + `AES-256-CBC` + `HMAC-SHA256`. |
| **3** | JSON with an encrypted AI agent block (provider profiles, `agent.md`, API keys), optionally alongside an encrypted credentials block, using the same passphrase construction with its own export id and nonce. |

The format version is auto-determined: a backup without a `credentials` or `agent` block is version 1; one with a `credentials` block only is version 2; one with an `agent` block (with or without credentials) is version 3.

## Limitations

- **No saved logins or AI agent data in CLI export/import**: `--export` never includes passwords, vault references, or AI agent settings. `--import` reads devices from a version-1 backup and rejects version-2 and version-3 backups with a message to import them in the desktop app, so saved logins and AI agent settings are never silently discarded. To include either, use the desktop export dialog with a passphrase.
- **Filter patterns**: `*` matches any sequence, `?` matches a single character. Patterns that are empty or exceed 120 characters are rejected.
- **Version-4+**: Only formats 1–3 are recognized; format 1 imports in the CLI, while formats 2 and 3 are rejected with a desktop-app hint.

## Platform notes

- **Windows**: Run the executable from a terminal (PowerShell or CMD) to see output. Credential Manager is used for saved logins.
- **macOS**: Keychain is used; the app must be granted access on first save.
- **Linux**: Secret Service (via `keyring`) is used. If no unlocked Secret Service is running, saved logins cannot be read or written.
- **Cross-platform**: The device library (`profiles.json`) is shared between desktop and CLI when `SUNGRAZER_SSH_CONFIG_DIR` points at the same location.

## Examples

```sh
# List all saved devices
sungrazer-ssh --list-sessions

# Export devices matching a folder pattern, excluding scratch devices
sungrazer-ssh --export devices.json --include 'Lab/*' --exclude '*scratch*'

# Export only devices with "core" in the name
sungrazer-ssh --export core-backup.json --include '*core*'

# Import a previously exported backup (devices only, logins not restored)
sungrazer-ssh --import backup.json
```


## Exit codes

| Code | Meaning |
|---|---|
| `0` | Command completed successfully; output written to stdout. |
| `1` | Runtime error (missing config directory, import/export failure, or `--mcp` unable to reach the running app's MCP server). |
| `2` | Bad arguments (unknown flag, conflicting switches). |

Exit-code behavior is implemented in `run_from_args` (`src-tauri/src/cli.rs:252-292`): parse errors print `usage()` to stderr and return `2`; directory resolution errors return `1`; successful commands print to stdout and return `0`.

## More examples

```sh
# List devices from an alternate library
SUNGRAZER_SSH_CONFIG_DIR=/mnt/usb/library sungrazer-ssh --list-sessions

# Export all devices in one folder only
sungrazer-ssh --export lab-backup.json --include 'Lab/*'

# Import devices from an alternate library
SUNGRAZER_SSH_CONFIG_DIR=/mnt/usb/library sungrazer-ssh --import backup.json
```

