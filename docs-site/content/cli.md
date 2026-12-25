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
| `sungrazer-ssh --export FILE [--include PATTERN] [--exclude PATTERN]` | Write JSON backup of saved devices to `FILE`. Never includes saved logins or vault references. |
| `sungrazer-ssh --import FILE` | Read devices from a version-1 JSON backup into the library. Does **not** import saved logins; version-2 backups that contain a credentials block are rejected with a message to use the desktop app. |
| `sungrazer-ssh --help` | Show usage text. |
| `sungrazer-ssh --version` | Show the app version. |

## Headless switches

| Switch | Purpose |
|---|---|
| `--list-sessions` | Print saved devices. Only effective without `--export`. |
| `--export FILE` | Export devices to `FILE` as JSON. Never includes saved logins or vault refs. |
| `--include PATTERN` | Export only matching devices (repeatable). Effective only with `--export`. Pattern matches device name, folder, or `folder/name`; supports `*` and `?`. |
| `--exclude PATTERN` | Leave out matching devices (repeatable). Effective only with `--export`. |
| `--import FILE` | Import devices from a version-1 backup. Does not restore saved logins; version-2 backups must be imported in the desktop app. |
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
| **1** | Plain JSON. Contains only device fields. No passwords, no credential references. |
| **2** | JSON with embedded encrypted credentials block (version 2). Saved logins are encrypted under an operator-chosen passphrase using `bcrypt-pbkdf` + `AES-256-CBC` + `HMAC-SHA256`. |

The format version is auto-determined: a backup without a `credentials` block is version 1; one with a `credentials` block is version 2 (`device_backup.rs:369-405`).

## Limitations

- **No saved logins in CLI export/import**: `--export` never includes passwords or vault references. `--import` reads devices from a version-1 backup and rejects a version-2 backup (one with a `credentials` block) with a message to import it in the desktop app, so saved logins are never silently discarded. To include logins, use the desktop export dialog with a passphrase.
- **Filter patterns**: `*` matches any sequence, `?` matches a single character. Patterns that are empty or exceed 120 characters are rejected.
- **Version-3+**: Only formats 1 and 2 are supported.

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
| `1` | Runtime error (missing config directory, import/export failure). |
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

