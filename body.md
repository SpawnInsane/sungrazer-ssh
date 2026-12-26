# Release notes
- docs.sungrazer.dev now removes script blocks whose closing tag has extra whitespace or attributes, so script text can no longer leak into search results or page text.
- Opening Express connect no longer pauses the window on first use while the app checks your OpenSSH client's post-quantum support.
- Sync encryption and passphrase key derivation now use the current releases of their cryptography libraries. Existing sync setups, passphrases, recovery codes, and synced data keep working unchanged, and the encrypted format is the same.
- CodeQL code scanning now runs on the promotion pull request into pre-release and on pushes to pre-release, so security findings can be fixed before a stable release; pushes to main still refresh the default-branch alert list.
- Sync now binds the saved-login sharing setting into the sync key so someone who can write to the sync storage cannot turn it on or off; joining an existing sync asks you to confirm the same setting, and older sync files remain readable.
- Keyword highlighting now refuses regular expressions that can backtrack catastrophically (nested unbounded quantifiers and backreferences): the editor will not save them, imported `.ini` lists skip and count them, and previously stored rules are ignored, so hostile output cannot freeze the window.
- Log timestamps and sync timestamps now come from a maintained date-time library, keeping the same log filenames, timestamp formats, and sync behavior.
- Sync now drops a device's local saved-login binding when another computer changes its connection destination (host, port, protocol, username, jump host, or identity/certificate file), so a synced edit cannot redirect a stored password to a different host.
- The README now states that `--import` accepts version-1 backups and rejects version-2 (encrypted) backups with a message to use the desktop app, matching the CLI's actual behavior.
