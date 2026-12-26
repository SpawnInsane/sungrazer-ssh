# Release notes
- docs.sungrazer.dev now removes script blocks whose closing tag has extra whitespace or attributes, so script text can no longer leak into search results or page text.
- Opening Express connect no longer pauses the window on first use while the app checks your OpenSSH client's post-quantum support.
- Sync encryption and passphrase key derivation now use the current releases of their cryptography libraries. Existing sync setups, passphrases, recovery codes, and synced data keep working unchanged, and the encrypted format is the same.
- CodeQL code scanning now runs on the promotion pull request into pre-release and on pushes to pre-release, so security findings can be fixed before a stable release; pushes to main still refresh the default-branch alert list.
