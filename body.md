# Release notes
- docs.sungrazer.dev now removes script blocks whose closing tag has extra whitespace or attributes, so script text can no longer leak into search results or page text.
- Opening Express connect no longer pauses the window on first use while the app checks your OpenSSH client's post-quantum support.
- Sync now drops a device's local saved-login binding when another computer changes its connection destination (host, port, protocol, username, jump host, or identity/certificate file), so a synced edit cannot redirect a stored password to a different host.
