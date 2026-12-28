# Release notes
- Express connect can use a saved login from the credential vault for direct SSH and SFTP connections.
- Commands now live in the dockable Command Dock: organize them in folders, use the right-edge rail to open or minimize the panel, send to the active, visible, or all open sessions, and use Send String escape codes or JSON backups.
- Command Dock commands now support function types beyond Send String: Send String to Command Window, Credentials, Menu Function, Scroll Bar Function, Telnet Function, TN3270 Function, VT Function, SSH Function, Button Bar Function, Run Script, and Launch Application. Command backups moved to version 2 while version 1 backups still import.
- Filtered shortcut results stay directly under their group heading instead of spreading across the pane.
- Commands that paste the clipboard with `\v` now show the destinations and clipboard contents and ask you to confirm before sending.
- Overlapping clipboard command prompts keep the newest command and let you confirm or cancel it normally.
- Sungrazer Sync now enforces HTTPS end to end: plain-HTTP requests to the relay and billing host redirect to HTTPS before any account, recovery, or billing request is handled, and sungrazer.dev, docs.sungrazer.dev, sync.sungrazer.dev, and billing.sungrazer.dev send Strict-Transport-Security so browsers pin HTTPS.
- Pressing Enter in a disconnected tab reconnects it.
- The Command Dock settings pane no longer shows a stray escape-code hint line.
