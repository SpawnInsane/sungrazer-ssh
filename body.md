# Release notes
- Express connect can use a saved login from the credential vault for direct SSH and SFTP connections.
- Commands now live in the dockable Command Dock: organize them in folders, use the right-edge rail to open or minimize the panel, send to the active, visible, or all open sessions, and use Send String escape codes or JSON backups.
- Command Dock commands now support function types beyond Send String: Send String to Command Window, Credentials, Menu Function, Scroll Bar Function, Telnet Function, TN3270 Function, VT Function, SSH Function, Button Bar Function, Run Script, and Launch Application. Command backups moved to version 2 while version 1 backups still import.
- Filtered shortcut results stay directly under their group heading instead of spreading across the pane.
- Commands that paste the clipboard with `\v` now show the destinations and clipboard contents and ask you to confirm before sending.
- Overlapping clipboard command prompts keep the newest command and let you confirm or cancel it normally.
