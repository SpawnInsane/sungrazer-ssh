# Release notes
- **PQ Key Exchange** identifies ML-KEM or SNTRUP separately from server authentication. The tooltip flags legacy algorithms, explains migration advisories and marks user authentication as unverified by this view.
- SSH and SFTP now apply explicit key-exchange preferences using the destination’s OpenSSH configuration, even when it differs from the device editor’s local hint.
- Added a public [Cryptographic inventory and migration guide](https://docs.sungrazer.dev/crypto-transition) covering algorithms, credentials, backups, sync, update signing, the OS matrix, old-installation limits, and migration steps without claiming compliance.
- An optional `SUNGRAZER_SSH_POLICY=require-mlkem` launch environment can require an exact registered ML-KEM hybrid for the final SSH/SFTP destination and File transfer connections, excluding SNTRUP, classical methods, jump hosts, and authentication.
- A compile-time `SUNGRAZER_UPDATE_MLDSA65_PUBLIC_KEY` build option adds an opt-in dual-verification update bridge using a sibling `latest-v2.json` alongside the unchanged Tauri minisign check; it is off unless set and is not enabled in production releases.
- **Tools → Cryptographic readiness** shows observed key exchanges, server signatures and rekeys without scanning devices. Filter results and export them as CSV or JSON. Jump hops and user logins remain unverified.
- The new **Server authentication** setting lets you prefer or require composite ML-DSA server signatures per device without changing how you sign in or which host keys you trust.
