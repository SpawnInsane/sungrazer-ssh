---
title: Cryptographic inventory and migration
description: Public operator inventory of cryptography and signing in Sungrazer SSH, including optional ML-KEM launch policy, per-device ML-DSA host-signature policy, the passive Cryptographic readiness dashboard, ML-DSA-65 update bridge settings, OS support, and migration guidance.
order: 45
section: Guide
---

This page is the operator-facing inventory of the cryptography Sungrazer SSH uses and the migration controls available in the repository. It describes what the app and its build actually do. It is not a security audit, a certification statement, or legal advice.

## Scope and non-claims

- **SSH and SFTP are delegated to the system OpenSSH client.** Sungrazer SSH does not implement SSH ciphers, key exchange, host signatures, or user authentication. It picks command-line options and displays OpenSSH `debug1:` telemetry from the session PTY. That telemetry is for display only, not trustworthy attestation: remote output can imitate `debug1:` lines.
- **Telnet, raw TCP, and serial are unencrypted.** The app labels those sessions **Unencrypted** and provides no transport encryption for them.
- **No compliance guarantees.** Sungrazer SSH is not FIPS 140-3 validated, not a NIST-certified module, and does not claim compliance with any particular regulation, framework, or transition deadline. References to NIST's [Crypto Transitions project](https://csrc.nist.gov/projects/crypto-transitions), FIPS 204, ML-KEM, ML-DSA, or deprecation advisories are technical guidance only. No calendar deadline is implied; migration gates are shipped versions, tests, and an explicit support decision.
- **Post-quantum key exchange protects the session key only.** A hybrid key exchange does not make the server's host key or the operator's user authentication post-quantum. The status badge and tooltip report key exchange, host-key algorithm, and user authentication separately; user authentication is always marked unverified by that view.
- **Readiness observations are passive.** The **Tools → Cryptographic readiness** dashboard opens no connections and runs no probes. It displays this run's last OpenSSH `debug1:` telemetry (display-only, not trustworthy attestation), lists saved SSH/SFTP devices not yet observed as **Unseen**, marks user authentication unverified, treats rekeys as best-effort, and does not independently observe or verify explicit jump hops. Its CSV and JSON exports carry only the filtered rows shown, with private fields omitted; they are not a compliance report.

## Cryptographic inventory

| Area | What is used | Where it lives |
| --- | --- | --- |
| SSH/SFTP key exchange | System OpenSSH. Per-device **OpenSSH default**, **Post-quantum preferred**, or **Post-quantum only**. ML-KEM and SNTRUP are distinct hybrid families. | `src-tauri/src/post_quantum.rs`, `src-tauri/src/ssh.rs`, `src-tauri/src/sftp.rs`, `crypto-registry.json` |
| SSH/SFTP host keys | System OpenSSH. Per-device server authentication (`options.hostKeyPolicy`): **OpenSSH default**, **Post-quantum preferred**, or **Post-quantum only**, with the explicit policies recognizing only the qualifying composite ML-DSA host signatures. The badge and dashboard display the host-key algorithm from `debug1:` telemetry but do not verify its signature or treat the display as attestation. Legacy-only servers may get one `ssh-rsa` (SHA-1) retry; `ssh-dss` is refused. | `src-tauri/src/post_quantum.rs`, `src-tauri/src/ssh.rs`, `src-tauri/src/sftp.rs`, `crypto-registry.json` |
| SSH/SFTP ciphers and MACs | System OpenSSH. The badge displays the cipher and per-packet MAC or key-exchange hash from `debug1:` telemetry and flags CBC, 3DES, RC4, MD5, and SHA-1 as legacy. | `src-tauri/src/cipher.rs`, `src-tauri/src/session-cipher.ts` |
| Update signing (default) | Tauri updater with one compiled-in minisign Ed25519 public key; signed `latest.json`; installer signature checked before execution. | `src-tauri/tauri.conf.json`, `src-tauri/src/updates.rs`, `tauri-plugin-updater` 2.14.1 |
| Update signing (optional bridge) | Compile-time ML-DSA-65 public key enabling dual verification: existing Tauri minisign check plus a separate ML-DSA-65 signature in a sibling `latest-v2.json`. Off unless the build sets the key. Not rolled out to production releases. | `src-tauri/src/updates.rs`, `src-tauri/src/update_bridge.rs` |
| Saved credentials | Operating-system credential store: macOS Keychain, Windows Credential Manager, Linux Secret Service. The app does not encrypt these itself. | `src-tauri/src/vault.rs` |
| Device backups | Version 1 is plain JSON with devices only. Versions 2 and 3 add encrypted saved-login and optional AI-agent blocks: bcrypt-pbkdf (16 rounds) derives a 64-byte key, AES-256-CBC with PKCS7 padding protects the payload, and HMAC-SHA256 authenticates metadata and ciphertext. | `src-tauri/src/device_backup.rs` |
| Sync | Argon2id (64 MiB, 3 iterations, parallelism 1) wraps a random 256-bit data key; records are sealed with XChaCha20-Poly1305 and associated data binds record kind, id, revision, device id, deletion flag, and document flags. A one-time 256-bit recovery code wraps the key a second time. | `src-tauri/src/sync_crypto.rs`, `src-tauri/src/sync.rs` |
| Transport security for services | HTTPS for GitHub release metadata, update manifests, WebDAV (except loopback), and the Sungrazer Sync relay. The relay stores a SHA-256 hash of the account key, not the key itself. | `src-tauri/src/updates.rs`, `src-tauri/src/sync_transport.rs`, `sync-server/` |
| Local files that are not encrypted | Diagnostic logs `logs/sungrazer.log` (credential-shaped values are redacted, but other session metadata remains), terminal output, logon automation, keyword sets, `sync-config.json` (provider fields only), `workspace-sync.json` (local plaintext mirror), and raw session logs if enabled. | `src-tauri/src/diagnostics.rs`, `README.md` |

### Exact algorithm registry

`crypto-registry.json` maps exact algorithm names to one of `ML-KEM`, `SNTRUP`, `ML-DSA`, `classical`, or `legacy`. Lookup is exact-name only; unknown names are marked **unverified** and are never guessed from substrings.

- **ML-KEM hybrids:** `mlkem768x25519-sha256`, `mlkem768x25519-sha256@openssh.com`, `mlkem768nistp256-sha256`, `mlkem1024nistp384-sha384`.
- **SNTRUP hybrids:** `sntrup761x25519-sha512`, `sntrup761x25519-sha512@openssh.com`.
- **ML-DSA host keys:** `ssh-mldsa44-ed25519`, `ssh-mldsa44-ed25519-cert-v01@openssh.com`, `ssh-mldsa44`, `ssh-mldsa44-cert-v01@openssh.com`, `ssh-mldsa65-ed25519`, `ssh-mldsa65-ed25519-cert-v01@openssh.com`, `ssh-mldsa65`, `ssh-mldsa65-cert-v01@openssh.com`, `ssh-mldsa87-ed25519`, `ssh-mldsa87-ed25519-cert-v01@openssh.com`, `ssh-mldsa87-p384`, `ssh-mldsa87-p384-cert-v01@openssh.com`, `ssh-mldsa87`, `ssh-mldsa87-cert-v01@openssh.com`.
- **Classical:** `curve25519-sha256`, ECDH NIST curves, finite-field Diffie-Hellman group 14–18 and group exchange, Ed25519, ECDSA, RSA-SHA2, AES-CTR/GCM, ChaCha20-Poly1305, and HMAC-SHA2/UMAC families.
- **Legacy:** SHA-1 key exchange and signatures, `ssh-rsa`, `ssh-dss`, CBC ciphers, 3DES, RC4, MD5/SHA-1 MACs, and `none`.

## Operator controls

### Per-device key exchange

Each SSH device chooses its key exchange under **SSH options → Key exchange**:

| Policy | Behavior |
| --- | --- |
| **OpenSSH default** | Leaves algorithm selection to the local client. |
| **Post-quantum preferred** | Places every post-quantum method the local client offers first, then the client's effective classical defaults as fallback. |
| **Post-quantum only** | Passes only the post-quantum methods and refuses to connect if none is negotiated. |

For an explicit policy the app probes the exact destination with `ssh -G` (host, port, user, and connection options) and passes the resolved `KexAlgorithms` list to the system client. The list comes from the local client's effective view for that destination, never from the server. A destination whose local `ssh_config` disables post-quantum methods is refused rather than silently downgraded.

### Per-device server authentication (host signatures)

Each SSH device chooses how server host-key algorithms are selected under **SSH options → Server authentication** (`options.hostKeyPolicy`, stored as `default`, `post-quantum`, or `post-quantum-only`):

| Policy | Behavior |
| --- | --- |
| **OpenSSH default** (`default`) | Leaves host-key algorithm selection to the local client. |
| **Post-quantum preferred** (`post-quantum`) | Places the destination's effective supported composite ML-DSA host signatures first, then keeps the destination's full effective host-key list as fallback — even when no supported composite signature is available. |
| **Post-quantum only** (`post-quantum-only`) | Passes only those supported composite ML-DSA host signatures and refuses to connect if the destination's effective configuration offers none. |

The qualifying composite server host signatures are exactly `ssh-mldsa44-ed25519`, `ssh-mldsa44-ed25519-cert-v01@openssh.com`, `ssh-mldsa87-p384`, and `ssh-mldsa87-p384-cert-v01@openssh.com`. Standalone ML-DSA names such as `ssh-mldsa44`, `ssh-mldsa65`, and `ssh-mldsa87`, and other combinations such as `ssh-mldsa65-ed25519` or `ssh-mldsa87-ed25519`, do not qualify for this policy.

For an explicit policy the app probes the exact destination with `ssh -G` (host, port, user, identity, certificate, and connection options), and passes the resolved `HostKeyAlgorithms` list to the system client. The list comes from the local client's effective view for that destination, never from the server. **Post-quantum only** fails closed when the destination's effective list has no qualifying composite; **Post-quantum preferred** keeps the resolved effective list as its fallback.

The policy applies to SSH and SFTP sessions and File transfer connections for the final destination. It does not cover explicit jump hosts or user login, and it does not change host-key trust: the first-use confirmation dialog, changed-host-key rejection, and `~/.ssh/known_hosts` behavior stay unchanged, and OpenSSH still verifies the negotiated key. The policy chooses which host-signature algorithms may be negotiated; it does not itself verify a signature, add, pin, or trust a host key, and it is not a compliance control.

### Cryptographic readiness dashboard

**Tools → Cryptographic readiness** is a passive, in-memory dashboard of this run's last observations. It summarizes the local OpenSSH client (version, post-quantum key-exchange and ML-DSA host-key support, and algorithm counts; it opens no network connection) and lists saved SSH and SFTP devices with the displayed key exchange, the server-authentication host-key algorithm, user authentication always marked unverified, active-session counts, observation and rekey counts, last-observed time, and each explicit jump hop marked unverified and not independently observed. Saved SSH or SFTP devices with no observation from this run appear as **Unseen** rather than inferred from configured policy; active SSH and SFTP sessions, including one-off sessions, are listed separately.

The dashboard opens no connections and runs no extra probes. It reads only the OpenSSH `debug1:` telemetry the app already received through session PTYs during SSH/SFTP sessions in this run, and keeps the latest observation per device in memory until the app exits; nothing is written to logs, backups, sync, or any other file. That telemetry is local debug output for display only, not trustworthy attestation: remote output can imitate `debug1:` lines, so the displayed algorithms are best-effort indicators, not proof of what was negotiated. Rekey observations are best-effort. Export CSV and Export JSON write the filtered view you are looking at (which can include unseen devices) to a file the operator chooses. Exports carry device names, groups, protocols, findings, statuses, jump-hop statuses, counts, and timestamps; they omit host addresses, usernames, jump-host names, descriptions, credentials, identity paths, and session labels. CSV cells that could act as spreadsheet formulas are escaped.

The dashboard displays algorithms and migration advisories from display-only OpenSSH `debug1:` telemetry. It does not verify signatures, user authentication, or host trust, and it is not an audit, certification, or compliance report.

### Process-wide ML-KEM policy: `SUNGRAZER_SSH_POLICY=require-mlkem`

Setting `SUNGRAZER_SSH_POLICY=require-mlkem` in the app process environment is an optional, launch-time policy for **SSH and SFTP sessions and File transfer SFTP connections**:

- The exact value `require-mlkem` enables the policy. Unset or an empty string means no policy. Any other non-empty value fails closed with a message naming the supported value.
- It overrides the device's key-exchange policy, including **OpenSSH default**: the app still probes the effective configuration for the destination and restricts negotiation to registry-listed **ML-KEM hybrids only**, in the destination's effective order. SNTRUP, classical methods, and unknown lookalike names are excluded.
- If the local client or the destination's effective `ssh_config` offers no registered ML-KEM hybrid, the connection is refused before it starts. The error names `SUNGRAZER_SSH_POLICY=require-mlkem`; for an older client it suggests OpenSSH 9.9 or newer with a registered ML-KEM hybrid.
- **Scope:** the policy is for the final SSH/SFTP destination. It does not cover jump hosts, and it does not make host keys, host signatures, user authentication, or ciphers post-quantum. It does not verify the host signature or change any other algorithm family.
- It is not stored in the device library, device backups, or sync; it applies only to a process launched with that environment. A per-device **Post-quantum preferred** or **Post-quantum only** policy remains available when a process-wide ML-KEM-only rule is not wanted.

Example launch:

```sh
SUNGRAZER_SSH_POLICY=require-mlkem sungrazer-ssh
```

The variable is read from the app process's own environment and enforced by the app before it launches OpenSSH; setting it on a terminal command by itself does not change an already-running app.

### Compile-time update verification: `SUNGRAZER_UPDATE_MLDSA65_PUBLIC_KEY`

The update bridge is **opt-in at build time** and is not part of a production rollout. `SUNGRAZER_UPDATE_MLDSA65_PUBLIC_KEY` is read with Rust's `option_env!` when the app is compiled, not at runtime.

- **Unset:** update behavior is unchanged. The app fetches and installs from `latest.json` and relies on the existing Tauri minisign/Ed25519 verification only.
- **Set:** the value must be the raw 1952-byte ML-DSA-65 public key encoded as standard padded base64. Any value, including an empty string, turns on dual verification; an empty value fails install with a configuration error.
- **Dual verification bridge:** the existing Tauri updater still checks and downloads the release using `latest.json` and its compiled minisign key. Before the installer runs, the app also fetches the sibling `latest-v2.json` from the same release directory as the trusted manifest (the stable `releases/latest/download/` path or the tag-specific prerelease path), verifies the downloaded artifact, and only then hands the artifact to the existing Tauri `install` path, which performs its usual minisign verification. Both signatures are required.
- The v2 manifest has only a `platforms` object keyed by the published Tauri targets (`windows-x86_64`, `darwin-x86_64`, `darwin-aarch64`, `linux-x86_64`). Each entry contains `url`, `version`, `sha256`, and `signature`; unknown or duplicate fields and malformed encodings are rejected. `version` is canonical without a leading `v`, must be newer than the running build, and must match the selected stable or prerelease channel. The app checks that the downloaded bytes match `sha256` and verifies the ML-DSA-65 signature with the Rust `ml-dsa` crate over these exact UTF-8 bytes, including the trailing LF, using an empty context:

```text
sungrazer-ssh-update-v2
{version}
{platform}
{url}
{sha256}
```

- If `latest-v2.json` is missing, malformed, or does not verify, the update fails closed before the installer is launched. There is no fallback to `latest.json` that discards the ML-DSA requirement.
- The signing helper is `.github/scripts/update-manifest-bridge.cjs` (Node 24.8+ or Node 26 with ML-DSA-65 support). It reads `latest.json`, never rewrites it, and writes a separate `latest-v2.json`; the private key is supplied only through `SUNGRAZER_UPDATE_MLDSA65_PRIVATE_KEY` in the signing process. The Rust/Node interop test workflow is test-only and uses no production secrets.
- **No production rollout:** no production ML-DSA-65 key, release secret, release workflow, or production signing command is changed by this bridge. Release builds continue to verify `latest.json` with the existing minisign key unless a build explicitly sets the compilation key. The longer-term transition design is recorded in `docs/updater-signing-transition.md`.

## Data at rest and sync details

Device backups are versioned as follows:

| Version | Contents | Encryption |
| --- | --- | --- |
| 1 | Devices only | None (plain JSON) |
| 2 | Devices plus saved logins | Passphrase-derived bcrypt-pbkdf key, AES-256-CBC, HMAC-SHA256 |
| 3 | Devices plus optional saved logins and optional AI-agent settings | Same construction, with independent salts, IVs, and export ids for the encrypted blocks |

The backup passphrase is at least 8 characters, is never stored, and is required when either encrypted block is requested. A wrong passphrase or modified payload is rejected before import. Earlier readers reject unsupported backup versions rather than silently dropping blocks.

Sync defaults to off. Document versions 1–3 remain readable with AI-agent settings treated as off; version 4 binds both `includeCredentials` and `includeAgent` into the key-wrap AADs so a storage writer cannot flip either choice. Older clients cannot read version 4. The passphrase and recovery code are never sent to a transport, and losing both is unrecoverable by design. The sync transport sees opaque record ids, kinds, timestamps, device ids, workspace record ids, and ciphertext sizes, not hostnames, usernames, passwords, or workspace content.

## Migration guide

### 1. Establish the current baseline

1. Record each operator computer's OpenSSH version and effective algorithms:

   ```sh
   ssh -V
   ssh -G <destination> | grep -iE '^(kexalgorithms|hostkeyalgorithms|ciphers|macs) '
   ```

   On Windows, verify the **OpenSSH Client** optional feature is installed if `ssh -V` fails. On macOS and Linux, check the system client rather than assuming the OS ships a recent OpenSSH.

2. List devices by key-exchange policy under **SSH options → Key exchange** and by server-authentication policy under **SSH options → Server authentication** (`options.hostKeyPolicy`). Remember that the installed local OpenSSH client, the destination's `ssh_config` (`Host`/`Match` rules), and the server's own offered algorithms all affect a connection.
3. Confirm that backup and sync passphrases are recorded in your password manager; the app cannot recover lost passphrases or recovery codes.
4. Do not treat the status badge or the Cryptographic readiness dashboard as a signature verifier. They display debug telemetry algorithms and flag legacy families; they do not verify the server's host signature or user authentication, and the dashboard lists saved SSH/SFTP devices it has not observed this run as **Unseen**.

### 2. Migrate SSH/SFTP key exchange

1. **Upgrade the local OpenSSH client where needed.** The app's error text points to OpenSSH 9.9 or newer for ML-KEM-768 when the installed client offers no ML-KEM hybrid. Verify the result with `ssh -G`; availability depends on the build, not only the version string.
2. **Enable ML-KEM or another post-quantum hybrid on the destination server** where supported, and confirm that local `ssh_config` for that host does not remove the method from `KexAlgorithms`.
3. **Start per device:** use **Post-quantum preferred** for a staged migration, then **Post-quantum only** where the destination is confirmed to support a post-quantum hybrid. Test the connection and check the **PQ Key Exchange** badge.
4. **Adopt the process-wide policy for stricter fleets when appropriate.** Launch the app with `SUNGRAZER_SSH_POLICY=require-mlkem` where every final SSH/SFTP destination must negotiate a registry ML-KEM hybrid. Expect connections to fail closed where the client or destination config lacks one. This policy excludes SNTRUP-only environments; use the per-device **Post-quantum preferred/only** policy there instead.
5. **Wait to tighten after coverage is verified.** ML-KEM key exchange is independent of server host keys and user authentication. Plan host-key migration separately through the per-device server-authentication policy in step 3; ML-DSA host keys may also appear in the badge and dashboard when negotiated, but neither verifies the signature.
6. **Keep the rollback path explicit.** If a destination cannot negotiate the required policy, correct its server or `ssh_config` configuration, or launch that fleet without the process-wide policy and use a per-device fallback. The app does not silently downgrade a **Post-quantum only** or `require-mlkem` connection.

### 3. Migrate server host signatures

1. **Keep host trust separate from algorithm choice.** The server-authentication policy changes which host-key algorithms OpenSSH may negotiate; it does not add, pin, or trust a key, bypass the first-use dialog, or relax `known_hosts`. Keep confirming fingerprints from a trusted source and keep changed-host-key rejection.
2. **Confirm what the destination offers.** Check the effective `HostKeyAlgorithms` list for the exact destination with `ssh -G <destination> | grep -i '^hostkeyalgorithms '` and confirm it includes a qualifying composite signature: `ssh-mldsa44-ed25519`, `ssh-mldsa44-ed25519-cert-v01@openssh.com`, `ssh-mldsa87-p384`, or `ssh-mldsa87-p384-cert-v01@openssh.com`. Standalone ML-DSA names do not qualify for **Post-quantum only**. The local client and the destination's `ssh_config` both affect the result.
3. **Stage with Post-quantum preferred, then Post-quantum only where verified.** Post-quantum preferred puts any qualifying composites first and keeps the destination's full effective host-key list as fallback, even when none is available. Post-quantum only passes only those qualifying composites and fails closed when the effective configuration offers none. Use the badge and the Cryptographic readiness dashboard as display-only telemetry, not as proof of negotiation.
4. **Treat the policy as final-destination only.** It covers SSH/SFTP sessions and File transfer connections, not explicit jump hosts or user login. User authentication, jump-host host keys, and Telnet/raw/serial are separate migration items.
5. **Do not expect a compliance result.** Requiring ML-DSA host signatures does not make the connection FIPS-, NIST-, or otherwise compliant, and the dashboard does not verify the signature or produce an audit report. Keep rollback explicit by returning the device to Post-quantum preferred or OpenSSH default when a destination cannot offer the required algorithms.

### 4. Migrate update signing only through the bridge

1. **Keep the legacy path intact.** Existing installations trust only the compiled minisign Ed25519 key and read `latest.json`. Do not swap that key or publish ML-DSA-only updates to those installations; they would fail to verify and could no longer update automatically.
2. **Prepare a bridge build with a throwaway test key first.** Build with `SUNGRAZER_UPDATE_MLDSA65_PUBLIC_KEY` set to the base64 raw public key, publish a test `latest-v2.json` beside an unchanged `latest.json`, and exercise both positive and negative cases: valid dual signature; missing or bad ML-DSA; missing or bad minisign; altered artifact digest; wrong version, platform, or URL; prerelease and stable channels; and a missing v2 manifest. The bridge is designed to reject all of these before running an installer.
3. **Use the repository helper to produce v2 during a controlled bridge exercise.** Sign with the separate ML-DSA-65 private key only in the signing job, verify the local artifacts and legacy identity, and keep `latest.json` readable by old clients. Do not add production keys or change release workflows as part of an inventory-only documentation change.
4. **Do not assume adoption.** This desktop app has no update telemetry. GitHub download counts do not establish which versions are installed. A bridge release cannot retroactively protect or update an old installation that never installs it.
5. **Retire legacy only after an explicit support decision.** Stopping `latest.json` publication means unbridged installations stop receiving automatic updates; keep a final legacy-signed release and a manual installer path available and announce the support boundary. Retiring the old key does not cryptographically upgrade those clients.
6. **Understand rollback limits.** Before retirement, a faulty v2 release can be replaced by a corrected dual-signed v2 release while old clients remain on the legacy manifest. After retirement, recovery needs a maintained native client or a manual installer. A v2-configured client never falls back to `latest.json`, and the stock Tauri installer still requires the minisign signature; a PQ-only client would require the later native install-path work described in `docs/updater-signing-transition.md`.

### 5. Backups and sync

- Existing version-1 plain backups remain importable for devices; versions 2 and 3 remain readable with their passphrases. No format migration is required merely to upgrade the app.
- New backups that include saved logins or AI-agent settings should use a strong operator-chosen passphrase; passphrases of 8 characters or more are accepted, and the encrypted payload is only as strong as that passphrase.
- Existing sync files remain readable according to their version. If you sync across computers, ensure each computer confirms the same saved-login and AI-agent choices; a mismatch is refused rather than adopted.
- Backups and sync are not a substitute for host-key or authentication migration, and sync does not carry the `SUNGRAZER_SSH_POLICY` launch variable or the compiled update public key.

## OS matrix

Sungrazer SSH is packaged for these desktop targets. The updater platform keys are the exact keys accepted in `latest.json` and `latest-v2.json`.

| Target | Installer | Updater platform key | OpenSSH source and notes |
| --- | --- | --- | --- |
| Windows x64 | Setup `.exe` | `windows-x86_64` | System `ssh`/`sftp`; install the **OpenSSH Client** optional feature if `ssh -V` fails. The bundled Windows OpenSSH version may lag; check `ssh -V` and `ssh -G` before expecting ML-KEM or ML-DSA support. |
| macOS x86_64 | Universal `.dmg` / `.app.tar.gz` | `darwin-x86_64` | System `ssh`/`sftp`; the installed Apple/Homebrew client determines algorithm support. |
| macOS Apple silicon | Universal `.dmg` / `.app.tar.gz` | `darwin-aarch64` | Same universal artifact and system client rule; verify the local client with `ssh -G`. |
| Linux x86_64 | `.AppImage` | `linux-x86_64` | Distribution or separately installed OpenSSH; the installed client determines algorithm support. |

The bridge interoperability workflow runs on Ubuntu, Windows, and macOS with Node 26 to exercise the Rust verifier against the Node signer. That is a test matrix, not a guarantee for every OS release, CPU architecture, OpenSSH build, or server configuration. Other targets and architectures are not listed as supported updater targets here.

## Old installations and support boundaries

- **Pre-bridge installations** have no ML-DSA verifier and no `SUNGRAZER_SSH_POLICY` handling. They continue with their existing minisign/`latest.json` behavior; compile-time settings in newer builds do not change them. A process-wide environment variable on an older build is simply not acted on by that build.
- **Old installations cannot verify an ML-DSA signature.** Asking them to consume an ML-DSA-only manifest would merely stop their updates. The bridge exists so old clients can update through the legacy manifest while new clients add the second signature.
- **A build compiled with `SUNGRAZER_UPDATE_MLDSA65_PUBLIC_KEY` requires a valid `latest-v2.json` in addition to the normal Tauri flow.** If a release has no valid v2 manifest, that build fails closed and does not install; keep publishing valid v2 entries wherever such builds are expected to update.
- **Retirement is an end-of-support action, not a cryptographic upgrade.** Without adoption telemetry, maintainers cannot prove every installation reached the bridge. Stopping legacy signature publication leaves unbridged versions behind; communicate the boundary and retain a manual installation path before doing so.
- **The per-device key-exchange and server-authentication policies travel with device backups,** but the process-wide `SUNGRAZER_SSH_POLICY` variable does not, and the update public key is compiled into each binary rather than stored in configuration. Treat each as a separate rollout control.

## No compliance guarantees

Sungrazer SSH makes no representation that any configuration, algorithm choice, hybrid key exchange, ML-DSA signature, host-signature policy, or OS combination satisfies FIPS 140-3, FIPS 204 conformance requirements, NIST SP 800-131A, CNSA 2.0, PCI DSS, HIPAA, SOC 2, or any other standard or regulation. Algorithm support depends on the installed OpenSSH client, the destination server, and the build flags; the app does not verify host signatures or user authentication, and neither the Cryptographic readiness dashboard nor its CSV/JSON exports are a compliance report or audit. Evaluate fitness for your own environment directly against the primary standards and your accreditation requirements.
