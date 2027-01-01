---
title: Documentation
description: Manual and internals reference for Sungrazer SSH — for the people who run networks and the AI agents that work alongside them.
order: 0
section: Overview
---

**Sungrazer SSH** is a desktop workspace for routers, switches, firewalls, and other hosts. It keeps a whole network reachable from one window: a device library organised in folders, SSH, SFTP, Telnet, raw TCP and serial consoles, many sessions at once in tabs, columns or rows, broadcast commands, logon automation, a live security badge that displays OpenSSH debug telemetry, and a passive **Tools → Cryptographic readiness** dashboard of this run's displayed key exchange and server authentication.

It is built with [Tauri 2](https://v2.tauri.app/), a Rust backend, and an [xterm.js](https://xtermjs.org/) terminal front end. SSH and SFTP use the system OpenSSH client; Telnet, raw TCP, and serial are implemented in the backend. The project is free software under the [Mozilla Public License 2.0](https://github.com/SpawnInsane/sungrazer-ssh/blob/main/LICENSE.md). [TRADEMARK.md](https://github.com/SpawnInsane/sungrazer-ssh/blob/main/TRADEMARK.md) for the name and logo.

## Start here

<div class="doc-cards">
  <a class="doc-card" href="getting-started">
    <strong>Getting started</strong>
    <span>Install the signed installer, meet the requirements, make your first connection.</span>
  </a>
  <a class="doc-card" href="devices">
    <strong>Device library</strong>
    <span>Folders, imports, exports, connection defaults, credentials and SSH options.</span>
  </a>
  <a class="doc-card" href="sessions">
    <strong>Sessions &amp; tabs</strong>
    <span>Layouts, snapshots, command broadcast, logging, highlighting, shortcuts and emulations.</span>
  </a>
  <a class="doc-card" href="security">
    <strong>Security model</strong>
    <span>Credential vault, export encryption, host keys, ML-DSA host signatures, post-quantum key exchange, Cryptographic readiness dashboard, signed updates, and AI agent policy, privacy, spending and audit boundaries.</span>
  </a>
  <a class="doc-card" href="agent">
    <strong>AI agent</strong>
    <span>Provider profiles, the layered agent.md policy (version 1 and 2), visual editor and simulator, device and folder restrictions, explicit session sharing, approval cards, output privacy, spending budgets and usage bar, policy decision audit, and the optional loopback MCP server with per-client tokens and opt-in saved-device session management.</span>
  </a>
  <a class="doc-card" href="architecture">
    <strong>Architecture</strong>
    <span>How the frontend, Rust backend, IPC surface, and on-disk data fit together.</span>
  </a>
  <a class="doc-card" href="ai-agents">
    <strong>Guide for AI agents</strong>
    <span>Invariants, repository map, safe commands, and machine-readable entry points.</span>
  </a>
  <a class="doc-card" href="roadmap">
    <strong>Roadmap</strong>
    <span>What is in development, planned, under consideration, or being researched.</span>
  </a>
</div>

## Who this is for

- **Operators and homelabbers** who want the exact behaviour of a feature — what an option does, where data is stored, what a dialog will ask.
- **Contributors** who need the repository map, build and test commands, and the rules a pull request must follow.
- **AI agents** working on or with the project. Every page is available as clean Markdown at `/content/<page>.md`, and the site publishes [`/llms.txt`](/llms.txt) and [`/llms-full.txt`](/llms-full.txt) for ingestion.

## At a glance

| | |
| --- | --- |
| Platforms | Windows x64, macOS universal, Linux x64 |
| Transports | SSH, SFTP, Telnet, raw TCP, serial consoles, local shells |
| File transfer | Browse remote folders, queue uploads and downloads with progress, resume and retry, and edit remote files with a diff and checksum-verified save-back from the File transfer pane |
| Encryption | Whatever your OpenSSH client negotiates; post-quantum hybrids (ML-KEM such as `mlkem768x25519-sha256`, or sntrup761 `sntrup761x25519-sha512`) and composite ML-DSA host signatures (`ssh-mldsa44-ed25519`, `ssh-mldsa87-p384`, and certificate forms) can be preferred or required per device |
| Credentials | Operating system credential store via `SSH_ASKPASS` (Keychain, Credential Manager, Secret Service) |
| Backups | JSON, redacted by default; optional passphrase-encrypted saved logins and AI agent settings |
| Sync | End-to-end encrypted devices, saved logins, workspace settings, and optionally AI agent settings via cloud folder, WebDAV, or Sungrazer Sync |
| Updates | Signed in-place updates verified against a key built into the app |
| Stack | Tauri 2, Rust, TypeScript, xterm.js, OpenSSH client |
| License | MPL-2.0 — see [TRADEMARK.md](https://github.com/SpawnInsane/sungrazer-ssh/blob/main/TRADEMARK.md) for the name and logo |

## How these docs stay true

The documentation lives in the repository next to the code, under [`docs-site/content/`](https://github.com/SpawnInsane/sungrazer-ssh/tree/develop/docs-site/content), and is published to `docs.sungrazer.dev`. When the app's behaviour changes, the page describing it changes in the same pull request.

- [Contributing](contributing) explains the branch flow, commit signing, release-note rules, and screenshot requirements.
- [Roadmap](roadmap) records the directional plan for 1.0, Sync MFA and authorized devices, later 1.x exploration, and 2.0 native Rust frontend research.
- [Troubleshooting](troubleshooting) collects the failures people actually hit and what to do about them.
- The source of truth for the app's own user manual remains the project [README](https://github.com/SpawnInsane/sungrazer-ssh/blob/develop/README.md) and [SECURITY.md](https://github.com/SpawnInsane/sungrazer-ssh/blob/develop/SECURITY.md).
