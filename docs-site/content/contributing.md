---
title: Contributing
description: How to set up a Sungrazer SSH development environment, follow the branch flow and commit rules, keep release notes current, and report issues.
order: 90
section: Reference
---

Thanks for helping improve Sungrazer SSH. Bug reports, reproduction steps, and focused pull requests are welcome. By participating, you agree to follow the [Code of Conduct](https://github.com/SpawnInsane/sungrazer-ssh/blob/develop/CODE_OF_CONDUCT.md); by contributing, you also agree to the [Contributor License Agreement](https://github.com/SpawnInsane/sungrazer-ssh/blob/develop/CLA.md). This page summarizes the workflow; the repository's [CONTRIBUTING.md](https://github.com/SpawnInsane/sungrazer-ssh/blob/develop/CONTRIBUTING.md), [AGENTS.md](https://github.com/SpawnInsane/sungrazer-ssh/blob/develop/AGENTS.md), [RELEASES.md](https://github.com/SpawnInsane/sungrazer-ssh/blob/develop/RELEASES.md), and [SECURITY.md](https://github.com/SpawnInsane/sungrazer-ssh/blob/develop/SECURITY.md) remain the sources of truth.

## Development setup and prerequisites

Install Node.js 24 with npm, a stable Rust toolchain, and the platform-specific [Tauri prerequisites](https://v2.tauri.app/start/prerequisites/). Put `ssh` and `sftp` on your `PATH`; on Windows, enable the **OpenSSH Client** optional feature if `ssh -V` fails.

```sh
npm ci
npm run tauri dev
```

Follow the platform guidance in the [README](https://github.com/SpawnInsane/sungrazer-ssh/blob/develop/README.md) when a second development server is already running on the default port. Do not commit `dist/`, `node_modules/`, or Rust `target/` output.

## Coding conventions

- **TypeScript frontend** in `src/` — plain modules consumed by `src/main.ts`; no UI framework. Settings logic lives in `src/settings-window.ts`, device management in `src/device-library.ts` and `src/saved-sessions.ts`.
- **Rust backend** in `src-tauri/src/` — session handling (`ssh.rs`, `telnet.rs`), the credential vault (`vault.rs`), device backups (`device_backup.rs`), CLI entry point (`cli.rs`), and diagnostics logging (`diagnostics.rs`).
- **Unit tests live alongside the code they cover**: frontend tests are vitest files named `src/*.test.ts` (for example `paste.test.ts`, `updates.test.ts`, `settings-export.test.ts`), run by `vitest.config.ts` with `include: ["src/**/*.test.ts"]`. Rust tests are `#[cfg(test)]` modules inside the `.rs` files; the release scripts in `.github/scripts/` carry their own `node:assert` runners (`.github/scripts/*.test.cjs`).
- Treat imported command libraries, button payloads, device profiles, logon automation text, keyword sets, and remote terminal output as untrusted input. They must never trigger local execution or reach a session the operator did not select.

## Checks before you push

Run the checks that cover the code you touched, and make sure they pass:

```sh
npm run check          # TypeScript type check
npm test               # frontend unit tests
cd src-tauri && cargo test   # backend tests
```

`npm run build` runs the type check and the production frontend build. Backend tests that exercise the credential vault need an unlocked OS secret store to pass: Secret Service on Linux (for example `gnome-keyring`), Keychain on macOS, or Credential Manager on Windows.

## Branch flow and branch protection

Changes flow through three protected branches:

1. Create your branch from `develop` and open the pull request against `develop`. Pull requests into `pre-release` or `main` are rejected by the required **Branch flow** check.
2. `develop` is promoted to `pre-release`, which publishes a prerelease (`vX.Y.Z-pre`) and its signed installers.
3. `pre-release` is promoted to `main`, which publishes the stable release.

All three branches require a pull request, require signed commits, and block force pushes and deletion. The `Branch flow` check runs from the default branch (`pull_request_target`) and only allows `develop` → `pre-release` and `pre-release` → `main` promotions. Automated dependency updates come from Renovate (`renovate.json`), which covers npm, Cargo, and GitHub Actions and is pinned to `develop` like any other change. See [repository setup](https://github.com/SpawnInsane/sungrazer-ssh/blob/develop/.github/SETUP.md) for the trusted-workflow policy the gate checks depend on.

## Commit messages

Versioning follows [Conventional Commits](https://www.conventionalcommits.org/). A `feat` raises the minor version and a `fix` raises the patch version. Other program changes that need a new prerelease advance the patch instead of numbering builds. Examples:

```text
fix: keep search open when a folder collapses
feat: add a serial baud picker
chore: start next release notes
docs: refresh the credential vault screenshot
```

- **Commits must be signed with GPG** — required by branch protection on `develop`, `pre-release`, and `main`.
- **Never let automation pick a major version**: do not mark a commit as a breaking change to request one. A major release is created only when the maintainer explicitly asks for it, via `.github/release-major-version`; describe a breaking change to the maintainer in the pull request instead.

## Release notes and the docs-only change classifier

- Add a concise, user-facing entry to [`body.md`](https://github.com/SpawnInsane/sungrazer-ssh/blob/develop/body.md) for every change; release notes accumulate there until the next stable release and are reset only after a `pre-release` → `main` merge.
- Do not overwrite or remove existing release-note entries during the cycle.
- A merge that only changes documentation or repository bookkeeping cuts no release candidate and builds no installers, because it cannot change the app. [`.github/scripts/detect-program-changes.cjs`](https://github.com/SpawnInsane/sungrazer-ssh/blob/develop/.github/scripts/detect-program-changes.cjs) decides which paths count: `docs/`, prose documents outside `src/` and `src-tauri/`, `.github/`, editor settings, and repository metadata are non-program; the frontend, the Rust backend, build inputs, installer workflows, and tests always release. It fails closed — anything unrecognized counts as a program change.

## Screenshots for UI changes

Any change that alters what a user sees or does requires the affected screenshots and recordings to be updated in the same commit and pull request, before the change is called done. That covers a new, renamed, moved, resized, or removed control; new or reworded titles, labels, hints, placeholders, tooltips, or menu entries; changed layout, spacing, colours, or icons; a different empty, loading, error, warning, or status state; and any interaction whose flow now differs.

- Capture at a **1440x900** viewport, then crop the image to the element it documents (dialog, panel, or sidebar rail).
- Screenshots and recordings come from a **demo device library only**: never real hosts, usernames, or credentials; blur any address or hostname that survives a capture.
- Refresh **every** affected image in `docs/media/`, `hero.png` included — one dialog, header, or status bar can appear in several crops. When an affected capture cannot be produced in your environment, name the stale images in the pull request body.

## Security expectations and policy updates

Sungrazer SSH connects to real network equipment with real credentials. Preserve OpenSSH host verification, never bypass the host key prompt, keep passwords in the OS credential store and out of logs, error messages, exports, and frontend storage, and never put a password or key in expect/send steps, initial commands, or button payloads — those are stored unencrypted as configuration. Update [SECURITY.md](https://github.com/SpawnInsane/sungrazer-ssh/blob/develop/SECURITY.md) in the same pull request whenever a change affects trust boundaries, security invariants, deployment security, or workflow security. Report suspected vulnerabilities privately through the [security policy](https://github.com/SpawnInsane/sungrazer-ssh/blob/develop/SECURITY.md), never in a public issue.

## AI review on promotion pull requests

The optional AI review (`.github/workflows/ai-review.yml`) reviews the `develop` → `pre-release` promotion pull request. It sends the diff, title, and description to OpenRouter and submits the model's answer as a pull-request review:

- **`OPENROUTER_API_KEY`** (repository secret) enables the review; without it the review does not run.
- **`OPENROUTER_MODEL`** (repository variable) picks the model; it defaults to `openrouter/auto`.
- **`AI_REVIEW_ENFORCE`** (repository variable) controls enforcement: the default `1` makes a changes-requested verdict fail the required `AI review` check and block the promotion; `0` keeps the job advisory.

Blocking findings arrive as **changes requested**, and every new commit triggers a fresh review. The `pre-release` → `main` release pull request is not reviewed again — the candidate was already reviewed on the way into `pre-release`. The workflow runs as `pull_request_target` from the default branch and checks out the protected base branch, so a promotion cannot alter the review script that evaluates it.

## CI workflows

| Workflow | What it does |
|---|---|
| **Branch flow** (`branch-flow.yml`) | Required check allowing only `develop` → `pre-release` → `main`; runs from the default branch against the base commit. |
| **AI review** (`ai-review.yml`) | OpenRouter review of the `develop` → `pre-release` promotion pull request; required on `pre-release`. |
| **PR CI** (`pr-ci.yml`) | Runs on pull requests into all three protected branches with read-only permissions and no secrets. Always validates the workflow, then runs the frontend, Rust sync, sync-server, and docs jobs that match the complete pull request diff; mixed changes run every affected job and a failed diff or path selection falls back to all jobs. Draft pull requests defer Rust checks until marked ready for review. The docs job also builds and checks the website. |
| **Pre-release build** (`pre-release.yml`) | On every push to `pre-release`: stops unless the commit is a merged pull request into `pre-release`, then computes the release-candidate version, commits version metadata, builds and publishes the candidate with signed installers and `latest.json`, and runs the crypto bridge tests before publishing. Version metadata commits pushed back to `pre-release` start a run that stops at the merged pull request gate. |
| **Bump version** (`bumpversion.yml`) | On a push to `main`: computes the stable version, verifies `src/version.json`, builds installers, publishes the GitHub release from `body.md`, dispatches the website and docs deploy for the new release, and resets release notes. |
| **Sync release version** (`sync-release-version.yml`) | On a `pre-release` → `main` pull request, prepares the stable version. PR CI rejects an unprepared head before starting component and interoperability tests. Check the new head after sync; if no commit is needed, checks run on the existing head. |
| **Roadmap check** (`roadmap-check.yml`) | Validates matching pull requests and the published `main` branch. Manual runs remain available. |
| **Build desktop installers** (`build-installers.yml`) | Reusable packaging job for Windows x64, macOS universal, and Linux x64 installers, signed with `TAURI_SIGNING_PRIVATE_KEY` for the updater. |
| **Crypto bridge tests** (`crypto-bridge-tests.yml`) | Checks the Node signer against the Rust updater and SSH policy across all three platforms when relevant native, update, signing, or shared build inputs change, and before publishing each prerelease. Draft pull requests defer the matrix until marked ready for review; manual dispatch and reusable calls always run all three platforms. |
| **CodeQL** (`codeql.yml`) | Code scanning of the promotion pull request into `pre-release`, pushes to `pre-release`, and pushes to `main`, for actions, javascript-typescript, and rust. |
| **Website** (`website.yml`) | Manual dispatch only. Builds `docs-site/` and runs the website checks; website checks for pull requests run in the PR CI docs job. |
| **Deploy website** (`deploy-website.yml`) | On merge to `main` for `site/` or `docs-site/` changes, when the stable release job dispatches it after publishing a release, and on a hand-published stable release, deploys both Cloudflare Pages projects with Wrangler using `CLOUDFLARE_API_TOKEN` and `CLOUDFLARE_ACCOUNT_ID`. The docs build also regenerates the changelog page from the GitHub Releases feed. |

Pull request checks are selected from the complete pull request diff and fail closed to running every job when the base or diff cannot be read or a changed path is unknown. Draft pull requests defer Rust checks and the crypto bridge matrix until marked ready for review.

## Roadmap updates

The public roadmap is generated from [`roadmap.json`](https://github.com/SpawnInsane/sungrazer-ssh/blob/develop/roadmap.json) into `ROADMAP.md` on GitHub and the [Roadmap](roadmap.md) page on this site. Edit only `roadmap.json`, then run `node scripts/roadmap.mjs` to regenerate both files; do not edit the generated Markdown by hand. `node scripts/roadmap.mjs --check` validates the JSON contract and verifies both generated files are current, and `node --test scripts/roadmap.test.mjs` runs the generator tests.

Roadmap items use the exact statuses `Under consideration`, `Researching`, `Planned`, `In development`, `Testing`, `Release candidate`, `Released`, or `Deferred`. Keep entries free of promises or delivery dates, sensitive information, vendor names, and invented issue numbers; an `issue` is allowed only as a positive integer for a real issue.

Maintainer-tracked roadmap issues use the title prefix `[Roadmap]: ` and the `roadmap` label plus category labels: **Stability** (`stability`), **Bug fixes** (`bug`), **Sync accounts** (`sync`, `security`), **Connectivity** (`connectivity`, `security`), **Diagnostics** (`diagnostics`), **Fleet** (`fleet`), and **Research** (`research`, `architecture`). Preserve an existing `[Feature]: ` title and issue until the feature is formally accepted onto the roadmap, and keep statuses on the project board only. Browse [all roadmap issues](https://github.com/SpawnInsane/sungrazer-ssh/issues?q=is%3Aissue+label%3Aroadmap) or filter by category: [Stability](https://github.com/SpawnInsane/sungrazer-ssh/issues?q=is%3Aissue+label%3Aroadmap+label%3Astability), [Bug fixes](https://github.com/SpawnInsane/sungrazer-ssh/issues?q=is%3Aissue+label%3Aroadmap+label%3Abug), [Sync accounts](https://github.com/SpawnInsane/sungrazer-ssh/issues?q=is%3Aissue+label%3Aroadmap+label%3Async+label%3Asecurity), [Connectivity](https://github.com/SpawnInsane/sungrazer-ssh/issues?q=is%3Aissue+label%3Aroadmap+label%3Aconnectivity+label%3Asecurity), [Diagnostics](https://github.com/SpawnInsane/sungrazer-ssh/issues?q=is%3Aissue+label%3Aroadmap+label%3Adiagnostics), [Fleet](https://github.com/SpawnInsane/sungrazer-ssh/issues?q=is%3Aissue+label%3Aroadmap+label%3Afleet), [Research](https://github.com/SpawnInsane/sungrazer-ssh/issues?q=is%3Aissue+label%3Aroadmap+label%3Aresearch+label%3Aarchitecture).

## Reporting issues

- Search the open and closed issues before opening a new one, and use the issue templates (`bug-report.yml`, `feature-request.yml`) so a report includes the app version, platform, and connection type.
- Open an issue before starting a large feature, a storage or protocol change, or any refactor that touches more than one area, so the approach can be agreed on first.
- Never include passwords, private keys, tokens, device credentials, or sensitive terminal output in an issue, pull request, or attachment. Redact production hostnames and addresses where they are not needed to reproduce the problem.

## Where to go next

- [Guide for AI agents](ai-agents.md) — invariants, repository map, safe commands, and machine-readable entry points.
- [Security model](security.md) — credential vault, export encryption, host keys, post-quantum key exchange, signed updates.
- [Command-line reference](cli.md) — headless export and import.
- [Troubleshooting](troubleshooting.md) — common failures and fixes.
