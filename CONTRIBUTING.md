# Contributing to Sungrazer SSH

Thanks for helping improve Sungrazer SSH. Bug reports, reproduction steps, and
focused pull requests are welcome. This guide covers the workflow the project
uses; see the [README](README.md) for installation and usage.

By participating, you agree to follow the
[Code of Conduct](CODE_OF_CONDUCT.md).

## Before you start

- Search the open and closed issues before opening a new one, and use the issue
  templates so a report includes the app version, platform, and connection type.
- Open an issue before starting a large feature, a storage or protocol change,
  or any refactor that touches more than one area, so the approach can be agreed
  on first.
- Report suspected vulnerabilities privately through the
  [security policy](SECURITY.md), never in a public issue.
- Never include passwords, private keys, tokens, device credentials, or
  sensitive terminal output in an issue, pull request, or attachment. Redact
  production hostnames and addresses where they are not needed to reproduce the
  problem.

## Development setup

Install Node.js 24 with npm, a stable Rust toolchain, and the platform-specific
[Tauri prerequisites](https://v2.tauri.app/start/prerequisites/). Put `ssh` and
`sftp` on your PATH; on Windows, enable the OpenSSH Client optional feature if
`ssh -V` fails.

```sh
npm ci
npm run tauri dev
```

`npm run tauri dev` uses port 1420 when it is free and otherwise picks the next
free loopback port, starting Vite and the app on that port. Set
`SUNGRAZER_DEV_PORT` to require a specific port. `npm run dev` starts only the
Vite frontend and accepts the same variable or `--port`.

## Checks before you push

Run the checks that cover the code you touched, and make sure they pass:

```sh
npm run check          # TypeScript type check
npm test               # frontend unit tests
cd src-tauri && cargo test   # backend tests
```

`npm run build` runs the type check and the production frontend build. Do not
commit `dist/`, `node_modules/`, or Rust `target/` output.

## Branch and release flow

Changes flow through three protected branches:

1. Create your branch from `develop` and open the pull request against
   `develop`. Pull requests into `pre-release` or `main` are rejected by the
   required **Branch flow** check.
2. `develop` is promoted to `pre-release`, which publishes a release candidate.
3. `pre-release` is promoted to `main`, which publishes the stable release.

Commits must be signed, and force pushes are rejected. Automated dependency
updates come from Renovate (`renovate.json`) and target `develop` like any other
change; it covers the npm, Cargo, and GitHub Actions dependencies.

## Pull request checks

Pull requests into `develop`, `pre-release`, and `main` run
`.github/workflows/pr-ci.yml` with read-only permissions and no repository
secrets. It always runs the workflow validation job, then runs the frontend,
Rust sync, sync-server, and docs jobs that match the files changed. Mixed
changes run every affected job, and a missing or unclassifiable diff falls back
to running all jobs. Draft pull requests defer Rust checks until they are marked
ready for review.

Native tests on pull requests into `develop` restore available Rust caches but
do not save them. Repeated runs may recompile dependencies. Promotion pull
requests can reuse their own test caches across revisions; those caches are
not shared with installer builds. Worker-only changes use the roadmap check
instead of building the documentation site.

The docs job also runs the website build and checks, so
`.github/workflows/website.yml` is manual-dispatch only. Update-signing
interoperability tests in `.github/workflows/crypto-bridge-tests.yml` run when
relevant native, update, signing, or shared build inputs change; draft pull
requests defer that matrix until ready for review, and manual dispatch or
prerelease publication always runs all three platforms.

## Commit messages

Versioning is automated from [Conventional Commits](https://www.conventionalcommits.org/),
so use a conventional subject such as `fix: keep search open when a folder
collapses` or `feat: add a serial baud picker`. Conventional Commits are used to
compute the next version, and the project never lets an automated version bump
select a new major version: a major release is created only when the maintainer
explicitly asks for it. Do not mark a commit as a breaking change to request a
major version; describe the change to the maintainer in the pull request instead.

## Pull requests

- Keep a pull request focused on one change, and fill in the pull request
  template, including how the change was tested.
- Describe user-visible behavior changes precisely, and include the issue it
  addresses.
- Update the documentation that the change affects:
  - Add a concise, user-facing entry to [`body.md`](body.md) describing the
    change; release notes accumulate there until the next stable release.
  - Keep [`README.md`](README.md) focused on installation, configuration, usage,
    and operator guidance.
  - Update [`SECURITY.md`](SECURITY.md) whenever the change affects trust
    boundaries, security invariants, deployment security, or workflow security.
- Add or update tests for behavior changes, and keep the existing tests passing.
- Expect the pull request to be reviewed before it merges. Maintainers may ask
  for smaller commits or a narrower scope.

## Security expectations

Sungrazer SSH connects to real network equipment with real credentials, so
changes are reviewed against the same rules as the
[security policy](SECURITY.md). In particular:

- Preserve OpenSSH host verification, reject changed host keys, and never bypass
  the host key prompt.
- Keep passwords in the operating system credential store and out of logs, error
  messages, exports, and frontend storage. When the operator imports saved logins,
  decrypt each imported password with the passphrase they supply (usually empty)
  and write it straight to the credential store: a shared login becomes a vault
  entry, while a password only one session stored stays with that session. Never
  copy ciphertext, the passphrase, or a decrypted password into the device
  library, logs, or error messages.
- Treat imported command libraries, button payloads, device profiles, logon
  automation text, and remote terminal output as untrusted input. They must
  never trigger local execution or reach a session the operator did not select.
- Verify downloaded installers against the updater public key before running
  them, and keep the updater private key out of the repository and frontend.
- Keep AI agent policy checks and provider API-key handling in the Rust
  backend, never in the web view. Provider keys belong in the operating
  system credential store under the agent service and must never be written
  to the device library, `agent.json`, logs, exports, or error messages. Treat
  model replies and remote terminal output as untrusted data.

## License

Sungrazer SSH is released under the [Mozilla Public License 2.0](LICENSE.md).

By contributing, you also agree to the [Contributor License Agreement](CLA.md).
It keeps the project able to offer Sungrazer SSH under other terms — a
commercial edition, or an exception for a dependency that is licensed
incompatibly — without having to track down every past contributor. You keep
the copyright to your work and still publish it under the MPL.
