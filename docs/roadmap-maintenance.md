# Roadmap tracking and maintenance

The public roadmap is maintained from one source of truth, `roadmap.json` at the
repository root:

- `roadmap.json` — source of truth for milestones, items, and statuses.
- `ROADMAP.md` and `docs-site/content/roadmap.md` — generated from `roadmap.json`
  by `node scripts/roadmap.mjs`; never edit them by hand.
- `site/roadmap.html` — the public roadmap page, generated from `roadmap.json`
  by `node site/tools/build-roadmap.mjs`; never edit it by hand.
- `site/tools/build-roadmap.mjs` — deterministic website builder. Its
  `--check` mode fails when `site/roadmap.html` is stale or missing.
- `scripts/roadmap-sync.mjs` — opt-in GitHub issue and Project v2 sync tooling.
- `.github/workflows/roadmap-check.yml` — read-only CI verification on roadmap
  changes. Runs the tooling tests, checks `roadmap.json` against the generated
  Markdown and website page, and validates sync data. Requires no secrets and
  never calls GitHub.
- `.github/workflows/roadmap-sync.yml` — manual plan/apply workflow plus an
  opt-in weekly read-only drift check. Both jobs run the tooling tests and
  generated-output checks before touching GitHub. Manual dispatch uses the
  privileged `ROADMAP_SYNC_TOKEN` secret and is accepted only from the
  repository's default branch.
- `.github/workflows/deploy-website.yml` — regenerates `ROADMAP.md`,
  `docs-site/content/roadmap.md`, and `site/roadmap.html` from `roadmap.json`
  before building the docs and deploying the site, so the published roadmap
  matches the source file even when only `roadmap.json` changed.

## Source schema

```json
{
  "projectUrl": "https://github.com/users/SpawnInsane/projects/2",
  "milestones": [
    {
      "id": "1.0",
      "title": "1.0 — Stability and bug fixes",
      "description": "Milestone summary",
      "items": [
        {
          "id": "stability",
          "title": "Stability",
          "description": "What the work covers",
          "category": "Stability",
          "status": "In development",
          "issue": 123,
          "version": "1.0",
          "details": "Optional detail paragraph"
        }
      ]
    }
  ]
}
```

- `projectUrl` is optional. When absent, board sync is disabled and only
  issue-side checks/links are considered.
- `issue` is optional and is a positive integer when present. `details` and
  `version` are optional strings.
- `status` must be exactly one of: `Under consideration`, `Researching`,
  `Planned`, `In development`, `Testing`, `Release candidate`, `Released`,
  `Deferred`.
- Milestone ids must be unique. Item ids must be unique across the whole file
  and use `[A-Za-z0-9][A-Za-z0-9._-]*` (max 100 characters), because ids are
  embedded in hidden issue markers. `scripts/roadmap.mjs` accepts broader id
  strings; `roadmap-sync.mjs` rejects ids that are unsafe as markers.

For this repository the public project is
<https://github.com/users/SpawnInsane/projects/2>. Add that URL as `projectUrl`
in `roadmap.json` to enable board sync. No network writes happen until someone
runs an `apply` command.

## Local checks

```sh
node scripts/roadmap.mjs --check          # roadmap.json schema + generated Markdown
node site/tools/build-roadmap.mjs --check # roadmap.json schema + generated website page
node scripts/roadmap-sync.mjs check       # sync-tool schema validation + Markdown check
node --test scripts/roadmap-sync.test.mjs # fixture-only tests; no gh or network
node --test site/tools/build-roadmap.test.mjs # fixture-only website builder tests
```

After editing `roadmap.json`, regenerate every committed output with
`node scripts/roadmap.mjs` and `node site/tools/build-roadmap.mjs`, then commit
`ROADMAP.md`, `docs-site/content/roadmap.md`, and `site/roadmap.html` together
with the source change. `roadmap-check.yml` fails when any of them is stale, and
`roadmap-sync.yml` refuses to plan or apply against stale outputs.

`node scripts/roadmap-sync.mjs check --online --repo SpawnInsane/sungrazer-ssh`
performs a read-only GitHub drift check:

- missing or unreadable linked issues;
- linked issues absent from the project board;
- board `Status` values that differ from `roadmap.json`.

Warnings (unlinked items, closed issues whose roadmap status is not `Released`,
open issues whose roadmap status is `Released`, project item-list truncation)
are printed but do not fail the check. `--require-project` makes missing project
access a failure instead of a skip; `--skip-project` intentionally skips board
checks.

## Planning and applying GitHub changes

`plan` is read-only and shows every action `apply` would take. `apply` performs
the actions, and only after re-running validation and the Markdown check.

```sh
node scripts/roadmap-sync.mjs plan --repo SpawnInsane/sungrazer-ssh
node scripts/roadmap-sync.mjs apply --repo SpawnInsane/sungrazer-ssh
```

Useful flags:

| Flag | Effect |
| --- | --- |
| `--provision` | Create an issue for a roadmap item with no linked issue (or marker-linked issue). |
| `--update-source` | `apply` only: write newly linked/created issue numbers back to `roadmap.json`. |
| `--accept-release-status` | Allow a board transition to `Release candidate` or `Released`. Only pass after a human has reviewed that status in `roadmap.json`. |
| `--skip-project` | Sync/check issues only; ignore `projectUrl`. |
| `--source <path>` | Alternative roadmap JSON path. |
| `--project-url <url>` | Override `projectUrl` for one run. |
| `--json` | Machine-readable output. |

### What apply does

1. Reads the issue number from each roadmap item. Items without `issue` are
   matched to existing issues carrying the hidden marker
   `<!-- roadmap-sync:item:<id> -->`. With `--provision`, an item with neither is
   created as a GitHub issue whose body carries the marker. A second run finds
   it by marker even if `--update-source` was not used, so provisioning is
   idempotent.
2. Adds the linked issue to the project board if it is not already an item.
3. Sets the board `Status` single-select field to the item's `status` in
   `roadmap.json`, only when it differs.

### What apply never does

- Never runs from `check`, `plan`, a push, or a pull request. `apply` is an
  explicit command/input.
- Never edits an existing issue's title, body, labels, assignees, or state.
- Never closes or reopens issues, and never deletes board items or issues.
- Never creates a project, project fields, labels, or milestones.
- Never touches board items not linked from `roadmap.json` (orphan items stay
  as they are).
- Never commits, pushes, or opens pull requests. CI `apply` does not pass
  `--update-source`; record issue numbers locally and open a normal reviewed PR.

## Release status and closed issues

`roadmap.json`, changed through normal code review, is the only source of truth
for workflow status. A closed GitHub issue is **not** treated as shipped:

- Closing an issue never changes its roadmap status or board status.
- If an issue is closed while `roadmap.json` says anything other than
  `Released`, the board keeps the roadmap status and the tool prints a warning.
- If `roadmap.json` says `Released` while the issue is open, the tool sets the
  board status (with release confirmation) but leaves the issue open and warns.
- Setting `Status` to `Release candidate` or `Released` requires
  `--accept-release-status`, in addition to the human review of the
  `roadmap.json` change. Without the flag, `apply` aborts before any write.

## Project and token setup

The project must already exist with a single-select field named `Status` whose
options include every status used in `roadmap.json` (normally all eight exact
names above, including spaces and capitalization). If any option is missing,
including on projects still using GitHub's default `Todo` / `In Progress` /
`Done` options, add it in the project settings before the first sync; the tool
fails closed before any write and lists the missing names. This tooling does
not rename or create field options because doing so can change existing project
items.

Local `gh` requires the `project` scope:

```sh
gh auth refresh -s project
```

### GitHub Actions secret and variable

`roadmap-sync.yml` is inert until configured and manually dispatched:

- Secret `ROADMAP_SYNC_TOKEN`: a PAT (or GitHub App token) with repository
  **Issues: read and write**, repository contents read/metadata read, and
  **Projects: read and write**. A classic PAT needs `repo` and `project`
  scopes. The default `GITHUB_TOKEN` is not used for sync because it cannot
  access Projects v2; workflow permissions stay at `contents: read`.
- Repository variable `ROADMAP_SYNC_ENABLED`: set to `true` to enable the
  weekly read-only drift job. When unset or anything else, the scheduled job is
  skipped and existing deployments are unaffected.
- Manual dispatch is restricted to the repository's default branch: a dispatch
  from any other branch skips the `sync` job, and the workflow always checks out
  the default branch. This prevents a privileged run from executing workflow
  code taken from an unreviewed branch.
- Manual dispatch inputs:
  - `mode=plan` (default) or `mode=apply`.
  - `provision_issues=true` to allow creating issues.
  - `accept_release_status=true` to allow release-status transitions.
  - `confirm_apply=APPLY` is required for `mode=apply`.

For a read-only scheduled drift check, a token with Issues read and Projects
read is enough. Use write scopes only if manual `apply` should run from CI.
Replace the token with the least privilege that each job needs if you separate
them.

## Limitations

- **Missing `project` scope:** `plan` and `apply` fail closed before any write
  if `projectUrl` is configured and the token lacks project access, unless
  `--skip-project` is passed. `check --online` prints a warning and checks
  issues only; pass `--require-project` to make the missing scope fatal.
- **Status option mismatch:** existing projects with different Status option
  names (for example only `Todo` / `In Progress` / `Done`) are not mapped
  automatically; add the exact roadmap statuses first.
- **Project item list cap:** `gh project item-list` is requested with a
  1000-item limit. Larger projects print a warning that items may be missing.
- **No issue edits:** existing issues are linked as-is; provisioning creates a
  new issue only when no issue number or marker match exists. The issue body is
  derived from `roadmap.json` at creation time and is not kept in sync after.
- **Single repository:** issues must live in the repository being synced.
  Cross-repository issues, draft project items, and Discussions are not
  supported.
- **No source writeback in CI:** the workflow never modifies `roadmap.json`.
  `--update-source` locally rewrites the file with two-space JSON formatting;
  review the diff before committing.
- **Project types:** only `https://github.com/orgs/<owner>/projects/<number>`
  and `https://github.com/users/<owner>/projects/<number>` URLs are accepted;
  repository-scoped project URLs are not.
- **Rate limits and partial failure:** provisioning and board updates are
  sequential. If a run fails partway, re-running is safe because created issues
  carry markers and completed board changes are detected as already in sync.

## Tests

`scripts/roadmap-sync.test.mjs` uses only temporary fixtures and
`scripts/roadmap-sync.fake-gh.mjs`; it never calls the real `gh` CLI or GitHub.
The fake is used only through the test-only `ROADMAP_SYNC_GH_SCRIPT`
environment variable. Coverage includes schema validation, local checks,
markdown-check gating, dry-run read-only behaviour, drift detection, idempotent
status sync, orphan board items, release-status gating, closed-versus-shipped
handling, provisioning and marker deduplication, existing-issue linking, missing
project scope, missing Status options, and usage errors.

`site/tools/build-roadmap.test.mjs` uses temporary fixtures and never touches
the network. It covers roadmap validation, HTML escaping, deterministic render
output, the page shell metadata and navigation, empty-state rendering, CLI
argument errors, and the `--check` stale-page failure.
