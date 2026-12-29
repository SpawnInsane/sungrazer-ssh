# Repository setup

Two repository settings live outside version control and break the release gate
when they are missing. Both are needed before a required check will report at
all, and a missing one looks exactly like a hung check: `mergeStateStatus:
BLOCKED` with the check listed as expected and never reported.

## Website and docs hosting

The marketing site (`site/`) and the documentation site (`docs-site/`) are hosted
on Cloudflare Pages as two separate projects that deploy from this repository.
Both are static output; neither needs server-side code or secrets in GitHub.

| Pages project | Root directory | Build command | Output directory | Custom domain |
| --- | --- | --- | --- | --- |
| `sungrazer-site` | `/` | *(none)* | `site` | `sungrazer.dev` and `www.sungrazer.dev` |
| `sungrazer-docs` | `docs-site` | `npm ci && npm run build` | `dist` | `docs.sungrazer.dev` |

`sungrazer.dev` already uses Cloudflare nameservers, so Pages attaches the apex
domain and provisions TLS without manual DNS records. Add `www.sungrazer.dev`
too and create a Redirect Rule that sends `www` to the apex. The docs project
needs nothing beyond its custom domain.

The two Pages projects are direct uploads created from the CLI, not Pages Git
integrations: `.github/workflows/deploy-website.yml` deploys both with Wrangler
whenever a change under `site/` or `docs-site/` reaches `main`, and again after
every stable release. A release created with `GITHUB_TOKEN` does not trigger
the `release` event, so the `Bump version` release job explicitly dispatches
`deploy-website.yml` on `main` once the release is published (the
`release: published` trigger remains for a release published by hand). That
run rebuilds the docs changelog from the GitHub Releases feed, stamps the
newest stable release tag into the marketing site's prerendered version badges
before upload, and redeploys the site and docs as they stand on `main`, so the
published website always matches the newest stable release. The workflow needs
two repository secrets:

| Secret | Value |
| --- | --- |
| `CLOUDFLARE_API_TOKEN` | API token scoped to Pages (edit) and account settings (read) only. Do not grant zone DNS (edit) or zone rules (edit) to the stored token. Use a separate temporary token for one-off DNS/redirect setup, and rotate any broader token stored in GitHub. |
| `CLOUDFLARE_ACCOUNT_ID` | Cloudflare account ID that owns the `sungrazer.dev` zone and both Pages projects |

To redeploy manually, run `node .github/scripts/stamp-site-release.cjs` (with
`GITHUB_TOKEN` exported for the Releases API), build the docs and run
`npx wrangler@4 pages deploy site --project-name sungrazer-site --branch main`
and `npx wrangler@4 pages deploy docs-site/dist --project-name sungrazer-docs --branch main`
with `CLOUDFLARE_API_TOKEN` and `CLOUDFLARE_ACCOUNT_ID` exported.

`docs-site/package.json` is the only dependency manifest; run
`npm --prefix docs-site ci && npm run build --prefix docs-site` locally, then
`node .github/scripts/check-website.mjs` to verify every local link and generated
file. Preview the marketing site with any static server rooted at `site/` and
the built docs with one rooted at `docs-site/dist`.

## Version automation

The branch flow, the release-candidate version rules, the required secrets and
the review gate are documented in [repository releases](../RELEASES.md).

## Trusted `pull_request_target` workflows

GitHub blocks `pull_request_target` in a public repository by default, and it
resolves the trigger against the **default branch**, never the pull request's
base branch. A workflow that uses it therefore needs both of these:

1. **The workflow file on `main`.** A version that lives only on `develop` or
   `pre-release` never runs, so the required check reports nothing and every
   pull request into the monitored branches stays blocked.
2. **A repository Actions policy allowing the event for that workflow path.**
   Without it the run exists but dies before any job: `conclusion:
   startup_failure`, zero jobs, no logs. That is a policy block, not a broken
   workflow — re-running it changes nothing.

| Workflow | Policy | Allows |
| --- | --- | --- |
| `.github/workflows/ai-review.yml` | 28485 — Allow pull_request_target for the AI review | `pull_request_target` |
| `.github/workflows/branch-flow.yml` | 31026 — Allow pull_request_target for the branch flow check | `pull_request_target` |

Add a policy entry for a new workflow before or with the merge that lands it on
`main`; the event is not allowed retroactively, so a run that already failed
stays failed and the pull request needs a new event (`synchronize`, `edited`, or
a reopen) to try again.

```bash
cat > /tmp/policy.json <<'JSON'
{
  "name": "Allow pull_request_target for <workflow>",
  "enforcement": "active",
  "conditions": { "workflow_path": { "include": [".github/workflows/<workflow>.yml"], "exclude": [] } },
  "rules": [ { "type": "restrict_action_events", "parameters": { "allowed_events": ["pull_request_target"] } } ]
}
JSON
gh api -X POST repos/SpawnInsane/sungrazer-ssh/actions/policies --input /tmp/policy.json
gh api repos/SpawnInsane/sungrazer-ssh/actions/policies   # the list omits conditions; read the new id on its own
```

A repository-level policy's `conditions` accepts only `workflow_path`, and
`enforcement: evaluate` is enterprise-only — use `active`. Deleting a policy
silently re-breaks the gate it was added for.

**Bootstrap exception.** A workflow that must reach `main` before the check it
provides can report cannot pass that check on the pull request that lands it.
Land it with the admin bypass, say so in the pull request, and let the check
report from `main` afterwards. That is the one case the bypass exists for on
`main`; it is not a shortcut for ordinary changes.
