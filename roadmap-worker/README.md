# Sungrazer roadmap feed worker

Standalone Cloudflare Worker for `GET https://roadmap.sungrazer.dev/v1/roadmap`.
It projects the public GitHub Project v2 board (`SpawnInsane` project `2`) into
the fixed roadmap JSON shape using a read-only GraphQL query.

## Behavior

- A Cron Trigger runs every 5 minutes and refreshes a single KV snapshot.
- A refresh queries every page of project items, keeps only unarchived public
  issues from `SpawnInsane/sungrazer-ssh` whose `Public visibility` is `Public`,
  removes an exact leading `[Roadmap]:` prefix from public titles while leaving
  other titles unchanged, validates required fields and optional field types,
  and writes the snapshot only after the whole projection succeeds. A failed or
  malformed refresh leaves the previous snapshot untouched; a blank title after
  prefix normalization is rejected.
- Visitor requests read the KV snapshot and never call GitHub. A snapshot older
  than 15 minutes is returned with `"stale": true`; once it is older than
  60 minutes the endpoint returns `503` with no items.
- The response has `Access-Control-Allow-Origin: *`, `Cache-Control: no-store`,
  and supports `GET` and `OPTIONS` only.

## Deploy

Requires a Cloudflare account and a GitHub token that can read public Project v2
data (a classic token with `read:project`; no write scopes are needed).

```sh
cd roadmap-worker
npx --yes wrangler@4.177.0 kv namespace create SNAPSHOTS
# Paste the returned id into wrangler.toml replacing REPLACE_WITH_KV_NAMESPACE_ID.
npx --yes wrangler@4.177.0 secret put GITHUB_TOKEN
npx --yes wrangler@4.177.0 deploy
```

Attach the `roadmap.sungrazer.dev` custom domain to the `sungrazer-roadmap`
Worker in the Cloudflare dashboard (Workers & Pages → the Worker → Settings →
Domains & Routes) or through `routes` in `wrangler.toml`.

The scheduled refresh populates KV within five minutes of the first deploy.
Verify:

```sh
curl -sS https://roadmap.sungrazer.dev/v1/roadmap
```

Re-run `secret put GITHUB_TOKEN` to rotate the token.

## Local development and tests

```sh
npm test

# Local runtime against the real board (read-only GraphQL):
printf 'GITHUB_TOKEN=%s\n' "$(gh auth token)" > .dev.vars
npx --yes wrangler@4.177.0 dev --test-scheduled --port 8787
# Trigger the cron handler once, then read the cached snapshot:
curl 'http://127.0.0.1:8787/__scheduled?cron=*/5+*+*+*+*'
curl -sS http://127.0.0.1:8787/v1/roadmap
```

`.dev.vars` is gitignored; remove it when finished. The fixed project id,
repository, query, field mapping, and stale bounds live in `src/app.js`;
`src/index.js` only wires the Worker handlers.
