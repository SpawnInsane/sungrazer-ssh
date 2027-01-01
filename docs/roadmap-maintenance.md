# Maintaining the public roadmap

The [project board](https://github.com/users/SpawnInsane/projects/2) owns live
progress. Update it directly even if the work is on an unmerged branch. The
[website](https://sungrazer.dev/roadmap) and [guides](https://docs.sungrazer.dev/roadmap)
read the same [feed](https://roadmap.sungrazer.dev/v1/roadmap). Once deployed,
ordinary changes need no commit, merge, release or site build.

## Edit a tracked issue

1. Reuse a public issue in this repository. Check archived items before adding
   a new one. The board itself is public, including items hidden from the feed.
2. Review the issue title. Set **Summary**, **Category**, **Target version**
   (for example `2.0` or `Unscheduled`) and **Status**. Use Under consideration,
   Researching, Planned, In development, Testing or Deferred as appropriate.
   Verify published builds before selecting Release candidate or Released;
   a closed issue or merged change is not evidence of availability.
3. Optionally set **Priority** (Low, Medium, High or Critical), **Progress**
   (whole percent, 0–100), **Latest update** and **Last updated** (date).
   Use a short factual milestone rather than estimating progress from commits.
4. Set **Public visibility** to **Public** last. To withdraw an item, choose
   **Hidden** or archive it without closing the issue. Never use this as a
   confidentiality control. Previously published copies can remain visible.
5. Verify the board, then check the issue number in the feed and both pages
   after the next five-minute refresh. If stale, check the scheduled worker
   and its read permissions. Do not push snapshot data back onto the board.

## Deployment and fallback

Follow the [worker setup](../roadmap-worker/README.md) before publishing the
sites. Check the first successful refresh and confirm that changes to a public
field reach both pages. The service is separate from the desktop and Sync.

`roadmap.json` contains reviewed fallback content only. Refresh it deliberately
when an offline snapshot needs updating, including any withdrawn entries.
Do not copy private data or raw issue bodies. Regenerate and verify with:

```sh
node scripts/roadmap.mjs
node site/tools/build-roadmap.mjs
node scripts/roadmap.mjs --check
node site/tools/build-roadmap.mjs --check
```

Review `ROADMAP.md`, `docs-site/content/roadmap.md` and `site/roadmap.html`
together. These snapshots can lag live progress and do not control the feed.
