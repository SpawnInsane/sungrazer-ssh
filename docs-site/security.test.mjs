import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { assetUrl, renderChangelog, renderReleaseBody, safeUrl } from "./build.mjs";

// Asset URLs are content-hashed so the long /assets/* cache lifetime cannot
// pin an old stylesheet or script.
const assetsDir = join(dirname(fileURLToPath(import.meta.url)), "assets");
const contentHash = (file) => createHash("sha256").update(readFileSync(join(assetsDir, file))).digest("hex").slice(0, 10);
assert.equal(assetUrl("docs.js"), `/assets/docs.js?v=${contentHash("docs.js")}`);
assert.equal(assetUrl("logo.svg"), `/assets/logo.svg?v=${contentHash("logo.svg")}`);
assert.match(assetUrl("docs.css"), /^\/assets\/docs\.css\?v=[0-9a-f]{10}$/);
assert.match(assetUrl("fonts/inter-latin.woff2"), /^\/assets\/fonts\/inter-latin\.woff2\?v=[0-9a-f]{10}$/);

assert.equal(safeUrl("https://example.com/a"), "https://example.com/a");
assert.equal(safeUrl("http://example.com"), "http://example.com");
assert.equal(safeUrl("mailto:sec@example.com"), "mailto:sec@example.com");
assert.equal(safeUrl("/sync"), "/sync");
assert.equal(safeUrl("#section"), "#section");
assert.equal(safeUrl("javascript:alert(1)"), "");
assert.equal(safeUrl("data:text/html,<script>alert(1)</script>"), "");
assert.equal(safeUrl("vbscript:msgbox(1)"), "");

const hostile = [
  "## Notes",
  "",
  "<script>alert(1)</script>",
  "",
  "<img src=x onerror=alert(2)>",
  "",
  "[bad link](javascript:alert(3))",
  "",
  "![bad image](javascript:alert(4))",
  "",
  "**Bold** and `code` and [ok](https://example.com) and [relative](/sync).",
].join("\n");
const body = renderReleaseBody(hostile);
assert.equal(/<script/i.test(body), false, "raw script tag must be escaped");
assert.equal(/<img[^>]*onerror/i.test(body), false, "raw img onerror tag must be escaped");
assert.equal(/href="javascript:/i.test(body), false, "javascript: links must be neutralised");
assert.equal(/src="javascript:/i.test(body), false, "javascript: images must be neutralised");
assert.ok(body.includes("&lt;script&gt;alert(1)&lt;/script&gt;"), "raw HTML is shown as text");
assert.ok(body.includes("<strong>Bold</strong>"), "markdown still renders");
assert.ok(body.includes('<a href="https://example.com" rel="noopener">ok</a>'), "safe links still render");
assert.ok(body.includes('<a href="/sync" rel="noopener">relative</a>'), "relative links still render");

const changelog = renderChangelog([
  {
    tag_name: "v1.0.0",
    html_url: "https://github.com/SpawnInsane/sungrazer-ssh/releases/tag/v1.0.0",
    published_at: "2026-01-01T00:00:00Z",
    body: hostile + "\n\n**Full Changelog**: https://github.com/SpawnInsane/sungrazer-ssh/compare/v0...v1",
  },
]);
assert.equal(/<script/i.test(changelog), false);
assert.equal(/[<]img[^>]*onerror/i.test(changelog), false);
assert.ok(changelog.includes("&lt;script&gt;"), "changelog escapes release HTML too");

console.log("docs-site security tests passed");
