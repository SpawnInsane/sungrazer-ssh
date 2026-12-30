import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { assetUrl, htmlToText, releaseBodyText, renderChangelog, renderReleaseBody, safeUrl, slugify } from "./build.mjs";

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

// GitHub appends a generated commit list and a Full Changelog link to the
// release body; the changelog keeps only the notes written for the release.
const generatedBody = [
  "# Release notes",
  "- A real change",
  "- Another change",
  "",
  "## What's Changed",
  "* fix(site): something by @someone in https://example.test/pull/1",
  "* feat: something else by @someone in https://example.test/pull/2",
  "",
  "## New Contributors",
  "* @someone made their first contribution in https://example.test/pull/3",
  "",
  "**Full Changelog**: https://example.test/compare/v1...v2",
].join("\n");
assert.equal(releaseBodyText(generatedBody), "# Release notes\n- A real change\n- Another change");
assert.equal(releaseBodyText("- A change\r\n\r\n**Full Changelog**: https://example.test/compare/v1...v2"), "- A change");
assert.equal(releaseBodyText("- A change\n\n## What's Changed\n* one commit"), "- A change");
const generatedChangelog = renderChangelog([
  {
    tag_name: "v1.0.0",
    html_url: "https://github.com/SpawnInsane/sungrazer-ssh/releases/tag/v1.0.0",
    published_at: "2026-01-01T00:00:00Z",
    body: generatedBody,
  },
]);
assert.ok(generatedChangelog.includes("A real change"), "written release notes still render");
assert.equal(
  /What's Changed|New Contributors|Full Changelog|pull\/1/.test(generatedChangelog),
  false,
  "generated commit list is dropped from the changelog"
);

// Entities are decoded in a single pass: an escaped entity stays text instead
// of being decoded twice, and the supported named entities keep their output.
assert.equal(htmlToText("&amp;lt;b&amp;gt;"), "&lt;b&gt;", "escaped entities must not decode twice");
assert.equal(htmlToText("&amp;lt;script&amp;gt;"), "&lt;script&gt;", "escaped tag text stays text");
assert.equal(htmlToText("a &amp; b &lt;tag&gt; &quot;q&quot; &#39;s&#39; &apos;t&apos; &nbsp; &copy; &amp;amp;"), "a & b <tag> \"q\" 's' 't' &copy; &amp;", "supported entities still decode once");
assert.equal(htmlToText("&copy; &mdash;"), "&copy; &mdash;", "unsupported entities are left untouched");

// Script blocks are removed regardless of tag case, so their text cannot leak
// into heading text or the search index.
assert.equal(htmlToText("<SCRIPT>x</SCRIPT>y"), "y", "uppercase script blocks must be removed");
assert.equal(htmlToText("<ScRiPt>alert(1)</ScRiPt>after"), "after", "mixed-case script blocks must be removed");
assert.equal(/x/.test(htmlToText("<SCRIPT>x</SCRIPT>y")), false, "script text must not survive");
// Closing tags with whitespace or trailing attributes still close the block, so
// the script body cannot leak through the remaining tag strip.
assert.equal(htmlToText('<script src="x">x</script >y'), "y", "end tag with whitespace must close the script block");
assert.equal(/x/.test(htmlToText('<script src="x">x</script foo="bar">y')), false, "end tag with attributes must close the script block");
assert.equal(/x/.test(htmlToText('<script src="x">x</script\t\n bar>y')), false, "end tag with tab and newline must close the script block");
assert.equal(htmlToText("<script>x</script>y"), "y", "plain script blocks still close");

// Slugify strips markup through its allowlist rather than a one-pass tag regex,
// so crafted nesting cannot leave a tag fragment behind.
const craftedSlug = slugify("<scr<script>ipt>x");
assert.equal(/[<>]/.test(craftedSlug), false, "slug must not contain tag characters");
assert.equal(craftedSlug, "scrscriptiptx", "crafted nesting yields a safe slug");
const nestedSlug = slugify("Hello <b>World</b>");
assert.equal(/[<>]/.test(nestedSlug), false, "slug must not contain tag characters");
assert.equal(slugify("Getting Started"), "getting-started", "plain headings keep their anchors");
assert.equal(slugify("A & B"), "a-b", "entity references become a word break");

console.log("docs-site security tests passed");
