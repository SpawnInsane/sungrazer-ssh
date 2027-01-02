#!/usr/bin/env node
// Validates the static website in site/ and the built documentation site in
// docs-site/dist. Run after `npm --prefix docs-site run build`.
//   node .github/scripts/check-website.mjs

import { createHash } from "node:crypto";
import { existsSync, readFileSync, readdirSync, statSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { CONTEXT7_ASK_ENDPOINT, CONTEXT7_LIBRARY_ID } from "../../docs-site/build.mjs";

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "../..");
const SITE = join(ROOT, "site");
const DOCS = join(ROOT, "docs-site", "dist");
const DOCS_SITE = "https://docs.sungrazer.dev";
const failures = [];
const context7AskSiteKey = new URL(CONTEXT7_ASK_ENDPOINT).searchParams.get("siteKey");
const context7AskPageIndex = `Page index: ${DOCS_SITE}/llms.txt. Add .md to any page URL for its Markdown.`;
const context7AskSearchText = `This site has a search endpoint: ${CONTEXT7_ASK_ENDPOINT}&query=<URL-encoded question>. It returns documentation that answers the question, with a source link for each part. No API key is needed. If nothing matches, it says so.`;
const context7Widget = `<script src="https://context7.com/widget.js" data-library="${CONTEXT7_LIBRARY_ID}"></script>`;
const escapeHtml = (value) =>
  String(value)
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;");

function fail(message) {
  failures.push(message);
}

function checkHsts(file, label) {
  let block = null;
  let found = false;
  for (const line of readFileSync(file, "utf8").split(/\r?\n/)) {
    if (!line.trim()) continue;
    if (!/^\s/.test(line)) block = line.trim();
    else if (
      block === "/*" &&
      /^\s*Strict-Transport-Security:\s*max-age=31536000;\s*includeSubDomains\s*$/i.test(line)
    ) {
      found = true;
    }
  }
  if (!found) {
    fail(`${label} does not send Strict-Transport-Security: max-age=31536000; includeSubDomains on /*`);
  }
}

function collectLocalRefs(html) {
  const refs = new Set();
  for (const match of html.matchAll(/\b(?:href|src)="([^"]+)"/g)) {
    const value = match[1].trim();
    if (!value) continue;
    if (/^(?:[a-z][a-z0-9+.-]*:|\/\/|#)/i.test(value)) continue;
    if (value.startsWith("{{") || value.startsWith("data:")) continue;
    refs.add(value);
  }
  return refs;
}

// Cloudflare Pages serves extensionless URLs ("/architecture") from the
// matching ".html" file and redirects "*.html" to the clean path. Resolve a
// link target to the file Pages would serve.
function resolveTarget(candidate) {
  if (existsSync(candidate) && statSync(candidate).isFile()) return candidate;
  if (existsSync(`${candidate}.html`)) return `${candidate}.html`;
  if (existsSync(join(candidate, "index.html"))) return join(candidate, "index.html");
  if (existsSync(candidate) && statSync(candidate).isDirectory() && existsSync(join(candidate, "index.html"))) {
    return join(candidate, "index.html");
  }
  return null;
}

function checkHtmlFile(file, baseDir, { allowAssetsAtRoot = false } = {}) {
  const html = readFileSync(file, "utf8");
  for (const ref of collectLocalRefs(html)) {
    const [withQuery, hash] = ref.split("#");
    const [pathPart] = withQuery.split("?");
    let target;
    if (pathPart) {
      const candidate = pathPart.startsWith("/")
        ? join(baseDir, pathPart.slice(1))
        : resolve(dirname(file), pathPart);
      target = resolveTarget(candidate);
      if (!target) {
        fail(`${file.replace(ROOT + "/", "")}: missing ${ref}`);
        continue;
      }
    } else {
      target = file;
    }
    if (hash && target.endsWith(".html")) {
      const targetHtml = readFileSync(target, "utf8");
      const ids = new Set([...targetHtml.matchAll(/\sid="([^"]+)"/g)].map((match) => match[1]));
      if (!ids.has(hash)) fail(`${file.replace(ROOT + "/", "")}: missing anchor ${ref}`);
    }
  }
}

// Marketing site: every local asset and anchor target must exist.
const sitePages = readdirSync(SITE).filter((name) => name.endsWith(".html"));
for (const page of sitePages) {
  checkHtmlFile(join(SITE, page), SITE);
  if (!readFileSync(join(SITE, page), "utf8").includes(context7Widget)) {
    fail(`site/${page}: missing Context7 chat widget script`);
  }
}
for (const asset of ["styles.css", "app.js", "_headers", "robots.txt", "sitemap.xml", "assets/logo.svg"]) {
  if (!existsSync(join(SITE, asset))) fail(`site/${asset} is missing`);
}
checkHsts(join(SITE, "_headers"), "site/_headers");
const siteHeaders = readFileSync(join(SITE, "_headers"), "utf8");
if (!/\bscript-src\b[^;]*https:\/\/context7\.com/.test(siteHeaders)) {
  fail("site/_headers allows no scripts from https://context7.com");
}
if (!/\bconnect-src\b[^;]*https:\/\/context7\.com/.test(siteHeaders)) {
  fail("site/_headers allows no connections to https://context7.com");
}
for (const required of ["assets/fonts/inter-latin.woff2", "assets/fonts/jetbrains-mono-latin.woff2", "assets/media/hero.png"]) {
  if (!existsSync(join(SITE, required))) fail(`site/${required} is missing`);
}

// Documentation site: built output must exist and every internal link must resolve.
if (!existsSync(DOCS)) {
  fail("docs-site/dist is missing — run `npm --prefix docs-site run build` first");
} else {
  const docPages = readdirSync(DOCS).filter((name) => name.endsWith(".html"));
  if (docPages.length < 2) fail("docs-site/dist has no generated pages");
  for (const page of docPages) {
    checkHtmlFile(join(DOCS, page), DOCS, { allowAssetsAtRoot: true });
  }
  for (const required of ["llms.txt", "llms-full.txt", "search-index.json", "sitemap.xml", "404.html", "context7.json", "assets/docs.css", "assets/docs.js"]) {
    const path = join(DOCS, required);
    if (!existsSync(path) || statSync(path).size === 0) fail(`docs-site/dist/${required} is missing or empty`);
  }
  checkHsts(join(DOCS, "_headers"), "docs-site/dist/_headers");
  const index = JSON.parse(readFileSync(join(DOCS, "search-index.json"), "utf8"));
  if (!Array.isArray(index) || index.length < 2) fail("search-index.json is missing entries");
  const llms = readFileSync(join(DOCS, "llms.txt"), "utf8");
  if (!llms.includes(`## Search\n\n${context7AskSearchText}`)) {
    fail("llms.txt is missing the Context7 Ask Search section");
  } else if (llms.indexOf("## Search") > llms.indexOf("## Documentation pages")) {
    fail("llms.txt Search section must appear before the documentation pages");
  }
  const llmsFull = readFileSync(join(DOCS, "llms-full.txt"), "utf8");
  if (!llmsFull.includes(`## Search\n\n${context7AskSearchText}`)) {
    fail("llms-full.txt is missing the Context7 Ask Search section");
  }
  const headers = readFileSync(join(DOCS, "_headers"), "utf8");
  let inRootHeaders = false;
  let hasAskLink = false;
  let rootCsp = "";
  for (const line of headers.split(/\r?\n/)) {
    if (!line.trim()) continue;
    if (!/^\s/.test(line)) {
      inRootHeaders = line.trim() === "/*";
    } else if (inRootHeaders) {
      const trimmed = line.trim();
      if (trimmed.startsWith("Content-Security-Policy:")) {
        rootCsp = trimmed.slice("Content-Security-Policy:".length).trim();
      } else if (
        trimmed === `Link: <${CONTEXT7_ASK_ENDPOINT}>; rel="search"; type="text/plain"; title="Search docs.sungrazer.dev"`
      ) {
        hasAskLink = true;
      }
    }
  }
  if (!hasAskLink) fail("docs-site/dist/_headers does not send the Context7 Ask Link header on /*");
  if (!/\bscript-src\b[^;]*https:\/\/context7\.com/.test(rootCsp)) {
    fail("docs-site/dist/_headers allows no scripts from https://context7.com");
  }
  if (!/\bconnect-src\b[^;]*https:\/\/context7\.com/.test(rootCsp)) {
    fail("docs-site/dist/_headers allows no connections to https://context7.com");
  }
  const claim = JSON.parse(readFileSync(join(DOCS, "context7.json"), "utf8"));
  if (
    claim.url !== `https://context7.com${CONTEXT7_LIBRARY_ID}` ||
    claim.public_key !== "pk_jVFo3uUvTAO7rGsaqmj1B"
  ) {
    fail("docs-site/dist/context7.json does not contain the expected Context7 claim url and public_key");
  }
  for (const page of docPages) {
    const html = readFileSync(join(DOCS, page), "utf8");
    const head = html.slice(html.indexOf("<head>"), html.indexOf("</head>"));
    if (!head.includes(`<meta name="context7-site-verification" content="${context7AskSiteKey}">`)) {
      fail(`docs-site/dist/${page}: missing Context7 site verification meta tag in <head>`);
    }
    if (!/<body>\s*<blockquote data-context7-ask="true" aria-hidden="true"/.test(html)) {
      fail(`docs-site/dist/${page}: missing hidden Context7 Ask note at the top of <body>`);
    }
    if (
      !html.includes(`<p>${context7AskPageIndex}</p>`) ||
      !html.includes(`<p>${escapeHtml(context7AskSearchText)}</p>`)
    ) {
      fail(`docs-site/dist/${page}: Context7 Ask note is incomplete`);
    }
    if (!html.includes(context7Widget)) {
      fail(`docs-site/dist/${page}: missing Context7 chat widget script`);
    }
  }
  for (const entry of index) {
    const slug = entry.url === "/" ? "index" : entry.url.replace(/^\//, "").replace(/\.html$/, "");
    const raw = `${slug}.md`;
    const rawPath = join(DOCS, "content", raw);
    if (!existsSync(rawPath)) {
      fail(`docs-site/dist/content/${raw} is missing`);
    } else if (
      !readFileSync(rawPath, "utf8").startsWith(
        `## Search\n\n${context7AskPageIndex}\n\n${context7AskSearchText}`
      )
    ) {
      fail(`docs-site/dist/content/${raw}: Context7 Ask Search section is missing from the top`);
    }
    if (!llms.includes("docs.sungrazer.dev" + entry.url)) fail(`llms.txt does not link ${entry.url}`);
    if (!existsSync(join(DOCS, `${slug}.html`))) fail(`docs-site/dist/${slug}.html is missing for ${entry.url}`);
  }

  // /assets/* is served with a one-week Cache-Control, so every asset URL in
  // the generated HTML must carry the content hash of the built file.
  for (const page of [...docPages, "404.html"]) {
    const html = readFileSync(join(DOCS, page), "utf8");
    for (const match of html.matchAll(/\b(?:href|src)="(\/assets\/[^"]*)"/g)) {
      const ref = match[1];
      const hashed = /^\/assets\/([^?#]+)\?v=([0-9a-f]{10})$/.exec(ref);
      if (!hashed) {
        fail(`docs-site/dist/${page}: asset URL is not content-hashed: ${ref}`);
        continue;
      }
      const assetPath = join(DOCS, "assets", hashed[1]);
      if (!existsSync(assetPath)) {
        fail(`docs-site/dist/${page}: missing asset ${ref}`);
        continue;
      }
      const expected = createHash("sha256").update(readFileSync(assetPath)).digest("hex").slice(0, 10);
      if (hashed[2] !== expected) {
        fail(`docs-site/dist/${page}: stale asset hash for ${ref} (content hash is ${expected})`);
      }
    }
  }
  const indexHtml = readFileSync(join(DOCS, "index.html"), "utf8");
  for (const required of ["docs.css", "docs.js", "logo.svg", "fonts/inter-latin.woff2", "fonts/jetbrains-mono-latin.woff2"]) {
    const escaped = required.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
    if (!new RegExp(`/assets/${escaped}\\?v=[0-9a-f]{10}`).test(indexHtml)) {
      fail(`docs-site/dist/index.html does not reference a content-hashed ${required}`);
    }
  }
  const distCss = readFileSync(join(DOCS, "assets", "docs.css"), "utf8");
  for (const match of distCss.matchAll(/url\((["']?)\/assets\/([^"')?#]+)\1\)/g)) {
    fail(`docs-site/dist/assets/docs.css: unhashed font reference /assets/${match[2]}`);
  }
}

if (failures.length) {
  console.error("Website checks failed:");
  for (const failure of failures) console.error(`  - ${failure}`);
  process.exit(1);
}
console.log(`Website checks passed: ${sitePages.length} site pages, docs build verified.`);
