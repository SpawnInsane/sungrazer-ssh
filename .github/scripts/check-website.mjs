#!/usr/bin/env node
// Validates the static website in site/ and the built documentation site in
// docs-site/dist. Run after `npm --prefix docs-site run build`.
//   node .github/scripts/check-website.mjs

import { createHash } from "node:crypto";
import { existsSync, readFileSync, readdirSync, statSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "../..");
const SITE = join(ROOT, "site");
const DOCS = join(ROOT, "docs-site", "dist");
const failures = [];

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
}
for (const asset of ["styles.css", "app.js", "_headers", "robots.txt", "sitemap.xml", "assets/logo.svg"]) {
  if (!existsSync(join(SITE, asset))) fail(`site/${asset} is missing`);
}
checkHsts(join(SITE, "_headers"), "site/_headers");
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
  for (const required of ["llms.txt", "llms-full.txt", "search-index.json", "sitemap.xml", "404.html", "assets/docs.css", "assets/docs.js"]) {
    const path = join(DOCS, required);
    if (!existsSync(path) || statSync(path).size === 0) fail(`docs-site/dist/${required} is missing or empty`);
  }
  checkHsts(join(DOCS, "_headers"), "docs-site/dist/_headers");
  const index = JSON.parse(readFileSync(join(DOCS, "search-index.json"), "utf8"));
  if (!Array.isArray(index) || index.length < 2) fail("search-index.json is missing entries");
  const llms = readFileSync(join(DOCS, "llms.txt"), "utf8");
  for (const entry of index) {
    const slug = entry.url === "/" ? "index" : entry.url.replace(/^\//, "").replace(/\.html$/, "");
    const raw = `${slug}.md`;
    if (!existsSync(join(DOCS, "content", raw))) fail(`docs-site/dist/content/${raw} is missing`);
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
