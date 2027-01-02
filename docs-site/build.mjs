#!/usr/bin/env node
// Builds the static documentation site for docs.sungrazer.dev from content/*.md.
// No framework: marked + highlight.js in, plain HTML out.

import {
  cpSync,
  existsSync,
  mkdirSync,
  readFileSync,
  readdirSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { createHash } from "node:crypto";
import { dirname, join, relative } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { Marked } from "marked";
import { markedHighlight } from "marked-highlight";
import hljs from "highlight.js";

const ROOT = dirname(fileURLToPath(import.meta.url));
const CONTENT_DIR = join(ROOT, "content");
const ASSETS_DIR = join(ROOT, "assets");
const OUT_DIR = join(ROOT, "dist");
const SHARED_ROADMAP_CLIENT = join(ROOT, "..", "site", "roadmap-live.js");

const SITE = "https://docs.sungrazer.dev";
const MAIN_SITE = "https://sungrazer.dev";
const CONTEXT7_ASK_ENDPOINT = "https://context7.com/api/v2/ask?siteKey=ask_739000e838c6bdcde1f3068c";
const CONTEXT7_ASK_SITE_KEY = new URL(CONTEXT7_ASK_ENDPOINT).searchParams.get("siteKey");
const CONTEXT7_ASK_SEARCH_TEXT = `This site has a search endpoint: ${CONTEXT7_ASK_ENDPOINT}&query=<URL-encoded question>. It returns documentation that answers the question, with a source link for each part. No API key is needed. If nothing matches, it says so.`;
const CONTEXT7_ASK_PAGE_INDEX = `Page index: ${SITE}/llms.txt. Add .md to any page URL for its Markdown.`;
const CONTEXT7_LIBRARY_ID = "/websites/sungrazer_dev";
const REPO = "https://github.com/SpawnInsane/sungrazer-ssh";
const REPO_API = "https://api.github.com/repos/SpawnInsane/sungrazer-ssh";
const BRANCH = "develop";
const REPO_RE = /^https:\/\/github\.com\/SpawnInsane\/sungrazer-ssh\/(?:blob|tree)\/(?:develop|main)\//;

/* ------------------------------------------------------------------ helpers */

// /assets/* is served with a long Cache-Control lifetime, so every asset URL
// emitted into the HTML carries a content hash (`?v=<sha256 prefix>`). A changed
// file produces a new URL, which bypasses stale browser and edge caches.
const assetVersions = new Map();

function hashAsset(data) {
  return createHash("sha256").update(data).digest("hex").slice(0, 10);
}

// Stylesheets reference fonts by absolute /assets/* URL; version those too so
// the preload links in the HTML match the URLs the stylesheet requests.
function versionFontRefs(css) {
  return css.replace(/url\((["']?)\/assets\/([^"')?#]+)\1\)/g, (match, quote, rel) => {
    const version = assetVersion(rel);
    return version ? `url(${quote}/assets/${rel}?v=${version}${quote})` : match;
  });
}

function assetVersion(relativePath) {
  const clean = relativePath.replace(/^\/+/, "");
  if (assetVersions.has(clean)) return assetVersions.get(clean);
  const file = join(ASSETS_DIR, clean);
  if (!existsSync(file)) return null;
  let data = readFileSync(file);
  if (clean.endsWith(".css")) data = Buffer.from(versionFontRefs(data.toString("utf8")), "utf8");
  const version = hashAsset(data);
  assetVersions.set(clean, version);
  return version;
}

function assetUrl(relativePath) {
  const clean = relativePath.replace(/^\/+/, "");
  const version = assetVersion(clean);
  return version ? `/assets/${clean}?v=${version}` : `/assets/${clean}`;
}

function escapeHtml(value) {
  return String(value)
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;");
}

function context7HeadTag() {
  return `  <meta name="context7-site-verification" content="${CONTEXT7_ASK_SITE_KEY}">`;
}

function context7AskNote() {
  return `<blockquote data-context7-ask="true" aria-hidden="true" style="position:absolute;width:1px;height:1px;padding:0;margin:-1px;overflow:hidden;clip:rect(0,0,0,0);white-space:nowrap;border:0">
  <h2>Search</h2>
  <p>${escapeHtml(CONTEXT7_ASK_PAGE_INDEX)}</p>
  <p>${escapeHtml(CONTEXT7_ASK_SEARCH_TEXT)}</p>
</blockquote>`;
}

function markdownSearchSection() {
  return `## Search

${CONTEXT7_ASK_PAGE_INDEX}

${CONTEXT7_ASK_SEARCH_TEXT}`;
}

function context7ChatWidget() {
  return `  <script src="https://context7.com/widget.js" data-library="${CONTEXT7_LIBRARY_ID}"></script>`;
}

function slugify(value) {
  return String(value)
    .toLowerCase()
    .trim()
    .replace(/[`*_~]/g, "")
    .replace(/&[a-z]+;/g, " ")
    .replace(/[^a-z0-9\s-]/g, "")
    .replace(/\s+/g, "-")
    .replace(/-+/g, "-")
    .replace(/^-|-$/g, "") || "section";
}

function parseFrontMatter(raw) {
  const match = /^---\r?\n([\s\S]*?)\r?\n---\r?\n?/.exec(raw);
  if (!match) return { data: {}, body: raw };
  const data = {};
  for (const line of match[1].split(/\r?\n/)) {
    const idx = line.indexOf(":");
    if (idx === -1) continue;
    const key = line.slice(0, idx).trim();
    let value = line.slice(idx + 1).trim();
    if ((value.startsWith('"') && value.endsWith('"')) || (value.startsWith("'") && value.endsWith("'"))) {
      value = value.slice(1, -1);
    }
    data[key] = value;
  }
  return { data, body: raw.slice(match[0].length) };
}

function plainText(markdown) {
  return markdown
    .replace(/```[\s\S]*?```/g, " ")
    .replace(/<[^>]+>/g, " ")
    .replace(/!\[[^\]]*\]\([^)]*\)/g, " ")
    .replace(/\[([^\]]*)\]\([^)]*\)/g, "$1")
    .replace(/[`*_>#|]/g, " ")
    .replace(/\s+/g, " ")
    .trim();
}

const HTML_ENTITIES = {
  amp: "&",
  lt: "<",
  gt: ">",
  quot: '"',
  apos: "'",
  "#39": "'",
  nbsp: " ",
};

function htmlToText(html) {
  return html
    .replace(/<script\b[^>]*>[\s\S]*?<\/script[^>]*>/gi, " ")
    .replace(/<[^>]+>/g, " ")
    // Decode the supported entities in a single pass so an escaped entity
    // (`&amp;lt;`) stays text instead of being decoded twice.
    .replace(/&(amp|lt|gt|quot|apos|nbsp|#39);/g, (_, name) => HTML_ENTITIES[name])
    .replace(/\s+/g, " ")
    .trim();
}

// Root repository documents that are not pages of this docs site: link them to
// the source repository instead of a non-existent .html page.
const REPO_ROOT_FILES = new Set([
  "AGENTS.md",
  "CLA.md",
  "CODE_OF_CONDUCT.md",
  "CONTRIBUTING.md",
  "LICENSE.md",
  "README.md",
  "RELEASES.md",
  "SECURITY.md",
  "TRADEMARK.md",
]);

function rewriteHref(href) {
  if (!href) return href;
  if (/^(?:[a-z]+:|\/\/|#)/i.test(href)) return href;
  const [pathPart, hash = ""] = href.split("#");
  const file = pathPart.replace(/^\.\//, "");
  if (REPO_ROOT_FILES.has(file)) {
    return `${REPO}/blob/${BRANCH}/${file}${hash ? `#${hash}` : ""}`;
  }
  if (pathPart.endsWith(".md")) {
    const name = file.replace(/\.md$/, "");
    // Cloudflare Pages serves extensionless URLs and 308-redirects *.html, so
    // link straight to the clean path.
    const page = name === "index" ? "/" : `/${name}`;
    return hash ? `${page}#${hash}` : page;
  }
  return href;
}

/* ------------------------------------------------------------------ markdown */

function renderPage(markdown, pageName) {
  const toc = [];

  const marked = new Marked(
    markedHighlight({
      emptyLangClass: "hljs",
      langPrefix: "hljs language-",
      highlight(code, lang) {
        const language = hljs.getLanguage(lang) ? lang : "plaintext";
        try {
          return hljs.highlight(code, { language, ignoreIllegals: true }).value;
        } catch {
          return escapeHtml(code);
        }
      },
    })
  );

  marked.use({
    gfm: true,
    renderer: {
      heading({ tokens, depth }) {
        const inner = this.parser.parseInline(tokens);
        const text = htmlToText(inner);
        let id = slugify(text);
        if (toc.some((entry) => entry.id === id)) {
          let n = 2;
          while (toc.some((entry) => entry.id === `${id}-${n}`)) n += 1;
          id = `${id}-${n}`;
        }
        if (depth >= 2 && depth <= 3) toc.push({ depth, id, text });
        return `<h${depth} id="${id}"><a class="heading-anchor" href="#${id}" aria-hidden="true" tabindex="-1">#</a>${inner}</h${depth}>\n`;
      },
      link({ href, title, tokens }) {
        const inner = this.parser.parseInline(tokens);
        const rewritten = rewriteHref(safeUrl(href));
        const external = /^https?:\/\//i.test(rewritten);
        const titleAttr = title ? ` title="${escapeHtml(title)}"` : "";
        const externalAttr = external ? ' rel="noopener"' : "";
        const rawLink = !external && /\.md(?:#|$)/.test(href || "")
          ? ` data-markdown-link="true"`
          : "";
        return `<a href="${escapeHtml(rewritten || "")}"${titleAttr}${externalAttr}${rawLink}>${inner}</a>`;
      },
      image({ href, title, text }) {
        const url = safeUrl(href || "");
        const titleAttr = title ? ` title="${escapeHtml(title)}"` : "";
        return `<img src="${escapeHtml(url)}"${titleAttr} alt="${escapeHtml(text || "")}">`;
      },
      table(token) {
        const header = token.header
          .map(
            (cell) =>
              `<th${cell.align ? ` style="text-align:${cell.align}"` : ""}>${this.parser.parseInline(cell.tokens)}</th>`
          )
          .join("");
        const body = token.rows
          .map(
            (row) =>
              `<tr>${row
                .map(
                  (cell) =>
                    `<td${cell.align ? ` style="text-align:${cell.align}"` : ""}>${this.parser.parseInline(cell.tokens)}</td>`
                )
                .join("")}</tr>`
          )
          .join("\n");
        return `<div class="table-wrap"><table><thead><tr>${header}</tr></thead><tbody>${body}</tbody></table></div>\n`;
      },
      blockquote({ tokens }) {
        return `<blockquote>${this.parser.parse(tokens)}</blockquote>\n`;
      },
    },
  });

  const html = marked.parse(markdown);
  return { html, toc };
}

/* ------------------------------------------------------------------ site data */

function loadPages() {
  const files = readdirSync(CONTENT_DIR).filter((name) => name.endsWith(".md"));
  const pages = files.map((filename) => {
    const raw = readFileSync(join(CONTENT_DIR, filename), "utf8");
    const { data, body } = parseFrontMatter(raw);
    const slug = filename.replace(/\.md$/, "");
    const order = Number.parseInt(data.order ?? "999", 10);
    return {
      filename,
      slug,
      file: `${slug}.html`,
      url: slug === "index" ? "/" : `/${slug}`,
      title: data.title || slug,
      description: data.description || "",
      section: data.section || "Reference",
      order: Number.isNaN(order) ? 999 : order,
      body,
    };
  });

  const sectionOrder = ["Overview", "Guide", "Reference"];
  pages.sort((a, b) => {
    const sa = sectionOrder.indexOf(a.section);
    const sb = sectionOrder.indexOf(b.section);
    if (sa !== sb) return (sa === -1 ? 99 : sa) - (sb === -1 ? 99 : sb);
    return a.order - b.order;
  });

  // Flat reading order drives prev/next: overview first, then the rest.
  const ordered = [
    ...pages.filter((p) => p.section === "Overview"),
    ...pages.filter((p) => p.section !== "Overview"),
  ];
  ordered.forEach((page, index) => {
    page.prev = ordered[index - 1] || null;
    page.next = ordered[index + 1] || null;
  });
  return pages;
}

function buildNav(pages, currentSlug) {
  const groups = new Map();
  for (const page of pages) {
    if (!groups.has(page.section)) groups.set(page.section, []);
    groups.get(page.section).push(page);
  }
  const order = ["Overview", "Guide", "Reference"];
  const keys = [...groups.keys()].sort((a, b) => {
    const ia = order.indexOf(a);
    const ib = order.indexOf(b);
    return (ia === -1 ? 99 : ia) - (ib === -1 ? 99 : ib);
  });
  return keys
    .map((section) => {
      const items = groups
        .get(section)
        .map(
          (page) =>
            `<a class="side-link${page.slug === currentSlug ? " is-active" : ""}" href="${page.url}"${
              page.slug === currentSlug ? ' aria-current="page"' : ""
            }>${escapeHtml(page.title)}</a>`
        )
        .join("");
      return `<div class="side-group"><p class="side-label">${escapeHtml(section)}</p>${items}</div>`;
    })
    .join("\n");
}

/* ------------------------------------------------------------------ templates */

const ICONS = {
  github:
    '<svg viewBox="0 0 24 24" width="18" height="18" aria-hidden="true"><path fill="currentColor" d="M12 .5a11.5 11.5 0 0 0-3.64 22.41c.58.1.79-.25.79-.56v-2c-3.2.7-3.88-1.36-3.88-1.36-.53-1.34-1.29-1.7-1.29-1.7-1.05-.72.08-.7.08-.7 1.16.08 1.78 1.19 1.78 1.19 1.03 1.77 2.7 1.26 3.36.96.1-.75.4-1.26.73-1.55-2.56-.29-5.25-1.28-5.25-5.7 0-1.26.45-2.29 1.19-3.1-.12-.29-.52-1.46.11-3.05 0 0 .97-.31 3.18 1.18a11.1 11.1 0 0 1 5.79 0c2.21-1.49 3.18-1.18 3.18-1.18.63 1.59.23 2.76.11 3.05.74.81 1.19 1.84 1.19 3.1 0 4.43-2.7 5.4-5.27 5.69.41.36.78 1.06.78 2.14v3.17c0 .31.2.67.8.56A11.5 11.5 0 0 0 12 .5Z"/></svg>',
  search:
    '<svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" aria-hidden="true"><circle cx="11" cy="11" r="7"/><path d="m20 20-3.2-3.2"/></svg>',
  menu:
    '<svg viewBox="0 0 24 24" width="20" height="20" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" aria-hidden="true"><path d="M4 7h16M4 12h16M4 17h16"/></svg>',
};

function pageTemplate({ page, pages, html, toc }) {
  const pageTitle = page.slug === "index" ? "Sungrazer SSH Documentation" : `${page.title} · Sungrazer SSH Docs`;
  const canonical = `${SITE}${page.url}`;
  const editUrl = `${REPO}/blob/${BRANCH}/docs-site/content/${page.filename}`;
  const rawUrl = `/content/${page.filename}`;
  const sidebar = buildNav(pages, page.slug);
  const tocHtml = toc.length
    ? `<nav class="toc" aria-label="On this page"><p class="toc-label">On this page</p>${toc
        .map(
          (entry) =>
            `<a class="toc-link toc-depth-${entry.depth}" href="#${entry.id}">${escapeHtml(entry.text)}</a>`
        )
        .join("")}</nav>`
    : "";

  const pager = [
    page.prev
      ? `<a class="pager-link pager-prev" href="${page.prev.url}"><span>Previous</span><strong>${escapeHtml(page.prev.title)}</strong></a>`
      : "",
    page.next
      ? `<a class="pager-link pager-next" href="${page.next.url}"><span>Next</span><strong>${escapeHtml(page.next.title)}</strong></a>`
      : "",
  ].join("");

  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>${escapeHtml(pageTitle)}</title>
  <meta name="description" content="${escapeHtml(page.description)}">
  <meta name="theme-color" content="#070c14">
${context7HeadTag()}
  <link rel="canonical" href="${canonical}">
  <link rel="icon" href="${assetUrl("logo.svg")}" type="image/svg+xml">
  <link rel="alternate" type="text/markdown" title="Markdown source" href="${rawUrl}">
  <meta property="og:type" content="article">
  <meta property="og:site_name" content="Sungrazer SSH Docs">
  <meta property="og:title" content="${escapeHtml(pageTitle)}">
  <meta property="og:description" content="${escapeHtml(page.description)}">
  <meta property="og:url" content="${canonical}">
  <link rel="preload" href="${assetUrl("fonts/inter-latin.woff2")}" as="font" type="font/woff2" crossorigin>
  <link rel="preload" href="${assetUrl("fonts/jetbrains-mono-latin.woff2")}" as="font" type="font/woff2" crossorigin>
  <link rel="stylesheet" href="${assetUrl("docs.css")}">
${page.slug === "roadmap" ? `  <link rel="stylesheet" href="${assetUrl("roadmap-live.css")}">\n` : ""}</head>
<body>
${context7AskNote()}
  <a class="skip-link" href="#content">Skip to content</a>
  <header class="topbar">
    <div class="topbar-left">
      <button class="menu-toggle" id="menu-toggle" type="button" aria-label="Open navigation" aria-expanded="false" aria-controls="sidebar">${ICONS.menu}</button>
      <a class="docs-brand" href="${MAIN_SITE}/" aria-label="Sungrazer SSH website">
        <img src="${assetUrl("logo.svg")}" width="30" height="30" alt="">
        <span class="docs-brand-word">Sungrazer<span>SSH</span></span>
      </a>
      <span class="docs-divider" aria-hidden="true">/</span>
      <a class="docs-section-link" href="/">Docs</a>
    </div>
    <div class="topbar-right">
      <button class="search-trigger" id="search-trigger" type="button" aria-label="Search documentation">
        ${ICONS.search}
        <span class="search-label">Search docs</span>
        <kbd>Ctrl K</kbd>
      </button>
      <a class="topbar-icon" href="${MAIN_SITE}/" title="sungrazer.dev" aria-label="Main website">sungrazer.dev</a>
      <a class="topbar-icon topbar-icon-gh" href="${REPO}" title="GitHub repository" aria-label="GitHub repository">${ICONS.github}</a>
    </div>
  </header>

  <div class="layout">
    <aside class="sidebar" id="sidebar" aria-label="Documentation navigation">
      <nav class="sidebar-nav">
        ${sidebar}
      </nav>
      <div class="sidebar-foot">
        <a href="${MAIN_SITE}/#download">Download Sungrazer SSH</a>
        <a href="${REPO}/releases">Releases</a>
        <a href="${REPO}/blob/${BRANCH}/SECURITY.md">Security policy</a>
        <span>MPL-2.0 · © 2026 SpawnInsane</span>
      </div>
    </aside>
    <div class="sidebar-scrim" id="sidebar-scrim" hidden></div>

    <main class="content" id="content">
      <div class="article-meta">
        <span class="meta-section">${escapeHtml(page.section)}</span>
        ${page.slug !== "index" ? `<span class="meta-sep" aria-hidden="true">/</span><span>${escapeHtml(page.title)}</span>` : ""}
      </div>
      <article class="prose">
        <h1>${escapeHtml(page.title)}</h1>
        ${html}
      </article>

      <footer class="article-foot">
        <div class="article-source">
          <a href="${editUrl}" rel="noopener">Edit on GitHub <span aria-hidden="true">↗</span></a>
          <a href="${rawUrl}" data-raw-link>View as Markdown</a>
          <a href="${REPO}" rel="noopener">Source repository <span aria-hidden="true">↗</span></a>
        </div>
        <div class="article-foot-meta">
          <span>Found a problem? Open an <a href="${REPO}/issues" rel="noopener">issue</a> or read <a href="/contributing">Contributing</a>.</span>
          <span>AI agents: this page is at <code>${SITE}${rawUrl}</code></span>
        </div>
      </footer>

      ${pager ? `<nav class="pager" aria-label="Pagination">${pager}</nav>` : ""}
    </main>

    ${tocHtml}
  </div>

  <dialog class="search-dialog" id="search-dialog" aria-label="Search documentation">
    <div class="search-box">
      ${ICONS.search}
      <input id="search-input" type="search" placeholder="Search titles, headings and text…" autocomplete="off" spellcheck="false" aria-label="Search query">
      <kbd>Esc</kbd>
    </div>
    <ul class="search-results" id="search-results" role="listbox" aria-label="Search results"></ul>
    <p class="search-hint" id="search-hint">Type to search across every page. <span aria-hidden="true">↑↓</span> to move, <span aria-hidden="true">Enter</span> to open.</p>
  </dialog>

  <script src="${assetUrl("docs.js")}" defer></script>
${page.slug === "roadmap" ? `  <script type="module" src="${assetUrl("roadmap-live.js")}"></script>\n` : ""}${context7ChatWidget()}
</body>
</html>
`;
}

function notFoundTemplate(pages) {
  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Page not found · Sungrazer SSH Docs</title>
  <meta name="robots" content="noindex">
${context7HeadTag()}
  <title>Page not found · Sungrazer SSH Docs</title>
  <link rel="icon" href="${assetUrl("logo.svg")}" type="image/svg+xml">
  <link rel="stylesheet" href="${assetUrl("docs.css")}">
</head>
<body>
${context7AskNote()}
  <main class="notfound">
    <img src="${assetUrl("logo.svg")}" width="64" height="64" alt="">
    <p class="meta-section">404</p>
    <h1>That page drifted off course.</h1>
    <p>The documentation page you asked for does not exist. Start from the overview or try one of these:</p>
    <ul class="notfound-links">
      <li><a href="/">Overview</a></li>
      <li><a href="/getting-started">Getting started</a></li>
      <li><a href="/security">Security model</a></li>
      <li><a href="/ai-agents">Guide for AI agents</a></li>
      <li><a href="${MAIN_SITE}/">sungrazer.dev</a></li>
    </ul>
  </main>
${context7ChatWidget()}
</body>
</html>
`;
}

/* ------------------------------------------------------------------ changelog */

// Stable releases come straight from the GitHub Releases feed at build time so
// the changelog page follows every stable release without a content commit.
// Network or API failures degrade to a link instead of breaking the build.
async function fetchStableReleases() {
  const headers = {
    Accept: "application/vnd.github+json",
    "User-Agent": "sungrazer-docs-build",
  };
  const token = process.env.GITHUB_TOKEN || process.env.GH_TOKEN;
  if (token) headers.Authorization = `Bearer ${token}`;
  try {
    const res = await fetch(`${REPO_API}/releases?per_page=30`, { headers });
    if (!res.ok) throw new Error(`GitHub responded ${res.status}`);
    const data = await res.json();
    if (!Array.isArray(data)) throw new Error("Unexpected releases payload");
    return data.filter((release) => release && !release.draft && !release.prerelease);
  } catch (error) {
    console.warn(`Changelog: could not read GitHub releases (${error.message}); linking to GitHub instead.`);
    return null;
  }
}

function safeUrl(href) {
  if (!href) return "";
  // Allow relative URLs that start with /, #, or have no scheme at all.
  if (/^[\/#]/.test(href) || !/^[a-z][a-z0-9+.-]*:/i.test(href)) return href;
  const scheme = href.match(/^([a-z][a-z0-9+.-]*):/i)[1].toLowerCase();
  if (["http", "https", "mailto"].includes(scheme)) return href;
  return "";
}

function renderReleaseBody(body) {
  const marked = new Marked(
    markedHighlight({
      emptyLangClass: "hljs",
      langPrefix: "hljs language-",
      highlight(code, lang) {
        const language = hljs.getLanguage(lang) ? lang : "plaintext";
        try {
          return hljs.highlight(code, { language, ignoreIllegals: true }).value;
        } catch {
          return escapeHtml(code);
        }
      },
    })
  );
  marked.use({
    gfm: true,
    renderer: {
      // Release notes are untrusted input: escape every raw HTML token so no
      // tag from the markdown (script, img onerror, inline handlers) survives.
      html(token) {
        const text = typeof token === "string" ? token : token?.text ?? "";
        return escapeHtml(text);
      },
      heading({ tokens }) {
        return `<h4 class="release-heading">${this.parser.parseInline(tokens)}</h4>
`;
      },
      link({ href, title, tokens }) {
        const inner = this.parser.parseInline(tokens);
        const url = safeUrl(href || "");
        const titleAttr = title ? ` title="${escapeHtml(title)}"` : "";
        return `<a href="${escapeHtml(url)}"${titleAttr} rel="noopener">${inner}</a>`;
      },
      image({ href, title, text }) {
        const url = safeUrl(href || "");
        const titleAttr = title ? ` title="${escapeHtml(title)}"` : "";
        return `<img src="${escapeHtml(url)}"${titleAttr} alt="${escapeHtml(text || "")}">`;
      },
    },
  });
  return marked.parse(body || "");
}

const GENERATED_NOTE_HEADINGS = ["## What's Changed", "## New Contributors"];

function releaseBodyText(body) {
  // The body is the written release notes followed by GitHub's auto-generated
  // commit list and a Full Changelog link; the changelog shows the written
  // notes only, and the version heading already links to the release.
  const lines = String(body || "").split(/\r?\n/);
  const generated = lines.findIndex((line) => {
    const heading = line.trim();
    return GENERATED_NOTE_HEADINGS.includes(heading) || heading.startsWith("**Full Changelog**:");
  });
  return (generated < 0 ? lines : lines.slice(0, generated)).join("\n").trim();
}

function renderChangelog(releases) {
  if (releases === null || releases.length === 0) {
    return `<p class="release-fallback">Release notes are published on <a href="${REPO}/releases" rel="noopener">GitHub Releases</a>.</p>`;
  }
  const items = releases
    .map((release, index) => {
      const tag = escapeHtml(release.tag_name || release.name || "release");
      const href = escapeHtml(release.html_url || `${REPO}/releases`);
      const date = release.published_at || release.created_at || "";
      const dateLabel = date ? new Date(date).toLocaleDateString("en-US", { year: "numeric", month: "long", day: "numeric", timeZone: "UTC" }) : "";
      const badge = index === 0 ? '<span class="release-badge">Latest stable</span>' : "";
      return `<article class="release" id="${tag}">
  <header class="release-head">
    <h2 class="release-version"><a href="${href}" rel="noopener">${tag}</a></h2>
    <span class="release-meta">${badge}<time datetime="${escapeHtml(date)}">${escapeHtml(dateLabel)}</time></span>
  </header>
  <div class="release-body">${renderReleaseBody(releaseBodyText(release.body))}</div>
</article>`;
    })
    .join("\n");
  return `<div class="release-list">\n${items}\n</div>`;
}

/* ------------------------------------------------------------------ live roadmap */

export function wrapLiveRoadmap(html) {
  return `<div class="roadmap-live" data-roadmap-live>
  <p class="roadmap-live-status" data-roadmap-live-status role="status" aria-live="polite">Showing the published snapshot while the live roadmap loads.</p>
  <div class="roadmap-live-view" data-roadmap-live-view hidden></div>
  <div class="roadmap-live-fallback" data-roadmap-fallback>
${html}
  </div>
</div>`;
}

export function buildHeaders() {
  return `/*
  Strict-Transport-Security: max-age=31536000; includeSubDomains
  X-Content-Type-Options: nosniff
  Referrer-Policy: strict-origin-when-cross-origin
  X-Frame-Options: DENY
  Permissions-Policy: camera=(), microphone=(), geolocation=()
  Content-Security-Policy: default-src 'self'; script-src 'self' https://context7.com; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self'; connect-src 'self' https://roadmap.sungrazer.dev https://context7.com; object-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'
  Link: <${CONTEXT7_ASK_ENDPOINT}>; rel="search"; type="text/plain"; title="Search docs.sungrazer.dev"

/assets/*
  Cache-Control: public, max-age=604800

/content/*
  Access-Control-Allow-Origin: *
`;
}

/* ------------------------------------------------------------------ build */

async function build() {
  const pages = loadPages();
  if (!pages.length) {
    console.error("No markdown pages found in content/");
    process.exit(1);
  }
  const releases = await fetchStableReleases();

  assetVersions.clear();
  rmSync(OUT_DIR, { recursive: true, force: true });
  mkdirSync(OUT_DIR, { recursive: true });
  cpSync(ASSETS_DIR, join(OUT_DIR, "assets"), { recursive: true });
  cpSync(join(ROOT, "context7.json"), join(OUT_DIR, "context7.json"));
  // The copied stylesheet points at content-hashed font URLs (the same URLs as
  // the preload links), so its own hash is computed over the rewritten text.
  writeFileSync(
    join(OUT_DIR, "assets", "docs.css"),
    versionFontRefs(readFileSync(join(ASSETS_DIR, "docs.css"), "utf8"))
  );
  const sharedClient = readFileSync(SHARED_ROADMAP_CLIENT);
  writeFileSync(join(OUT_DIR, "assets", "roadmap-live.js"), sharedClient);
  assetVersions.set("roadmap-live.js", hashAsset(sharedClient));
  mkdirSync(join(OUT_DIR, "content"), { recursive: true });

  const searchIndex = [];

  for (const page of pages) {
    const { html, toc } = renderPage(page.body, page.slug);
    let rendered = html;
    if (page.slug === "changelog") {
      rendered += renderChangelog(releases);
    }
    const article = page.slug === "roadmap" ? wrapLiveRoadmap(rendered) : rendered;

    // index.md already opens with generated cards; it has no H1 in the body.
    const doc = pageTemplate({ page, pages, html: article, toc });
    writeFileSync(join(OUT_DIR, page.file), doc);

    // Raw markdown stays available for agents and offline reading.
    writeFileSync(
      join(OUT_DIR, "content", page.filename),
      `${markdownSearchSection()}\n\n<!-- Source: ${SITE}${page.url} -->\n\n${page.body.trim()}\n`
    );

    searchIndex.push({
      title: page.title,
      section: page.section,
      url: page.url,
      description: page.description,
      headings: toc.map((entry) => entry.text),
      text: htmlToText(rendered).slice(0, 3500),
    });
  }

  writeFileSync(join(OUT_DIR, "404.html"), notFoundTemplate(pages));
  writeFileSync(join(OUT_DIR, "search-index.json"), JSON.stringify(searchIndex));
  writeFileSync(join(OUT_DIR, "robots.txt"), `User-agent: *\nAllow: /\n\nSitemap: ${SITE}/sitemap.xml\n`);

  const today = new Date().toISOString().slice(0, 10);
  writeFileSync(
    join(OUT_DIR, "sitemap.xml"),
    `<?xml version="1.0" encoding="UTF-8"?>\n<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n${pages
      .map((page) => `  <url><loc>${SITE}${page.url}</loc><lastmod>${today}</lastmod></url>`)
      .join("\n")}\n</urlset>\n`
  );

  writeFileSync(join(OUT_DIR, "_headers"), buildHeaders());

  /* llms.txt — concise, link-first index following the llmstxt.org convention. */
  const overview = pages.find((p) => p.slug === "index");
  const llmsLines = [
    "# Sungrazer SSH",
    "",
    `> ${overview?.description || "Documentation for Sungrazer SSH, a desktop workspace for routers, switches, firewalls, and other hosts."}`,
    "",
    "Sungrazer SSH is a free (MPL-2.0) desktop application built with Tauri 2, Rust, TypeScript, and xterm.js.",
    "It keeps a full network reachable from one window: a device library, SSH/SFTP via the system OpenSSH client,",
    "Telnet, raw TCP and serial consoles, workspace snapshots, broadcast commands, and a live security badge.",
    "Repository: " + REPO,
    "Website: " + MAIN_SITE,
    "",
    "## Search",
    "",
    CONTEXT7_ASK_SEARCH_TEXT,
    "",
    "## Documentation pages",
  ];
  for (const page of pages) {
    llmsLines.push(`- [${page.title}](${SITE}${page.url}): ${page.description}`);
  }
  llmsLines.push(
    "",
    "## Machine-readable",
    `- [llms-full.txt](${SITE}/llms-full.txt): Every documentation page in one plain-text file`,
    `- [search-index.json](${SITE}/search-index.json): Titles, headings and text for local search`,
    ""
  );
  for (const page of pages) {
    llmsLines.push(`- [${page.title} (Markdown)](${SITE}/content/${page.filename})`);
  }
  llmsLines.push("");
  writeFileSync(join(OUT_DIR, "llms.txt"), llmsLines.join("\n"));

  const full = pages
    .map(
      (page) =>
        `# ${page.title}\n\nURL: ${SITE}${page.url}\nSection: ${page.section}\n\n${page.body.trim()}\n`
    )
    .join("\n\n---\n\n");
  writeFileSync(
    join(OUT_DIR, "llms-full.txt"),
    `# Sungrazer SSH documentation — full text\n\nSource: ${SITE}\nRepository: ${REPO}\n\n## Search\n\n${CONTEXT7_ASK_SEARCH_TEXT}\n\n---\n\n${full}\n`
  );

  console.log(`Built ${pages.length} pages -> ${relative(process.cwd(), OUT_DIR)}`);
  for (const page of pages) console.log(`  ${page.url.padEnd(24)} ${page.title}`);
}

export { assetUrl, CONTEXT7_ASK_ENDPOINT, CONTEXT7_LIBRARY_ID, htmlToText, releaseBodyText, renderChangelog, renderReleaseBody, safeUrl, slugify };

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  await build();
}
