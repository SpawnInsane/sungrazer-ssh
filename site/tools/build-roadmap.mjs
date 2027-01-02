#!/usr/bin/env node
// Generates the static roadmap page (site/roadmap.html) from roadmap.json at
// the repository root.
//
//   node site/tools/build-roadmap.mjs              regenerate site/roadmap.html
//   node site/tools/build-roadmap.mjs --check      fail when site/roadmap.html is stale
//   node site/tools/build-roadmap.mjs --input <roadmap.json> --output <roadmap.html>
//
// The output is deterministic (no timestamps, stable ordering) so CI can
// regenerate and compare byte-for-byte against the committed page.
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, relative, resolve } from "node:path";
import { fileURLToPath } from "node:url";

export const STATUSES = Object.freeze([
  "Under consideration",
  "Researching",
  "Planned",
  "In development",
  "Testing",
  "Release candidate",
  "Released",
  "Deferred",
]);

export const REPO = "SpawnInsane/sungrazer-ssh";
export const REPO_URL = `https://github.com/${REPO}`;
export const SITE_URL = "https://sungrazer.dev";
const ROADMAP_URL = `${SITE_URL}/roadmap`;
const FALLBACK_VERSION = "v0.11.0";

const SCRIPT_DIR = dirname(fileURLToPath(import.meta.url));
const ROOT = resolve(SCRIPT_DIR, "..", "..");
const DEFAULT_INPUT = resolve(ROOT, "roadmap.json");
const DEFAULT_OUTPUT = resolve(ROOT, "site", "roadmap.html");

const TOP_LEVEL_KEYS = ["projectUrl", "milestones"];
const MILESTONE_KEYS = ["id", "title", "description", "items"];
const ITEM_KEYS = ["id", "title", "description", "category", "status", "issue", "version", "details"];
const ID_PATTERN = /^[A-Za-z0-9][A-Za-z0-9._-]*$/;

export class RoadmapDataError extends Error {
  constructor(problems, source = "roadmap.json") {
    super(`${source} is not valid:\n${problems.map((problem) => `  - ${problem}`).join("\n")}`);
    this.name = "RoadmapDataError";
    this.problems = problems;
  }
}

/* ------------------------------------------------------------------ validation */

const isPlainObject = (value) => value !== null && typeof value === "object" && !Array.isArray(value);

function checkKeys(object, allowed, path, problems) {
  for (const key of Object.keys(object)) {
    if (!allowed.includes(key)) {
      problems.push(`${path}: unknown field "${key}"`);
    }
  }
}

// Reads a string field. Required fields report a missing/invalid value; optional
// fields only complain when the key is present with the wrong type.
function readString(value, path, problems, { required = false, nonEmpty = false } = {}) {
  const kind = nonEmpty ? "a non-empty string" : "a string";
  if (value === undefined || value === null) {
    if (required) problems.push(`${path} must be ${kind}`);
    else if (value === null) problems.push(`${path} must be ${kind}`);
    return undefined;
  }
  if (typeof value !== "string") {
    problems.push(`${path} must be ${kind}`);
    return undefined;
  }
  const trimmed = value.trim();
  if (nonEmpty && !trimmed) {
    problems.push(`${path} must be ${kind}`);
    return undefined;
  }
  return trimmed;
}

function readId(value, path, kind, problems) {
  if (typeof value !== "string" || !ID_PATTERN.test(value.trim())) {
    problems.push(
      `${path} must be a non-empty string of letters, digits, dots, underscores or hyphens (got ${JSON.stringify(value)})`,
    );
    return undefined;
  }
  return value.trim();
}

export function validateRoadmap(input, source = "roadmap.json") {
  const problems = [];
  if (!isPlainObject(input)) {
    throw new RoadmapDataError(["top level must be a JSON object with a milestones array"], source);
  }
  checkKeys(input, TOP_LEVEL_KEYS, "roadmap", problems);

  let projectUrl;
  if ("projectUrl" in input) {
    if (typeof input.projectUrl !== "string" || !input.projectUrl.trim()) {
      problems.push("projectUrl must be an http(s) URL string");
    } else {
      const trimmed = input.projectUrl.trim();
      let parsed = null;
      try {
        parsed = new URL(trimmed);
      } catch {
        parsed = null;
      }
      if (!parsed || (parsed.protocol !== "https:" && parsed.protocol !== "http:")) {
        problems.push(`projectUrl must be an http(s) URL (got ${JSON.stringify(input.projectUrl)})`);
      } else {
        projectUrl = trimmed;
      }
    }
  }

  const milestones = [];
  if (!Array.isArray(input.milestones)) {
    problems.push("milestones must be an array");
    throw new RoadmapDataError(problems, source);
  }

  const milestoneIds = new Set();
  const itemIds = new Set();

  input.milestones.forEach((rawMilestone, milestoneIndex) => {
    const milestonePath = `milestones[${milestoneIndex}]`;
    if (!isPlainObject(rawMilestone)) {
      problems.push(`${milestonePath} must be an object`);
      return;
    }
    const rawId = typeof rawMilestone.id === "string" ? rawMilestone.id.trim() : "";
    const milestoneLabel = rawId ? `${milestonePath} ("${rawId}")` : milestonePath;
    checkKeys(rawMilestone, MILESTONE_KEYS, milestoneLabel, problems);

    const id = readId(rawMilestone.id, `${milestoneLabel}.id`, "milestone", problems);
    if (id) {
      if (milestoneIds.has(id)) problems.push(`${milestoneLabel}: duplicate milestone id "${id}"`);
      else milestoneIds.add(id);
    }
    const title = readString(rawMilestone.title, `${milestoneLabel}.title`, problems, {
      required: true,
      nonEmpty: true,
    });
    const description = readString(rawMilestone.description, `${milestoneLabel}.description`, problems, {
      required: true,
    });

    const items = [];
    if (!Array.isArray(rawMilestone.items)) {
      problems.push(`${milestoneLabel}.items must be an array`);
    } else {
      rawMilestone.items.forEach((rawItem, itemIndex) => {
        const itemPath = `${milestoneLabel}.items[${itemIndex}]`;
        if (!isPlainObject(rawItem)) {
          problems.push(`${itemPath} must be an object`);
          return;
        }
        const rawItemId = typeof rawItem.id === "string" ? rawItem.id.trim() : "";
        const itemLabel = rawItemId ? `${itemPath} ("${rawItemId}")` : itemPath;
        checkKeys(rawItem, ITEM_KEYS, itemLabel, problems);

        const itemId = readId(rawItem.id, `${itemLabel}.id`, "item", problems);
        if (itemId) {
          if (itemIds.has(itemId)) problems.push(`${itemLabel}: duplicate item id "${itemId}"`);
          else itemIds.add(itemId);
        }
        const itemTitle = readString(rawItem.title, `${itemLabel}.title`, problems, {
          required: true,
          nonEmpty: true,
        });
        const itemDescription = readString(rawItem.description, `${itemLabel}.description`, problems, {
          required: true,
        });
        const category = readString(rawItem.category, `${itemLabel}.category`, problems, {
          required: true,
          nonEmpty: true,
        });

        let status;
        if (typeof rawItem.status !== "string" || !STATUSES.includes(rawItem.status)) {
          problems.push(
            `${itemLabel}.status must be one of: ${STATUSES.join(", ")} (got ${JSON.stringify(rawItem.status)})`,
          );
        } else {
          status = rawItem.status;
        }

        let issue;
        if ("issue" in rawItem) {
          if (!Number.isSafeInteger(rawItem.issue) || rawItem.issue <= 0) {
            problems.push(`${itemLabel}.issue must be a positive integer (GitHub issue number)`);
          } else {
            issue = rawItem.issue;
          }
        }

        const version = readString(rawItem.version, `${itemLabel}.version`, problems, { nonEmpty: true });
        const details = readString(rawItem.details, `${itemLabel}.details`, problems, { nonEmpty: false });

        if (itemId && itemTitle && itemDescription !== undefined && category && status) {
          items.push({
            id: itemId,
            title: itemTitle,
            description: itemDescription,
            category,
            status,
            ...(issue !== undefined ? { issue } : {}),
            ...(version ? { version } : {}),
            ...(details ? { details } : {}),
          });
        }
      });
    }

    if (id && title && description !== undefined && Array.isArray(rawMilestone.items)) {
      milestones.push({ id, title, description, items });
    }
  });

  if (problems.length) throw new RoadmapDataError(problems, source);
  return { ...(projectUrl ? { projectUrl } : {}), milestones };
}

/* ------------------------------------------------------------------ rendering */

const ESCAPES = { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" };

export function escapeHtml(value) {
  return String(value).replace(/[&<>"']/g, (character) => ESCAPES[character]);
}

const indent = (text, spaces) =>
  text
    .split("\n")
    .map((line) => (line ? " ".repeat(spaces) + line : line))
    .join("\n");

// Plain-text paragraphs only: blank lines separate paragraphs, single newlines
// become line breaks. Everything is escaped, so roadmap.json can never inject markup.
function renderParagraphs(text, className) {
  if (!text) return "";
  return text
    .replace(/\r\n?/g, "\n")
    .split(/\n{2,}/)
    .map((block) => block.trim())
    .filter(Boolean)
    .map((block) => {
      const lines = block
        .split("\n")
        .map((line) => escapeHtml(line.trim()))
        .join("<br>");
      return className ? `<p class="${className}">${lines}</p>` : `<p>${lines}</p>`;
    })
    .join("\n");
}

function sortCategories(categories) {
  return [...categories].sort((a, b) => {
    const left = a.toLowerCase();
    const right = b.toLowerCase();
    if (left < right) return -1;
    if (left > right) return 1;
    if (a < b) return -1;
    if (a > b) return 1;
    return 0;
  });
}

function renderHeader() {
  return `    <header class="site-nav" id="site-nav">
      <div class="nav-inner">
        <a class="brand" href="index.html" aria-label="Sungrazer SSH home">
          <img src="assets/logo.svg" width="36" height="36" alt="">
          <span class="brand-word">Sungrazer<span class="brand-tag">SSH</span></span>
        </a>

        <nav class="nav-links" id="nav-links" aria-label="Primary">
          <a href="index.html#features">Features</a>
          <a href="index.html#showcase">Showcase</a>
          <a href="index.html#security">Security</a>
          <a href="index.html#sync">Sync</a>
          <a href="index.html#download">Download</a>
          <a href="roadmap.html" aria-current="page">Roadmap</a>
          <a href="https://docs.sungrazer.dev/">Docs <span class="ext" aria-hidden="true">↗</span></a>
        </nav>

        <div class="nav-actions">
          <a class="version-pill" href="${REPO_URL}/releases/latest" title="Latest stable release">
            <span class="status-dot" aria-hidden="true"></span>
            <span class="version-text" data-version role="status" aria-live="polite">${FALLBACK_VERSION}</span>
          </a>
          <a class="icon-link" href="${REPO_URL}" aria-label="Sungrazer SSH on GitHub" title="GitHub">
            <svg viewBox="0 0 24 24" width="20" height="20" aria-hidden="true"><path fill="currentColor" d="M12 .5a11.5 11.5 0 0 0-3.64 22.41c.58.1.79-.25.79-.56v-2c-3.2.7-3.88-1.36-3.88-1.36-.53-1.34-1.29-1.7-1.29-1.7-1.05-.72.08-.7.08-.7 1.16.08 1.78 1.19 1.78 1.19 1.03 1.77 2.7 1.26 3.36.96.1-.75.4-1.26.73-1.55-2.56-.29-5.25-1.28-5.25-5.7 0-1.26.45-2.29 1.19-3.1-.12-.29-.52-1.46.11-3.05 0 0 .97-.31 3.18 1.18a11.1 11.1 0 0 1 5.79 0c2.21-1.49 3.18-1.18 3.18-1.18.63 1.59.23 2.76.11 3.05.74.81 1.19 1.84 1.19 3.1 0 4.43-2.7 5.4-5.27 5.69.41.36.78 1.06.78 2.14v3.17c0 .31.2.67.8.56A11.5 11.5 0 0 0 12 .5Z"/></svg>
          </a>
          <button class="nav-toggle" id="nav-toggle" type="button" aria-expanded="false" aria-controls="nav-links" aria-label="Open menu">
            <span></span><span></span>
          </button>
        </div>
      </div>
    </header>`;
}

function renderFooter() {
  return `    <footer class="site-footer">
      <div class="footer-inner">
        <div class="footer-brand">
          <a class="brand" href="index.html" aria-label="Sungrazer SSH home">
            <img src="assets/logo.svg" width="32" height="32" alt="">
            <span class="brand-word">Sungrazer<span class="brand-tag">SSH</span></span>
          </a>
          <p>A desktop workspace for routers, switches, firewalls, and other hosts. SSH, SFTP, Telnet, and raw TCP on Windows, macOS, and Linux.</p>
          <a class="version-pill version-pill-footer" href="${REPO_URL}/releases/latest">
            <span class="status-dot" aria-hidden="true"></span>
            <span data-version>${FALLBACK_VERSION}</span>
            <span class="pill-muted">latest stable</span>
          </a>
        </div>
        <nav class="footer-col" aria-label="Product">
          <h3>Product</h3>
          <a href="index.html#features">Features</a>
          <a href="index.html#security">Security</a>
          <a href="index.html#sync">Sync &amp; pricing</a>
          <a href="index.html#download">Download</a>
          <a href="roadmap.html" aria-current="page">Roadmap</a>
          <a href="${REPO_URL}/releases">Releases</a>
        </nav>
        <nav class="footer-col" aria-label="Documentation">
          <h3>Documentation</h3>
          <a href="https://docs.sungrazer.dev/">Overview</a>
          <a href="https://docs.sungrazer.dev/getting-started">Getting started</a>
          <a href="https://docs.sungrazer.dev/sync">Sync across computers</a>
          <a href="https://docs.sungrazer.dev/changelog">Changelog</a>
          <a href="https://docs.sungrazer.dev/agent">AI agent &amp; MCP server</a>
          <a href="https://docs.sungrazer.dev/architecture">Architecture</a>
          <a href="https://docs.sungrazer.dev/ai-agents">For AI agents</a>
        </nav>
        <nav class="footer-col" aria-label="Project">
          <h3>Project</h3>
          <a href="${REPO_URL}">GitHub</a>
          <a href="${REPO_URL}/blob/develop/CONTRIBUTING.md">Contributing</a>
          <a href="${REPO_URL}/blob/develop/SECURITY.md">Security policy</a>
          <a href="${REPO_URL}/blob/develop/LICENSE.md">License · MPL-2.0</a>
          <a href="${REPO_URL}/blob/develop/TRADEMARK.md">Trademark</a>
        </nav>
      </div>
      <div class="footer-base">
        <span>© 2026 SpawnInsane · Sungrazer SSH is free software under MPL-2.0.</span>
        <span class="footer-status"><span class="status-dot" aria-hidden="true"></span>Built in the open on GitHub</span>
      </div>
    </footer>`;
}

function renderItem(item) {
  const titleId = `item-${item.id}-title`;
  const lines = [];
  lines.push(
    `<li class="roadmap-item" id="item-${item.id}" data-status="${escapeHtml(item.status)}" data-category="${escapeHtml(item.category)}">`,
  );
  lines.push(`  <article aria-labelledby="${titleId}">`);
  lines.push(`    <header class="roadmap-item-head">`);
  lines.push(`      <h3 id="${titleId}">${escapeHtml(item.title)}</h3>`);
  lines.push(
    `      <span class="rm-status" data-status="${escapeHtml(item.status)}"><span class="rm-status-dot" aria-hidden="true"></span>${escapeHtml(item.status)}</span>`,
  );
  lines.push(`    </header>`);
  if (item.description) {
    lines.push(indent(renderParagraphs(item.description, "roadmap-item-desc"), 4));
  }
  if (item.details) {
    lines.push(`    <details class="roadmap-details">`);
    lines.push(`      <summary>More details</summary>`);
    lines.push(`      <div class="roadmap-details-body">`);
    lines.push(indent(renderParagraphs(item.details), 8));
    lines.push(`      </div>`);
    lines.push(`    </details>`);
  }
  lines.push(`    <footer class="roadmap-item-meta">`);
  lines.push(
    `      <span class="rm-chip rm-category"><span class="visually-hidden">Category: </span>${escapeHtml(item.category)}</span>`,
  );
  if (item.version) {
    lines.push(
      `      <span class="rm-chip rm-version"><span class="visually-hidden">Version: </span>${escapeHtml(item.version)}</span>`,
    );
  }
  if (item.issue) {
    lines.push(
      `      <a class="text-link rm-issue" href="${REPO_URL}/issues/${item.issue}">Issue #${item.issue} <span class="ext" aria-hidden="true">↗</span></a>`,
    );
  }
  lines.push(`    </footer>`);
  lines.push(`  </article>`);
  lines.push(`</li>`);
  return lines.join("\n");
}

function renderMilestone(milestone, index) {
  const number = String(index + 1).padStart(2, "0");
  const titleId = `milestone-${milestone.id}-title`;
  const descriptionId = `milestone-${milestone.id}-desc`;
  const count = milestone.items.length;
  const lines = [];
  lines.push(
    `<section class="roadmap-milestone" id="milestone-${milestone.id}" data-milestone="${milestone.id}" aria-labelledby="${titleId}"${milestone.description ? ` aria-describedby="${descriptionId}"` : ""}>`,
  );
  lines.push(`  <header class="roadmap-milestone-head">`);
  lines.push(`    <div>`);
  lines.push(
    `      <p class="roadmap-milestone-kicker">Milestone <span class="roadmap-milestone-num">${number}</span></p>`,
  );
  lines.push(`      <h2 class="roadmap-milestone-title" id="${titleId}">${escapeHtml(milestone.title)}</h2>`);
  lines.push(`    </div>`);
  lines.push(`    <p class="roadmap-milestone-count">${count} ${count === 1 ? "item" : "items"}</p>`);
  lines.push(`  </header>`);
  if (milestone.description) {
    lines.push(`  <div class="roadmap-milestone-desc" id="${descriptionId}">`);
    lines.push(indent(renderParagraphs(milestone.description), 4));
    lines.push(`  </div>`);
  }
  if (count) {
    lines.push(`  <ol class="roadmap-items">`);
    lines.push(indent(milestone.items.map(renderItem).join("\n"), 4));
    lines.push(`  </ol>`);
  } else {
    lines.push(`  <p class="roadmap-milestone-empty">No items are listed under this milestone yet.</p>`);
  }
  lines.push(`</section>`);
  return lines.join("\n");
}

function renderToolbar(items) {
  const counts = new Map(STATUSES.map((status) => [status, 0]));
  for (const item of items) counts.set(item.status, counts.get(item.status) + 1);

  const chips = [
    `      <button type="button" class="rm-filter-chip" data-filter-status="all" aria-pressed="true" aria-label="All statuses, ${items.length} ${items.length === 1 ? "item" : "items"}">All <span class="rm-count" aria-hidden="true">${items.length}</span></button>`,
  ];
  for (const status of STATUSES) {
    const count = counts.get(status);
    if (!count) continue;
    chips.push(
      `      <button type="button" class="rm-filter-chip" data-filter-status="${escapeHtml(status)}" aria-pressed="false" aria-label="${escapeHtml(status)}, ${count} ${count === 1 ? "item" : "items"}">${escapeHtml(status)} <span class="rm-count" aria-hidden="true">${count}</span></button>`,
    );
  }

  const categories = sortCategories(new Set(items.map((item) => item.category)));
  const options = [`        <option value="all">All categories</option>`];
  for (const category of categories) {
    options.push(`        <option value="${escapeHtml(category)}">${escapeHtml(category)}</option>`);
  }

  return `      <div class="roadmap-toolbar" data-roadmap-toolbar hidden>
        <div class="roadmap-filter" role="group" aria-labelledby="roadmap-status-label">
          <span class="roadmap-filter-label" id="roadmap-status-label">Status</span>
          <div class="rm-chips">
${chips.join("\n")}
          </div>
        </div>
        <div class="roadmap-filter">
          <label class="roadmap-filter-label" for="roadmap-category">Category</label>
          <select class="rm-select" id="roadmap-category" data-filter-category>
${options.join("\n")}
          </select>
        </div>
        <div class="roadmap-filter-meta">
          <p class="roadmap-filter-status" role="status" aria-live="polite" data-roadmap-count>Showing all ${items.length} ${items.length === 1 ? "item" : "items"}</p>
          <button type="button" class="rm-clear" data-roadmap-clear hidden>Clear filters</button>
        </div>
      </div>`;
}

function renderJumps(milestones) {
  const links = milestones.map((milestone) => {
    const count = milestone.items.length;
    return `        <li data-jump="${milestone.id}"><a href="#milestone-${milestone.id}">${escapeHtml(milestone.title)} <span class="rm-count" aria-hidden="true">${count}</span></a></li>`;
  });
  return `      <nav class="roadmap-jumps" aria-label="Jump to milestone" data-roadmap-jumps>
        <span class="roadmap-jumps-label">Jump to</span>
        <ul>
${links.join("\n")}
        </ul>
      </nav>`;
}

const DESCRIPTION =
  "The public roadmap for Sungrazer SSH: milestones and items from under consideration through development to release, each linked to its tracking issue.";

function renderLegend(items) {
  const counts = new Map();
  for (const item of items) counts.set(item.status, (counts.get(item.status) || 0) + 1);
  const present = STATUSES.filter((status) => counts.has(status));
  const summary = present.map((status) => `${status} ${counts.get(status)}`).join(", ");
  const bar = present.map(
    (status) =>
      `          <span data-status="${escapeHtml(status)}" style="flex-grow: ${counts.get(status)}"></span>`,
  );
  const rows = present.map(
    (status) =>
      `          <li data-status="${escapeHtml(status)}"><span class="rm-status-dot" aria-hidden="true"></span><span class="rm-legend-label">${escapeHtml(status)}</span><span class="rm-legend-count" aria-hidden="true">${counts.get(status)}</span></li>`,
  );
  return `        <aside class="roadmap-legend" data-roadmap-legend aria-labelledby="roadmap-legend-title">
          <p class="roadmap-legend-title" id="roadmap-legend-title">Items by status</p>
          <div class="rm-legend-bar" data-roadmap-legend-bar role="img" aria-label="Status distribution: ${escapeHtml(summary)}">
${bar.join("\n")}
          </div>
          <ul class="rm-legend-list" data-roadmap-legend-list>
${rows.join("\n")}
          </ul>
          <p class="roadmap-legend-foot">Closing an issue does not mean the feature has shipped.</p>
        </aside>`;
}

export function renderRoadmapPage(raw) {
  const data = validateRoadmap(raw);
  const items = data.milestones.flatMap((milestone) => milestone.items);
  const itemCount = items.length;
  const milestoneCount = data.milestones.length;
  const releasedCount = items.filter((item) => item.status === "Released").length;

  const heroActions = [
    `          <a class="btn btn-primary" href="${REPO_URL}/issues">Open issues <span class="ext" aria-hidden="true">↗</span></a>`,
  ];
  if (data.projectUrl) {
    heroActions.push(
      `          <a class="btn btn-ghost" href="${escapeHtml(data.projectUrl)}">Project board <span class="ext" aria-hidden="true">↗</span></a>`,
    );
  }
  heroActions.push(`          <a class="btn btn-ghost" href="index.html">Back to the site</a>`);

  const body = [];
  if (itemCount) {
    body.push(renderToolbar(items));
    body.push(`      <p class="roadmap-no-results" data-roadmap-no-results hidden>No roadmap items match the selected filters.</p>`);
  }
  if (data.milestones.length > 1) {
    body.push(renderJumps(data.milestones));
  }
  if (milestoneCount) {
    body.push(`      <div class="roadmap-milestones">`);
    body.push(indent(data.milestones.map((milestone, index) => renderMilestone(milestone, index)).join("\n"), 8));
    body.push(`      </div>`);
  } else {
    body.push(`      <section class="roadmap-empty" aria-labelledby="roadmap-empty-title">
        <p class="eyebrow"><span class="eyebrow-num">00</span> Coming soon</p>
        <h2 id="roadmap-empty-title">The roadmap is being prepared.</h2>
        <p>No milestones have been published yet. Check the issue tracker to see what is being discussed, or open an issue to suggest what comes next.</p>
        <div class="roadmap-actions">
          <a class="btn btn-primary" href="${REPO_URL}/issues">Open issues <span class="ext" aria-hidden="true">↗</span></a>
        </div>
      </section>`);
  }

  return `<!doctype html>
<html lang="en" class="no-js">
  <head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <title>Roadmap — Sungrazer SSH</title>
    <meta name="description" content="${DESCRIPTION}">
    <meta name="theme-color" content="#070c14">
    <meta property="og:type" content="website">
    <meta property="og:site_name" content="Sungrazer SSH">
    <meta property="og:title" content="Roadmap — Sungrazer SSH">
    <meta property="og:description" content="${DESCRIPTION}">
    <meta property="og:url" content="${ROADMAP_URL}">
    <meta property="og:image" content="${SITE_URL}/assets/media/hero.png">
    <meta name="twitter:card" content="summary_large_image">
    <link rel="canonical" href="${ROADMAP_URL}">
    <link rel="icon" href="assets/logo.svg" type="image/svg+xml">
    <link rel="preload" href="assets/fonts/inter-latin.woff2" as="font" type="font/woff2" crossorigin>
    <link rel="preload" href="assets/fonts/jetbrains-mono-latin.woff2" as="font" type="font/woff2" crossorigin>
    <link rel="stylesheet" href="styles.css">
  </head>
  <body>
    <a class="skip-link" href="#main">Skip to content</a>

${renderHeader()}

    <main id="main">
      <section class="roadmap-hero" id="top">
        <div class="roadmap-glow" aria-hidden="true"></div>
        <div class="roadmap-hero-inner${itemCount ? " has-legend" : ""}">
          <div class="roadmap-hero-copy">
            <p class="eyebrow"><span class="eyebrow-dot" aria-hidden="true"></span>Public roadmap</p>
            <h1>Where Sungrazer SSH <span class="sun-text">is heading.</span></h1>
            <p class="lede">Follow progress from the public project board between releases. Target versions are plans, not delivery dates.</p>
            <div class="roadmap-actions">
${heroActions.join("\n")}
            </div>
            <ul class="roadmap-stats" data-roadmap-stats aria-label="Roadmap at a glance">
              <li data-roadmap-stat="milestones"><strong>${milestoneCount}</strong><span>${milestoneCount === 1 ? "milestone" : "milestones"}</span></li>
              <li data-roadmap-stat="items"><strong>${itemCount}</strong><span>${itemCount === 1 ? "item" : "items"}</span></li>
              <li data-roadmap-stat="released"><strong>${releasedCount}</strong><span>released</span></li>
            </ul>
          </div>
${itemCount ? renderLegend(items) : ""}
        </div>
      </section>

      <section class="section roadmap" aria-labelledby="roadmap-heading">
        <div class="section-head">
          <p class="eyebrow"><span class="eyebrow-num">01</span> Milestones</p>
          <h2 id="roadmap-heading">The plan, item by item.</h2>
          <p class="section-note">Filter by status or category to see what is moving. Each item links to its tracking issue when one is public.</p>
        </div>

        <div class="roadmap-live" data-roadmap-live>
          <p class="roadmap-live-status" data-roadmap-live-status role="status" aria-live="polite">Showing the published snapshot while the live roadmap loads.</p>
          <div class="roadmap-live-view" data-roadmap-live-view hidden></div>
          <div class="roadmap-live-fallback" data-roadmap-fallback>
${indent(body.join("\n"), 12)}
          </div>
        </div>
      </section>
    </main>

${renderFooter()}

    <script src="app.js" defer></script>
    <script type="module" src="roadmap-live.js"></script>
    <script src="https://context7.com/widget.js" data-library="/websites/sungrazer_dev"></script>
  </body>
</html>
`;
}

/* ------------------------------------------------------------------ CLI */

const USAGE = `Usage: node site/tools/build-roadmap.mjs [--check] [--input <roadmap.json>] [--output <roadmap.html>]

Reads roadmap.json (repository root by default) and writes the static
site/roadmap.html page. With --check, writes nothing and exits 1 when the
committed page does not match a fresh render of roadmap.json.`;

function parseArgs(argv) {
  const options = { check: false, input: DEFAULT_INPUT, output: DEFAULT_OUTPUT, help: false };
  for (let index = 0; index < argv.length; index += 1) {
    const arg = argv[index];
    if (arg === "--check") options.check = true;
    else if (arg === "--help" || arg === "-h") options.help = true;
    else if (arg === "--input" || arg === "--output") {
      const value = argv[index + 1];
      if (!value || value.startsWith("--")) throw new Error(`${arg} needs a path`);
      options[arg.slice(2)] = resolve(value);
      index += 1;
    } else {
      throw new Error(`Unknown argument: ${arg}`);
    }
  }
  return options;
}

const displayPath = (path) => {
  const rel = relative(process.cwd(), path);
  return rel && !rel.startsWith("..") ? rel : path;
};

function main(argv) {
  let options;
  try {
    options = parseArgs(argv);
  } catch (error) {
    console.error(error.message);
    return 1;
  }
  if (options.help) {
    console.log(USAGE);
    return 0;
  }

  let raw;
  try {
    raw = readFileSync(options.input, "utf8");
  } catch (error) {
    console.error(`Could not read ${displayPath(options.input)}: ${error.message}`);
    return 1;
  }

  let data;
  try {
    data = JSON.parse(raw);
  } catch (error) {
    console.error(`${displayPath(options.input)} is not valid JSON: ${error.message}`);
    return 1;
  }

  let html;
  try {
    html = renderRoadmapPage(data);
  } catch (error) {
    if (error instanceof RoadmapDataError) {
      console.error(
        `${displayPath(options.input)} is not valid:\n${error.problems.map((problem) => `  - ${problem}`).join("\n")}`,
      );
      return 1;
    }
    throw error;
  }

  if (options.check) {
    if (!existsSync(options.output)) {
      console.error(
        `${displayPath(options.output)} is missing; run \`node site/tools/build-roadmap.mjs\` to generate it from ${displayPath(options.input)}`,
      );
      return 1;
    }
    const current = readFileSync(options.output, "utf8").replaceAll("\r\n", "\n");
    if (current !== html) {
      console.error(
        `${displayPath(options.output)} is out of date with ${displayPath(options.input)}; run \`node site/tools/build-roadmap.mjs\` and commit the result`,
      );
      return 1;
    }
    console.log(`${displayPath(options.output)} is up to date with ${displayPath(options.input)}`);
    return 0;
  }

  mkdirSync(dirname(options.output), { recursive: true });
  writeFileSync(options.output, html);
  const itemCount = data.milestones.reduce((total, milestone) => total + milestone.items.length, 0);
  console.log(
    `Wrote ${displayPath(options.output)} (${data.milestones.length} milestones, ${itemCount} items) from ${displayPath(options.input)}`,
  );
  return 0;
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  process.exitCode = main(process.argv.slice(2));
}
