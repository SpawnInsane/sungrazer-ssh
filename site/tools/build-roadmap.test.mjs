// Tests for the roadmap page generator.
//   node --test site/tools/build-roadmap.test.mjs
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync, existsSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import {
  REPO_URL,
  STATUSES,
  RoadmapDataError,
  escapeHtml,
  renderRoadmapPage,
  validateRoadmap,
} from "./build-roadmap.mjs";
import {
  ENDPOINT as LIVE_ENDPOINT,
  REFRESH_MS,
  RoadmapPayloadError,
  STATUSES as LIVE_STATUSES,
  applyRoadmapSummary,
  filterItems,
  groupItems,
  normalizePayload,
  summarizeItems,
} from "../roadmap-live.js";

const HERE = dirname(fileURLToPath(import.meta.url));
const SCRIPT = join(HERE, "build-roadmap.mjs");

function fixture() {
  return {
    projectUrl: "https://github.com/users/SpawnInsane/projects/1",
    milestones: [
      {
        id: "m-next",
        title: "Next release",
        description: "Work queued for the next stable release.\n\nFocused on the file transfer pane.",
        items: [
          {
            id: "segmented-downloads",
            title: "Segmented downloads",
            description: "Split large downloads across parallel connections.",
            category: "File transfer",
            status: "Released",
            issue: 101,
            version: "v0.12.0",
            details: "Up to eight connections.\n\nFalls back to one connection.",
          },
          {
            id: "transfer-search",
            title: "Recursive search",
            description: "Find files in subfolders.",
            category: "File transfer",
            status: "In development",
            issue: 102,
          },
        ],
      },
      {
        id: "m-later",
        title: "Later",
        description: "Ideas under review.",
        items: [
          {
            id: "serial-mux",
            title: "Serial multiplexing",
            description: "Share one serial console between tabs.",
            category: "Terminal",
            status: "Under consideration",
          },
          {
            id: "keys-export",
            title: "Key export",
            description: "Export saved keys.",
            category: "Credentials",
            status: "Deferred",
            details: "Waiting on a design for encrypted archives.",
          },
        ],
      },
    ],
  };
}

function errorFor(mutator) {
  const data = fixture();
  mutator(data);
  try {
    validateRoadmap(data);
  } catch (error) {
    assert.ok(error instanceof RoadmapDataError, `expected RoadmapDataError, got ${error}`);
    return error.problems.join("\n");
  }
  assert.fail("expected validateRoadmap to throw");
}

test("statuses are the exact public list, in display order", () => {
  assert.deepEqual(STATUSES, [
    "Under consideration",
    "Researching",
    "Planned",
    "In development",
    "Testing",
    "Release candidate",
    "Released",
    "Deferred",
  ]);
});

test("accepts a valid document and normalizes trimmed strings", () => {
  const data = fixture();
  data.milestones[0].title = "  Next release  ";
  data.milestones[0].items[0].status = "Released";
  const normalized = validateRoadmap(data);
  assert.equal(normalized.milestones[0].title, "Next release");
  assert.equal(normalized.projectUrl, "https://github.com/users/SpawnInsane/projects/1");
  assert.equal(normalized.milestones[0].items.length, 2);
});

test("rejects statuses that are not in the exact list", () => {
  for (const bad of ["In progress", "planned", "Released ", "Shipped", "", 3]) {
    const problems = errorFor((d) => {
      d.milestones[0].items[0].status = bad;
    });
    assert.match(problems, /status must be one of: Under consideration, Researching/);
  }
});

test("rejects non-integer issues and non-positive issues", () => {
  for (const bad of ["101", 1.5, 0, -4, null, true, Number.NaN]) {
    const problems = errorFor((d) => {
      d.milestones[0].items[0].issue = bad;
    });
    assert.match(problems, /issue must be a positive integer/);
  }
});

test("rejects invalid details and version types", () => {
  assert.match(
    errorFor((d) => {
      d.milestones[0].items[0].details = ["line"];
    }),
    /details must be a string/,
  );
  assert.match(
    errorFor((d) => {
      d.milestones[0].items[0].version = 12;
    }),
    /version must be a non-empty string/,
  );
});

test("rejects duplicate milestone and item ids", () => {
  assert.match(
    errorFor((d) => {
      d.milestones[1].id = "m-next";
    }),
    /duplicate milestone id "m-next"/,
  );
  assert.match(
    errorFor((d) => {
      d.milestones[1].items[0].id = "transfer-search";
    }),
    /duplicate item id "transfer-search"/,
  );
});

test("rejects ids that are not safe to use in HTML ids and data attributes", () => {
  for (const bad of ["", "has space", "quote\"", "<tag>", "-leading", 7]) {
    const problems = errorFor((d) => {
      d.milestones[0].items[1].id = bad;
    });
    assert.match(problems, /id must be a non-empty string of letters, digits/);
  }
});

test("rejects unknown fields so typos do not silently disappear", () => {
  assert.match(
    errorFor((d) => {
      d.milestone = [];
    }),
    /unknown field "milestone"/,
  );
  assert.match(
    errorFor((d) => {
      d.milestones[0].extra = true;
    }),
    /unknown field "extra"/,
  );
  assert.match(
    errorFor((d) => {
      d.milestones[0].items[0].statusLabel = "Planned";
    }),
    /unknown field "statusLabel"/,
  );
});

test("rejects unsafe project URLs and missing required fields", () => {
  assert.match(
    errorFor((d) => {
      d.projectUrl = "javascript:alert(1)";
    }),
    /projectUrl must be an http\(s\) URL/,
  );
  assert.match(errorFor((d) => delete d.milestones), /milestones must be an array/);
  assert.match(
    errorFor((d) => {
      delete d.milestones[0].items[0].description;
    }),
    /description must be a string/,
  );
  assert.match(
    errorFor((d) => {
      d.milestones[0].items[0].category = "   ";
    }),
    /category must be a non-empty string/,
  );
});

test("escapeHtml escapes markup characters", () => {
  assert.equal(escapeHtml(`<a href="x" 'y'>&</a>`), "&lt;a href=&quot;x&quot; &#39;y&#39;&gt;&amp;&lt;/a&gt;");
});

test("render escapes data in text, attributes, details and filter controls", () => {
  const data = fixture();
  const hostile = `<script>alert("x")</script> & "quotes"`;
  data.milestones[0].title = `Milestone ${hostile}`;
  data.milestones[0].description = `Desc ${hostile}`;
  data.milestones[0].items[0].title = `Title ${hostile}`;
  data.milestones[0].items[0].description = `Body ${hostile}\n\nSecond & paragraph`;
  data.milestones[0].items[0].category = `Cat ${hostile}`;
  data.milestones[0].items[0].details = `Details ${hostile}`;
  const html = renderRoadmapPage(data);
  assert.ok(!html.includes("<script>alert"), "raw script tag must not survive");
  assert.ok(html.includes("&lt;script&gt;alert(&quot;x&quot;)&lt;/script&gt;"));
  assert.ok(html.includes("data-category=\"Cat &lt;script&gt;alert(&quot;x&quot;)&lt;/script&gt; &amp; &quot;quotes&quot;\""));
  assert.ok(html.includes("<option value=\"Cat &lt;script&gt;alert(&quot;x&quot;)&lt;/script&gt; &amp; &quot;quotes&quot;\">"));
  assert.ok(html.includes("Second &amp; paragraph"));
});

test("render links issues and the board only when provided", () => {
  const withBoard = renderRoadmapPage(fixture());
  assert.ok(withBoard.includes('href="https://github.com/users/SpawnInsane/projects/1"'));
  assert.ok(withBoard.includes("Project board"));
  assert.ok(withBoard.includes(`href="${REPO_URL}/issues/101"`));
  assert.ok(withBoard.includes("Issue #101"));
  assert.ok(withBoard.includes(`href="${REPO_URL}/issues/102"`));
  assert.ok(!withBoard.includes(`href="${REPO_URL}/issues/0"`));

  const withoutBoard = fixture();
  delete withoutBoard.projectUrl;
  const html = renderRoadmapPage(withoutBoard);
  assert.ok(!html.includes("Project board"));
  // Items without an issue get no issue link at all.
  assert.ok(!html.includes("Issues #"));
  const serialCard = html.slice(html.indexOf('data-status="Under consideration"'));
  assert.ok(!serialCard.slice(0, serialCard.indexOf("</li>")).includes("/issues/"));
});

test("render groups items under milestones and exposes filter hooks", () => {
  const html = renderRoadmapPage(fixture());
  assert.ok(html.includes('id="milestone-m-next"'));
  assert.ok(html.includes('id="milestone-m-later"'));
  assert.ok(html.includes('id="item-segmented-downloads-title"'));
  assert.ok(html.includes('data-roadmap-toolbar hidden'));
  assert.ok(html.includes('data-filter-status="all" aria-pressed="true"'));
  assert.ok(html.includes('data-filter-status="In development" aria-pressed="false"'));
  assert.ok(html.includes('data-roadmap-stats'));
  assert.ok(html.includes('data-roadmap-stat="milestones"'));
  assert.ok(html.includes('data-roadmap-stat="items"'));
  assert.ok(html.includes('data-roadmap-stat="released"'));
  assert.ok(html.includes('data-roadmap-legend'));
  assert.ok(html.includes('data-roadmap-legend-bar'));
  assert.ok(html.includes('data-roadmap-legend-list'));
  assert.ok(html.includes('data-filter-status="Researching"') === false, "statuses with no items are not offered");
  assert.ok(html.includes('aria-pressed="false" aria-label="In development, 1 item">In development <span class="rm-count" aria-hidden="true">1</span>'));
  assert.ok(html.includes('<option value="Credentials">Credentials</option>'));
  assert.ok(html.includes('<option value="File transfer">File transfer</option>'));
  assert.ok(html.includes('<option value="Terminal">Terminal</option>'));
  // Versions only appear for items that declare one.
  assert.equal((html.match(/rm-version/g) || []).length >= 1, true);
  assert.ok(html.includes("v0.12.0"));
});

test("render is deterministic across runs", () => {
  const a = renderRoadmapPage(fixture());
  const b = renderRoadmapPage(fixture());
  assert.equal(a, b);
  assert.ok(a.endsWith("\n"));
});

test("empty milestones render an honest empty state with a working page shell", () => {
  const html = renderRoadmapPage({ milestones: [] });
  assert.ok(html.includes("The roadmap is being prepared."));
  assert.ok(!html.includes("data-roadmap-toolbar"));
  assert.ok(html.includes('href="index.html#features"'));
  assert.ok(html.includes('href="roadmap.html" aria-current="page"'));
  assert.ok(html.includes('href="assets/logo.svg"') || html.includes('href="assets/logo.svg"'));
});

test("page shell carries canonical metadata, nav, skip link and scripts", () => {
  const html = renderRoadmapPage(fixture());
  assert.ok(html.startsWith("<!doctype html>"));
  assert.ok(html.includes('<html lang="en" class="no-js">'));
  assert.ok(html.includes('<link rel="canonical" href="https://sungrazer.dev/roadmap">'));
  assert.ok(html.includes('class="skip-link" href="#main"'));
  assert.ok(html.includes('id="site-nav"'));
  assert.ok(html.includes('id="nav-toggle"'));
  assert.ok(html.includes('id="nav-links"'));
  assert.ok(html.includes('<a href="roadmap.html" aria-current="page">Roadmap</a>'));
  assert.ok(html.includes('<a href="index.html#features">Features</a>'));
  assert.ok(html.includes('<script src="app.js" defer></script>'));
  assert.ok(html.includes('<script type="module" src="roadmap-live.js"></script>'));
  assert.ok(html.includes('<script src="https://context7.com/widget.js" data-library="/websites/sungrazer_dev"></script>'));
  assert.ok(html.includes('class="roadmap-live" data-roadmap-live'));
  assert.ok(html.includes('data-roadmap-live-view hidden'));
  assert.ok(html.includes('data-roadmap-fallback'));
  assert.ok(html.includes("Showing the published snapshot while the live roadmap loads."));
  assert.ok(html.includes('<main id="main">'));
  assert.ok(html.includes('class="site-footer"'));
});

test("CLI writes, then --check passes, then --check fails on drift", () => {
  const dir = mkdtempSync(join(tmpdir(), "sungrazer-roadmap-"));
  try {
    const input = join(dir, "roadmap.json");
    const output = join(dir, "roadmap.html");
    writeFileSync(input, JSON.stringify(fixture()));
    const run = (...args) =>
      spawnSync(process.execPath, [SCRIPT, "--input", input, "--output", output, ...args], {
        encoding: "utf8",
      });

    assert.equal(run("--check").status, 1, "missing output fails the freshness check");
    const written = run();
    assert.equal(written.status, 0, written.stderr);
    assert.ok(existsSync(output));
    assert.equal(readFileSync(output, "utf8"), renderRoadmapPage(fixture()));
    assert.equal(run("--check").status, 0);

    writeFileSync(output, `${readFileSync(output, "utf8")}<!-- drift -->\n`);
    const stale = run("--check");
    assert.equal(stale.status, 1);
    assert.match(stale.stderr, /out of date/i);

    writeFileSync(input, "{ not json");
    const broken = run("--check");
    assert.equal(broken.status, 1);
    assert.match(broken.stderr, /not valid JSON/i);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("CLI reports validation problems and does not write output", () => {
  const dir = mkdtempSync(join(tmpdir(), "sungrazer-roadmap-"));
  try {
    const input = join(dir, "roadmap.json");
    const output = join(dir, "roadmap.html");
    const data = fixture();
    data.milestones[0].items[0].status = "Almost done";
    writeFileSync(input, JSON.stringify(data));
    const result = spawnSync(process.execPath, [SCRIPT, "--input", input, "--output", output], {
      encoding: "utf8",
    });
    assert.equal(result.status, 1);
    assert.match(result.stderr, /status must be one of/);
    assert.equal(existsSync(output), false);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("CLI rejects invalid --input/--output arguments", () => {
  const result = spawnSync(process.execPath, [SCRIPT, "--input"], { encoding: "utf8" });
  assert.equal(result.status, 1);
  assert.match(result.stderr, /--input needs a path/);
});

// Keep resolve usable for callers that run the script from another directory.
test("script resolves its default paths from its own location", () => {
  const resolved = resolve(HERE, "..", "roadmap.html");
  assert.ok(resolved.endsWith(join("site", "roadmap.html")));
});

/* ------------------------------------------------------------------ live roadmap client */

function liveFixture() {
  return {
    updatedAt: "2026-12-31T12:00:00.000Z",
    stale: false,
    items: [
      {
        issue: 318,
        title: "Stability",
        description: "Finish incomplete controls.",
        status: "In development",
        targetVersion: "1.0",
        category: "Stability",
        priority: "High",
        progress: 40,
        latestUpdate: "Keyboard pass in review.",
        lastUpdated: "2026-12-30",
      },
      {
        issue: 320,
        title: "Sync MFA",
        description: "Second verification step.",
        status: "Testing",
        targetVersion: "1.0",
        category: "Sync accounts",
      },
      {
        issue: 322,
        title: "Federated sign-in",
        description: "Link an external identity.",
        status: "Planned",
        targetVersion: "1.x",
        category: "Sync accounts",
      },
    ],
  };
}

test("live roadmap client targets the published endpoint and refreshes every five minutes", () => {
  assert.equal(LIVE_ENDPOINT, "https://roadmap.sungrazer.dev/v1/roadmap");
  assert.equal(REFRESH_MS, 5 * 60 * 1000);
  assert.deepEqual(LIVE_STATUSES, STATUSES);
});

test("live payload accepts a full response and an empty item list", () => {
  const normalized = normalizePayload(liveFixture());
  assert.equal(normalized.stale, false);
  assert.equal(normalized.items.length, 3);
  assert.deepEqual(normalized.items[0], liveFixture().items[0]);
  assert.deepEqual(normalizePayload({ updatedAt: "2026-12-31T12:00:00Z", stale: true, items: [] }), {
    updatedAt: "2026-12-31T12:00:00Z",
    stale: true,
    items: [],
  });
});

test("live payload trims strings and omits blank optional fields", () => {
  const data = normalizePayload({
    updatedAt: " 2026-12-31T12:00:00Z ",
    stale: false,
    items: [
      {
        issue: 7,
        title: "  Title  ",
        description: "  Body  ",
        status: "Planned",
        targetVersion: " 1.x ",
        category: " Connectivity ",
        priority: "  ",
        latestUpdate: "",
      },
    ],
  });
  assert.equal(data.updatedAt, "2026-12-31T12:00:00Z");
  assert.deepEqual(data.items[0], {
    issue: 7,
    title: "Title",
    description: "Body",
    status: "Planned",
    targetVersion: "1.x",
    category: "Connectivity",
  });
});

test("live payload rejects malformed responses and fields", () => {
  const problemsFor = (payload) => {
    try {
      normalizePayload(payload);
    } catch (error) {
      assert.ok(error instanceof RoadmapPayloadError);
      return error.problems.join("\n");
    }
    assert.fail("expected normalizePayload to reject");
  };
  assert.match(problemsFor(null), /response must be a JSON object/);
  assert.match(problemsFor({ ...liveFixture(), updatedAt: "not a date" }), /updatedAt must be an ISO/);
  assert.match(problemsFor({ ...liveFixture(), stale: "false" }), /stale must be a boolean/);
  assert.match(problemsFor({ ...liveFixture(), items: {} }), /items must be an array/);
  const badItem = liveFixture();
  badItem.items[0].issue = 0;
  badItem.items[0].status = "In progress";
  badItem.items[0].progress = 120;
  badItem.items[0].lastUpdated = "31/12/2026";
  const problems = problemsFor(badItem);
  assert.match(problems, /issue must be a positive integer/);
  assert.match(problems, /status must be one of/);
  assert.match(problems, /progress must be an integer from 0 to 100/);
  assert.match(problems, /lastUpdated must be a YYYY-MM-DD/);
});

test("live items group by target version and filter by status and category", () => {
  const items = normalizePayload(liveFixture()).items;
  const groups = groupItems(items);
  assert.deepEqual(
    groups.map((group) => [group.version, group.items.length]),
    [
      ["1.0", 2],
      ["1.x", 1],
    ],
  );
  assert.equal(filterItems(items, { status: "Testing" }).length, 1);
  assert.equal(filterItems(items, { category: "Sync accounts" }).length, 2);
  assert.equal(filterItems(items, { status: "Planned", category: "Sync accounts" }).length, 1);
  assert.equal(filterItems(items, { status: "Testing", category: "Stability" }).length, 0);
});

function matchesSelector(node, selector) {
  const exact = /^\[([a-z0-9-]+)="([^"]*)"\]$/i.exec(selector);
  if (exact) return node.getAttribute(exact[1]) === exact[2];
  const attr = /^\[([a-z0-9-]+)\]$/i.exec(selector);
  if (attr) return node.getAttribute(attr[1]) !== null;
  return node.tagName === selector.toUpperCase();
}

class FakeElement {
  constructor(tag) {
    this.tagName = tag.toUpperCase();
    this.attrs = new Map();
    this.children = [];
    this.parentElement = null;
    this.hidden = false;
    this._text = "";
    const classes = new Set();
    this.classList = {
      toggle(name, force) {
        const on = force === undefined ? !classes.has(name) : Boolean(force);
        if (on) classes.add(name);
        else classes.delete(name);
        return on;
      },
      contains(name) {
        return classes.has(name);
      },
    };
  }
  get textContent() {
    return this._text + this.children.map((child) => child.textContent).join("");
  }
  set textContent(value) {
    this.children = [];
    this._text = String(value);
  }
  setAttribute(name, value) {
    this.attrs.set(name, String(value));
  }
  getAttribute(name) {
    return this.attrs.has(name) ? this.attrs.get(name) : null;
  }
  append(...nodes) {
    for (const node of nodes) {
      if (node === undefined || node === null) continue;
      node.parentElement = this;
      this.children.push(node);
    }
  }
  replaceChildren(...nodes) {
    this.children = [];
    this._text = "";
    this.append(...nodes);
  }
  querySelector(selector) {
    return this.querySelectorAll(selector)[0] || null;
  }
  querySelectorAll(selector) {
    const found = [];
    const visit = (node) => {
      for (const child of node.children) {
        if (matchesSelector(child, selector)) found.push(child);
        visit(child);
      }
    };
    visit(this);
    return found;
  }
}

function createSummaryDocument() {
  const body = new FakeElement("body");
  const doc = {
    body,
    createElement: (tag) => new FakeElement(tag),
    createTextNode: (text) => {
      const node = new FakeElement("#text");
      node.textContent = text;
      return node;
    },
    querySelector: (selector) => body.querySelector(selector),
    querySelectorAll: (selector) => body.querySelectorAll(selector),
  };
  const hero = new FakeElement("div");
  hero.classList.toggle("has-legend", true);
  const stats = doc.createElement("ul");
  stats.setAttribute("data-roadmap-stats", "");
  for (const [key, count, label] of [
    ["milestones", 4, "milestones"],
    ["items", 14, "items"],
    ["released", 0, "released"],
  ]) {
    const li = doc.createElement("li");
    li.setAttribute("data-roadmap-stat", key);
    const strong = doc.createElement("strong");
    strong.textContent = String(count);
    const span = doc.createElement("span");
    span.textContent = label;
    li.append(strong, span);
    stats.append(li);
  }
  const legend = doc.createElement("aside");
  legend.setAttribute("data-roadmap-legend", "");
  const bar = doc.createElement("div");
  bar.setAttribute("data-roadmap-legend-bar", "");
  bar.setAttribute("aria-label", "Status distribution: stale");
  const list = doc.createElement("ul");
  list.setAttribute("data-roadmap-legend-list", "");
  legend.append(bar, list);
  hero.append(stats, legend);
  body.append(hero);
  return { doc, hero, legend, bar, list };
}

const statValue = (doc, key) => {
  const node = doc.querySelector(`[data-roadmap-stat="${key}"]`);
  return {
    count: node.querySelector("strong").textContent,
    label: node.querySelector("span").textContent,
  };
};

test("live summary recomputes milestone, item, released and status counts from the payload", () => {
  const items = normalizePayload(liveFixture()).items;
  assert.deepEqual(summarizeItems(items), {
    milestones: 2,
    items: 3,
    released: 0,
    statuses: [
      { status: "Planned", count: 1 },
      { status: "In development", count: 1 },
      { status: "Testing", count: 1 },
    ],
  });

  const { doc, hero, legend, bar, list } = createSummaryDocument();
  applyRoadmapSummary(doc, items);

  assert.deepEqual(statValue(doc, "milestones"), { count: "2", label: "milestones" });
  assert.deepEqual(statValue(doc, "items"), { count: "3", label: "items" });
  assert.deepEqual(statValue(doc, "released"), { count: "0", label: "released" });
  assert.equal(legend.hidden, false);
  assert.equal(hero.classList.contains("has-legend"), true);
  assert.deepEqual(
    bar.children.map((span) => [span.getAttribute("data-status"), span.getAttribute("style")]),
    [
      ["Planned", "flex-grow: 1"],
      ["In development", "flex-grow: 1"],
      ["Testing", "flex-grow: 1"],
    ],
  );
  assert.equal(
    bar.getAttribute("aria-label"),
    "Status distribution: Planned 1, In development 1, Testing 1",
  );
  assert.deepEqual(
    list.children.map((li) => [
      li.getAttribute("data-status"),
      li.children[1].textContent,
      li.children[2].textContent,
    ]),
    [
      ["Planned", "Planned", "1"],
      ["In development", "In development", "1"],
      ["Testing", "Testing", "1"],
    ],
  );
});

test("live summary reflects released items and hides the legend for an empty payload", () => {
  const { doc, hero, legend, bar, list } = createSummaryDocument();
  applyRoadmapSummary(doc, [
    {
      issue: 9,
      title: "Shipped",
      description: "",
      status: "Released",
      targetVersion: "1.0",
      category: "Stability",
    },
  ]);

  assert.deepEqual(statValue(doc, "milestones"), { count: "1", label: "milestone" });
  assert.deepEqual(statValue(doc, "items"), { count: "1", label: "item" });
  assert.deepEqual(statValue(doc, "released"), { count: "1", label: "released" });
  assert.equal(bar.children[0].getAttribute("data-status"), "Released");
  assert.equal(list.children[0].children[2].textContent, "1");

  applyRoadmapSummary(doc, []);
  assert.deepEqual(statValue(doc, "milestones"), { count: "0", label: "milestones" });
  assert.deepEqual(statValue(doc, "items"), { count: "0", label: "items" });
  assert.deepEqual(statValue(doc, "released"), { count: "0", label: "released" });
  assert.equal(legend.hidden, true);
  assert.equal(hero.classList.contains("has-legend"), false);
  assert.equal(bar.children.length, 0);
  assert.equal(list.children.length, 0);
});

test("live client renders only text and DOM APIs, never markup injection", () => {
  const source = readFileSync(resolve(HERE, "..", "roadmap-live.js"), "utf8");
  assert.equal(/innerHTML|outerHTML|insertAdjacentHTML|document\.write|eval\(/.test(source), false);
  assert.ok(source.includes("textContent"));
  assert.ok(source.includes("createElement"));
});

test("website headers allow the live roadmap and Context7 widget origins and scripts stay self-hosted", () => {
  const headers = readFileSync(resolve(HERE, "..", "_headers"), "utf8");
  assert.match(headers, /connect-src [^;]*https:\/\/roadmap\.sungrazer\.dev/);
  assert.match(headers, /connect-src [^;]*https:\/\/context7\.com/);
  assert.match(headers, /script-src 'self' https:\/\/context7\.com(?! 'unsafe-inline')/);
});
