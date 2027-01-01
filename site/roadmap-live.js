/* Sungrazer SSH — shared live roadmap client for the website and docs site. */
export const ENDPOINT = "https://roadmap.sungrazer.dev/v1/roadmap";
export const REFRESH_MS = 5 * 60 * 1000;
export const REPO_URL = "https://github.com/SpawnInsane/sungrazer-ssh";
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

const STATUS_SET = new Set(STATUSES);
const DATE_PATTERN = /^\d{4}-\d{2}-\d{2}$/;

export class RoadmapPayloadError extends Error {
  constructor(problems) {
    super(`Invalid live roadmap response:\n${problems.map((problem) => `  - ${problem}`).join("\n")}`);
    this.name = "RoadmapPayloadError";
    this.problems = problems;
  }
}

const isPlainObject = (value) => value !== null && typeof value === "object" && !Array.isArray(value);

function readRequiredString(value, name, problems, { nonEmpty = true } = {}) {
  if (typeof value !== "string") {
    problems.push(`${name} must be a string`);
    return undefined;
  }
  const trimmed = value.trim();
  if (nonEmpty && !trimmed) {
    problems.push(`${name} must be a non-empty string`);
    return undefined;
  }
  return trimmed;
}

function readOptionalString(value, name, problems) {
  if (value === undefined || value === null) return undefined;
  if (typeof value !== "string") {
    problems.push(`${name} must be a string when present`);
    return undefined;
  }
  const trimmed = value.trim();
  return trimmed || undefined;
}

export function normalizePayload(payload) {
  if (!isPlainObject(payload)) {
    throw new RoadmapPayloadError(["response must be a JSON object"]);
  }
  const problems = [];

  let updatedAt;
  if (typeof payload.updatedAt !== "string" || !payload.updatedAt.trim()) {
    problems.push("updatedAt must be an ISO timestamp string");
  } else if (Number.isNaN(Date.parse(payload.updatedAt.trim()))) {
    problems.push("updatedAt must be an ISO timestamp string");
  } else {
    updatedAt = payload.updatedAt.trim();
  }

  if (typeof payload.stale !== "boolean") {
    problems.push("stale must be a boolean");
  }

  if (!Array.isArray(payload.items)) {
    problems.push("items must be an array");
  }

  const items = [];
  if (Array.isArray(payload.items)) {
    payload.items.forEach((raw, index) => {
      const path = `items[${index}]`;
      if (!isPlainObject(raw)) {
        problems.push(`${path} must be an object`);
        return;
      }

      const before = problems.length;
      const issue = raw.issue;
      if (!Number.isSafeInteger(issue) || issue <= 0) {
        problems.push(`${path}.issue must be a positive integer`);
      }
      const title = readRequiredString(raw.title, `${path}.title`, problems);
      const description = readRequiredString(raw.description, `${path}.description`, problems, {
        nonEmpty: false,
      });
      let status;
      if (typeof raw.status !== "string" || !STATUS_SET.has(raw.status)) {
        problems.push(`${path}.status must be one of: ${STATUSES.join(", ")}`);
      } else {
        status = raw.status;
      }
      const targetVersion = readRequiredString(raw.targetVersion, `${path}.targetVersion`, problems);
      const category = readRequiredString(raw.category, `${path}.category`, problems);

      const priority = readOptionalString(raw.priority, `${path}.priority`, problems);

      let progress;
      if (raw.progress !== undefined && raw.progress !== null) {
        if (!Number.isSafeInteger(raw.progress) || raw.progress < 0 || raw.progress > 100) {
          problems.push(`${path}.progress must be an integer from 0 to 100`);
        } else {
          progress = raw.progress;
        }
      }

      const latestUpdate = readOptionalString(raw.latestUpdate, `${path}.latestUpdate`, problems);

      let lastUpdated;
      if (raw.lastUpdated !== undefined && raw.lastUpdated !== null) {
        if (typeof raw.lastUpdated !== "string" || !DATE_PATTERN.test(raw.lastUpdated.trim())) {
          problems.push(`${path}.lastUpdated must be a YYYY-MM-DD date string`);
        } else {
          lastUpdated = raw.lastUpdated.trim();
        }
      }

      if (problems.length !== before) return;
      items.push({
        issue,
        title,
        description,
        status,
        targetVersion,
        category,
        ...(priority ? { priority } : {}),
        ...(progress !== undefined ? { progress } : {}),
        ...(latestUpdate ? { latestUpdate } : {}),
        ...(lastUpdated ? { lastUpdated } : {}),
      });
    });
  }

  if (problems.length) throw new RoadmapPayloadError(problems);
  return { updatedAt, stale: payload.stale, items };
}

export function groupItems(items) {
  const groups = new Map();
  for (const item of items) {
    if (!groups.has(item.targetVersion)) groups.set(item.targetVersion, []);
    groups.get(item.targetVersion).push(item);
  }
  return Array.from(groups, ([version, groupItems]) => ({ version, items: groupItems }));
}

export function filterItems(items, { status = "all", category = "all" } = {}) {
  return items.filter(
    (item) =>
      (status === "all" || item.status === status) &&
      (category === "all" || item.category === category),
  );
}

function countStatuses(items) {
  const counts = new Map();
  for (const item of items) counts.set(item.status, (counts.get(item.status) || 0) + 1);
  return counts;
}

export function summarizeItems(items) {
  const counts = countStatuses(items);
  return {
    milestones: groupItems(items).length,
    items: items.length,
    released: counts.get("Released") || 0,
    statuses: STATUSES.filter((status) => counts.has(status)).map((status) => ({
      status,
      count: counts.get(status),
    })),
  };
}

/* ------------------------------------------------------------------ DOM */

const element = (doc, tag, options = {}) => {
  const node = doc.createElement(tag);
  if (options.className) node.className = options.className;
  if (options.text !== undefined) node.textContent = options.text;
  if (options.attrs) {
    for (const [name, value] of Object.entries(options.attrs)) {
      if (value === undefined || value === null || value === false) continue;
      node.setAttribute(name, value === true ? "" : String(value));
    }
  }
  if (options.children) {
    for (const child of options.children) {
      if (child !== undefined && child !== null) node.append(child);
    }
  }
  return node;
};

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

const SUMMARY_LABELS = {
  milestones: ["milestone", "milestones"],
  items: ["item", "items"],
  released: ["released", "released"],
};

export function applyRoadmapSummary(doc, items) {
  if (!doc || typeof doc.querySelectorAll !== "function") return;
  const summary = summarizeItems(items);
  const values = {
    milestones: summary.milestones,
    items: summary.items,
    released: summary.released,
  };
  for (const node of doc.querySelectorAll("[data-roadmap-stat]")) {
    const key = node.getAttribute("data-roadmap-stat");
    if (!(key in values)) continue;
    const strong = node.querySelector("strong");
    if (strong) strong.textContent = String(values[key]);
    const label = node.querySelector("span");
    const labels = SUMMARY_LABELS[key];
    if (label) label.textContent = values[key] === 1 ? labels[0] : labels[1];
  }

  const legend = doc.querySelector("[data-roadmap-legend]");
  if (!legend) return;
  const hasItems = summary.items > 0;
  legend.hidden = !hasItems;
  if (legend.parentElement?.classList) {
    legend.parentElement.classList.toggle("has-legend", hasItems);
  }

  const bar = legend.querySelector("[data-roadmap-legend-bar]");
  if (bar) {
    bar.setAttribute(
      "aria-label",
      `Status distribution: ${summary.statuses
        .map(({ status, count }) => `${status} ${count}`)
        .join(", ")}`,
    );
    bar.replaceChildren(
      ...summary.statuses.map(({ status, count }) =>
        element(doc, "span", {
          attrs: { "data-status": status, style: `flex-grow: ${count}` },
        }),
      ),
    );
  }

  const list = legend.querySelector("[data-roadmap-legend-list]");
  if (list) {
    list.replaceChildren(
      ...summary.statuses.map(({ status, count }) =>
        element(doc, "li", {
          attrs: { "data-status": status },
          children: [
            element(doc, "span", { className: "rm-status-dot", attrs: { "aria-hidden": "true" } }),
            element(doc, "span", { className: "rm-legend-label", text: status }),
            element(doc, "span", {
              className: "rm-legend-count",
              text: String(count),
              attrs: { "aria-hidden": "true" },
            }),
          ],
        }),
      ),
    );
  }
}

const itemCountLabel = (count) => `${count} item${count === 1 ? "" : "s"}`;

function formatUpdatedAt(value) {
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return value;
  try {
    return date.toLocaleString(undefined, { dateStyle: "medium", timeStyle: "short" });
  } catch {
    return date.toISOString().replace("T", " ").slice(0, 16) + " UTC";
  }
}

function readUrlState(win, statuses, categories) {
  const state = { status: "all", category: "all" };
  try {
    const params = new URLSearchParams(win.location.search);
    const requestedStatus = params.get("status");
    const requestedCategory = params.get("category");
    if (requestedStatus && statuses.has(requestedStatus)) state.status = requestedStatus;
    if (requestedCategory && categories.has(requestedCategory)) state.category = requestedCategory;
  } catch {
    /* ignore unreadable query strings */
  }
  return state;
}

function writeUrlState(win, state) {
  try {
    const params = new URLSearchParams(win.location.search);
    if (state.status === "all") params.delete("status");
    else params.set("status", state.status);
    if (state.category === "all") params.delete("category");
    else params.set("category", state.category);
    const query = params.toString();
    win.history.replaceState(
      null,
      "",
      `${win.location.pathname}${query ? `?${query}` : ""}${win.location.hash}`,
    );
  } catch {
    /* history can be unavailable on file:// or sandboxed frames */
  }
}

export function createFilterController(root, { win = window, initialState } = {}) {
  const toolbar = root.querySelector("[data-roadmap-toolbar]");
  if (!toolbar) return null;
  const chips = Array.from(toolbar.querySelectorAll("[data-filter-status]"));
  const select = toolbar.querySelector("[data-filter-category]");
  const countLabel = toolbar.querySelector("[data-roadmap-count]");
  const clearButton = toolbar.querySelector("[data-roadmap-clear]");
  const noResults = root.querySelector("[data-roadmap-no-results]");
  const rows = Array.from(root.querySelectorAll(".roadmap-items > li.roadmap-item"));
  const milestones = Array.from(root.querySelectorAll("[data-milestone]"));
  const jumps = Array.from(root.querySelectorAll("[data-jump]"));
  if (!chips.length || !select || !countLabel || !clearButton || !rows.length) return null;

  const total = rows.length;
  const statuses = new Set(chips.map((chip) => chip.dataset.filterStatus));
  const categories = new Set(Array.from(select.options).map((option) => option.value));
  const fromUrl = readUrlState(win, statuses, categories);
  const state = { status: "all", category: "all" };
  const requested = initialState || fromUrl;
  if (requested && statuses.has(requested.status)) state.status = requested.status;
  if (requested && categories.has(requested.category)) state.category = requested.category;

  function apply({ updateUrl = false } = {}) {
    let visible = 0;
    rows.forEach((row) => {
      const matches =
        (state.status === "all" || row.dataset.status === state.status) &&
        (state.category === "all" || row.dataset.category === state.category);
      row.hidden = !matches;
      if (matches) visible += 1;
    });

    milestones.forEach((milestone) => {
      const hasVisible = Array.from(milestone.querySelectorAll(".roadmap-items > li.roadmap-item")).some(
        (row) => !row.hidden,
      );
      milestone.hidden = !hasVisible;
      const jump = jumps.find((item) => item.dataset.jump === milestone.dataset.milestone);
      if (jump) jump.hidden = !hasVisible;
    });

    chips.forEach((chip) => {
      chip.setAttribute("aria-pressed", String(chip.dataset.filterStatus === state.status));
    });
    select.value = state.category;

    const filtering = state.status !== "all" || state.category !== "all";
    clearButton.hidden = !filtering;
    if (noResults) noResults.hidden = visible !== 0;
    countLabel.textContent = filtering
      ? `Showing ${visible} of ${itemCountLabel(total)}`
      : `Showing all ${itemCountLabel(total)}`;
    if (updateUrl) writeUrlState(win, state);
  }

  chips.forEach((chip) => {
    chip.addEventListener("click", () => {
      state.status = chip.dataset.filterStatus;
      apply({ updateUrl: true });
    });
  });

  select.addEventListener("change", () => {
    state.category = select.value;
    apply({ updateUrl: true });
  });

  clearButton.addEventListener("click", () => {
    state.status = "all";
    state.category = "all";
    apply({ updateUrl: true });
    const allChip = chips.find((chip) => chip.dataset.filterStatus === "all");
    if (allChip) allChip.focus();
  });

  apply();
  toolbar.hidden = false;
  return {
    getState: () => ({ ...state }),
    apply,
  };
}

function renderToolbar(doc, items, status) {
  const counts = countStatuses(items);

  const chips = [
    element(doc, "button", {
      className: "rm-filter-chip",
      attrs: {
        type: "button",
        "data-filter-status": "all",
        "aria-pressed": status === "all" ? "true" : "false",
        "aria-label": `All statuses, ${items.length} ${items.length === 1 ? "item" : "items"}`,
      },
      children: [
        doc.createTextNode("All "),
        element(doc, "span", {
          className: "rm-count",
          text: String(items.length),
          attrs: { "aria-hidden": "true" },
        }),
      ],
    }),
  ];
  for (const name of STATUSES) {
    const count = counts.get(name);
    if (!count) continue;
    chips.push(
      element(doc, "button", {
        className: "rm-filter-chip",
        attrs: {
          type: "button",
          "data-filter-status": name,
          "aria-pressed": status === name ? "true" : "false",
          "aria-label": `${name}, ${count} ${count === 1 ? "item" : "items"}`,
        },
        children: [
          doc.createTextNode(`${name} `),
          element(doc, "span", {
            className: "rm-count",
            text: String(count),
            attrs: { "aria-hidden": "true" },
          }),
        ],
      }),
    );
  }

  const categories = sortCategories(new Set(items.map((item) => item.category)));
  const options = [element(doc, "option", { text: "All categories" })];
  options[0].value = "all";
  for (const category of categories) {
    const option = element(doc, "option", { text: category });
    option.value = category;
    options.push(option);
  }

  const select = element(doc, "select", {
    className: "rm-select",
    attrs: { id: "roadmap-live-category", "data-filter-category": true },
    children: options,
  });

  const toolbar = element(doc, "div", {
    className: "roadmap-toolbar",
    attrs: { "data-roadmap-toolbar": true },
    children: [
      element(doc, "div", {
        className: "roadmap-filter",
        attrs: { role: "group", "aria-labelledby": "roadmap-live-status-label" },
        children: [
          element(doc, "span", {
            className: "roadmap-filter-label",
            text: "Status",
            attrs: { id: "roadmap-live-status-label" },
          }),
          element(doc, "div", { className: "rm-chips", children: chips }),
        ],
      }),
      element(doc, "div", {
        className: "roadmap-filter",
        children: [
          element(doc, "label", {
            className: "roadmap-filter-label",
            text: "Category",
            attrs: { for: "roadmap-live-category" },
          }),
          select,
        ],
      }),
      element(doc, "div", {
        className: "roadmap-filter-meta",
        children: [
          element(doc, "p", {
            className: "roadmap-filter-status",
            attrs: {
              role: "status",
              "aria-live": "polite",
              "data-roadmap-count": true,
            },
            text: `Showing all ${itemCountLabel(items.length)}`,
          }),
          element(doc, "button", {
            className: "rm-clear",
            text: "Clear filters",
            attrs: { type: "button", "data-roadmap-clear": true, hidden: true },
          }),
        ],
      }),
    ],
  });
  return toolbar;
}

function renderItem(doc, item, index) {
  const titleId = `live-item-${index}-title`;
  const header = element(doc, "header", {
    className: "roadmap-item-head",
    children: [
      element(doc, "h3", { text: item.title, attrs: { id: titleId } }),
      element(doc, "span", {
        className: "rm-status",
        attrs: { "data-status": item.status },
        children: [
          element(doc, "span", { className: "rm-status-dot", attrs: { "aria-hidden": "true" } }),
          doc.createTextNode(item.status),
        ],
      }),
    ],
  });

  const article = element(doc, "article", {
    attrs: { "aria-labelledby": titleId },
    children: [header],
  });
  if (item.description) {
    article.append(element(doc, "p", { className: "roadmap-item-desc", text: item.description }));
  }
  if (item.latestUpdate) {
    article.append(
      element(doc, "p", { className: "roadmap-item-desc", text: `Latest update: ${item.latestUpdate}` }),
    );
  }

  const meta = element(doc, "footer", { className: "roadmap-item-meta" });
  meta.append(
    element(doc, "span", {
      className: "rm-chip rm-category",
      children: [
        element(doc, "span", { className: "visually-hidden", text: "Category: " }),
        doc.createTextNode(item.category),
      ],
    }),
    element(doc, "span", {
      className: "rm-chip rm-version",
      children: [
        element(doc, "span", { className: "visually-hidden", text: "Version: " }),
        doc.createTextNode(item.targetVersion),
      ],
    }),
  );
  if (item.priority) {
    meta.append(
      element(doc, "span", {
        className: "rm-chip rm-priority",
        children: [
          element(doc, "span", { className: "visually-hidden", text: "Priority: " }),
          doc.createTextNode(item.priority),
        ],
      }),
    );
  }
  if (item.progress !== undefined) {
    meta.append(
      element(doc, "span", {
        className: "rm-chip rm-progress",
        children: [
          element(doc, "span", { className: "visually-hidden", text: "Progress: " }),
          doc.createTextNode(`${item.progress}%`),
        ],
      }),
    );
  }
  if (item.lastUpdated) {
    meta.append(
      element(doc, "time", {
        className: "rm-chip rm-updated",
        text: `Updated ${item.lastUpdated}`,
        attrs: { datetime: item.lastUpdated },
      }),
    );
  }
  meta.append(
    element(doc, "a", {
      className: "text-link rm-issue",
      attrs: { href: `${REPO_URL}/issues/${item.issue}` },
      children: [
        doc.createTextNode(`Issue #${item.issue} `),
        element(doc, "span", { className: "ext", text: "↗", attrs: { "aria-hidden": "true" } }),
      ],
    }),
  );
  article.append(meta);

  return element(doc, "li", {
    className: "roadmap-item",
    attrs: {
      id: `live-item-${index}`,
      "data-status": item.status,
      "data-category": item.category,
    },
    children: [article],
  });
}

function renderLiveContent(doc, win, view, items, initialState) {
  view.replaceChildren();
  if (!items.length) {
    view.append(
      element(doc, "p", {
        className: "roadmap-no-results roadmap-live-empty",
        text: "No roadmap items are published yet.",
      }),
    );
    return null;
  }

  view.append(renderToolbar(doc, items, initialState?.status || "all"));
  view.append(
    element(doc, "p", {
      className: "roadmap-no-results",
      text: "No roadmap items match the selected filters.",
      attrs: { "data-roadmap-no-results": true, hidden: true },
    }),
  );
  const milestones = element(doc, "div", {
    className: "roadmap-milestones",
    attrs: { "data-roadmap-milestones": true },
  });

  let itemIndex = 0;
  groupItems(items).forEach((group, groupIndex) => {
    const list = element(doc, "ol", { className: "roadmap-items" });
    for (const item of group.items) {
      list.append(renderItem(doc, item, itemIndex));
      itemIndex += 1;
    }
    const number = String(groupIndex + 1).padStart(2, "0");
    const section = element(doc, "section", {
      className: "roadmap-milestone",
      attrs: {
        "data-milestone": group.version,
        "aria-labelledby": `live-milestone-${groupIndex}-title`,
      },
      children: [
        element(doc, "header", {
          className: "roadmap-milestone-head",
          children: [
            element(doc, "div", {
              children: [
                element(doc, "p", {
                  className: "roadmap-milestone-kicker",
                  children: [
                    doc.createTextNode("Target version "),
                    element(doc, "span", {
                      className: "roadmap-milestone-num",
                      text: number,
                    }),
                  ],
                }),
                element(doc, "h2", {
                  className: "roadmap-milestone-title",
                  text: group.version,
                  attrs: { id: `live-milestone-${groupIndex}-title` },
                }),
              ],
            }),
            element(doc, "p", {
              className: "roadmap-milestone-count",
              text: itemCountLabel(group.items.length),
            }),
          ],
        }),
        list,
      ],
    });
    milestones.append(section);
  });
  view.append(milestones);
  return createFilterController(view, { win, initialState });
}

function initRoadmapLive(root, doc, win) {
  const view = root.querySelector("[data-roadmap-live-view]");
  const fallback = root.querySelector("[data-roadmap-fallback]");
  const statusNode = root.querySelector("[data-roadmap-live-status]");
  if (!view) return;

  if (fallback) createFilterController(fallback, { win });
  let liveController = null;
  let liveSignature = null;
  let liveShown = false;
  let inFlight = false;
  let stopped = false;
  let activeController = null;
  let latestData = null;

  function setStatus(text, state) {
    if (!statusNode) return;
    statusNode.textContent = text;
    statusNode.dataset.state = state;
  }

  function showLiveStatus(data) {
    const updated = formatUpdatedAt(data.updatedAt);
    const pending = data.stale ? " · board refresh pending" : "";
    setStatus(`Live roadmap · updated ${updated}${pending} · refreshes every 5 minutes`, "live");
  }

  function renderLive(data) {
    const signature = JSON.stringify({ stale: data.stale, items: data.items });
    if (liveShown && signature === liveSignature) {
      showLiveStatus(data);
      return;
    }
    applyRoadmapSummary(doc, data.items);
    const previousState = liveController ? liveController.getState() : undefined;
    liveController = renderLiveContent(doc, win, view, data.items, previousState);
    if (fallback) fallback.hidden = true;
    view.hidden = false;
    liveShown = true;
    liveSignature = signature;
    showLiveStatus(data);
  }

  async function refresh() {
    if (inFlight || stopped) return;
    inFlight = true;
    activeController = typeof AbortController === "function" ? new AbortController() : null;
    try {
      const response = await win.fetch(ENDPOINT, {
        cache: "no-store",
        credentials: "omit",
        headers: { Accept: "application/json" },
        signal: activeController?.signal,
      });
      if (!response.ok) throw new Error(`Roadmap endpoint responded ${response.status}`);
      const payload = await response.json();
      const data = normalizePayload(payload);
      if (stopped) return;
      latestData = data;
      renderLive(data);
    } catch {
      if (stopped) return;
      if (liveShown && latestData) {
        setStatus("Live roadmap unavailable — showing the last live update.", "fallback");
      } else {
        if (fallback) fallback.hidden = false;
        view.hidden = true;
        setStatus("Live roadmap unavailable — showing the published snapshot.", "fallback");
      }
    } finally {
      inFlight = false;
      activeController = null;
    }
  }

  const intervalId = win.setInterval(refresh, REFRESH_MS);
  win.addEventListener(
    "pagehide",
    () => {
      stopped = true;
      win.clearInterval(intervalId);
      if (activeController) activeController.abort();
    },
    { once: true },
  );
  if (statusNode) statusNode.dataset.state = "loading";
  refresh();
}

export function initRoadmapPages(doc = document, win = window) {
  const roots = Array.from(doc.querySelectorAll("[data-roadmap-live]"));
  for (const root of roots) initRoadmapLive(root, doc, win);
}

if (typeof document !== "undefined" && typeof window !== "undefined") {
  initRoadmapPages(document, window);
}
