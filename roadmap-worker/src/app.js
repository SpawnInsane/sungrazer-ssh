// Public roadmap feed: scheduled GitHub Project v2 refresh into KV, read-only API.

export const PROJECT_ID = "PVT_kwHOAimpFM4BxwYe";
export const REPOSITORY = "SpawnInsane/sungrazer-ssh";
export const SNAPSHOT_KEY = "roadmap:v1";
export const STALE_AFTER_MS = 15 * 60 * 1000;
export const MAX_STALE_MS = 60 * 60 * 1000;
const MAX_PAGES = 100;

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
const PRIORITIES = new Set(["Low", "Medium", "High", "Critical"]);
const ROADMAP_TITLE_PREFIX = "[Roadmap]:";

// Fixed read-only query. Only the pagination cursor varies between requests.
export const ROADMAP_QUERY = `query RoadmapPage($projectId: ID!, $after: String) {
  node(id: $projectId) {
    __typename
    ... on ProjectV2 {
      public
      items(first: 100, after: $after) {
        pageInfo { hasNextPage endCursor }
        nodes {
          isArchived
          fieldValues(first: 100) {
            nodes {
              __typename
              ... on ProjectV2ItemFieldSingleSelectValue {
                name
                field { ... on ProjectV2FieldCommon { name } }
              }
              ... on ProjectV2ItemFieldTextValue {
                text
                field { ... on ProjectV2FieldCommon { name } }
              }
              ... on ProjectV2ItemFieldNumberValue {
                number
                field { ... on ProjectV2FieldCommon { name } }
              }
              ... on ProjectV2ItemFieldDateValue {
                date
                field { ... on ProjectV2FieldCommon { name } }
              }
            }
          }
          content {
            __typename
            ... on Issue {
              number
              title
              repository { nameWithOwner isPrivate isArchived }
            }
          }
        }
      }
    }
  }
}`;

const RESPONSE_HEADERS = {
  "Access-Control-Allow-Origin": "*",
  "Cache-Control": "no-store",
  "Content-Type": "application/json; charset=utf-8",
  "X-Content-Type-Options": "nosniff",
};

function isObject(value) {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function jsonResponse(body, status, extraHeaders = {}) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { ...RESPONSE_HEADERS, ...extraHeaders },
  });
}

function readFields(node) {
  const nodes = node.fieldValues?.nodes;
  if (!Array.isArray(nodes)) {
    throw new Error("Project item is missing field values");
  }
  const fields = new Map();
  for (const entry of nodes) {
    if (!isObject(entry)) throw new Error("Project item has a malformed field value");
    let kind;
    let value;
    if (entry.__typename === "ProjectV2ItemFieldSingleSelectValue") {
      kind = "single";
      value = entry.name;
    } else if (entry.__typename === "ProjectV2ItemFieldTextValue") {
      kind = "text";
      value = entry.text;
    } else if (entry.__typename === "ProjectV2ItemFieldNumberValue") {
      kind = "number";
      value = entry.number;
    } else if (entry.__typename === "ProjectV2ItemFieldDateValue") {
      kind = "date";
      value = entry.date;
    } else {
      continue;
    }
    const name = entry.field?.name;
    if (typeof name !== "string" || !name) {
      throw new Error("Project field value is missing a field name");
    }
    if (value === null || value === undefined) {
      continue;
    }
    fields.set(name, { kind, value });
  }
  return fields;
}

function requireText(fields, name, { allowEmpty = false } = {}) {
  const field = fields.get(name);
  if (!field || field.kind !== "text" || typeof field.value !== "string") {
    throw new Error(`Project item is missing text field "${name}"`);
  }
  if (!allowEmpty && !field.value.trim()) {
    throw new Error(`Project item field "${name}" is empty`);
  }
  return field.value;
}

function isValidDate(value) {
  if (typeof value !== "string" || !/^\d{4}-\d{2}-\d{2}$/.test(value)) return false;
  const time = Date.parse(`${value}T00:00:00Z`);
  return Number.isFinite(time) && new Date(time).toISOString().startsWith(value);
}

function normalizeTitle(title, issueNumber) {
  const normalized = title.startsWith(ROADMAP_TITLE_PREFIX)
    ? title.slice(ROADMAP_TITLE_PREFIX.length).trim()
    : title;
  if (!normalized.trim()) {
    throw new Error(`Issue #${issueNumber} has no title`);
  }
  return normalized;
}

function projectItem(node) {
  if (!isObject(node)) throw new Error("Project item is malformed");
  if (node.isArchived) return null;
  const content = node.content;
  if (!isObject(content) || content.__typename !== "Issue") return null;

  const repository = content.repository;
  if (!isObject(repository)) {
    throw new Error("Issue project item is missing its repository");
  }
  if (
    repository.nameWithOwner !== REPOSITORY ||
    repository.isPrivate !== false ||
    repository.isArchived !== false
  ) {
    return null;
  }
  const fields = readFields(node);
  const visibility = fields.get("Public visibility");
  if (!visibility || visibility.kind !== "single" || visibility.value !== "Public") {
    return null;
  }

  if (!Number.isInteger(content.number) || content.number <= 0) {
    throw new Error("Issue project item has an invalid number");
  }
  if (typeof content.title !== "string") {
    throw new Error(`Issue #${content.number} has no title`);
  }
  const title = normalizeTitle(content.title, content.number);

  const status = fields.get("Status");
  if (!status || status.kind !== "single" || !STATUS_SET.has(status.value)) {
    throw new Error(`Issue #${content.number} has an invalid Status`);
  }

  const item = {
    issue: content.number,
    title,
    description: requireText(fields, "Summary", { allowEmpty: true }),
    status: status.value,
    targetVersion: requireText(fields, "Target version"),
    category: requireText(fields, "Category"),
  };

  const priority = fields.get("Priority");
  if (priority) {
    if (priority.kind !== "single" || !PRIORITIES.has(priority.value)) {
      throw new Error(`Issue #${content.number} has an invalid Priority`);
    }
    item.priority = priority.value;
  }

  const progress = fields.get("Progress");
  if (progress) {
    if (
      progress.kind !== "number" ||
      !Number.isInteger(progress.value) ||
      progress.value < 0 ||
      progress.value > 100
    ) {
      throw new Error(`Issue #${content.number} has an invalid Progress`);
    }
    item.progress = progress.value;
  }

  const latestUpdate = fields.get("Latest update");
  if (latestUpdate) {
    if (latestUpdate.kind !== "text" || typeof latestUpdate.value !== "string") {
      throw new Error(`Issue #${content.number} has an invalid Latest update`);
    }
    item.latestUpdate = latestUpdate.value;
  }

  const lastUpdated = fields.get("Last updated");
  if (lastUpdated) {
    if (lastUpdated.kind !== "date" || !isValidDate(lastUpdated.value)) {
      throw new Error(`Issue #${content.number} has an invalid Last updated date`);
    }
    item.lastUpdated = lastUpdated.value;
  }

  return item;
}

export async function fetchRoadmapItems({ token, fetchImpl = fetch }) {
  if (typeof token !== "string" || !token) {
    throw new Error("GITHUB_TOKEN is not configured");
  }
  const items = [];
  const seenCursors = new Set();
  let after = null;
  for (let page = 1; ; page += 1) {
    if (page > MAX_PAGES) throw new Error("Project pagination exceeded the page limit");
    const response = await fetchImpl("https://api.github.com/graphql", {
      method: "POST",
      headers: {
        Authorization: `Bearer ${token}`,
        "Content-Type": "application/json",
        "User-Agent": "sungrazer-roadmap-worker",
      },
      body: JSON.stringify({
        query: ROADMAP_QUERY,
        variables: { projectId: PROJECT_ID, after },
      }),
    });
    if (!response.ok) {
      const detail = (await response.text().catch(() => "")).slice(0, 200).trim();
      throw new Error(
        `GitHub GraphQL request failed with HTTP ${response.status}${detail ? `: ${detail}` : ""}`,
      );
    }
    let payload;
    try {
      payload = await response.json();
    } catch {
      throw new Error("GitHub GraphQL returned invalid JSON");
    }
    if (!isObject(payload)) throw new Error("GitHub GraphQL returned a malformed response");
    if (Array.isArray(payload.errors) && payload.errors.length > 0) {
      const messages = payload.errors
        .map((error) => (isObject(error) && typeof error.message === "string" ? error.message : ""))
        .filter(Boolean);
      throw new Error(`GitHub GraphQL errors: ${messages.join("; ") || "unknown error"}`);
    }

    const project = payload.data?.node;
    if (!isObject(project) || project.__typename !== "ProjectV2") {
      throw new Error("GitHub GraphQL did not return the configured project");
    }
    if (project.public !== true) {
      throw new Error("The roadmap project is not public");
    }
    const connection = project.items;
    if (!isObject(connection) || !Array.isArray(connection.nodes)) {
      throw new Error("GitHub GraphQL returned malformed project items");
    }
    for (const node of connection.nodes) {
      const item = projectItem(node);
      if (item) items.push(item);
    }

    const pageInfo = connection.pageInfo;
    if (!isObject(pageInfo) || typeof pageInfo.hasNextPage !== "boolean") {
      throw new Error("GitHub GraphQL returned malformed pagination info");
    }
    if (!pageInfo.hasNextPage) break;
    const cursor = pageInfo.endCursor;
    if (typeof cursor !== "string" || !cursor) {
      throw new Error("GitHub GraphQL pagination is missing a cursor");
    }
    if (seenCursors.has(cursor)) {
      throw new Error("GitHub GraphQL pagination repeated a cursor");
    }
    seenCursors.add(cursor);
    after = cursor;
  }
  return items;
}

export async function refreshFromGitHub(env, { fetchImpl = fetch, now = Date.now() } = {}) {
  if (!env?.SNAPSHOTS) throw new Error("SNAPSHOTS KV binding is not configured");
  const items = await fetchRoadmapItems({ token: env.GITHUB_TOKEN, fetchImpl });
  const snapshot = { updatedAt: new Date(now).toISOString(), items };
  await env.SNAPSHOTS.put(SNAPSHOT_KEY, JSON.stringify(snapshot));
  return items;
}

function readSnapshot(raw) {
  if (typeof raw !== "string") return null;
  let snapshot;
  try {
    snapshot = JSON.parse(raw);
  } catch {
    return null;
  }
  if (
    !isObject(snapshot) ||
    typeof snapshot.updatedAt !== "string" ||
    !Array.isArray(snapshot.items)
  ) {
    return null;
  }
  const updated = Date.parse(snapshot.updatedAt);
  if (!Number.isFinite(updated)) return null;
  return { ...snapshot, updated };
}

export async function handleFetch(request, env, now = Date.now()) {
  const url = new URL(request.url);
  if (url.pathname !== "/v1/roadmap") {
    return jsonResponse({ error: "not found" }, 404);
  }
  if (request.method === "OPTIONS") {
    return new Response(null, {
      status: 204,
      headers: {
        ...RESPONSE_HEADERS,
        "Access-Control-Allow-Methods": "GET, OPTIONS",
        "Access-Control-Allow-Headers": "Content-Type",
        "Access-Control-Max-Age": "86400",
      },
    });
  }
  if (request.method !== "GET") {
    return jsonResponse({ error: "method not allowed" }, 405, { Allow: "GET, OPTIONS" });
  }

  let raw;
  try {
    raw = await env.SNAPSHOTS.get(SNAPSHOT_KEY);
  } catch {
    return jsonResponse({ error: "roadmap unavailable" }, 503);
  }
  const snapshot = readSnapshot(raw);
  if (!snapshot) return jsonResponse({ error: "roadmap unavailable" }, 503);

  const age = Math.max(0, now - snapshot.updated);
  if (age > MAX_STALE_MS) {
    return jsonResponse({ error: "roadmap unavailable" }, 503);
  }
  return jsonResponse(
    {
      updatedAt: snapshot.updatedAt,
      stale: age > STALE_AFTER_MS,
      items: snapshot.items,
    },
    200,
  );
}
