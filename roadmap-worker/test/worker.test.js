import { test } from "node:test";
import assert from "node:assert/strict";
import worker from "../src/index.js";
import {
  MAX_STALE_MS,
  STALE_AFTER_MS,
  SNAPSHOT_KEY,
  ROADMAP_QUERY,
  refreshFromGitHub,
  handleFetch,
} from "../src/app.js";

class MemoryKV {
  constructor() {
    this.values = new Map();
  }
  async get(key) {
    return this.values.has(key) ? this.values.get(key) : null;
  }
  async put(key, value) {
    this.values.set(key, value);
  }
}

const NOW = Date.UTC(2026, 11, 31, 12, 0, 0);

function text(name, value) {
  return { __typename: "ProjectV2ItemFieldTextValue", text: value, field: { name } };
}
function single(name, value) {
  return { __typename: "ProjectV2ItemFieldSingleSelectValue", name: value, field: { name } };
}
function number(name, value) {
  return { __typename: "ProjectV2ItemFieldNumberValue", number: value, field: { name } };
}
function date(name, value) {
  return { __typename: "ProjectV2ItemFieldDateValue", date: value, field: { name } };
}
function item(fields, content) {
  return { fieldValues: { nodes: fields }, content };
}
function issue(issueNumber, title = `Issue ${issueNumber}`, repo = {}) {
  return {
    __typename: "Issue",
    number: issueNumber,
    title,
    repository: {
      nameWithOwner: "SpawnInsane/sungrazer-ssh",
      isPrivate: false,
      isArchived: false,
      ...repo,
    },
  };
}
function publicFields(issueNumber, overrides = {}) {
  return [
    single("Public visibility", "Public"),
    single("Status", "In development"),
    text("Target version", "1.0"),
    text("Category", "Stability"),
    text("Summary", `Summary ${issueNumber}`),
    ...overrides.extra ?? [],
  ];
}
function pagePayload(nodes, pageInfo = { hasNextPage: false, endCursor: null }, overrides = {}) {
  return {
    data: {
      node: {
        __typename: "ProjectV2",
        public: true,
        items: { pageInfo, nodes },
        ...overrides,
      },
    },
  };
}

function mockFetch(responses) {
  const calls = [];
  const fetchImpl = async (url, init) => {
    calls.push({ url, init, body: JSON.parse(init.body) });
    const next = responses[calls.length - 1];
    if (next instanceof Error) throw next;
    return new Response(JSON.stringify(next.body ?? next), {
      status: next.status ?? 200,
      headers: { "content-type": "application/json" },
    });
  };
  return { fetchImpl, calls };
}

function assertAuthAndFixedQuery(call) {
  assert.equal(call.url, "https://api.github.com/graphql");
  assert.equal(call.init.method, "POST");
  assert.equal(call.init.headers.Authorization, "Bearer test-token");
  assert.equal(call.body.query, ROADMAP_QUERY);
  assert.equal(call.body.variables.projectId, "PVT_kwHOAimpFM4BxwYe");
}

test("projects eligible public issues across pages and keeps optional fields optional", async () => {
  const { fetchImpl, calls } = mockFetch([
    pagePayload(
      [
        item(publicFields(318, {
          extra: [
            single("Priority", "High"),
            number("Progress", 40),
            text("Latest update", "Working on controls"),
            date("Last updated", "2026-12-30"),
          ],
        }), issue(318, "Stability")),
        item([single("Public visibility", "Hidden"), single("Status", "Testing")], issue(400)),
        item(publicFields(401), issue(401, "Other repo", { nameWithOwner: "someone/else" })),
        { ...item(publicFields(499), issue(499, "Archived item")), isArchived: true },
        item(publicFields(402), issue(402, "Private repo", { isPrivate: true })),
        item(publicFields(403), issue(403, "Archived repo", { isArchived: true })),
        { fieldValues: { nodes: [] }, content: { __typename: "PullRequest", number: 404, title: "PR" } },
        { fieldValues: { nodes: [] }, content: { __typename: "DraftIssue", title: "Draft" } },
      ],
      { hasNextPage: true, endCursor: "cursor-1" },
    ),
    pagePayload([
      item(publicFields(319), issue(319, "Bug fixes")),
    ]),
  ]);

  const items = await refreshFromGitHub(
    { SNAPSHOTS: new MemoryKV(), GITHUB_TOKEN: "test-token" },
    { fetchImpl, now: NOW },
  );

  assert.equal(calls.length, 2);
  assertAuthAndFixedQuery(calls[0]);
  assert.equal(calls[0].body.variables.after, null);
  assert.equal(calls[1].body.variables.after, "cursor-1");
  assert.deepEqual(items, [
    {
      issue: 318,
      title: "Stability",
      description: "Summary 318",
      status: "In development",
      targetVersion: "1.0",
      category: "Stability",
      priority: "High",
      progress: 40,
      latestUpdate: "Working on controls",
      lastUpdated: "2026-12-30",
    },
    {
      issue: 319,
      title: "Bug fixes",
      description: "Summary 319",
      status: "In development",
      targetVersion: "1.0",
      category: "Stability",
    },
  ]);
  assert.equal("priority" in items[1], false);
  assert.equal("progress" in items[1], false);
});

test("null optional field values are treated as absent and hidden items are skipped before required fields", async () => {
  const { fetchImpl } = mockFetch([
    pagePayload([
      item(publicFields(318, {
        extra: [
          single("Priority", null),
          number("Progress", null),
          text("Latest update", null),
          date("Last updated", null),
        ],
      }), issue(318, "Stability")),
      item([
        single("Public visibility", "Hidden"),
        single("Status", null),
        text("Target version", null),
        text("Category", null),
        text("Summary", null),
        single("Priority", null),
        number("Progress", null),
        date("Last updated", null),
      ], issue(500, "Hidden item")),
      item([single("Public visibility", null), text("Summary", null)], issue(501, "Unset visibility")),
      item([
        single("Public visibility", "Hidden"),
        { __typename: "ProjectV2ItemFieldTextValue", text: null, field: { name: "Category" } },
      ], { ...issue(502, ""), number: 0 }),
    ]),
  ]);

  const items = await refreshFromGitHub(
    { SNAPSHOTS: new MemoryKV(), GITHUB_TOKEN: "test-token" },
    { fetchImpl, now: NOW },
  );

  assert.deepEqual(items, [
    {
      issue: 318,
      title: "Stability",
      description: "Summary 318",
      status: "In development",
      targetVersion: "1.0",
      category: "Stability",
    },
  ]);
});

test("normalizes only the exact leading [Roadmap]: title prefix and preserves other titles", async () => {
  const cases = [
    [318, "[Roadmap]: Stability", "Stability"],
    [319, "[Roadmap]:   Spaced title  ", "Spaced title"],
    [320, "[Roadmap]:Nested", "Nested"],
    [321, "[Roadmap]: [Bug]: Keep inner prefix", "[Bug]: Keep inner prefix"],
    [322, "[Bug]: Review CodeQL", "[Bug]: Review CodeQL"],
    [323, "[roadmap]: Lowercase", "[roadmap]: Lowercase"],
    [324, "[Roadmap] Missing colon", "[Roadmap] Missing colon"],
    [325, " [Roadmap]: Leading space", " [Roadmap]: Leading space"],
    [326, "Plain title", "Plain title"],
  ];
  const { fetchImpl } = mockFetch([
    pagePayload(cases.map(([number, input]) => item(publicFields(number), issue(number, input)))),
  ]);

  const items = await refreshFromGitHub(
    { SNAPSHOTS: new MemoryKV(), GITHUB_TOKEN: "test-token" },
    { fetchImpl, now: NOW },
  );

  assert.deepEqual(items.map((projected) => projected.title), cases.map(([, , expected]) => expected));
});

test("successful refresh stores an ISO updatedAt snapshot in KV", async () => {
  const kv = new MemoryKV();
  const { fetchImpl } = mockFetch([pagePayload([item(publicFields(318), issue(318))])]);
  await refreshFromGitHub(
    { SNAPSHOTS: kv, GITHUB_TOKEN: "test-token" },
    { fetchImpl, now: NOW },
  );
  const stored = JSON.parse(await kv.get(SNAPSHOT_KEY));
  assert.deepEqual(stored, {
    updatedAt: "2026-12-31T12:00:00.000Z",
    items: [
      {
        issue: 318,
        title: "Issue 318",
        description: "Summary 318",
        status: "In development",
        targetVersion: "1.0",
        category: "Stability",
      },
    ],
  });
});

const failureCases = [
  ["missing token", {}, () => pagePayload([])],
  ["HTTP error", {}, { status: 502, body: { message: "bad gateway" } }],
  ["GraphQL errors", {}, { data: null, errors: [{ message: "rate limited" }] }],
  ["project is private", {}, pagePayload([], undefined, { public: false })],
  ["wrong node type", {}, { data: { node: { __typename: "User" } } }],
  ["missing fieldValues", {}, pagePayload([{ content: issue(318) }])],
  ["missing required Category", {}, pagePayload([
    item([single("Public visibility", "Public"), single("Status", "Planned"), text("Target version", "1.0"), text("Summary", "x")], issue(318)),
  ])],
  ["unknown Status", {}, pagePayload([
    item([...publicFields(318).filter((f) => f.field.name !== "Status"), single("Status", "Done")], issue(318)),
  ])],
  ["invalid Priority", {}, pagePayload([
    item(publicFields(318, { extra: [single("Priority", "Urgent")] }), issue(318)),
  ])],
  ["invalid Progress", {}, pagePayload([
    item(publicFields(318, { extra: [number("Progress", 101)] }), issue(318)),
  ])],
  ["non-integer Progress", {}, pagePayload([
    item(publicFields(318, { extra: [number("Progress", 12.5)] }), issue(318)),
  ])],
  ["invalid Last updated date", {}, pagePayload([
    item(publicFields(318, { extra: [date("Last updated", "2026-13-40")] }), issue(318)),
  ])],
  ["blank roadmap title", {}, pagePayload([item(publicFields(318), issue(318, "[Roadmap]:"))])],
  ["whitespace-only roadmap title", {}, pagePayload([item(publicFields(318), issue(318, "[Roadmap]:   "))])],
  ["missing pagination cursor", {}, pagePayload([], { hasNextPage: true, endCursor: null })],
];

for (const [name, envOverrides, response] of failureCases) {
  test(`failed refresh preserves last good snapshot: ${name}`, async () => {
    const kv = new MemoryKV();
    const lastGood = JSON.stringify({ updatedAt: "2026-12-31T11:55:00.000Z", items: [{ issue: 1 }] });
    await kv.put(SNAPSHOT_KEY, lastGood);
    const body = typeof response === "function" ? response() : response;
    const { fetchImpl } = mockFetch([body]);
    const env = { SNAPSHOTS: kv, GITHUB_TOKEN: "test-token", ...envOverrides };
    if (name === "missing token") delete env.GITHUB_TOKEN;
    await assert.rejects(refreshFromGitHub(env, { fetchImpl, now: NOW }));
    assert.equal(await kv.get(SNAPSHOT_KEY), lastGood);
  });
}

test("repeated pagination cursor fails and preserves last good", async () => {
  const kv = new MemoryKV();
  await kv.put(SNAPSHOT_KEY, "last-good");
  const { fetchImpl } = mockFetch([
    pagePayload([], { hasNextPage: true, endCursor: "same" }),
    pagePayload([], { hasNextPage: true, endCursor: "same" }),
  ]);
  await assert.rejects(
    refreshFromGitHub({ SNAPSHOTS: kv, GITHUB_TOKEN: "test-token" }, { fetchImpl, now: NOW }),
    /cursor/i,
  );
  assert.equal(await kv.get(SNAPSHOT_KEY), "last-good");
});

async function seedSnapshot(kv, updatedAt) {
  await kv.put(SNAPSHOT_KEY, JSON.stringify({
    updatedAt,
    items: [
      {
        issue: 318,
        title: "Stability",
        description: "Summary",
        status: "In development",
        targetVersion: "1.0",
        category: "Stability",
      },
    ],
  }));
}

test("GET reads only KV and reports fresh then stale data", async () => {
  const kv = new MemoryKV();
  await seedSnapshot(kv, new Date(NOW - 60_000).toISOString());
  const env = { SNAPSHOTS: kv };

  const fresh = await handleFetch(new Request("https://roadmap.sungrazer.dev/v1/roadmap"), env, NOW);
  assert.equal(fresh.status, 200);
  assert.equal(fresh.headers.get("access-control-allow-origin"), "*");
  assert.equal(fresh.headers.get("cache-control"), "no-store");
  assert.deepEqual(await fresh.json(), {
    updatedAt: new Date(NOW - 60_000).toISOString(),
    stale: false,
    items: [
      {
        issue: 318,
        title: "Stability",
        description: "Summary",
        status: "In development",
        targetVersion: "1.0",
        category: "Stability",
      },
    ],
  });

  const stale = await handleFetch(
    new Request("https://roadmap.sungrazer.dev/v1/roadmap"),
    env,
    NOW + STALE_AFTER_MS + 1 - 60_000,
  );
  assert.equal(stale.status, 200);
  assert.equal((await stale.json()).stale, true);
});

test("GET is bounded stale: expired snapshot returns 503 without items", async () => {
  const kv = new MemoryKV();
  await seedSnapshot(kv, new Date(NOW - MAX_STALE_MS - 1).toISOString());
  const response = await handleFetch(
    new Request("https://roadmap.sungrazer.dev/v1/roadmap"),
    { SNAPSHOTS: kv },
    NOW,
  );
  assert.equal(response.status, 503);
  assert.equal(response.headers.get("access-control-allow-origin"), "*");
  const body = await response.json();
  assert.equal(body.items, undefined);
});

test("GET returns 503 when snapshot is missing or corrupt", async () => {
  for (const set of [
    async () => {},
    async (kv) => kv.put(SNAPSHOT_KEY, "not json"),
    async (kv) => kv.put(SNAPSHOT_KEY, JSON.stringify({ updatedAt: "bad", items: [] })),
    async (kv) => kv.put(SNAPSHOT_KEY, JSON.stringify({ updatedAt: new Date(NOW).toISOString(), items: "bad" })),
  ]) {
    const kv = new MemoryKV();
    await set(kv);
    const response = await handleFetch(
      new Request("https://roadmap.sungrazer.dev/v1/roadmap"),
      { SNAPSHOTS: kv },
      NOW,
    );
    assert.equal(response.status, 503);
  }
});

test("OPTIONS returns CORS preflight and wrong routes/methods fail with CORS", async () => {
  const env = { SNAPSHOTS: new MemoryKV() };
  const preflight = await handleFetch(
    new Request("https://roadmap.sungrazer.dev/v1/roadmap", { method: "OPTIONS" }),
    env,
    NOW,
  );
  assert.equal(preflight.status, 204);
  assert.equal(preflight.headers.get("access-control-allow-origin"), "*");
  assert.match(preflight.headers.get("access-control-allow-methods"), /GET/);

  const method = await handleFetch(
    new Request("https://roadmap.sungrazer.dev/v1/roadmap", { method: "POST" }),
    env,
    NOW,
  );
  assert.equal(method.status, 405);
  assert.equal(method.headers.get("allow"), "GET, OPTIONS");
  assert.equal(method.headers.get("access-control-allow-origin"), "*");

  const missing = await handleFetch(
    new Request("https://roadmap.sungrazer.dev/v1/other"),
    env,
    NOW,
  );
  assert.equal(missing.status, 404);
  assert.equal(missing.headers.get("access-control-allow-origin"), "*");
});

test("scheduled handler refreshes KV and leaves last good on failure", async () => {
  const kv = new MemoryKV();
  const env = { SNAPSHOTS: kv, GITHUB_TOKEN: "test-token" };
  const originalFetch = globalThis.fetch;
  try {
    globalThis.fetch = async () => new Response(JSON.stringify(
      pagePayload([item(publicFields(318), issue(318))]),
    ), { status: 200, headers: { "content-type": "application/json" } });
    await worker.scheduled({}, env, {});
    const stored = JSON.parse(await kv.get(SNAPSHOT_KEY));
    assert.equal(stored.items[0].issue, 318);
    assert.ok(Number.isFinite(Date.parse(stored.updatedAt)));

    globalThis.fetch = async () => new Response("unavailable", { status: 503 });
    await assert.rejects(worker.scheduled({}, env, {}));
    assert.deepEqual(JSON.parse(await kv.get(SNAPSHOT_KEY)), stored);
  } finally {
    globalThis.fetch = originalFetch;
  }
});
