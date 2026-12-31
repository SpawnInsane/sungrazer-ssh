// Fixture-only tests for scripts/roadmap-sync.mjs.
// Run with: node --test scripts/roadmap-sync.test.mjs
// No test contacts GitHub or invokes the real gh CLI.

import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import {
  STATUSES,
  buildIssueBody,
  findMarkerItemId,
  itemMarker,
  parseProjectUrl,
  projectItemStatus,
  validateRoadmap,
} from "./roadmap-sync.mjs";

const HERE = dirname(fileURLToPath(import.meta.url));
const SCRIPT = join(HERE, "roadmap-sync.mjs");
const FAKE_GH = join(HERE, "roadmap-sync.fake-gh.mjs");
const PROJECT_URL = "https://github.com/users/SpawnInsane/projects/2";
const REPO = "acme/app";

const BASE_ROADMAP = {
  projectUrl: PROJECT_URL,
  milestones: [
    {
      id: "1.0",
      title: "1.0",
      description: "First milestone.",
      items: [
        {
          id: "core-extraction",
          title: "Core extraction",
          description: "Extract the reusable core.",
          category: "Platform",
          status: "In development",
          issue: 1,
        },
      ],
    },
  ],
};

function statusOptions() {
  return STATUSES.map((status, index) => ({ id: `opt-${index}`, name: status }));
}

function makeState(overrides = {}) {
  return {
    repo: REPO,
    nextIssueNumber: 10,
    nextItemNumber: 10,
    issues: [
      {
        number: 1,
        title: "Core extraction",
        body: "Original issue body.",
        state: "OPEN",
        url: `https://github.com/${REPO}/issues/1`,
      },
    ],
    project: {
      id: "PVT_1",
      number: 7,
      title: "Roadmap",
      owner: "acme",
      defaultStatus: "Under consideration",
      fields: [
        { id: "PVTF_status", name: "Status", options: statusOptions() },
      ],
      items: [
        {
          id: "PVTI_1",
          content: {
            id: "I_1",
            number: 1,
            repository: REPO,
            url: `https://github.com/${REPO}/issues/1`,
            type: "Issue",
          },
          status: "Planned",
        },
        {
          id: "PVTI_2",
          content: {
            id: "I_2",
            number: 2,
            repository: REPO,
            url: `https://github.com/${REPO}/issues/2`,
            type: "Issue",
          },
          status: "Planned",
        },
      ],
    },
    ...overrides,
  };
}

function makeWorkspace({ roadmap = BASE_ROADMAP, state = makeState(), markdownExit = 0 } = {}) {
  const dir = mkdtempSync(join(tmpdir(), "roadmap-sync-test-"));
  mkdirSync(join(dir, "scripts"), { recursive: true });
  const sourcePath = join(dir, "roadmap.json");
  const statePath = join(dir, "fake-gh-state.json");
  writeFileSync(sourcePath, `${JSON.stringify(roadmap, null, 2)}\n`, "utf8");
  writeFileSync(statePath, `${JSON.stringify(state, null, 2)}\n`, "utf8");
  writeFileSync(
    join(dir, "scripts", "roadmap.mjs"),
    `// Fixture Markdown checker.\nprocess.stderr.write(process.exitCode === 0 ? "" : "");\nprocess.exit(${Number(markdownExit)});\n`,
    "utf8",
  );
  return { dir, sourcePath, statePath };
}

function runCli(workspace, args) {
  const fullArgs = args.includes("--root") ? args : [...args, "--root", workspace.dir];
  const result = spawnSync(process.execPath, [SCRIPT, ...fullArgs], {
    cwd: workspace.dir,
    encoding: "utf8",
    env: {
      ...process.env,
      GITHUB_REPOSITORY: "",
      ROADMAP_SYNC_GH_SCRIPT: FAKE_GH,
      FAKE_GH_STATE: workspace.statePath,
    },
  });
  return {
    code: result.status,
    stdout: result.stdout ?? "",
    stderr: result.stderr ?? "",
    output: `${result.stdout ?? ""}${result.stderr ?? ""}`,
  };
}

function readState(workspace) {
  return JSON.parse(readFileSync(workspace.statePath, "utf8"));
}

function readSource(workspace) {
  return JSON.parse(readFileSync(workspace.sourcePath, "utf8"));
}

function readCalls(workspace) {
  return readState(workspace).calls ?? [];
}

function writeCalls(calls) {
  return calls.filter((args) => {
    if (args[0] === "project" && ["item-add", "item-edit"].includes(args[1])) return true;
    if (args[0] === "issue" && ["create", "edit", "close", "comment"].includes(args[1])) return true;
    if (args[0] === "api") {
      const methodIndex = args.indexOf("--method");
      return methodIndex !== -1 && args[methodIndex + 1] !== "GET";
    }
    return false;
  });
}

function itemStatus(state, number) {
  return state.project.items.find((item) => item.content?.number === number)?.status;
}

test("validateRoadmap accepts a valid source", () => {
  assert.deepEqual(validateRoadmap(BASE_ROADMAP), []);
});

test("validateRoadmap rejects bad schema values", () => {
  const bad = {
    projectUrl: "https://example.com/acme/projects/7",
    milestones: [
      {
        id: "bad id",
        title: "",
        description: 3,
        items: [
          {
            id: "item",
            title: "Item",
            description: "d",
            category: "c",
            status: "Shipped",
            issue: 0,
            version: "",
            details: 5,
          },
          {
            id: "item",
            title: "Item 2",
            description: "d",
            category: "c",
            status: "Planned",
            issue: "1",
          },
        ],
      },
    ],
  };
  const errors = validateRoadmap(bad).join("\n");
  assert.match(errors, /projectUrl/);
  assert.match(errors, /milestones\[0\]\.id/);
  assert.match(errors, /title: must be a non-empty string/);
  assert.match(errors, /description: must be a string/);
  assert.match(errors, /status: must be one of/);
  assert.match(errors, /issue: must be a positive integer/);
  assert.match(errors, /version: must be a non-empty string/);
  assert.match(errors, /details: must be a string/);
  assert.match(errors, /duplicate item id "item"/);
});

test("parseProjectUrl recognises org and user project URLs only", () => {
  assert.deepEqual(parseProjectUrl(PROJECT_URL), {
    kind: "user",
    owner: "SpawnInsane",
    number: 2,
  });
  assert.deepEqual(parseProjectUrl("https://github.com/orgs/acme/projects/7"), {
    kind: "org",
    owner: "acme",
    number: 7,
  });
  assert.deepEqual(parseProjectUrl("https://github.com/users/alice/projects/12/"), {
    kind: "user",
    owner: "alice",
    number: 12,
  });
  assert.equal(parseProjectUrl("https://github.com/acme/app/projects/7"), null);
  assert.equal(parseProjectUrl("https://github.com/orgs/acme/projects/0"), null);
  assert.equal(parseProjectUrl("http://github.com/orgs/acme/projects/7"), null);
});

test("issue markers and bodies are deterministic", () => {
  const body = buildIssueBody({
    id: "core-extraction",
    description: "Extract core.",
    details: "Keep adapters thin.",
  });
  assert.match(body, /Extract core\./);
  assert.match(body, /### Details\n\nKeep adapters thin\./);
  assert.match(body, /Closing this issue does not mark the work as released\./);
  assert.equal(findMarkerItemId(body), "core-extraction");
  assert.equal(itemMarker("a.b_c-1"), "<!-- roadmap-sync:item:a.b_c-1 -->");
});

test("projectItemStatus reads the item-list status field", () => {
  assert.equal(projectItemStatus({ status: "Testing" }), "Testing");
  assert.equal(
    projectItemStatus({
      fieldValues: { nodes: [{ field: { name: "Status" }, name: "Released" }] },
    }),
    "Released",
  );
  assert.equal(projectItemStatus({ status: undefined }), null);
});

test("local check validates source and Markdown without invoking gh", () => {
  const ws = makeWorkspace();
  const result = runCli(ws, ["check", "--root", ws.dir]);
  assert.equal(result.code, 0, result.output);
  assert.match(result.stdout, /Markdown is up to date/);
  assert.equal(readCalls(ws).length, 0);
});

test("local check fails on invalid source or failing Markdown check", () => {
  const ws = makeWorkspace({ markdownExit: 1 });
  const markdown = runCli(ws, ["check", "--root", ws.dir]);
  assert.equal(markdown.code, 1);
  assert.match(markdown.stderr, /Markdown check failed/);

  const duplicate = structuredClone(BASE_ROADMAP);
  duplicate.milestones[0].items.push({ ...duplicate.milestones[0].items[0] });
  const bad = makeWorkspace({ roadmap: duplicate });
  const invalid = runCli(bad, ["check", "--root", bad.dir]);
  assert.equal(invalid.code, 1);
  assert.match(invalid.stderr, /duplicate item id/);
});

test("plan reports board status drift without writing anything", () => {
  const ws = makeWorkspace({
    roadmap: withStatus("Testing"),
  });
  const result = runCli(ws, ["plan", "--repo", REPO]);
  assert.equal(result.code, 0, result.output);
  assert.match(result.stdout, /set-status: item "core-extraction" \(#1\): Planned -> Testing/);
  assert.equal(writeCalls(readCalls(ws)).length, 0);
  assert.equal(itemStatus(readState(ws), 1), "Planned");
});

test("apply updates only the linked roadmap item status and is idempotent", () => {
  const ws = makeWorkspace({ roadmap: withStatus("Testing") });
  const first = runCli(ws, ["apply", "--repo", REPO]);
  assert.equal(first.code, 0, first.output);
  assert.match(first.stdout, /set item "core-extraction" status: Planned -> Testing/);
  let state = readState(ws);
  assert.equal(itemStatus(state, 1), "Testing");
  assert.equal(itemStatus(state, 2), "Planned", "orphan board item must be untouched");
  assert.equal(state.issues[0].body, "Original issue body.", "existing issue body must be untouched");
  assert.equal(readSource(ws).milestones[0].items[0].issue, 1);

  const writesAfterFirst = writeCalls(readCalls(ws)).length;
  assert.equal(writesAfterFirst, 1);
  const second = runCli(ws, ["apply", "--repo", REPO]);
  assert.equal(second.code, 0, second.output);
  assert.match(second.stdout, /Already in sync/);
  state = readState(ws);
  assert.equal(state.project.items.find((item) => item.id === "PVTI_2").status, "Planned");
  assert.equal(writeCalls(readCalls(ws)).length, writesAfterFirst);
});

test("release status transitions require explicit acceptance after human review", () => {
  const ws = makeWorkspace({
    roadmap: withStatus("Released"),
    state: makeState({
      issues: [
        {
          number: 1,
          title: "Core extraction",
          body: "Original issue body.",
          state: "CLOSED",
          url: `https://github.com/${REPO}/issues/1`,
        },
      ],
    }),
  });
  const blocked = runCli(ws, ["apply", "--repo", REPO]);
  assert.equal(blocked.code, 1, blocked.output);
  assert.match(blocked.stderr, /release status transitions need --accept-release-status/);
  assert.equal(writeCalls(readCalls(ws)).length, 0);
  assert.equal(itemStatus(readState(ws), 1), "Planned");

  const accepted = runCli(ws, ["apply", "--repo", REPO, "--accept-release-status"]);
  assert.equal(accepted.code, 0, accepted.output);
  assert.equal(itemStatus(readState(ws), 1), "Released");
});

test("a closed issue is never treated as shipped", () => {
  const ws = makeWorkspace({
    roadmap: withStatus("Testing"),
    state: makeState({
      issues: [
        {
          number: 1,
          title: "Core extraction",
          body: "Original issue body.",
          state: "CLOSED",
          url: `https://github.com/${REPO}/issues/1`,
        },
      ],
    }),
  });
  const result = runCli(ws, ["apply", "--repo", REPO]);
  assert.equal(result.code, 0, result.output);
  assert.match(result.output, /closed but roadmap status is "Testing"; a closed issue is not treated as shipped/);
  const state = readState(ws);
  assert.equal(itemStatus(state, 1), "Testing");
  assert.equal(state.issues[0].state, "CLOSED");
});

test("a Released roadmap item leaves its open issue open and warns", () => {
  const ws = makeWorkspace({
    roadmap: withStatus("Released"),
    state: makeState(),
  });
  const result = runCli(ws, ["apply", "--repo", REPO, "--accept-release-status"]);
  assert.equal(result.code, 0, result.output);
  assert.match(result.output, /still open; sync never closes issues/);
  assert.equal(readState(ws).issues[0].state, "OPEN");
  assert.equal(itemStatus(readState(ws), 1), "Released");
});

test("apply without --provision never creates issues for unlinked items", () => {
  const ws = makeWorkspace({
    roadmap: roadmapWithoutIssue(),
    state: makeState({ project: { ...makeState().project, items: [] } }),
  });
  const result = runCli(ws, ["apply", "--repo", REPO]);
  assert.equal(result.code, 0, result.output);
  assert.match(result.output, /no linked GitHub issue; pass --provision/);
  assert.equal(readState(ws).issues.length, 1);
  assert.equal(writeCalls(readCalls(ws)).length, 0);
});

test("provisioning creates one marked issue, links it, and records the number once", () => {
  const ws = makeWorkspace({
    roadmap: roadmapWithoutIssue(),
    state: makeState({ project: { ...makeState().project, items: [] } }),
  });
  const plan = runCli(ws, ["plan", "--repo", REPO, "--provision"]);
  assert.equal(plan.code, 0, plan.output);
  assert.match(plan.stdout, /create-issue: item "new-item" -> "New item"/);
  assert.equal(writeCalls(readCalls(ws)).length, 0);

  const first = runCli(ws, ["apply", "--repo", REPO, "--provision", "--update-source"]);
  assert.equal(first.code, 0, first.output);
  let state = readState(ws);
  assert.equal(state.issues.length, 2);
  const created = state.issues.find((issue) => issue.number === 10);
  assert.ok(created, "new issue #10 should exist");
  assert.match(created.body, /<!-- roadmap-sync:item:new-item -->/);
  assert.equal(itemStatus(state, 10), "Planned");
  assert.ok(
    state.project.items.some((item) => item.content?.number === 10),
    "created issue should be on the board",
  );
  assert.equal(readSource(ws).milestones[0].items[0].issue, 10);

  const writesAfterFirst = writeCalls(readCalls(ws)).length;
  const second = runCli(ws, ["apply", "--repo", REPO, "--provision", "--update-source"]);
  assert.equal(second.code, 0, second.output);
  assert.match(second.stdout, /Already in sync/);
  state = readState(ws);
  assert.equal(state.issues.length, 2, "second run must not create another issue");
  assert.equal(writeCalls(readCalls(ws)).length, writesAfterFirst);
  assert.equal(readSource(ws).milestones[0].items[0].issue, 10);
});

test("provisioning without source writeback still deduplicates by marker", () => {
  const ws = makeWorkspace({
    roadmap: roadmapWithoutIssue(),
    state: makeState({ project: { ...makeState().project, items: [] } }),
  });
  const first = runCli(ws, ["apply", "--repo", REPO, "--provision"]);
  assert.equal(first.code, 0, first.output);
  assert.equal(readSource(ws).milestones[0].items[0].issue, undefined);
  assert.equal(readState(ws).issues.length, 2);

  const second = runCli(ws, ["apply", "--repo", REPO, "--provision"]);
  assert.equal(second.code, 0, second.output);
  assert.match(second.output, /linked to issue #10 by roadmap marker/);
  assert.equal(readState(ws).issues.length, 2);
});

test("an existing marked issue is linked and recorded without creating a new issue", () => {
  const state = makeState({
    issues: [
      {
        number: 5,
        title: "Existing tracked issue",
        body: `Already opened.\n\n${itemMarker("new-item")}`,
        state: "OPEN",
        url: `https://github.com/${REPO}/issues/5`,
      },
    ],
    project: { ...makeState().project, items: [] },
  });
  const ws = makeWorkspace({ roadmap: roadmapWithoutIssue(), state });
  const result = runCli(ws, ["apply", "--repo", REPO, "--update-source"]);
  assert.equal(result.code, 0, result.output);
  const after = readState(ws);
  assert.equal(after.issues.length, 1);
  assert.equal(itemStatus(after, 5), "Planned");
  assert.equal(readSource(ws).milestones[0].items[0].issue, 5);
  assert.equal(after.issues[0].body, state.issues[0].body);
});

test("a missing project scope fails plan and apply closed before any writes", () => {
  const ws = makeWorkspace({
    roadmap: withStatus("Testing"),
    state: makeState({ missingProjectScope: true }),
  });
  for (const command of ["plan", "apply"]) {
    const result = runCli(ws, [command, "--repo", REPO]);
    assert.equal(result.code, 1, `${command}: ${result.output}`);
    assert.match(result.stderr, /missing the "project" scope/);
  }
  assert.equal(writeCalls(readCalls(ws)).length, 0);
});

test("online check degrades on missing project scope unless --require-project is set", () => {
  const ws = makeWorkspace({
    roadmap: withStatus("Testing"),
    state: makeState({ missingProjectScope: true }),
  });
  const lenient = runCli(ws, ["check", "--online", "--repo", REPO]);
  assert.equal(lenient.code, 0, lenient.output);
  assert.match(lenient.stderr, /project board drift check skipped: token is missing the "project" scope/);
  assert.match(lenient.stdout, /No roadmap drift detected/);

  const strict = runCli(ws, ["check", "--online", "--repo", REPO, "--require-project"]);
  assert.equal(strict.code, 1, strict.output);
  assert.match(strict.stderr, /missing the "project" scope/);

  const skipped = runCli(ws, ["check", "--online", "--repo", REPO, "--skip-project"]);
  assert.equal(skipped.code, 0, skipped.output);
  assert.equal(writeCalls(readCalls(ws)).length, 0);
});

test("online check reports issue and board drift", () => {
  const ws = makeWorkspace({ roadmap: withStatus("Testing") });
  const result = runCli(ws, ["check", "--online", "--repo", REPO]);
  assert.equal(result.code, 1, result.output);
  assert.match(result.stdout, /Roadmap drift detected/);
  assert.match(result.stdout, /board Status is "Planned", roadmap says "Testing"/);
  assert.equal(writeCalls(readCalls(ws)).length, 0);
});

test("online check reports a linked issue that does not exist", () => {
  const roadmap = withStatus("Testing");
  roadmap.milestones[0].items[0].issue = 99;
  const ws = makeWorkspace({ roadmap });
  const result = runCli(ws, ["check", "--online", "--repo", REPO]);
  assert.equal(result.code, 1, result.output);
  assert.match(result.output, /linked issue #99 could not be read/);
});

test("a failing Markdown check blocks apply before gh runs", () => {
  const ws = makeWorkspace({ roadmap: withStatus("Testing"), markdownExit: 1 });
  const result = runCli(ws, ["apply", "--repo", REPO]);
  assert.equal(result.code, 1, result.output);
  assert.match(result.stderr, /Markdown check failed/);
  assert.equal(readCalls(ws).length, 0);
  assert.equal(itemStatus(readState(ws), 1), "Planned");
});

test("a missing linked issue aborts apply without writes", () => {
  const roadmap = withStatus("Testing");
  roadmap.milestones[0].items[0].issue = 99;
  const ws = makeWorkspace({ roadmap });
  const result = runCli(ws, ["apply", "--repo", REPO]);
  assert.equal(result.code, 1, result.output);
  assert.match(result.stderr, /apply aborted before any GitHub writes/);
  assert.equal(writeCalls(readCalls(ws)).length, 0);
});

test("a project Status field missing a needed option aborts before writes", () => {
  const state = makeState();
  state.project.fields[0].options = state.project.fields[0].options.filter(
    (option) => option.name !== "Testing",
  );
  const ws = makeWorkspace({ roadmap: withStatus("Testing"), state });
  const result = runCli(ws, ["apply", "--repo", REPO]);
  assert.equal(result.code, 1, result.output);
  assert.match(result.stderr, /missing options: "Testing"/);
  assert.equal(writeCalls(readCalls(ws)).length, 0);
});

test("usage errors exit 2", () => {
  const ws = makeWorkspace();
  assert.equal(runCli(ws, ["unknown"]).code, 2);
  assert.equal(runCli(ws, ["plan", "--update-source"]).code, 2);
  assert.equal(runCli(ws, ["check", "--online", "--repo", "not-a-repo"]).code, 2);
  assert.equal(runCli(ws, []).code, 0, "default plan without --repo should still resolve via fake gh");
});

function withStatus(status) {
  const roadmap = structuredClone(BASE_ROADMAP);
  roadmap.milestones[0].items[0].status = status;
  return roadmap;
}

function roadmapWithoutIssue() {
  return {
    projectUrl: PROJECT_URL,
    milestones: [
      {
        id: "1.0",
        title: "1.0",
        description: "First milestone.",
        items: [
          {
            id: "new-item",
            title: "New item",
            description: "Not yet tracked.",
            category: "Platform",
            status: "Planned",
          },
        ],
      },
    ],
  };
}
