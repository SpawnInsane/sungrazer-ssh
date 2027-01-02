import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import {
  STATUSES,
  renderDocsRoadmap,
  renderGitHubRoadmap,
  runRoadmap,
  validateRoadmap,
} from "./roadmap.mjs";

const ROOT = dirname(dirname(fileURLToPath(import.meta.url)));
const SCRIPT = join(ROOT, "scripts", "roadmap.mjs");

test("roadmap checks cover PRs, final publication and manual recovery", () => {
  const workflow = readFileSync(join(ROOT, ".github/workflows/roadmap-check.yml"), "utf8").replaceAll("\r\n", "\n");
  assert.match(workflow, /  pull_request:\n    paths: &roadmap\n/);
  assert.match(workflow, /  push:\n    branches: \[main\]\n    paths: \*roadmap\n  workflow_dispatch:/);
});

function fixture(overrides = {}) {
  return {
    projectUrl: "https://github.com/users/example/projects/1",
    milestones: [
      {
        id: "1.0",
        title: "1.0 — Stability",
        description: "Finish existing surfaces and fix reproducible defects.",
        items: [
          {
            id: "stability",
            title: "Stability",
            description: "Finish incomplete controls and keep checks green.",
            category: "Stability",
            status: "In development",
            issue: 12,
            version: "1.0",
            details: "Existing surfaces only.",
          },
        ],
      },
      {
        id: "2.0",
        title: "2.0 — Research",
        description: "Evaluate a possible future direction.",
        items: [
          {
            id: "research",
            title: "Research",
            description: "Measure and compare options.",
            category: "Research",
            status: "Researching",
          },
        ],
      },
    ],
    ...overrides,
  };
}

test("statuses are the exact allowed set", () => {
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

test("accepts a valid roadmap", () => {
  assert.doesNotThrow(() => validateRoadmap(fixture()));
  assert.doesNotThrow(() => validateRoadmap({ milestones: fixture().milestones }));
});

test("rejects malformed top-level, milestone, and item shapes", () => {
  assert.throws(() => validateRoadmap(null), /Roadmap validation failed/);
  assert.throws(() => validateRoadmap({ milestones: [] }), /milestones must be a non-empty array/);
  assert.throws(() => validateRoadmap(fixture({ projectUrl: "javascript:alert(1)" })), /projectUrl/);
  assert.throws(() => validateRoadmap(fixture({ projectUrl: 42 })), /projectUrl/);
  assert.throws(
    () => validateRoadmap(fixture({ extra: true })),
    /unknown top-level field/
  );

  const badMilestone = fixture();
  badMilestone.milestones[0].title = "";
  assert.throws(() => validateRoadmap(badMilestone), /title/);

  const badItems = fixture();
  badItems.milestones[0].items = [];
  assert.throws(() => validateRoadmap(badItems), /items must be a non-empty array/);

  const badKey = fixture();
  badKey.milestones[0].items[0].unexpected = "value";
  assert.throws(() => validateRoadmap(badKey), /unknown item field/);
});

test("rejects unknown statuses, duplicate ids, and fabricated issue shapes", () => {
  const badStatus = fixture();
  badStatus.milestones[0].items[0].status = "In progress";
  assert.throws(() => validateRoadmap(badStatus), /status/);

  const badIssueString = fixture();
  badIssueString.milestones[0].items[0].issue = "12";
  assert.throws(() => validateRoadmap(badIssueString), /issue/);

  for (const issue of [0, -1, 1.5, Number.NaN]) {
    const badIssue = fixture();
    badIssue.milestones[0].items[0].issue = issue;
    assert.throws(() => validateRoadmap(badIssue), /issue/, `issue ${issue} must be rejected`);
  }

  const badDetails = fixture();
  badDetails.milestones[0].items[0].details = { text: "not a string" };
  assert.throws(() => validateRoadmap(badDetails), /details/);

  const emptyDetails = fixture();
  emptyDetails.milestones[0].items[0].details = "";
  assert.doesNotThrow(() => validateRoadmap(emptyDetails), "details is any string");

  const duplicateItem = fixture();
  duplicateItem.milestones[1].items[0].id = "stability";
  assert.throws(() => validateRoadmap(duplicateItem), /duplicate item id/);

  const duplicateMilestone = fixture();
  duplicateMilestone.milestones[1].id = "1.0";
  assert.throws(() => validateRoadmap(duplicateMilestone), /duplicate milestone id/);
});

test("validates every documented status", () => {
  for (const status of STATUSES) {
    const roadmap = fixture();
    roadmap.milestones[0].items[0].status = status;
    assert.doesNotThrow(() => validateRoadmap(roadmap), status);
  }
});

test("GitHub rendering includes milestones, items, metadata, links, and generation notice", () => {
  const markdown = renderGitHubRoadmap(fixture());
  assert.match(markdown, /^# Sungrazer SSH roadmap\n/);
  assert.match(markdown, /Generated snapshot from roadmap\.json/);
  assert.match(markdown, /static snapshot generated from `roadmap\.json`/);
  assert.match(markdown, /\[live roadmap\]\(https:\/\/sungrazer\.dev\/roadmap\)/);
  assert.match(markdown, /Live roadmap: https:\/\/sungrazer\.dev\/roadmap/);
  assert.match(markdown, /## 1\.0 — Stability/);
  assert.match(markdown, /### Stability/);
  assert.match(markdown, /\*\*Status:\*\* In development/);
  assert.match(markdown, /\*\*Category:\*\* Stability/);
  assert.match(markdown, /\*\*Version:\*\* 1\.0/);
  assert.match(markdown, /\*\*Issue:\*\* \[#12\]\(https:\/\/github\.com\/SpawnInsane\/sungrazer-ssh\/issues\/12\)/);
  assert.match(markdown, /\*\*Details:\*\* Existing surfaces only\./);
  assert.match(markdown, /\[Project board\]\(https:\/\/github\.com\/users\/example\/projects\/1\)/);
  assert.match(markdown, /\[documentation site\]\(https:\/\/docs\.sungrazer\.dev\/roadmap\)/);
  assert.match(markdown, /## 2\.0 — Research/);
  assert.match(markdown, /\*\*Status:\*\* Researching/);
  assert.equal(/\*\*Issue:\*\*/.test(markdown.split("## 2.0")[1]), false, "missing issue stays omitted");
  assert.equal(/\*\*Details:\*\*/.test(markdown.split("## 2.0")[1]), false, "missing details stays omitted");
});

test("docs rendering adds front matter, no duplicate H1, and links the GitHub roadmap", () => {
  const markdown = renderDocsRoadmap(fixture());
  assert.match(markdown, /^---\ntitle: Roadmap\n/);
  assert.match(markdown, /\ndescription: .+\n/);
  assert.match(markdown, /\norder: 95\nsection: Reference\n---\n/);
  assert.equal(/^# /m.test(markdown), false, "docs page title comes from front matter");
  assert.match(markdown, /Generated snapshot from roadmap\.json/);
  assert.match(markdown, /static snapshot generated from `roadmap\.json`/);
  assert.match(markdown, /\[live roadmap\]\(https:\/\/sungrazer\.dev\/roadmap\)/);
  assert.match(markdown, /https:\/\/github\.com\/SpawnInsane\/sungrazer-ssh\/blob\/develop\/ROADMAP\.md/);
  assert.equal(/Project board/.test(markdown), true, "optional projectUrl is supported");
  assert.equal(
    /Project board/.test(renderDocsRoadmap({ milestones: fixture().milestones })),
    false,
    "projectUrl line is omitted when absent"
  );
});

test("runRoadmap writes both generated files and check mode detects drift", () => {
  const dir = mkdtempSync(join(tmpdir(), "sungrazer-roadmap-"));
  try {
    const roadmap = fixture();
    writeFileSync(join(dir, "roadmap.json"), JSON.stringify(roadmap, null, 2));
    const first = runRoadmap({ rootDir: dir, check: false });
    assert.deepEqual(first.changed.sort(), ["ROADMAP.md", "docs-site/content/roadmap.md"]);
    assert.equal(first.milestones, 2);
    assert.equal(first.items, 2);

    const github = readFileSync(join(dir, "ROADMAP.md"), "utf8");
    const docs = readFileSync(join(dir, "docs-site", "content", "roadmap.md"), "utf8");
    assert.match(github, /Sungrazer SSH roadmap/);
    assert.match(docs, /title: Roadmap/);

    const clean = runRoadmap({ rootDir: dir, check: true });
    assert.deepEqual(clean.changed, []);

    writeFileSync(join(dir, "ROADMAP.md"), `${github}\nstale manual edit\n`);
    const drifted = runRoadmap({ rootDir: dir, check: true });
    assert.deepEqual(drifted.changed, ["ROADMAP.md"]);

    // The CLI --check exits non-zero on drift and leaves files untouched.
    assert.throws(
      () =>
        execFileSync(process.execPath, [SCRIPT, "--root", dir, "--check"], {
          encoding: "utf8",
          stdio: "pipe",
        }),
      (error) => error.status === 1 && /ROADMAP\.md/.test(error.stderr)
    );

    runRoadmap({ rootDir: dir, check: false });
    const output = execFileSync(process.execPath, [SCRIPT, "--root", dir, "--check"], { encoding: "utf8" });
    assert.match(output, /up to date/i);

    // Changing the data without regenerating is drift too.
    roadmap.milestones[0].title = "Changed";
    writeFileSync(join(dir, "roadmap.json"), JSON.stringify(roadmap, null, 2));
    assert.deepEqual(runRoadmap({ rootDir: dir, check: true }).changed.sort(), [
      "ROADMAP.md",
      "docs-site/content/roadmap.md",
    ]);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("checked-in generated roadmaps match roadmap.json and the contract", () => {
  const roadmap = JSON.parse(readFileSync(join(ROOT, "roadmap.json"), "utf8"));
  assert.doesNotThrow(() => validateRoadmap(roadmap));
  const statuses = new Set(roadmap.milestones.flatMap((milestone) => milestone.items.map((item) => item.status)));
  for (const expected of ["In development", "Planned", "Under consideration", "Researching"]) {
    assert.equal(statuses.has(expected), true, `roadmap.json uses ${expected}`);
  }
  const ro = execFileSync(process.execPath, [SCRIPT, "--check"], {
    cwd: ROOT,
    encoding: "utf8",
  });
  assert.match(ro, /up to date/i);

  for (const file of ["ROADMAP.md", "docs-site/content/roadmap.md"]) {
    const markdown = readFileSync(join(ROOT, file), "utf8");
    assert.match(markdown, /Generated snapshot from roadmap\.json/);
    assert.match(markdown, /https:\/\/sungrazer\.dev\/roadmap/);
    assert.match(markdown, /\[Project board\]\(https:\/\/github\.com\/users\/SpawnInsane\/projects\/2\)/);
  }
});
