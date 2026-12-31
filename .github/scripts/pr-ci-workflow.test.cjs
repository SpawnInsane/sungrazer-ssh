// Contract tests for .github/workflows/pr-ci.yml.
// Run with: node .github/scripts/pr-ci-workflow.test.cjs
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");

const root = path.join(__dirname, "..", "..");
const workflowPath = path.join(root, ".github", "workflows", "pr-ci.yml");
const raw = fs.readFileSync(workflowPath, "utf8").replace(/\r\n/g, "\n");
// Ignore full-line comments so explanatory prose cannot trip the safety checks.
const text = raw
  .split("\n")
  .filter((line) => !line.trimStart().startsWith("#"))
  .join("\n");

function jobBlock(id) {
  const marker = `\n  ${id}:\n`;
  const start = text.indexOf(marker);
  assert.notEqual(start, -1, `missing job ${id}`);
  const rest = text.slice(start + marker.length);
  const next = rest.search(/\n  [a-z0-9-]+:\n/);
  return next === -1 ? rest : rest.slice(0, next);
}

// The workflow runs untrusted pull request code: it must only be triggered by
// pull_request on the protected branches, never pull_request_target or push.
assert.match(text, /^on:\n  pull_request:\n    branches:\n      - develop\n      - pre-release\n      - main\n/m);
assert.doesNotMatch(text, /pull_request_target/);
assert.doesNotMatch(text, /^\s+push:/m);
assert.doesNotMatch(text, /^\s+workflow_dispatch:/m);
assert.match(text, /^\s+types: \[opened, reopened, synchronize, ready_for_review\]$/m);

// Least privilege: read-only contents, no secrets, no write scopes anywhere.
assert.match(text, /^permissions:\n  contents: read$/m);
assert.doesNotMatch(text, /write(?:-all)?\b/);
assert.doesNotMatch(text, /secrets\./);
assert.doesNotMatch(text, /^\s+secrets:/m);
assert.doesNotMatch(text, /github\.token/i);
assert.match(text, /^concurrency:\n  group: .+\n  cancel-in-progress: true$/m);

// Every job is bounded and every action is pinned to a full commit SHA.
for (const job of ["workflow", "frontend", "rust-sync", "sync-server", "docs"]) {
  assert.match(jobBlock(job), /timeout-minutes: \d+/, `${job} needs a timeout`);
}
const uses = [...text.matchAll(/uses:\s+(\S+)/g)].map((match) => match[1]);
assert.ok(uses.length > 0, "expected pinned actions");
for (const action of uses) {
  assert.match(action, /^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+@[0-9a-f]{40}$/, `unpinned action: ${action}`);
}
const allowedActions = new Set([
  "actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1",
  "actions/setup-node@8fccf151e3ba8038c300f83b40c8fd1e94f9c5ce",
  "Swatinem/rust-cache@d1527c8f67ef9af357290475d4af4b0fab8f12e0",
]);
for (const action of uses) {
  assert.ok(allowedActions.has(action), `unexpected action ${action}`);
}
assert.equal(
  (text.match(/uses: actions\/checkout@/g) || []).length,
  (text.match(/persist-credentials: false/g) || []).length,
  "every checkout must disable persisted credentials",
);

// Frontend: npm ci, unit tests, and the type-check plus production build.
const frontend = jobBlock("frontend");
assert.match(frontend, /runs-on: ubuntu-latest/);
assert.match(frontend, /run: npm ci --no-audit --no-fund/);
assert.match(frontend, /run: npm test/);
assert.match(frontend, /run: npm run build/);

// Rust sync tests: Windows native build, frontend assets built first, and the
// `sync` filter selects the sync module suites.
const rust = jobBlock("rust-sync");
assert.match(rust, /runs-on: windows-2025/);
assert.match(rust, /workspaces: \|\n\s+src-tauri -> target/);
assert.match(rust, /run: npm ci --no-audit --no-fund/);
assert.match(rust, /run: npm run build/);
assert.match(rust, /working-directory: src-tauri/);
assert.match(rust, /run: cargo test --locked sync -- --test-threads=1/);

// Sync server: the repository's npm test script covers all test files,
// including the migration parity tests.
const syncServer = jobBlock("sync-server");
assert.match(syncServer, /working-directory: sync-server/);
assert.match(syncServer, /run: npm test/);
assert.doesNotMatch(syncServer, /npm ci/);
const syncPkg = JSON.parse(fs.readFileSync(path.join(root, "sync-server", "package.json"), "utf8"));
assert.equal(syncPkg.scripts.test, "node --test test/");
const syncTests = fs
  .readdirSync(path.join(root, "sync-server", "test"))
  .filter((name) => name.endsWith(".test.js"))
  .map((name) => fs.readFileSync(path.join(root, "sync-server", "test", name), "utf8"));
assert.ok(syncTests.length > 0, "expected sync-server tests");
for (const migration of ["0003-mfa-foundation.sql", "0004-sync-mfa-devices.sql", "0005-security-activity.sql"]) {
  assert.ok(
    fs.existsSync(path.join(root, "sync-server", "migrations", migration)),
    `missing migration ${migration}`,
  );
  assert.ok(
    syncTests.some((source) => source.includes(migration)),
    `no sync-server test covers ${migration}`,
  );
}

// Docs: install from the docs-site lockfile, run tests, build, and verify the
// generated output with the repository's website checker.
const docs = jobBlock("docs");
assert.match(docs, /run: npm --prefix docs-site ci --no-audit --no-fund/);
assert.match(docs, /run: npm --prefix docs-site test/);
assert.match(docs, /run: npm --prefix docs-site run build/);
assert.match(docs, /run: node \.github\/scripts\/check-website\.mjs/);

// The commands above must exist in the repository's scripts.
const rootPkg = JSON.parse(fs.readFileSync(path.join(root, "package.json"), "utf8"));
assert.equal(typeof rootPkg.scripts.test, "string");
assert.equal(typeof rootPkg.scripts.build, "string");
const docsPkg = JSON.parse(fs.readFileSync(path.join(root, "docs-site", "package.json"), "utf8"));
assert.equal(typeof docsPkg.scripts.test, "string");
assert.equal(typeof docsPkg.scripts.build, "string");

// No deploy, publish, or commit work belongs in PR CI.
assert.doesNotMatch(text, /wrangler\s+deploy|git\s+push|gh\s+release|tauri\s+build/i);

console.log("PR CI workflow checks passed.");
