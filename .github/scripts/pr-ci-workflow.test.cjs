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
const actionUses = uses.filter((use) => use !== "./.github/workflows/crypto-bridge-tests.yml");
assert.ok(actionUses.length > 0, "expected pinned actions");
for (const action of actionUses) {
  assert.match(action, /^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+@[0-9a-f]{40}$/, `unpinned action: ${action}`);
}
const allowedActions = new Set([
  "actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1",
  "actions/setup-node@8fccf151e3ba8038c300f83b40c8fd1e94f9c5ce",
  "Swatinem/rust-cache@d1527c8f67ef9af357290475d4af4b0fab8f12e0",
]);
for (const action of actionUses) {
  assert.ok(allowedActions.has(action), `unexpected action ${action}`);
}
assert.ok(
  uses.includes("./.github/workflows/crypto-bridge-tests.yml"),
  "main pull requests must call the reusable crypto bridge workflow",
);
assert.equal(
  (text.match(/uses: actions\/checkout@/g) || []).length,
  (text.match(/persist-credentials: false/g) || []).length,
  "every checkout must disable persisted credentials",
);

// The workflow job always runs and classifies the complete pull request diff.
// Every other job is selected from those outputs.
const workflow = jobBlock("workflow");
assert.match(workflow, /outputs:\n\s+frontend: \$\{\{ steps\.scope\.outputs\.frontend \}\}/);
assert.match(workflow, /^\s+rust_sync: \$\{\{ steps\.scope\.outputs\.rust_sync \}\}$/m);
assert.match(workflow, /^\s+sync_server: \$\{\{ steps\.scope\.outputs\.sync_server \}\}$/m);
assert.match(workflow, /^\s+docs: \$\{\{ steps\.scope\.outputs\.docs \}\}$/m);
assert.match(workflow, /^\s+crypto_bridge: \$\{\{ steps\.scope\.outputs\.crypto_bridge \}\}$/m);
assert.match(
  workflow,
  /fetch-depth: \$\{\{ \(github\.event\.pull_request\.base\.ref == 'main' && github\.event\.pull_request\.head\.ref == 'pre-release' && github\.event\.pull_request\.head\.repo\.full_name == github\.repository\) && '0' \|\| '2' \}\}/,
  "only same-repository pre-release -> main promotions may fetch full history",
);
assert.match(workflow, /PR_HEAD_SHA: \$\{\{ github\.event\.pull_request\.head\.sha \}\}/);
assert.match(workflow, /run: node \.github\/scripts\/stable-promotion\.cjs/);
assert.match(workflow, /run: node \.github\/scripts\/stable-promotion\.test\.cjs/);
assert.match(workflow, /run: node \.github\/scripts\/pr-ci-scope\.test\.cjs/);
assert.match(workflow, /run: node \.github\/scripts\/pr-ci-scope\.cjs/);
for (const job of ["frontend", "rust-sync", "sync-server", "docs"]) {
  const block = jobBlock(job);
  assert.match(block, /needs: workflow/, `${job} depends on classification`);
}

// Main pull requests run the crypto bridge matrix through the reusable workflow
// so they share the promotion gate and path selection.
const cryptoBridge = jobBlock("crypto-bridge");
assert.match(cryptoBridge, /needs: workflow/);
assert.match(
  cryptoBridge,
  /if: github\.event\.pull_request\.base\.ref == 'main' && needs\.workflow\.outputs\.crypto_bridge == 'true'/,
);
assert.match(cryptoBridge, /uses: \.\/\.github\/workflows\/crypto-bridge-tests\.yml/);

// Frontend: npm ci, unit tests, and the type-check plus production build.
const frontend = jobBlock("frontend");
assert.match(frontend, /if: needs\.workflow\.outputs\.frontend == 'true'/);
assert.match(frontend, /runs-on: ubuntu-latest/);
assert.match(frontend, /run: npm ci --no-audit --no-fund/);
assert.match(frontend, /run: npm test/);
assert.match(frontend, /run: npm run build/);

// Rust sync tests: Windows native build, frontend assets built first from the
// local Vite binary, and the `sync` filter selects the sync module suites.
// Draft pull requests defer this job; ready_for_review runs it.
const rust = jobBlock("rust-sync");
assert.ok(rust.includes("save-if: ${{ github.base_ref == 'pre-release' || github.base_ref == 'main' }}"));
assert.match(
  rust,
  /if: needs\.workflow\.outputs\.rust_sync == 'true' && github\.event\.pull_request\.draft == false/,
);
assert.match(rust, /runs-on: windows-2025/);
assert.match(rust, /workspaces: \|\n\s+src-tauri -> target/);
assert.match(rust, /run: npm ci --no-audit --no-fund/);
assert.match(rust, /run: npm exec --offline -- vite build/);
assert.doesNotMatch(rust, /run: npm run build/);
assert.match(rust, /working-directory: src-tauri/);
assert.match(rust, /run: cargo test --locked sync -- --test-threads=1/);

// Sync server: the repository's npm test script covers all test files,
// including the migration parity tests.
const syncServer = jobBlock("sync-server");
assert.match(syncServer, /if: needs\.workflow\.outputs\.sync_server == 'true'/);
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
// generated output with the repository's website checker. The unique Website
// PR checks (release stamping and website syntax) run here too.
const docs = jobBlock("docs");
assert.match(docs, /if: needs\.workflow\.outputs\.docs == 'true'/);
assert.match(docs, /run: npm --prefix docs-site ci --no-audit --no-fund/);
assert.match(docs, /run: npm --prefix docs-site test/);
assert.match(docs, /run: npm --prefix docs-site run build/);
assert.match(docs, /run: node \.github\/scripts\/check-website\.mjs/);
assert.match(docs, /run: node \.github\/scripts\/stamp-site-release\.test\.cjs/);
assert.match(docs, /node --check site\/app\.js/);
assert.match(docs, /node --check docs-site\/assets\/docs\.js/);

// The Website workflow is manual only now; its pull request checks live in PR CI.
const website = fs
  .readFileSync(path.join(root, ".github", "workflows", "website.yml"), "utf8")
  .replace(/\r\n/g, "\n")
  .split("\n")
  .filter((line) => !line.trimStart().startsWith("#"))
  .join("\n");
assert.doesNotMatch(website, /^  pull_request:/m);
assert.match(website, /^on:\n  workflow_dispatch:/m);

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
