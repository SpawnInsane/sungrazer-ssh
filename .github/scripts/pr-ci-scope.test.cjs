// Unit tests for .github/scripts/pr-ci-scope.cjs.
// Run with: node .github/scripts/pr-ci-scope.test.cjs
const assert = require("node:assert/strict");
const { execFileSync, spawnSync } = require("node:child_process");
const { mkdirSync, mkdtempSync, rmSync, writeFileSync } = require("node:fs");
const os = require("node:os");
const path = require("node:path");

const { SCOPES, classifyPaths, collectChangedPaths, emptyScopes, allScopes } = require("./pr-ci-scope.cjs");

const scopeSet = (paths) => {
  const result = classifyPaths(paths);
  return new Set(SCOPES.filter((scope) => result[scope]));
};

assert.deepEqual(scopeSet([]), new Set());
assert.deepEqual(scopeSet(["roadmap-worker/src/index.js", "body.md"]), new Set());
assert.deepEqual(scopeSet(["src/app.ts", "body.md"]), new Set(["frontend"]));
assert.deepEqual(scopeSet(["README.md", "docs/media/example.png", "roadmap.json", "body.md"]), new Set(["docs"]));
assert.deepEqual(scopeSet([" src/app.ts"]), new Set(SCOPES));
assert.deepEqual(scopeSet(["sync-server/index.js", "body.md"]), new Set(["sync_server"]));
assert.deepEqual(scopeSet(["src/app.ts"]), new Set(["frontend"]));
assert.deepEqual(scopeSet(["index.html"]), new Set(["frontend"]));
assert.deepEqual(scopeSet(["package-lock.json"]), new Set(["frontend"]));
assert.deepEqual(scopeSet(["sync-server/src/index.js"]), new Set(["sync_server"]));
assert.deepEqual(scopeSet(["src-tauri/src/sync.rs"]), new Set(["rust_sync"]));
assert.deepEqual(scopeSet(["docs-site/content/index.md"]), new Set(["docs"]));
assert.deepEqual(scopeSet(["site/index.html"]), new Set(["docs"]));
assert.deepEqual(scopeSet([".github/scripts/check-website.mjs"]), new Set(["docs"]));
assert.deepEqual(scopeSet([".github/scripts/stamp-site-release.test.cjs"]), new Set(["docs"]));

// Shared inputs trigger every component that actually reads them.
assert.deepEqual(scopeSet(["crypto-registry.json"]), new Set(["frontend", "rust_sync", "crypto_bridge"]));
assert.deepEqual(scopeSet(["src/version.json"]), new Set(["frontend", "rust_sync"]));
assert.deepEqual(scopeSet([".github/scripts/interop-ml-dsa.cjs"]), new Set(["rust_sync", "crypto_bridge"]));
assert.deepEqual(scopeSet(["src-tauri/src/updates.rs"]), new Set(["rust_sync", "crypto_bridge"]));
assert.deepEqual(scopeSet(["src-tauri/src/sync.rs"]), new Set(["rust_sync"]));

// Mixed changes union their scopes.
assert.deepEqual(
  scopeSet(["src/app.ts", "sync-server/src/index.js", "site/index.html"]),
  new Set(["frontend", "sync_server", "docs"]),
);

// Unknown paths and classifier changes fail closed to the full matrix, and so
// do the stable-promotion helpers and the version sync workflow.
for (const unknown of [
  "mystery.bin",
  ".github/workflows/pr-ci.yml",
  ".github/scripts/pr-ci-scope.cjs",
  ".github/scripts/stable-promotion.cjs",
  ".github/workflows/sync-release-version.yml",
]) {
  assert.deepEqual(scopeSet([unknown]), new Set(SCOPES), `expected all scopes for ${unknown}`);
}
assert.deepEqual(classifyPaths([]), emptyScopes());
assert.deepEqual(classifyPaths(["mystery.bin"]), allScopes());

// The git range is the synthetic merge commit against its base parent.
// Paths with spaces still arrive intact through the NUL-separated file list,
// and a merge whose first parent is not the base is rejected.
const repo = mkdtempSync(path.join(os.tmpdir(), "pr-ci-scope-git-"));
try {
  const git = (...args) => execFileSync("git", args, { cwd: repo, encoding: "utf8" }).trim();
  git("init", "-q", "-b", "main");
  git("config", "user.email", "test@example.invalid");
  git("config", "user.name", "Test");
  git("config", "commit.gpgsign", "false");
  writeFileSync(path.join(repo, "README.md"), "base\n");
  git("add", ".");
  git("commit", "-qm", "base");
  const oldBase = git("rev-parse", "HEAD");
  git("checkout", "-qb", "feature");
  mkdirSync(path.join(repo, "src"));
  mkdirSync(path.join(repo, "sync-server"));
  writeFileSync(path.join(repo, "src", "app.ts"), "feature\n");
  writeFileSync(path.join(repo, "sync-server", "changed file.js"), "feature\n");
  git("add", ".");
  git("commit", "-qm", "feature");
  git("checkout", "-q", "main");
  writeFileSync(path.join(repo, "README.md"), "base update\n");
  git("add", ".");
  git("commit", "-qm", "base update");
  const base = git("rev-parse", "HEAD");
  git("merge", "-q", "--no-ff", "--no-edit", "-m", "merge", "feature");
  const merge = git("rev-parse", "HEAD");

  const changed = collectChangedPaths(base, merge, repo).sort();
  assert.deepEqual(changed, ["src/app.ts", "sync-server/changed file.js"]);
  assert.deepEqual(classifyPaths(changed), {
    frontend: true,
    rust_sync: false,
    sync_server: true,
    docs: false,
    crypto_bridge: false,
  });
  assert.throws(() => collectChangedPaths(oldBase, merge, repo), /first parent/);
} finally {
  rmSync(repo, { recursive: true, force: true });
}

// A missing or invalid git range falls back to running everything instead of
// silently skipping work. The CLI still exits 0 after emitting all scopes.
const temp = mkdtempSync(path.join(os.tmpdir(), "pr-ci-scope-"));
try {
  const result = spawnSync(process.execPath, [path.join(__dirname, "pr-ci-scope.cjs")], {
    cwd: temp,
    env: { ...process.env, PR_BASE_SHA: "", PR_MERGE_SHA: "HEAD", GITHUB_OUTPUT: "" },
    encoding: "utf8",
  });
  assert.equal(result.status, 0, result.stderr);
  const lines = result.stdout.trim().split(/\r?\n/);
  const summary = JSON.parse(lines[lines.length - 1]);
  assert.deepEqual(summary.scopes, allScopes());
} finally {
  rmSync(temp, { recursive: true, force: true });
}

console.log("PR CI scope classifier checks passed.");
