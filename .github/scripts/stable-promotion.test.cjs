// Tests for .github/scripts/stable-promotion.cjs.
// Run with: node .github/scripts/stable-promotion.test.cjs
const assert = require("node:assert/strict");
const { execFileSync, spawnSync } = require("node:child_process");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");

const helperPath = path.join(__dirname, "stable-promotion.cjs");
const {
  isStablePromotion,
  stableVersionFileContent,
  verifyStablePromotion,
} = require(helperPath);

const sameRepo = {
  baseRef: "main",
  headRef: "pre-release",
  headRepoFullName: "example/project",
  repository: "example/project",
};

assert.equal(isStablePromotion(sameRepo), true);
assert.equal(isStablePromotion({ ...sameRepo, headRepoFullName: "someone/sungrazer" }), false);
assert.equal(isStablePromotion({ ...sameRepo, baseRef: "develop" }), false);
assert.equal(isStablePromotion({ ...sameRepo, headRef: "feature" }), false);
assert.equal(isStablePromotion({ ...sameRepo, repository: "" }), false);
assert.equal(stableVersionFileContent("v0.9.0"), '{\n  "version": "v0.9.0"\n}\n');

// Non-promotion pull requests must not inspect git history or version files.
const empty = fs.mkdtempSync(path.join(os.tmpdir(), "stable-promotion-empty-"));
try {
  assert.deepEqual(
    verifyStablePromotion({ cwd: empty, ...sameRepo, baseRef: "develop" }),
    { promotion: false },
  );
} finally {
  fs.rmSync(empty, { recursive: true, force: true });
}

// Promotion heads are clean only when the exact head version file equals what
// sync-release-version writes. Anything else fails closed.
const repo = fs.mkdtempSync(path.join(os.tmpdir(), "stable-promotion-git-"));
try {
  const git = (...args) =>
    execFileSync("git", args, { cwd: repo, encoding: "utf8" }).trim();
  git("init", "-q", "-b", "main");
  git("config", "user.email", "test@example.invalid");
  git("config", "user.name", "Test");
  git("config", "commit.gpgsign", "false");
  git("config", "tag.gpgsign", "false");
  git("config", "core.autocrlf", "false");
  fs.mkdirSync(path.join(repo, ".github", "scripts"), { recursive: true });
  fs.mkdirSync(path.join(repo, "src"), { recursive: true });
  fs.copyFileSync(
    path.join(__dirname, "calculate-release-version.cjs"),
    path.join(repo, ".github", "scripts", "calculate-release-version.cjs"),
  );
  fs.writeFileSync(path.join(repo, "src", "version.json"), stableVersionFileContent("v0.9.0"));
  git("add", ".");
  git("commit", "-qm", "chore: release");
  git("tag", "v0.9.0");
  fs.writeFileSync(path.join(repo, "README.md"), "change\n");
  git("add", "README.md");
  git("commit", "-qm", "fix: change");
  const headSha = git("rev-parse", "HEAD");

  const context = {
    cwd: repo,
    ...sameRepo,
    headRepoFullName: sameRepo.repository,
    headSha,
  };

  // Stale head: version file still carries the candidate version.
  const stale = verifyStablePromotion(context);
  assert.equal(stale.promotion, true);
  assert.equal(stale.ready, false);
  assert.equal(stale.newTag, "v0.9.1");
  assert.match(stale.message, /v0\.9\.1/);

  // A semantically equal but differently formatted file is still stale.
  fs.writeFileSync(path.join(repo, "src", "version.json"), '{"version":"v0.9.1"}');
  git("add", "src/version.json");
  git("commit", "-qm", "fix: compact version");
  assert.equal(
    verifyStablePromotion({ ...context, headSha: git("rev-parse", "HEAD") }).ready,
    false,
  );

  // Final/no-op head: exact file written by sync-release-version.
  fs.writeFileSync(path.join(repo, "src", "version.json"), stableVersionFileContent("v0.9.1"));
  git("add", "src/version.json");
  git("commit", "-qm", "chore: prepare v0.9.1 release");
  const finalSha = git("rev-parse", "HEAD");
  assert.deepEqual(verifyStablePromotion({ ...context, headSha: finalSha }), {
    promotion: true,
    ready: true,
    newTag: "v0.9.1",
  });

  // Missing version file or unreadable head fails closed.
  fs.rmSync(path.join(repo, "src", "version.json"));
  git("add", "-A");
  git("commit", "-qm", "fix: drop version");
  assert.throws(
    () => verifyStablePromotion({ ...context, headSha: git("rev-parse", "HEAD") }),
    /version/i,
  );

  const cli = (env) =>
    spawnSync(process.execPath, [helperPath], {
      cwd: repo,
      encoding: "utf8",
      env: {
        ...process.env,
        PR_BASE_REF: "main",
        PR_HEAD_REF: "pre-release",
        PR_HEAD_REPO_FULL_NAME: sameRepo.repository,
        GITHUB_REPOSITORY: sameRepo.repository,
        PR_HEAD_SHA: finalSha,
        ...env,
      },
    });

  const clean = cli({});
  assert.equal(clean.status, 0, clean.stderr);
  assert.match(clean.stdout, /v0\.9\.1/);

  const staleCli = cli({ PR_HEAD_SHA: headSha });
  assert.equal(staleCli.status, 1);
  assert.match(staleCli.stderr, /::error::.*v0\.9\.1/);

  const other = cli({ PR_BASE_REF: "develop", PR_HEAD_SHA: "" });
  assert.equal(other.status, 0, other.stderr);
} finally {
  fs.rmSync(repo, { recursive: true, force: true });
}

// The sync workflow must write the same exact bytes the gate expects.
const syncWorkflow = fs
  .readFileSync(path.join(__dirname, "..", "workflows", "sync-release-version.yml"), "utf8")
  .replace(/\r\n/g, "\n");
assert.match(syncWorkflow, /stableVersionFileContent/);

console.log("Stable promotion gate checks passed.");
