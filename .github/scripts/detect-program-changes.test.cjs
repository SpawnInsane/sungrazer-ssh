// Run with: node .github/scripts/detect-program-changes.test.cjs
const assert = require("node:assert/strict");
const { spawnSync } = require("node:child_process");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");

const script = path.join(__dirname, "detect-program-changes.cjs");
const { classifyChangedPaths, isProgramPath } = require(script);
const workspace = fs.mkdtempSync(path.join(os.tmpdir(), "sungrazer-ssh-program-changes-"));

// Documentation and repository bookkeeping must never trigger an installer
// build: these changes cannot reach the app bundle.
for (const path of [
  "README.md",
  "SECURITY.md",
  "body.md",
  "AGENTS.md",
  "docs/setup.md",
  "docs/images/device-manager.png",
  "docs-site/content/security.md",
  "docs-site/build.mjs",
  "site/index.html",
  "site/app.js",
  "sync-server/src/index.js",
  "sync-server/wrangler.toml",
  "sync-server/test/index.test.js",
  "LICENSE.md",
  "LICENSE",
  "NOTICE",
  "CODE_OF_CONDUCT.md",
  "CONTRIBUTING.md",
  ".github/workflows/pre-release.yml",
  ".github/workflows/bumpversion.yml",
  ".github/scripts/detect-program-changes.cjs",
  ".github/pull_request_template.md",
  ".github/ISSUE_TEMPLATE/bug_report.yml",
  ".github/dependabot.yml",
  "src/version.json",
  ".vscode/settings.json",
  ".gitattributes",
  ".gitignore",
  ".editorconfig",
  "renovate.json",
]) {
  assert.equal(isProgramPath(path), false, `${path} should not build installers`);
}

// Anything that ships, or that the build consumes, still cuts a release.
for (const path of [
  "src/main.ts",
  "src/style.css",
  "src/updates.test.ts",
  "src-tauri/Cargo.toml",
  "src-tauri/Cargo.lock",
  "src-tauri/src/main.rs",
  "src-tauri/tauri.conf.json",
  "src-tauri/icons/icon.ico",
  "index.html",
  "package.json",
  "package-lock.json",
  "tsconfig.json",
  "vitest.config.ts",
  ".github/release-major-version",
  "unknown-file.bin",
]) {
  assert.equal(isProgramPath(path), true, `${path} should build installers`);
}

// Prose inside a source tree can be compiled in or bundled, so it is program.
assert.equal(isProgramPath("src-tauri/resources/help.md"), true);
assert.equal(isProgramPath("src/docs/notes.md"), true);

// Installer build and signing inputs are exercised only by a release.
assert.equal(isProgramPath(".github/workflows/build-installers.yml"), true);
assert.equal(isProgramPath(".github/actions/sign-commits/action.yml"), true);

const docsOnly = classifyChangedPaths(["README.md", "", "docs/setup.md", "README.md", "body.md"]);
assert.equal(docsOnly.programChanged, false);
assert.deepEqual(docsOnly.programFiles, []);
assert.deepEqual(docsOnly.ignoredFiles, ["README.md", "docs/setup.md", "body.md"]);

const mixed = classifyChangedPaths(["README.md", "src/main.ts"]);
assert.equal(mixed.programChanged, true);
assert.deepEqual(mixed.programFiles, ["src/main.ts"]);

// Windows-style separators and a leading ./ must classify the same way.
assert.equal(isProgramPath(".\\src\\updates.test.ts"), true);
assert.equal(isProgramPath("./docs/setup.md"), false);
assert.equal(isProgramPath(".\\src\\version.json"), false);
assert.equal(isProgramPath("./src/version.json"), false);

function run(pathList, { writeFile = true } = {}) {
  const listPath = path.join(workspace, "changed-paths.txt");
  if (writeFile) {
    fs.writeFileSync(listPath, pathList);
  }
  const githubOutput = path.join(workspace, "github-output.txt");
  fs.rmSync(githubOutput, { force: true });
  const env = { ...process.env, GITHUB_OUTPUT: githubOutput };
  const result = spawnSync(process.execPath, [script, listPath], { encoding: "utf8", env });
  return {
    status: result.status,
    output: `${result.stdout}${result.stderr}`,
    githubOutput: fs.existsSync(githubOutput) ? fs.readFileSync(githubOutput, "utf8") : "",
  };
}

const skipped = run("README.md\r\n.github/workflows/bumpversion.yml\r\n");
assert.equal(skipped.status, 0, skipped.output);
assert.equal(skipped.githubOutput, "program_changed=false\n");
assert.match(skipped.output, /no installer build needed/);
assert.equal(JSON.parse(skipped.output.trim().split("\n").pop()).programChanged, false);

// A release version bump alone must not cut a candidate: the version metadata
// under src/ is bookkeeping.
const versionOnly = run("src/version.json\n");
assert.equal(versionOnly.status, 0, versionOnly.output);
assert.equal(versionOnly.githubOutput, "program_changed=false\n");
assert.equal(JSON.parse(versionOnly.output.trim().split("\n").pop()).programChanged, false);

const built = run("docs/setup.md\nsrc/main.ts\n");
assert.equal(built.status, 0, built.output);
assert.equal(built.githubOutput, "program_changed=true\n");
assert.equal(JSON.parse(built.output.trim().split("\n").pop()).programChanged, true);

// Unknown input fails the step instead of skipping a release.
const empty = run("\n\r\n");
assert.equal(empty.status, 1);
assert.match(empty.output, /::error::/);

const missing = run("", { writeFile: false });
assert.equal(missing.status, 1);
assert.match(missing.output, /::error::/);

const noArguments = spawnSync(process.execPath, [script], { encoding: "utf8" });
assert.equal(noArguments.status, 2);

// ---------------------------------------------------------------------------
// The release gate, exercised against real git history. The workflows compare
// the commit being released with the release tag, so every merge shape has to
// classify the same way, and an unreleased program change must survive a later
// documentation-only merge on top of it.
// ---------------------------------------------------------------------------

// Windows does not always expose a spawnable `git` on the PATH that Node sees.
function findGit() {
  const candidates = process.env.GIT_BIN ? [process.env.GIT_BIN] : ["git"];
  if (process.platform === "win32") {
    candidates.push("C:/Program Files/Git/cmd/git.exe", "C:/Program Files/Git/bin/git.exe");
  }
  for (const candidate of candidates) {
    const probe = spawnSync(candidate, ["--version"], { encoding: "utf8" });
    if (!probe.error && probe.status === 0) {
      return candidate;
    }
  }
  throw new Error("git was not found; set GIT_BIN to its path");
}

const gitBinary = findGit();

function git(dir, args) {
  const result = spawnSync(
    gitBinary,
    [
      "-c", "user.name=Sungrazer SSH Test",
      "-c", "user.email=test@example.com",
      "-c", "commit.gpgsign=false",
      "-c", "tag.gpgsign=false",
      "-c", "init.defaultBranch=main",
      "-C", dir,
      ...args,
    ],
    { encoding: "utf8" },
  );
  if (result.status !== 0) {
    throw new Error(`git ${args.join(" ")} failed: ${result.stderr || result.stdout}`);
  }
  return result.stdout;
}

function write(dir, relative, body) {
  const target = path.join(dir, relative);
  fs.mkdirSync(path.dirname(target), { recursive: true });
  fs.appendFileSync(target, body);
}

let repository = 0;

// A published release at v1.0.0, with the program and a README already on it.
function publishedRelease() {
  repository += 1;
  const dir = path.join(workspace, `repo-${repository}`);
  fs.mkdirSync(dir, { recursive: true });
  git(dir, ["init", "-q"]);
  write(dir, "src/updates.ts", "export const version = 1;\n");
  write(dir, "README.md", "# Sungrazer SSH\n");
  git(dir, ["add", "-A"]);
  git(dir, ["commit", "-qm", "chore: initial"]);
  git(dir, ["tag", "v1.0.0"]);
  return dir;
}

function classifyGitDiff(dir, args) {
  const changed = git(dir, ["diff", "--name-only", ...args]).split(/\r?\n/).filter(Boolean);
  return classifyChangedPaths(changed);
}

// Land one commit through one of the merge styles GitHub offers, then report
// what the release gate would see between the last release and HEAD.
function land(shape, change) {
  const dir = publishedRelease();
  git(dir, ["checkout", "-qb", "feature"]);
  change(dir);
  git(dir, ["add", "-A"]);
  git(dir, ["commit", "-qm", "fix: change on the feature branch"]);
  git(dir, ["checkout", "-q", "main"]);
  if (shape === "merge") {
    git(dir, ["merge", "-q", "--no-ff", "feature", "-m", "chore: merge the feature branch"]);
  } else if (shape === "squash") {
    git(dir, ["merge", "-q", "--squash", "feature"]);
    git(dir, ["commit", "-qm", "chore: squash the feature branch"]);
  } else if (shape === "rebase") {
    git(dir, ["rebase", "-q", "main"]);
    git(dir, ["merge", "-q", "--ff-only", "feature"]);
  } else {
    throw new Error(`unknown merge shape: ${shape}`);
  }
  return { dir, sinceRelease: classifyGitDiff(dir, ["v1.0.0", "HEAD"]) };
}

const programChange = (dir) => write(dir, "src/updates.ts", "export const version = 2;\n");
const docsChange = (dir) => write(dir, "docs/setup.md", "Install it.\n");

for (const shape of ["merge", "squash", "rebase"]) {
  const program = land(shape, programChange);
  assert.equal(program.sinceRelease.programChanged, true, `${shape} merge must build installers`);
  assert.deepEqual(program.sinceRelease.programFiles, ["src/updates.ts"]);

  const docs = land(shape, docsChange);
  assert.equal(docs.sinceRelease.programChanged, false, `${shape} docs merge must skip installers`);
  assert.deepEqual(docs.sinceRelease.ignoredFiles, ["docs/setup.md"]);
}

// The regression a first-parent diff misses: a program change whose release was
// skipped or failed stays visible after a documentation-only merge lands on top
// of it, so the next release still builds it.
const carried = land("merge", programChange);
write(carried.dir, "README.md", "Updated instructions.\n");
git(carried.dir, ["commit", "-qam", "docs: update the readme"]);
const sinceRelease = classifyGitDiff(carried.dir, ["v1.0.0", "HEAD"]);
assert.equal(sinceRelease.programChanged, true);
assert.deepEqual(sinceRelease.programFiles, ["src/updates.ts"]);
// The last commit alone would have looked like a documentation-only change and
// dropped the unreleased program change.
assert.equal(classifyGitDiff(carried.dir, ["HEAD^1", "HEAD"]).programChanged, false);

fs.rmSync(workspace, { recursive: true, force: true });
console.log("detect-program-changes tests passed");
