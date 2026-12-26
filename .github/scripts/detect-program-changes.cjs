// Decides whether the branch carries program changes that no published release
// includes yet, so the release workflows can skip the installer builds (and the
// release that needs them) for a release that would carry nothing but
// documentation and repository bookkeeping.
//
// Run in a release workflow from the commit being released, against the release
// it is compared with (the version calculation's previous_tag):
//   git diff --name-only "$BASE_TAG" HEAD > "$RUNNER_TEMP/changed-paths.txt"
//   node .github/scripts/detect-program-changes.cjs "$RUNNER_TEMP/changed-paths.txt"
//
// Comparing against the release tag instead of the merge's own parent is what
// keeps an unreleased program change from being lost: a candidate whose build
// failed, or one skipped while a release pull request was open, still shows up
// here after a documentation-only merge lands on top of it.
//
// Writes program_changed=true|false to $GITHUB_OUTPUT. The classifier fails
// closed: a missing or empty change list stops the step, and any path it does
// not recognize counts as a program change, so a release is never skipped on
// unknown input.
const { appendFileSync, existsSync, readFileSync } = require("node:fs");

// Whole trees whose only job is documentation, repository maintenance, or a
// separately deployed service rather than the desktop app bundle.
const NON_PROGRAM_PREFIXES = [".github/", "docs/", "docs-site/", "site/", "sync-server/", ".vscode/", ".devcontainer/"];

// Source trees are program even when the file is prose: a markdown file under
// src-tauri can be pulled into the binary with include_str! or bundled as a
// resource.
const PROGRAM_PREFIXES = ["src/", "src-tauri/"];

// Root-level repository files that never reach the app bundle.
const NON_PROGRAM_FILES = new Set([
  ".editorconfig",
  ".gitattributes",
  ".gitignore",
  ".gitmessage",
  "CODEOWNERS",
  "renovate.json",
]);

// Licence and contributor paperwork, with or without an extension.
const NON_PROGRAM_NAME = /^(?:LICEN[CS]E|COPYING|NOTICE|AUTHORS|CONTRIBUTORS|FUNDING)(?:\.[^/]*)?$/i;

// Repository files that are not the app itself but still decide how a release is
// built and signed, so a release is the only way to exercise a change to them.
// Requesting a major version belongs here too: the file exists only to change
// what the next release is called.
const ALWAYS_PROGRAM = new Set([
  ".github/release-major-version",
  ".github/workflows/build-installers.yml",
]);
const ALWAYS_PROGRAM_PREFIXES = [".github/actions/"];

// Release version metadata lives under src/ but is bookkeeping, not program:
// it changes during release preparation (an rc version on pre-release, a patch
// bump before a stable release) and must not make a docs-only promotion look
// like a program change. Checked before PROGRAM_PREFIXES so the src/ tree rule
// does not swallow it.
const NON_PROGRAM_PATHS = new Set(["src/version.json"]);

function normalize(candidate) {
  return String(candidate).replace(/\\/g, "/").replace(/^\.\//, "").trim();
}

function isProgramPath(candidate) {
  const path = normalize(candidate);
  if (!path) {
    return false;
  }
  if (ALWAYS_PROGRAM.has(path) || ALWAYS_PROGRAM_PREFIXES.some((prefix) => path.startsWith(prefix))) {
    return true;
  }
  if (NON_PROGRAM_PATHS.has(path)) {
    return false;
  }
  if (PROGRAM_PREFIXES.some((prefix) => path.startsWith(prefix))) {
    return true;
  }
  if (NON_PROGRAM_PREFIXES.some((prefix) => path.startsWith(prefix))) {
    return false;
  }
  // Prose documents are documentation wherever else they live, including the
  // release notes at the repository root.
  if (/\.(?:md|markdown|rst|adoc)$/i.test(path)) {
    return false;
  }
  if (!path.includes("/")) {
    if (NON_PROGRAM_FILES.has(path) || NON_PROGRAM_NAME.test(path)) {
      return false;
    }
  }
  // Everything else ships: the frontend, the Rust backend, build inputs, tests
  // that the build type-checks, and anything the classifier does not know.
  return true;
}

function classifyChangedPaths(paths) {
  const programFiles = [];
  const ignoredFiles = [];
  const seen = new Set();
  for (const candidate of paths) {
    const path = normalize(candidate);
    if (!path || seen.has(path)) {
      continue;
    }
    seen.add(path);
    (isProgramPath(path) ? programFiles : ignoredFiles).push(path);
  }
  return { programChanged: programFiles.length > 0, programFiles, ignoredFiles };
}

function writeOutput(name, value) {
  if (process.env.GITHUB_OUTPUT) {
    appendFileSync(process.env.GITHUB_OUTPUT, `${name}=${value}\n`);
  }
}

function main() {
  const input = process.argv[2];
  if (!input) {
    console.error("usage: detect-program-changes.cjs <changed-paths-file>");
    process.exit(2);
  }
  if (!existsSync(input)) {
    console.error(`::error::The changed-path list ${input} is missing; refusing to skip the release.`);
    process.exit(1);
  }
  const paths = readFileSync(input, "utf8").split(/\r?\n/);
  if (!paths.some((path) => normalize(path))) {
    console.error(`::error::${input} lists no changed paths; refusing to skip the release on unknown input.`);
    process.exit(1);
  }

  const { programChanged, programFiles, ignoredFiles } = classifyChangedPaths(paths);
  if (programChanged) {
    console.log(`Program files changed (${programFiles.length}):`);
    for (const path of programFiles) {
      console.log(`  ${path}`);
    }
    if (ignoredFiles.length > 0) {
      console.log(`Documentation and repository files also changed (${ignoredFiles.length}).`);
    }
  } else {
    console.log(`Only documentation and repository files changed (${ignoredFiles.length}); no installer build needed.`);
    for (const path of ignoredFiles) {
      console.log(`  ${path}`);
    }
  }
  writeOutput("program_changed", String(programChanged));
  process.stdout.write(`${JSON.stringify({ programChanged, programFiles, ignoredFiles })}\n`);
}

module.exports = { classifyChangedPaths, isProgramPath };

if (require.main === module) {
  main();
}
