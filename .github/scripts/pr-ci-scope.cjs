// Select component checks for the tree that would actually merge into the base.
const { appendFileSync } = require("node:fs");
const { execFileSync } = require("node:child_process");

// Must stay equivalent to the paths filter on crypto-bridge-tests.yml; the
// native CI contract test enforces the match.
const CRYPTO_BRIDGE_PATHS = [
  ".github/workflows/crypto-bridge-tests.yml",
  ".github/workflows/pre-release.yml",
  ".github/scripts/interop-ml-dsa.cjs",
  ".github/scripts/build-update-manifest.cjs",
  ".github/scripts/build-update-manifest.test.cjs",
  ".github/scripts/update-manifest-bridge.cjs",
  ".github/scripts/update-manifest-bridge.test.cjs",
  "crypto-registry.json",
  "src-tauri/src/updates.rs",
  "src-tauri/src/update_bridge.rs",
  "src-tauri/src/post_quantum.rs",
  "src-tauri/src/ssh.rs",
  "src-tauri/src/sftp.rs",
  "src-tauri/tests/update_bridge_interop.rs",
  "src-tauri/Cargo.toml",
  "src-tauri/Cargo.lock",
  "src-tauri/build.rs",
  "src-tauri/tauri.conf.json",
];

const SCOPES = ["frontend", "rust_sync", "sync_server", "docs", "crypto_bridge"];
const emptyScopes = () => Object.fromEntries(SCOPES.map(key => [key, false]));
const allScopes = () => Object.fromEntries(SCOPES.map(key => [key, true]));

function classifyPaths(paths) {
  const jobs = emptyScopes();
  for (const file of paths) {
    // Release notes accompany every change, but are consumed at publication.
    if (file === "body.md") continue;
    // The separate roadmap workflow tests the worker, not the docs build.
    if (file.startsWith("roadmap-worker/")) continue;
    if (CRYPTO_BRIDGE_PATHS.includes(file)) {
      jobs.crypto_bridge = true;
    }
    if (file === "crypto-registry.json" || file === "src/version.json") {
      jobs.frontend = jobs.rust_sync = true;
    } else if (file.startsWith("src/") || ["index.html", "package.json", "package-lock.json",
      "tsconfig.json", "vite.config.ts", "vitest.config.ts"].includes(file)) {
      jobs.frontend = true;
    } else if (file.startsWith("src-tauri/") || file === ".github/scripts/interop-ml-dsa.cjs" ||
               file === ".github/scripts/rehearse-release.cjs") {
      jobs.rust_sync = true;
    } else if (file.startsWith("sync-server/")) {
      jobs.sync_server = true;
    } else if (/^(docs-site|docs|site)\//.test(file) || /^[^/]+\.md$/.test(file) ||
               ["roadmap.json", "scripts/roadmap.mjs", "scripts/roadmap.test.mjs",
                ".github/scripts/check-website.mjs", ".github/scripts/stamp-site-release.cjs",
                ".github/scripts/stamp-site-release.test.cjs"].includes(file)) {
      jobs.docs = true;
    } else {
      return allScopes();
    }
  }
  return jobs;
}

function collectChangedPaths(base, merge, cwd) {
  const git = (...args) => execFileSync("git", args, { cwd, encoding: "utf8" });
  if (!base || !merge) throw new Error("missing pull request revisions");
  // Depth two supplies both parents. Never narrow checks using a stale base.
  const parents = git("show", "-s", "--format=%P", merge).trim().split(" ");
  if (parents.length !== 2 || parents[0] !== base) {
    throw new Error("expected a PR merge with the base as first parent");
  }
  // Treat moves as deletion + addition. Preserve newlines and whitespace.
  return git("diff", "--no-renames", "--name-only", "-z", base, merge, "--").split("\0").filter(Boolean);
}

if (require.main === module) {
  const { PR_BASE_SHA, PR_MERGE_SHA, GITHUB_OUTPUT } = process.env;
  let scopes;
  try {
    scopes = classifyPaths(collectChangedPaths(PR_BASE_SHA, PR_MERGE_SHA, process.cwd()));
  } catch {
    console.error("::warning::Cannot verify pull request diff; selecting all components.");
    scopes = allScopes();
  }
  if (GITHUB_OUTPUT) {
    for (const key of SCOPES) appendFileSync(GITHUB_OUTPUT, `${key}=${scopes[key]}\n`);
  }
  console.log(JSON.stringify({ scopes }));
}

module.exports = {
  CRYPTO_BRIDGE_PATHS,
  SCOPES,
  allScopes,
  classifyPaths,
  collectChangedPaths,
  emptyScopes,
};
