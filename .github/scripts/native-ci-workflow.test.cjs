// Contract tests for the native CI workflows:
// .github/workflows/crypto-bridge-tests.yml and .github/workflows/pre-release.yml.
// Run with: node .github/scripts/native-ci-workflow.test.cjs
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");

const root = path.join(__dirname, "..", "..");

function readWorkflow(name) {
  const raw = fs
    .readFileSync(path.join(root, ".github", "workflows", name), "utf8")
    .replace(/\r\n/g, "\n");
  // Ignore full-line comments so explanatory prose cannot trip the safety checks.
  const text = raw
    .split("\n")
    .filter((line) => !line.trimStart().startsWith("#"))
    .join("\n");
  return text;
}

function jobBlock(text, id) {
  const marker = `\n  ${id}:\n`;
  const start = text.indexOf(marker);
  assert.notEqual(start, -1, `missing job ${id}`);
  const rest = text.slice(start + marker.length);
  const next = rest.search(/\n  [a-z0-9-]+:\n/);
  return next === -1 ? rest : rest.slice(0, next);
}

function triggerBlock(text, event) {
  const marker = `\n  ${event}:\n`;
  const start = text.indexOf(marker);
  assert.notEqual(start, -1, `missing ${event} trigger`);
  const rest = text.slice(start + marker.length);
  const next = rest.search(/\n  [a-z_]+:\n/);
  return next === -1 ? rest : rest.slice(0, next);
}

function listItems(block, key) {
  const lines = block.split("\n");
  const index = lines.findIndex((line) => line.startsWith(`    ${key}:`));
  if (index === -1) return [];
  const inline = lines[index].slice(5 + key.length).trim();
  if (inline.startsWith("[") && inline.endsWith("]")) {
    return inline
      .slice(1, -1)
      .split(",")
      .map((item) => item.trim().replace(/^['"]|['"]$/g, ""))
      .filter(Boolean);
  }
  const items = [];
  for (const line of lines.slice(index + 1)) {
    const match = line.match(/^      -\s+(.+)$/);
    if (!match) break;
    items.push(match[1].trim().replace(/^['"]|['"]$/g, ""));
  }
  return items;
}

const crypto = readWorkflow("crypto-bridge-tests.yml");

// ---------------------------------------------------------------------------
// Crypto bridge tests workflow: scoped PR trigger, safe triggers, no secrets.
// ---------------------------------------------------------------------------
const cryptoPullRequest = triggerBlock(crypto, "pull_request");
assert.deepEqual(
  listItems(cryptoPullRequest, "types"),
  ["opened", "reopened", "synchronize", "ready_for_review"],
  "crypto bridge PRs must run on draft-to-ready transitions",
);
assert.match(crypto, /^  workflow_dispatch:\n/m);
assert.match(crypto, /^  workflow_call:\n/m);
assert.doesNotMatch(crypto, /pull_request_target/);
assert.doesNotMatch(crypto, /^\s+push:/m);

const cryptoPaths = new Set(listItems(cryptoPullRequest, "paths"));
// Main pull requests use PR CI's reusable call so they inherit the promotion
// gate; other branches keep the direct trigger.
assert.deepEqual(
  listItems(cryptoPullRequest, "branches-ignore"),
  ["main"],
  "crypto bridge must defer main pull requests to PR CI",
);
const { CRYPTO_BRIDGE_PATHS } = require("./pr-ci-scope.cjs");
assert.deepEqual(
  [...CRYPTO_BRIDGE_PATHS].sort(),
  [...cryptoPaths].sort(),
  "PR CI crypto bridge path selection must match the crypto bridge workflow paths",
);
for (const required of [
  ".github/workflows/crypto-bridge-tests.yml",
  ".github/workflows/pre-release.yml",
  ".github/scripts/interop-ml-dsa.cjs",
  ".github/scripts/build-update-manifest.cjs",
  ".github/scripts/build-update-manifest.test.cjs",
  ".github/scripts/update-manifest-bridge.cjs",
  ".github/scripts/update-manifest-bridge.test.cjs",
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
]) {
  assert.ok(cryptoPaths.has(required), `crypto bridge paths must include ${required}`);
}
for (const unrelated of ["package.json", "package-lock.json"]) {
  assert.ok(
    !cryptoPaths.has(unrelated),
    `crypto bridge paths must not include unrelated root npm path ${unrelated}`,
  );
}

// Least privilege: read-only contents, no secrets, no write scopes anywhere.
assert.match(crypto, /^permissions:\n  contents: read$/m);
assert.doesNotMatch(crypto, /write(?:-all)?\b/);
assert.doesNotMatch(crypto, /secrets\./);
assert.doesNotMatch(crypto, /^\s+secrets:/m);
assert.doesNotMatch(crypto, /github\.token/i);
assert.match(crypto, /^concurrency:\n  group: .+\n  cancel-in-progress: true$/m);

// Every action is pinned to a full commit SHA and no checkout persists creds.
const cryptoUses = [...crypto.matchAll(/uses:\s+(\S+)/g)].map((match) => match[1]);
assert.ok(cryptoUses.length > 0, "expected pinned actions");
const allowedActions = new Set([
  "actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1",
  "actions/setup-node@8fccf151e3ba8038c300f83b40c8fd1e94f9c5ce",
  "Swatinem/rust-cache@d1527c8f67ef9af357290475d4af4b0fab8f12e0",
]);
for (const action of cryptoUses) {
  assert.match(action, /^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+@[0-9a-f]{40}$/, `unpinned action: ${action}`);
  assert.ok(allowedActions.has(action), `unexpected action ${action}`);
}
assert.equal(
  (crypto.match(/uses: actions\/checkout@/g) || []).length,
  (crypto.match(/persist-credentials: false/g) || []).length,
  "every checkout must disable persisted credentials",
);

// The interop matrix runs all three platforms for manual and reusable calls,
// while draft pull requests defer the platform matrix until ready_for_review.
const interop = jobBlock(crypto, "interop");
assert.ok(interop.includes("save-if: ${{ github.ref == 'refs/heads/pre-release' || github.ref == 'refs/heads/main' || github.base_ref == 'pre-release' || github.base_ref == 'main' }}"));
assert.match(interop, /name: ML-DSA-65 interop \(\$\{\{ matrix\.os \}\}\)/);
assert.match(interop, /runs-on: \$\{\{ matrix\.os \}\}/);
assert.match(interop, /timeout-minutes: \d+/);
assert.match(
  interop,
  /matrix:\n\s+os:\n\s+- ubuntu-latest\n\s+- windows-latest\n\s+- macos-latest/,
);
assert.match(
  interop,
  /^    if: .*github\.event_name != 'pull_request' \|\| github\.event\.pull_request\.draft == false$/m,
  "draft pull requests must defer the matrix while manual and reusable runs always run it",
);

// Node dependencies use the npm cache and the same local-asset build as PR CI.
assert.match(interop, /node-version: '26'/);
assert.match(interop, /cache: npm/);
assert.match(interop, /cache-dependency-path: package-lock\.json/);
assert.match(interop, /run: npm ci --no-audit --no-fund/);
assert.match(interop, /run: npm exec --offline -- vite build/);
assert.doesNotMatch(interop, /npm run build/);
assert.doesNotMatch(interop, /run: npm ci\s*$/m);

// The crypto and updater checks themselves must stay intact.
assert.match(interop, /UPDATE_BRIDGE_INTEROP: '1'/);
assert.match(interop, /node \.github\/scripts\/interop-ml-dsa\.cjs probe/);
assert.match(interop, /node \.github\/scripts\/build-update-manifest\.test\.cjs/);
assert.match(interop, /node \.github\/scripts\/update-manifest-bridge\.test\.cjs/);
assert.match(
  interop,
  /cargo test --locked --bin sungrazer-ssh -- updates::tests update_bridge::tests post_quantum::tests ssh::tests sftp::tests/,
);
assert.match(interop, /cargo test --locked --test update_bridge_interop -- --nocapture/);

// ---------------------------------------------------------------------------
// Pre-release workflow: every push is evaluated, the release gate decides.
// ---------------------------------------------------------------------------
const pre = readWorkflow("pre-release.yml");
assert.match(pre, /^name: Pre-release build$/m);
const prePush = triggerBlock(pre, "push");
assert.deepEqual(listItems(prePush, "branches"), ["pre-release"]);
// Version-only commits must still start the workflow: a paths filter could
// hide a merged pull request whose only change is src/version.json, while the
// merged pull request gate and path classifier already stop automated
// version metadata pushes from publishing.
assert.deepEqual(listItems(prePush, "paths-ignore"), [], "pre-release pushes must not be ignored by path");
assert.deepEqual(listItems(prePush, "paths"), [], "pre-release pushes must not be narrowed by path");
assert.doesNotMatch(prePush, /^\s+paths(-ignore)?:/m);

const preCalculate = jobBlock(pre, "calculate_version");
assert.match(preCalculate, /name: Require a pull request merge into pre-release/);
assert.match(preCalculate, /node \.github\/scripts\/detect-program-changes\.test\.cjs/);
assert.match(preCalculate, /node \.github\/scripts\/calculate-release-version\.test\.cjs/);
assert.match(preCalculate, /node \.github\/scripts\/calculate-release-version\.cjs --channel=rc/);
assert.match(preCalculate, /node \.github\/scripts\/detect-program-changes\.cjs/);

const preCrypto = jobBlock(pre, "crypto_interop");
assert.match(preCrypto, /needs:\n\s+- calculate_version\n\s+- prepare_version/);
assert.match(preCrypto, /if: needs\.calculate_version\.outputs\.publish == 'true'/);
assert.match(preCrypto, /uses: \.\/\.github\/workflows\/crypto-bridge-tests\.yml/);

const preRelease = jobBlock(pre, "release");
for (const dependency of [
  "calculate_version",
  "prepare_version",
  "build_installers",
  "crypto_interop",
]) {
  assert.match(
    preRelease,
    new RegExp(`^\\s+- ${dependency}$`, "m"),
    `release job must keep waiting on ${dependency}`,
  );
}

console.log("Native CI workflow checks passed.");
