#!/usr/bin/env node
// Standalone, test-only release rehearsal for the updater trust path.
//
// This script never networks, never runs an installer, never writes to the
// release artifact directories or repository, and never uses production keys.
// It requires a Node build with ML-DSA-65 support (Node 26+).
//
// What it does, using real downloaded release files:
//   1. Reads the embedded Tauri Minisign public key from src-tauri/tauri.conf.json.
//   2. Verifies every real latest.json Minisign signature against the matching
//      real installer bytes for all published platforms.
//   3. Checks that the older sibling latest.json is stale and that its signatures
//      are rejected against the newer installer bytes.
//   4. Generates a fresh ephemeral ML-DSA-65 key and runs the real bridge signer
//      (update-manifest-bridge.cjs) over the real latest.json and installers,
//      then verifies the resulting latest-v2.json with both the bridge CLI and
//      an independent Node ML-DSA-65 verification.
//
// It prints a single JSON report on stdout. Rust consumes that report and runs
// its own update_bridge::verify on every platform.
//
// Usage:
//   node .github/scripts/rehearse-release.cjs [--stable DIR] [--old DIR]
//
// Defaults match the local rehearsal cache:
//   stable: ./sg3-stable
//   old:    ./sg3-old

"use strict";

const crypto = require("node:crypto");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { execFileSync } = require("node:child_process");

const REPO_ROOT = path.resolve(__dirname, "..", "..");
const BRIDGE = path.join(__dirname, "update-manifest-bridge.cjs");
const TAURI_CONFIG = path.join(REPO_ROOT, "src-tauri", "tauri.conf.json");
const DEFAULT_STABLE = "./sg3-stable";
const DEFAULT_OLD = path.resolve(DEFAULT_STABLE, "..", "sg3-old");

const PLATFORMS = [
  "windows-x86_64",
  "darwin-x86_64",
  "darwin-aarch64",
  "linux-x86_64",
];
const ED25519_SPKI_PREFIX = Buffer.from("302a300506032b6570032100", "hex");
const ML_DSA_65_SPKI_PREFIX = Buffer.from(
  "308207b2300b0609608648016503040312038207a100",
  "hex",
);
const ML_DSA_65_PUBLIC_KEY_BYTES = 1952;
const ML_DSA_65_SIGNATURE_BYTES = 3309;

class RehearsalError extends Error {}

function fail(message) {
  throw new RehearsalError(message);
}

function decodeBase64(value, label) {
  if (typeof value !== "string") fail(`${label} must be a string`);
  const trimmed = value.trim();
  if (!trimmed) fail(`${label} is empty`);
  if (!/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(trimmed)) {
    fail(`${label} is not padded base64`);
  }
  const buffer = Buffer.from(trimmed, "base64");
  if (buffer.toString("base64") !== trimmed) {
    fail(`${label} is not canonical base64`);
  }
  return buffer;
}

function decodeUtf8Base64(value, label) {
  return decodeBase64(value, label).toString("utf8");
}

function readJsonFile(file, label) {
  let text;
  try {
    text = fs.readFileSync(file, "utf8");
  } catch (error) {
    fail(`cannot read ${label} ${file}: ${error.message}`);
  }
  let value;
  try {
    value = JSON.parse(text);
  } catch (error) {
    fail(`${label} ${file} is not valid JSON: ${error.message}`);
  }
  if (!value || typeof value !== "object" || Array.isArray(value)) {
    fail(`${label} ${file} must be a JSON object`);
  }
  return value;
}

function sha256Hex(buffer) {
  return crypto.createHash("sha256").update(buffer).digest("hex");
}

function compareSemver(left, right) {
  const parse = (value) => {
    const match = /^(\d+)\.(\d+)\.(\d+)$/.exec(value);
    if (!match) fail(`release rehearsal expects a plain version, got ${JSON.stringify(value)}`);
    return [Number(match[1]), Number(match[2]), Number(match[3])];
  };
  const a = parse(left);
  const b = parse(right);
  for (let i = 0; i < 3; i += 1) {
    if (a[i] !== b[i]) return a[i] < b[i] ? -1 : 1;
  }
  return 0;
}

function loadEmbeddedTauriPublicKey() {
  const config = readJsonFile(TAURI_CONFIG, "Tauri config");
  const encoded = config?.plugins?.updater?.pubkey;
  if (typeof encoded !== "string" || !encoded.trim()) {
    fail(`${TAURI_CONFIG} has no plugins.updater.pubkey`);
  }
  const text = decodeUtf8Base64(encoded, "embedded Tauri updater public key");
  const lines = text.split(/\r?\n/);
  if (lines.length < 2 || !lines[0].startsWith("untrusted comment: ")) {
    fail("embedded Tauri updater public key is not a Minisign public key");
  }
  const raw = decodeBase64(lines[1], "Minisign public key data");
  if (raw.length !== 42) {
    fail(`Minisign public key data must be 42 bytes, got ${raw.length}`);
  }
  const algorithm = raw.subarray(0, 2).toString("ascii");
  if (algorithm !== "Ed" && algorithm !== "ED") {
    fail(`unsupported Minisign public key algorithm ${JSON.stringify(algorithm)}`);
  }
  const keyId = raw.subarray(2, 10);
  const key = raw.subarray(10, 42);
  const keyObject = crypto.createPublicKey({
    key: Buffer.concat([ED25519_SPKI_PREFIX, key]),
    format: "der",
    type: "spki",
  });
  return {
    source: "src-tauri/tauri.conf.json plugins.updater.pubkey",
    comment: lines[0],
    algorithm,
    keyId,
    keyIdHex: keyId.toString("hex"),
    keyObject,
  };
}

function parseMinisignSignature(signatureBase64, label) {
  const text = decodeUtf8Base64(signatureBase64, `${label} signature`);
  const lines = text.split(/\r?\n/);
  if (lines.length < 4) {
    fail(`${label} Minisign signature has fewer than four lines`);
  }
  const [untrustedComment, signatureLine, trustedComment, globalLine] = lines;
  if (!untrustedComment.startsWith("untrusted comment: ")) {
    fail(`${label} Minisign signature has no untrusted comment`);
  }
  if (!trustedComment.startsWith("trusted comment: ")) {
    fail(`${label} Minisign signature has no trusted comment`);
  }
  const signatureData = decodeBase64(signatureLine, `${label} Minisign signature data`);
  if (signatureData.length !== 74) {
    fail(`${label} Minisign signature data must be 74 bytes, got ${signatureData.length}`);
  }
  const globalSignature = decodeBase64(globalLine, `${label} Minisign global signature`);
  if (globalSignature.length !== 64) {
    fail(`${label} Minisign global signature must be 64 bytes, got ${globalSignature.length}`);
  }
  const algorithm = signatureData.subarray(0, 2).toString("ascii");
  let prehashed;
  if (algorithm === "Ed") prehashed = false;
  else if (algorithm === "ED") prehashed = true;
  else fail(`${label} has unsupported Minisign signature algorithm ${JSON.stringify(algorithm)}`);
  const trustedText = trustedComment.slice("trusted comment: ".length);
  return {
    keyId: signatureData.subarray(2, 10),
    signature: signatureData.subarray(10, 74),
    globalSignature,
    algorithm,
    prehashed,
    untrustedComment,
    trustedComment: trustedText,
  };
}

function signedVersionFromTrustedComment(trustedComment) {
  for (const field of trustedComment.split("\t")) {
    if (field.startsWith("version:")) return field.slice("version:".length);
  }
  return null;
}

function tryVerifyMinisign(bytes, signatureBase64, publicKey, label) {
  try {
    const signature = parseMinisignSignature(signatureBase64, label);
    if (!publicKey.keyId.equals(signature.keyId)) {
      fail(
        `${label} signature key id ${signature.keyId.toString("hex")} does not match embedded key id ${publicKey.keyIdHex}`,
      );
    }
    const payload = signature.prehashed
      ? crypto.createHash("blake2b512").update(bytes).digest()
      : bytes;
    if (
      !crypto.verify(
        null,
        payload,
        publicKey.keyObject,
        signature.signature,
      )
    ) {
      fail(`${label} Minisign file signature did not verify`);
    }
    const globalMessage = Buffer.concat([
      signature.signature,
      Buffer.from(signature.trustedComment, "utf8"),
    ]);
    if (
      !crypto.verify(
        null,
        globalMessage,
        publicKey.keyObject,
        signature.globalSignature,
      )
    ) {
      fail(`${label} Minisign trusted-comment global signature did not verify`);
    }
    const signedVersion = signedVersionFromTrustedComment(signature.trustedComment);
    return {
      verified: true,
      keyId: signature.keyId.toString("hex"),
      algorithm: signature.algorithm,
      prehashed: signature.prehashed,
      trustedComment: signature.trustedComment,
      signedVersion,
    };
  } catch (error) {
    return {
      verified: false,
      error: error instanceof RehearsalError ? error.message : String(error),
    };
  }
}

function resolveArtifact(dir, url, label) {
  let parsed;
  try {
    parsed = new URL(url);
  } catch {
    fail(`${label} URL is invalid: ${JSON.stringify(url)}`);
  }
  if (parsed.protocol !== "https:") fail(`${label} URL must be https: ${url}`);
  let basename;
  try {
    basename = decodeURIComponent(parsed.pathname.split("/").pop() || "");
  } catch {
    fail(`${label} URL has an invalid encoded basename: ${url}`);
  }
  if (!basename || basename === "." || basename === ".." || /[\\/]/.test(basename)) {
    fail(`${label} URL does not name a safe artifact basename: ${url}`);
  }
  const root = path.resolve(dir);
  const file = path.resolve(root, basename);
  if (path.dirname(file) !== root) fail(`${label} artifact escapes ${root}`);
  let stat;
  try {
    stat = fs.statSync(file);
  } catch {
    fail(`${label} artifact is missing: ${file}`);
  }
  if (!stat.isFile()) fail(`${label} artifact is not a regular file: ${file}`);
  return { file, basename };
}

function requirePlatformShape(manifest, label) {
  const platforms = manifest.platforms;
  if (!platforms || typeof platforms !== "object" || Array.isArray(platforms)) {
    fail(`${label} must have a platforms object`);
  }
  const keys = Object.keys(platforms);
  if (JSON.stringify(keys) !== JSON.stringify(PLATFORMS)) {
    fail(
      `${label} platforms ${JSON.stringify(keys)} do not match ${JSON.stringify(PLATFORMS)}`,
    );
  }
  return platforms;
}

function runBridge(args, env) {
  if (!fs.existsSync(BRIDGE)) fail(`missing bridge CLI ${BRIDGE}`);
  const childEnv = { ...process.env };
  delete childEnv.SUNGRAZER_UPDATE_MLDSA65_PRIVATE_KEY;
  delete childEnv.SUNGRAZER_UPDATE_MLDSA65_PUBLIC_KEY;
  Object.assign(childEnv, env);
  try {
    return execFileSync(process.execPath, [BRIDGE, ...args], {
      env: childEnv,
      encoding: "utf8",
      stdio: ["ignore", "pipe", "pipe"],
    });
  } catch (error) {
    const stderr = error.stderr ? String(error.stderr).trim() : "";
    fail(`bridge CLI ${args.join(" ")} failed${stderr ? `: ${stderr}` : ""}`);
  }
}

function statement(version, platform, url, sha256) {
  return `sungrazer-ssh-update-v2\n${version}\n${platform}\n${url}\n${sha256}\n`;
}

function verifyNodeMlDsa(statementText, signatureBase64, rawPublicKey) {
  const signature = Buffer.from(signatureBase64, "base64");
  if (signature.length !== ML_DSA_65_SIGNATURE_BYTES) return false;
  const key = crypto.createPublicKey({
    key: Buffer.concat([ML_DSA_65_SPKI_PREFIX, rawPublicKey]),
    format: "der",
    type: "spki",
  });
  try {
    return crypto.verify(
      null,
      Buffer.from(statementText, "utf8"),
      { key, context: Buffer.alloc(0) },
      signature,
    );
  } catch {
    return false;
  }
}

function parseArgs(argv) {
  let stableDir = process.env.RELEASE_REHEARSAL_STABLE_DIR || DEFAULT_STABLE;
  let oldDir = process.env.RELEASE_REHEARSAL_OLD_DIR || null;
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === "--help" || arg === "-h") {
      process.stdout.write(
        "Usage: node .github/scripts/rehearse-release.cjs [--stable DIR] [--old DIR]\n",
      );
      process.exit(0);
    }
    if (arg === "--stable" || arg === "--old") {
      const value = argv[i + 1];
      if (!value) fail(`${arg} requires a directory`);
      if (arg === "--stable") stableDir = value;
      else oldDir = value;
      i += 1;
      continue;
    }
    fail(`unknown argument ${JSON.stringify(arg)}`);
  }
  const stable = path.resolve(stableDir);
  const old = path.resolve(oldDir || path.join(path.dirname(stable), "sg3-old"));
  return { stable, old };
}

function main() {
  const major = Number(process.versions.node.split(".")[0]);
  if (!Number.isInteger(major) || major < 26) {
    fail(
      `Node 26+ with ML-DSA-65 is required, found ${process.versions.node}. Run through: npm exec --yes --package=node@26 -- node ${__filename}`,
    );
  }

  const { stable: stableDir, old: oldDir } = parseArgs(process.argv.slice(2));
  const stableLatestPath = path.join(stableDir, "latest.json");
  const oldLatestPath = path.join(oldDir, "latest.json");
  if (!fs.existsSync(stableDir) || !fs.statSync(stableDir).isDirectory()) {
    fail(`stable release cache directory is missing: ${stableDir}`);
  }
  if (!fs.existsSync(oldDir) || !fs.statSync(oldDir).isDirectory()) {
    fail(`older release cache directory is missing: ${oldDir}`);
  }

  const stableListingBefore = fs.readdirSync(stableDir).sort();
  const oldListingBefore = fs.readdirSync(oldDir).sort();
  const stableLatestBytesBefore = fs.readFileSync(stableLatestPath);
  const oldLatestBytesBefore = fs.readFileSync(oldLatestPath);

  const embeddedKey = loadEmbeddedTauriPublicKey();
  const stableManifest = readJsonFile(stableLatestPath, "stable latest.json");
  const oldManifest = readJsonFile(oldLatestPath, "older latest.json");
  if (typeof stableManifest.version !== "string") fail("stable latest.json has no version");
  if (typeof oldManifest.version !== "string") fail("older latest.json has no version");
  if (stableManifest.version.startsWith("v") || oldManifest.version.startsWith("v")) {
    fail("release rehearsal expects versions without a leading v");
  }
  if (compareSemver(oldManifest.version, stableManifest.version) >= 0) {
    fail(
      `older latest.json version ${oldManifest.version} is not older than stable ${stableManifest.version}`,
    );
  }
  const stablePlatforms = requirePlatformShape(stableManifest, "stable latest.json");
  const oldPlatforms = requirePlatformShape(oldManifest, "older latest.json");

  const artifactCache = new Map();
  function loadArtifact(file) {
    if (!artifactCache.has(file)) {
      const bytes = fs.readFileSync(file);
      artifactCache.set(file, { bytes, sha256: sha256Hex(bytes) });
    }
    return artifactCache.get(file);
  }

  const stableReport = {};
  for (const platform of PLATFORMS) {
    const entry = stablePlatforms[platform];
    if (!entry || typeof entry !== "object" || Array.isArray(entry)) {
      fail(`stable latest.json entry for ${platform} must be an object`);
    }
    if (typeof entry.url !== "string" || typeof entry.signature !== "string") {
      fail(`stable latest.json entry for ${platform} must have url and signature strings`);
    }
    const { file, basename } = resolveArtifact(stableDir, entry.url, `stable ${platform}`);
    const artifact = loadArtifact(file);
    const minisign = tryVerifyMinisign(
      artifact.bytes,
      entry.signature,
      embeddedKey,
      `stable ${platform}`,
    );
    if (!minisign.verified) {
      fail(`stable ${platform} Minisign verification failed: ${minisign.error}`);
    }
    if (minisign.signedVersion !== stableManifest.version) {
      fail(
        `stable ${platform} Minisign signed version ${JSON.stringify(minisign.signedVersion)} does not match manifest version ${stableManifest.version}`,
      );
    }
    stableReport[platform] = {
      url: entry.url,
      file: basename,
      path: file,
      bytes: artifact.bytes.length,
      sha256: artifact.sha256,
      minisign,
    };
  }

  const oldReport = {};
  for (const platform of PLATFORMS) {
    const entry = oldPlatforms[platform];
    if (!entry || typeof entry !== "object" || Array.isArray(entry)) {
      fail(`older latest.json entry for ${platform} must be an object`);
    }
    if (typeof entry.url !== "string" || typeof entry.signature !== "string") {
      fail(`older latest.json entry for ${platform} must have url and signature strings`);
    }
    // Reuse the newer stable platform artifact: old signatures must not
    // validate the newer installers even when the platform/basename matches.
    const stableArtifact = loadArtifact(stableReport[platform].path);
    const minisign = tryVerifyMinisign(
      stableArtifact.bytes,
      entry.signature,
      embeddedKey,
      `older ${platform}`,
    );
    if (minisign.verified) {
      fail(
        `older ${platform} signature unexpectedly verified newer artifact ${stableReport[platform].file}`,
      );
    }
    oldReport[platform] = {
      url: entry.url,
      stableFile: stableReport[platform].file,
      minisign,
    };
  }

  const { publicKey, privateKey } = crypto.generateKeyPairSync("ml-dsa-65");
  if (publicKey.asymmetricKeyType !== "ml-dsa-65" || privateKey.asymmetricKeyType !== "ml-dsa-65") {
    fail("Node did not generate an ML-DSA-65 ephemeral key pair");
  }
  const privateKeyBase64 = privateKey.export({ type: "pkcs8", format: "der" }).toString("base64");
  const spki = publicKey.export({ type: "spki", format: "der" });
  const rawPublic = spki.subarray(spki.length - ML_DSA_65_PUBLIC_KEY_BYTES);
  if (rawPublic.length !== ML_DSA_65_PUBLIC_KEY_BYTES) {
    fail(`ephemeral ML-DSA-65 public key is ${rawPublic.length} bytes`);
  }
  const publicKeyBase64 = rawPublic.toString("base64");

  const workDir = fs.mkdtempSync(path.join(os.tmpdir(), "sungrazer-release-rehearsal-"));
  try {
    const outputPath = path.join(workDir, "latest-v2.json");
    if (path.dirname(outputPath) === stableDir || path.dirname(outputPath) === oldDir) {
      fail("refusing to write the rehearsal manifest into a release cache directory");
    }
    runBridge(["sign", stableLatestPath, stableDir, outputPath], {
      SUNGRAZER_UPDATE_MLDSA65_PRIVATE_KEY: privateKeyBase64,
      SUNGRAZER_UPDATE_MLDSA65_PUBLIC_KEY: publicKeyBase64,
    });
    runBridge(["verify", outputPath, stableDir, stableLatestPath], {
      SUNGRAZER_UPDATE_MLDSA65_PUBLIC_KEY: publicKeyBase64,
    });

    const manifestText = fs.readFileSync(outputPath, "utf8");
    const manifest = JSON.parse(manifestText);
    if (!manifest || typeof manifest !== "object" || Array.isArray(manifest)) {
      fail("bridge signer output is not a JSON object");
    }
    if (JSON.stringify(Object.keys(manifest)) !== JSON.stringify(["platforms"])) {
      fail("bridge signer output must contain only the platforms object");
    }
    const bridgePlatforms = manifest.platforms;
    if (!bridgePlatforms || typeof bridgePlatforms !== "object" || Array.isArray(bridgePlatforms)) {
      fail("bridge signer output has no platforms object");
    }
    if (JSON.stringify(Object.keys(bridgePlatforms)) !== JSON.stringify(PLATFORMS)) {
      fail("bridge signer platform keys do not match the legacy manifest");
    }

    const bridgeReport = {};
    for (const platform of PLATFORMS) {
      const entry = bridgePlatforms[platform];
      if (
        !entry ||
        typeof entry !== "object" ||
        JSON.stringify(Object.keys(entry)) !==
          JSON.stringify(["url", "version", "sha256", "signature"])
      ) {
        fail(`bridge manifest entry for ${platform} has an unexpected shape`);
      }
      if (entry.url !== stablePlatforms[platform].url) {
        fail(`bridge manifest URL for ${platform} does not match latest.json`);
      }
      if (entry.version !== stableManifest.version) {
        fail(`bridge manifest version for ${platform} does not match latest.json`);
      }
      if (entry.sha256 !== stableReport[platform].sha256) {
        fail(`bridge manifest sha256 for ${platform} does not match the real artifact`);
      }
      const signedStatement = statement(entry.version, platform, entry.url, entry.sha256);
      if (!verifyNodeMlDsa(signedStatement, entry.signature, rawPublic)) {
        fail(`Node ML-DSA-65 verification failed for bridge manifest entry ${platform}`);
      }
      const signatureBytes = Buffer.from(entry.signature, "base64").length;
      if (signatureBytes !== ML_DSA_65_SIGNATURE_BYTES) {
        fail(`bridge manifest signature for ${platform} is ${signatureBytes} bytes`);
      }
      bridgeReport[platform] = {
        url: entry.url,
        version: entry.version,
        sha256: entry.sha256,
        signatureBytes,
        statement: signedStatement,
        nodeVerified: true,
      };
    }

    const stableListAfter = fs.readdirSync(stableDir).sort();
    const oldListAfter = fs.readdirSync(oldDir).sort();
    const stableLatestUnchanged = fs
      .readFileSync(stableLatestPath)
      .equals(stableLatestBytesBefore);
    const oldLatestUnchanged = fs.readFileSync(oldLatestPath).equals(oldLatestBytesBefore);
    if (JSON.stringify(stableListAfter) !== JSON.stringify(stableListingBefore)) {
      fail("stable release cache directory listing changed during rehearsal");
    }
    if (JSON.stringify(oldListAfter) !== JSON.stringify(oldListingBefore)) {
      fail("older release cache directory listing changed during rehearsal");
    }
    if (!stableLatestUnchanged) fail("stable latest.json was modified during rehearsal");
    if (!oldLatestUnchanged) fail("older latest.json was modified during rehearsal");

    const report = {
      ok: true,
      testOnly: true,
      nodeVersion: process.versions.node,
      opensslVersion: process.versions.openssl,
      embeddedTauriKey: {
        source: embeddedKey.source,
        algorithm: embeddedKey.algorithm,
        keyId: embeddedKey.keyIdHex,
      },
      stable: {
        dir: stableDir,
        version: stableManifest.version,
        pubDate: stableManifest.pub_date ?? null,
        latestJsonSha256: sha256Hex(stableLatestBytesBefore),
        latestJsonUnchanged: stableLatestUnchanged,
        platforms: stableReport,
      },
      old: {
        dir: oldDir,
        version: oldManifest.version,
        pubDate: oldManifest.pub_date ?? null,
        latestJsonSha256: sha256Hex(oldLatestBytesBefore),
        latestJsonUnchanged: oldLatestUnchanged,
        stale: true,
        rejectedAgainstStable: oldReport,
      },
      bridge: {
        signer: ".github/scripts/update-manifest-bridge.cjs",
        ephemeralKeyGenerated: true,
        publicKeyBytes: rawPublic.length,
        publicKey: publicKeyBase64,
        version: stableManifest.version,
        manifestText,
        manifestSha256: sha256Hex(Buffer.from(manifestText, "utf8")),
        cliSignOk: true,
        cliVerifyOk: true,
        nodeVerifyOk: true,
        platforms: bridgeReport,
      },
    };
    process.stdout.write(`${JSON.stringify(report)}\n`);
  } finally {
    fs.rmSync(workDir, { recursive: true, force: true });
  }
}

try {
  main();
} catch (error) {
  process.stderr.write(
    `rehearse-release: ${error instanceof RehearsalError ? error.message : error && error.stack ? error.stack : String(error)}\n`,
  );
  process.exit(1);
}
