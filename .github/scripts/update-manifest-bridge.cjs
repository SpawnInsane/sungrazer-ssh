#!/usr/bin/env node
// Cross-platform ML-DSA-65 bridge manifest signer/verifier.
//
// Usage:
//   node update-manifest-bridge.cjs sign <latest.json> <artifacts-dir> <latest-v2.json>
//   node update-manifest-bridge.cjs verify <latest-v2.json> <artifacts-dir> [latest.json]
//   node update-manifest-bridge.cjs fixture [output-dir]
//   node update-manifest-bridge.cjs statement <version> <platform> <url> <sha256>
//
// Signing reads SUNGRAZER_UPDATE_MLDSA65_PRIVATE_KEY (base64 PKCS8 DER).
// Verification reads SUNGRAZER_UPDATE_MLDSA65_PUBLIC_KEY (raw 1952-byte public
// key, standard padded base64). The legacy manifest is only read; it is never
// rewritten.

const crypto = require("node:crypto");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");

const SEMVER = /^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?$/;
const PLATFORM = /^[A-Za-z0-9][A-Za-z0-9._-]*$/;
const SHA256_HEX = /^[0-9a-f]{64}$/;
const ML_DSA_65_PUBLIC_KEY_BYTES = 1952;
const ML_DSA_65_SIGNATURE_BYTES = 3309;
// DER prefix for SubjectPublicKeyInfo wrapping a raw ML-DSA-65 public key:
// SEQUENCE { SEQUENCE { OID 2.16.840.1.101.3.4.3.18 }, BIT STRING (0 unused) }.
const ML_DSA_65_SPKI_PREFIX = Buffer.from("308207b2300b0609608648016503040312038207a100", "hex");
const EMPTY_CONTEXT = Buffer.alloc(0);
const STDOUT = process.stdout;
const STDERR = process.stderr;

class CliError extends Error {}

function fail(message) {
  throw new CliError(message);
}

function decodeStandardBase64(value, label, { allowWhitespacePadding = false } = {}) {
  if (typeof value !== "string") fail(`${label} must be a base64 string`);
  const trimmed = value.trim();
  if (!trimmed) fail(`${label} is empty`);
  if (!allowWhitespacePadding && /\s/.test(trimmed)) {
    fail(`${label} contains whitespace inside the base64 value`);
  }
  if (!/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(trimmed)) {
    fail(`${label} is not standard padded base64`);
  }
  const buffer = Buffer.from(trimmed, "base64");
  if (buffer.toString("base64") !== trimmed) {
    fail(`${label} is not canonical base64`);
  }
  if (!buffer.length) fail(`${label} decodes to zero bytes`);
  return buffer;
}

function validateVersion(version, label = "version") {
  if (typeof version !== "string") fail(`${label} must be a string`);
  if (!SEMVER.test(version)) {
    fail(`${label} must be a semantic version without a leading v: ${JSON.stringify(version)}`);
  }
  return version;
}

function normalizeLegacyVersion(version) {
  if (typeof version !== "string") fail("legacy manifest version must be a string");
  return validateVersion(version.startsWith("v") ? version.slice(1) : version, "legacy manifest version");
}

function validatePlatform(platform) {
  if (typeof platform !== "string" || !PLATFORM.test(platform)) {
    fail(`invalid platform key: ${JSON.stringify(platform)}`);
  }
  return platform;
}

function validateUrl(url) {
  if (typeof url !== "string" || !url || /[\r\n\0]/.test(url)) {
    fail("manifest url must be a single-line string");
  }
  let parsed;
  try {
    parsed = new URL(url);
  } catch {
    fail(`manifest url is not a valid URL: ${JSON.stringify(url)}`);
  }
  if (parsed.protocol !== "https:") fail(`manifest url must use https: ${url}`);
  return url;
}

function validateSha256(sha256) {
  if (typeof sha256 !== "string" || !SHA256_HEX.test(sha256)) {
    fail(`sha256 must be 64 lowercase hex characters: ${JSON.stringify(sha256)}`);
  }
  return sha256;
}

function loadPrivateKey(base64Value) {
  const der = decodeStandardBase64(base64Value, "SUNGRAZER_UPDATE_MLDSA65_PRIVATE_KEY");
  let key;
  try {
    key = crypto.createPrivateKey({ key: der, format: "der", type: "pkcs8" });
  } catch (error) {
    fail(`SUNGRAZER_UPDATE_MLDSA65_PRIVATE_KEY is not a valid PKCS8 DER key: ${error.message}`);
  }
  if (key.asymmetricKeyType !== "ml-dsa-65") {
    fail(`SUNGRAZER_UPDATE_MLDSA65_PRIVATE_KEY must be an ML-DSA-65 key, got ${key.asymmetricKeyType}`);
  }
  return key;
}

function loadPublicKey(base64Value) {
  const raw = decodeStandardBase64(base64Value, "SUNGRAZER_UPDATE_MLDSA65_PUBLIC_KEY");
  if (raw.length !== ML_DSA_65_PUBLIC_KEY_BYTES) {
    fail(
      `SUNGRAZER_UPDATE_MLDSA65_PUBLIC_KEY must be the raw ${ML_DSA_65_PUBLIC_KEY_BYTES}-byte ML-DSA-65 public key, got ${raw.length} bytes`,
    );
  }
  let key;
  try {
    key = crypto.createPublicKey({
      key: Buffer.concat([ML_DSA_65_SPKI_PREFIX, raw]),
      format: "der",
      type: "spki",
    });
  } catch (error) {
    fail(`SUNGRAZER_UPDATE_MLDSA65_PUBLIC_KEY could not be loaded: ${error.message}`);
  }
  if (key.asymmetricKeyType !== "ml-dsa-65") {
    fail(`SUNGRAZER_UPDATE_MLDSA65_PUBLIC_KEY must be an ML-DSA-65 key`);
  }
  return key;
}

function requirePublicKey() {
  const value = process.env.SUNGRAZER_UPDATE_MLDSA65_PUBLIC_KEY;
  if (!value) fail("SUNGRAZER_UPDATE_MLDSA65_PUBLIC_KEY is required");
  return loadPublicKey(value);
}

function requirePrivateKey() {
  const value = process.env.SUNGRAZER_UPDATE_MLDSA65_PRIVATE_KEY;
  if (!value) fail("SUNGRAZER_UPDATE_MLDSA65_PRIVATE_KEY is required");
  return loadPrivateKey(value);
}

function statementFor(version, platform, url, sha256) {
  validateVersion(version);
  validatePlatform(platform);
  validateUrl(url);
  validateSha256(sha256);
  return `sungrazer-ssh-update-v2\n${version}\n${platform}\n${url}\n${sha256}\n`;
}

function resolveArtifact(artifactsDir, url) {
  const basename = decodeURIComponent(new URL(url).pathname.split("/").pop() || "");
  if (!basename || basename === "." || basename === ".." || /[\\/]/.test(basename)) {
    fail(`manifest url does not name a safe artifact file: ${url}`);
  }
  const file = path.join(artifactsDir, basename);
  let stat;
  try {
    stat = fs.statSync(file);
  } catch {
    fail(`artifact referenced by manifest is missing: ${file}`);
  }
  if (!stat.isFile()) fail(`artifact referenced by manifest is not a file: ${file}`);
  return file;
}

function sha256File(file) {
  return new Promise((resolve, reject) => {
    const hash = crypto.createHash("sha256");
    const stream = fs.createReadStream(file);
    stream.on("error", reject);
    stream.on("data", (chunk) => hash.update(chunk));
    stream.on("end", () => resolve(hash.digest("hex")));
  });
}

function readJson(file, label) {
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
    fail(`${label} ${file} must contain a JSON object`);
  }
  return value;
}

function requirePlatforms(manifest, label) {
  if (!manifest.platforms || typeof manifest.platforms !== "object" || Array.isArray(manifest.platforms)) {
    fail(`${label} must contain a platforms object`);
  }
  const entries = Object.entries(manifest.platforms);
  if (!entries.length) fail(`${label} lists no platforms`);
  for (const [platform] of entries) validatePlatform(platform);
  return entries;
}

function signStatement(statement, privateKey) {
  const signature = crypto.sign(null, Buffer.from(statement, "utf8"), {
    key: privateKey,
    context: EMPTY_CONTEXT,
  });
  if (signature.length !== ML_DSA_65_SIGNATURE_BYTES) {
    fail(`unexpected ML-DSA-65 signature length: ${signature.length}`);
  }
  return signature.toString("base64");
}

function verifyStatement(statement, signatureBase64, publicKey, label) {
  const signature = decodeStandardBase64(signatureBase64, `${label} signature`);
  if (signature.length !== ML_DSA_65_SIGNATURE_BYTES) {
    fail(`${label} signature must be ${ML_DSA_65_SIGNATURE_BYTES} bytes, got ${signature.length}`);
  }
  let ok = false;
  try {
    ok = crypto.verify(
      null,
      Buffer.from(statement, "utf8"),
      { key: publicKey, context: EMPTY_CONTEXT },
      signature,
    );
  } catch {
    ok = false;
  }
  if (!ok) fail(`${label} ML-DSA-65 signature did not verify`);
}

async function signCommand([legacyPath, artifactsDir, outputPath]) {
  if (!legacyPath || !artifactsDir || !outputPath) {
    fail("usage: update-manifest-bridge.cjs sign <latest.json> <artifacts-dir> <latest-v2.json>");
  }
  const legacyFile = path.resolve(legacyPath);
  const artifactRoot = path.resolve(artifactsDir);
  const outputFile = path.resolve(outputPath);
  if (legacyFile === outputFile) {
    fail("refusing to overwrite the legacy latest.json manifest");
  }
  if (!fs.existsSync(artifactRoot) || !fs.statSync(artifactRoot).isDirectory()) {
    fail(`artifact directory does not exist: ${artifactRoot}`);
  }
  const privateKey = requirePrivateKey();
  const publicKey = process.env.SUNGRAZER_UPDATE_MLDSA65_PUBLIC_KEY
    ? requirePublicKey()
    : null;
  const legacy = readJson(legacyFile, "legacy manifest");
  const version = normalizeLegacyVersion(legacy.version);
  const legacyEntries = requirePlatforms(legacy, "legacy manifest");

  const platforms = {};
  for (const [platform, legacyEntry] of legacyEntries) {
    if (!legacyEntry || typeof legacyEntry !== "object") {
      fail(`legacy manifest entry for ${platform} must be an object`);
    }
    const url = validateUrl(legacyEntry.url);
    const artifact = resolveArtifact(artifactRoot, url);
    const sha256 = await sha256File(artifact);
    const statement = statementFor(version, platform, url, sha256);
    const signature = signStatement(statement, privateKey);
    if (publicKey) verifyStatement(statement, signature, publicKey, platform);
    platforms[platform] = { url, version, sha256, signature };
  }

  const manifest = { platforms };
  fs.mkdirSync(path.dirname(outputFile), { recursive: true });
  fs.writeFileSync(outputFile, `${JSON.stringify(manifest, null, 2)}\n`);
  STDOUT.write(`wrote ${outputFile} for ${version} (${Object.keys(platforms).join(", ")})\n`);
}

async function verifyCommand([manifestPath, artifactsDir, legacyPath]) {
  if (!manifestPath || !artifactsDir) {
    fail("usage: update-manifest-bridge.cjs verify <latest-v2.json> <artifacts-dir> [latest.json]");
  }
  const manifestFile = path.resolve(manifestPath);
  const artifactRoot = path.resolve(artifactsDir);
  if (!fs.existsSync(artifactRoot) || !fs.statSync(artifactRoot).isDirectory()) {
    fail(`artifact directory does not exist: ${artifactRoot}`);
  }
  const publicKey = requirePublicKey();
  const manifest = readJson(manifestFile, "v2 manifest");
  const entries = requirePlatforms(manifest, "v2 manifest");

  let legacy = null;
  if (legacyPath) {
    legacy = readJson(path.resolve(legacyPath), "legacy manifest");
    const legacyEntries = requirePlatforms(legacy, "legacy manifest");
    const legacyPlatforms = legacyEntries.map(([platform]) => platform);
    const v2Platforms = entries.map(([platform]) => platform);
    if (JSON.stringify(legacyPlatforms) !== JSON.stringify(v2Platforms)) {
      fail("v2 manifest platform keys do not match the legacy latest.json platform keys");
    }
    const legacyVersion = normalizeLegacyVersion(legacy.version);
    for (const [platform, entry] of entries) {
      if (!entry || entry.version !== legacyVersion) {
        fail(`${platform} version does not match the legacy manifest version ${legacyVersion}`);
      }
      if (entry.url !== legacy.platforms[platform].url) {
        fail(`${platform} url does not match the legacy manifest url`);
      }
    }
  }

  for (const [platform, entry] of entries) {
    if (!entry || typeof entry !== "object" || Array.isArray(entry)) {
      fail(`v2 manifest entry for ${platform} must be an object`);
    }
    const version = validateVersion(entry.version, `${platform} version`);
    const url = validateUrl(entry.url);
    const sha256 = validateSha256(entry.sha256);
    if (typeof entry.signature !== "string") fail(`${platform} signature must be a base64 string`);
    const statement = statementFor(version, platform, url, sha256);
    verifyStatement(statement, entry.signature, publicKey, platform);

    const artifact = resolveArtifact(artifactRoot, url);
    const actual = await sha256File(artifact);
    if (actual !== sha256) {
      fail(`${platform} artifact sha256 mismatch: manifest ${sha256}, local ${actual}`);
    }
  }
  STDOUT.write(`verified ${manifestFile} for ${entries.map(([platform]) => platform).join(", ")}\n`);
}

async function fixtureCommand([outputArg]) {
  const outputDir = outputArg
    ? path.resolve(outputArg)
    : fs.mkdtempSync(path.join(os.tmpdir(), "sungrazer-update-bridge-fixture-"));
  if (fs.existsSync(outputDir)) {
    if (!fs.statSync(outputDir).isDirectory()) fail(`fixture output is not a directory: ${outputDir}`);
    if (fs.readdirSync(outputDir).length) {
      fail(`fixture output directory must be empty: ${outputDir}`);
    }
  } else {
    fs.mkdirSync(outputDir, { recursive: true });
  }

  const { publicKey, privateKey } = crypto.generateKeyPairSync("ml-dsa-65");
  const privateKeyDer = privateKey.export({ type: "pkcs8", format: "der" });
  const spki = publicKey.export({ type: "spki", format: "der" });
  const rawPublicKey = spki.subarray(spki.length - ML_DSA_65_PUBLIC_KEY_BYTES);
  const privateKeyBase64 = privateKeyDer.toString("base64");
  const publicKeyBase64 = rawPublicKey.toString("base64");

  fs.writeFileSync(path.join(outputDir, "private-key.pk8.b64"), `${privateKeyBase64}\n`);
  fs.writeFileSync(path.join(outputDir, "public-key.raw.b64"), `${publicKeyBase64}\n`);

  const artifactName = "fixture-artifact.bin";
  fs.writeFileSync(path.join(outputDir, artifactName), crypto.randomBytes(4096));
  const version = "1.2.3";
  const platform = "linux-x86_64";
  const url = `https://example.invalid/sungrazer-ssh/releases/download/v${version}/${artifactName}`;
  const legacy = {
    version,
    pub_date: "2026-01-01T00:00:00.000Z",
    platforms: {
      [platform]: {
        signature: "ephemeral-legacy-signature-not-for-release-use",
        url,
      },
    },
  };
  fs.writeFileSync(path.join(outputDir, "latest.json"), `${JSON.stringify(legacy, null, 2)}\n`);

  const sha256 = await sha256File(path.join(outputDir, artifactName));
  const statement = statementFor(version, platform, url, sha256);
  const signature = signStatement(statement, privateKey);
  verifyStatement(statement, signature, publicKey, platform);
  const manifest = {
    platforms: {
      [platform]: { url, version, sha256, signature },
    },
  };
  const manifestText = `${JSON.stringify(manifest, null, 2)}\n`;
  fs.writeFileSync(path.join(outputDir, "latest-v2.json"), manifestText);
  const vector = {
    note: "Ephemeral test-only fixture generated fresh by update-manifest-bridge.cjs fixture. Never use these keys for releases.",
    algorithm: "ml-dsa-65",
    context: "empty",
    version,
    platform,
    url,
    sha256,
    statement,
    statementBase64: Buffer.from(statement, "utf8").toString("base64"),
    signature,
    publicKey: publicKeyBase64,
    publicKeyFile: "public-key.raw.b64",
    privateKeyPkcs8File: "private-key.pk8.b64",
  };
  fs.writeFileSync(path.join(outputDir, "vector.json"), `${JSON.stringify(vector, null, 2)}\n`);

  STDOUT.write(`fixture directory: ${outputDir}\n`);
  STDOUT.write(`ephemeral public key (raw base64): ${publicKeyBase64}\n`);
  STDOUT.write(`signed fixture: ${path.join(outputDir, "latest-v2.json")}\n`);
}

function statementCommand(args) {
  const [version, platform, url, sha256] = args;
  if (!version || !platform || !url || !sha256) {
    fail("usage: update-manifest-bridge.cjs statement <version> <platform> <url> <sha256>");
  }
  STDOUT.write(statementFor(version, platform, url, sha256));
}

function printHelp() {
  STDOUT.write(
    [
      "Usage:",
      "  node update-manifest-bridge.cjs sign <latest.json> <artifacts-dir> <latest-v2.json>",
      "  node update-manifest-bridge.cjs verify <latest-v2.json> <artifacts-dir> [latest.json]",
      "  node update-manifest-bridge.cjs fixture [output-dir]",
      "  node update-manifest-bridge.cjs statement <version> <platform> <url> <sha256>",
      "",
      "Signing requires SUNGRAZER_UPDATE_MLDSA65_PRIVATE_KEY (base64 PKCS8 DER).",
      "Verification requires SUNGRAZER_UPDATE_MLDSA65_PUBLIC_KEY (raw 1952-byte key, base64).",
      "The fixture command generates ephemeral test keys and artifacts only.",
      "",
    ].join("\n"),
  );
}

async function main() {
  const [command, ...args] = process.argv.slice(2);
  if (!command || command === "--help" || command === "-h") {
    printHelp();
    return;
  }
  if (command === "sign") return signCommand(args);
  if (command === "verify") return verifyCommand(args);
  if (command === "fixture") return fixtureCommand(args);
  if (command === "statement") return statementCommand(args);
  fail(`unknown command: ${command}`);
}

main().catch((error) => {
  STDERR.write(`error: ${error instanceof CliError ? error.message : error.stack || error}\n`);
  process.exit(1);
});
