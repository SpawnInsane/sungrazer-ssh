#!/usr/bin/env node
// Ephemeral ML-DSA-65 interoperability harness for src-tauri/tests/update_bridge_interop.rs.
//
// Positive fixtures are produced by the actual signing CLI
// (`.github/scripts/update-manifest-bridge.cjs`, `fixture` + `sign`) so the
// Rust verifier is exercised against the same signer the release bridge uses.
// Negative fixtures reuse that CLI's ephemeral key to sign deliberately wrong
// statements or a non-empty context. Keys are throwaway, stay in a temporary
// directory, and are deleted before exit. No secrets, no persistence, no
// publication.
//
// Usage:
//   node .github/scripts/interop-ml-dsa.cjs probe
//   node .github/scripts/interop-ml-dsa.cjs fixture < request.json
//
// Fixture request fields (all optional):
//   version, platform, url, artifactUtf8, artifactBase64, digestCase ("upper"),
//   signMessage (override the exact signed statement), context (non-empty
//   context for negative tests).

"use strict";

const crypto = require("node:crypto");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { execFileSync } = require("node:child_process");

const SIGNER = path.join(__dirname, "update-manifest-bridge.cjs");
const ML_DSA_65_PUBLIC_KEY_BYTES = 1952;
const ML_DSA_65_SIGNATURE_BYTES = 3309;
const ML_DSA_65_SPKI_PREFIX = Buffer.from(
  "308207b2300b0609608648016503040312038207a100",
  "hex",
);
const DEFAULT_VERSION = "1.2.3";
const DEFAULT_PLATFORM = "linux-x86_64";
const DEFAULT_ARTIFACT = "sungrazer-ssh update artifact bytes\n";
const DEFAULT_PUB_DATE = "2026-01-01T00:00:00.000Z";

const ARTIFACT_NAMES = {
  "linux-x86_64": "Sungrazer.SSH_{version}_amd64.AppImage",
  "windows-x86_64": "Sungrazer.SSH_{version}_x64-setup.exe",
  "darwin-x86_64": "Sungrazer.SSH_{version}_x64.app.tar.gz",
  "darwin-aarch64": "Sungrazer.SSH_{version}_aarch64.app.tar.gz",
};

function fail(message) {
  throw new Error(message);
}

function runSigner(args, env = {}) {
  if (!fs.existsSync(SIGNER)) fail(`missing signing CLI ${SIGNER}`);
  try {
    return execFileSync(process.execPath, [SIGNER, ...args], {
      env: { ...process.env, ...env },
      encoding: "utf8",
      stdio: ["ignore", "pipe", "pipe"],
    });
  } catch (error) {
    const stderr = error.stderr ? String(error.stderr).trim() : "";
    const stdout = error.stdout ? String(error.stdout).trim() : "";
    fail(
      `signing CLI ${args.join(" ")} failed${stderr ? `: ${stderr}` : ""}${stdout ? ` (${stdout})` : ""}`,
    );
  }
}

function defaultUrl(version, platform) {
  const tag = version.startsWith("v") ? version : `v${version}`;
  const name = (ARTIFACT_NAMES[platform] || "Sungrazer.SSH_{version}_amd64.AppImage").replace(
    "{version}",
    version,
  );
  return `https://github.com/SpawnInsane/sungrazer-ssh/releases/download/${tag}/${name}`;
}

function rawPublicKeyObject(raw) {
  return crypto.createPublicKey({
    key: Buffer.concat([ML_DSA_65_SPKI_PREFIX, raw]),
    format: "der",
    type: "spki",
  });
}

function verifySignature(message, signature, rawPublicKeyBase64, context) {
  try {
    const key = rawPublicKeyObject(Buffer.from(rawPublicKeyBase64, "base64"));
    const keyArg = context && context.length ? { key, context } : { key, context: Buffer.alloc(0) };
    return crypto.verify(null, Buffer.from(message, "utf8"), keyArg, signature);
  } catch {
    return false;
  }
}

function generateEphemeralKey(workDir) {
  const keyDir = path.join(workDir, "key");
  runSigner(["fixture", keyDir]);
  const privateKeyBase64 = fs.readFileSync(path.join(keyDir, "private-key.pk8.b64"), "utf8").trim();
  const publicKeyBase64 = fs
    .readFileSync(path.join(keyDir, "public-key.raw.b64"), "utf8")
    .trim();
  const privateKey = crypto.createPrivateKey({
    key: Buffer.from(privateKeyBase64, "base64"),
    format: "der",
    type: "pkcs8",
  });
  if (privateKey.asymmetricKeyType !== "ml-dsa-65") {
    fail(`ephemeral key is ${privateKey.asymmetricKeyType}, expected ml-dsa-65`);
  }
  const rawPublic = Buffer.from(publicKeyBase64, "base64");
  if (rawPublic.length !== ML_DSA_65_PUBLIC_KEY_BYTES) {
    fail(`ephemeral public key is ${rawPublic.length} bytes, expected ${ML_DSA_65_PUBLIC_KEY_BYTES}`);
  }
  return { privateKey, privateKeyBase64, publicKeyBase64, rawPublic };
}

function probe() {
  const workDir = fs.mkdtempSync(path.join(os.tmpdir(), "sungrazer-interop-probe-"));
  try {
    const key = generateEphemeralKey(workDir);
    const message = Buffer.from("sungrazer-ssh-update-v2\nprobe\n", "utf8");
    const signature = crypto.sign(null, message, { key: key.privateKey, context: Buffer.alloc(0) });
    if (signature.length !== ML_DSA_65_SIGNATURE_BYTES) {
      fail(`unexpected ML-DSA-65 signature length ${signature.length}`);
    }
    if (!verifySignature(message.toString("utf8"), signature, key.publicKeyBase64, null)) {
      fail("OpenSSL failed to verify its own ML-DSA-65 signature");
    }
    return {
      nodeVersion: process.versions.node,
      opensslVersion: process.versions.openssl,
      mlDsa65: true,
      signer: "update-manifest-bridge.cjs",
      publicKeyBytes: key.rawPublic.length,
      signatureBytes: signature.length,
    };
  } finally {
    fs.rmSync(workDir, { recursive: true, force: true });
  }
}

function buildResult(fields) {
  const document = {
    platforms: {
      [fields.platform]: {
        url: fields.url,
        version: fields.version,
        sha256: fields.sha256,
        signature: fields.signature,
      },
    },
  };
  return {
    nodeVersion: process.versions.node,
    version: fields.version,
    platform: fields.platform,
    url: fields.url,
    sha256: fields.sha256,
    publicKey: fields.publicKeyBase64,
    publicKeyBytes: fields.rawPublic.length,
    signature: fields.signature,
    signatureBytes: Buffer.from(fields.signature, "base64").length,
    artifactBase64: fields.artifact.toString("base64"),
    message: fields.message,
    manifest: JSON.stringify(document),
    selfVerified: fields.selfVerified,
    signer: "update-manifest-bridge.cjs",
  };
}

function fixture() {
  const text = fs.readFileSync(0, "utf8").trim();
  const options = text ? JSON.parse(text) : {};
  const version = options.version ?? DEFAULT_VERSION;
  const platform = options.platform ?? DEFAULT_PLATFORM;
  const url = options.url ?? defaultUrl(version, platform);
  const artifact = options.artifactBase64
    ? Buffer.from(options.artifactBase64, "base64")
    : Buffer.from(options.artifactUtf8 ?? DEFAULT_ARTIFACT, "utf8");
  const digestLower = crypto.createHash("sha256").update(artifact).digest("hex");
  const sha256 = options.digestCase === "upper" ? digestLower.toUpperCase() : digestLower;

  const workDir = fs.mkdtempSync(path.join(os.tmpdir(), "sungrazer-interop-fixture-"));
  try {
    const key = generateEphemeralKey(workDir);
    const negative = options.signMessage !== undefined || options.context !== undefined || options.digestCase !== undefined;

    if (!negative) {
      // Real path: ask the production signing CLI to sign the manifest from a
      // legacy-shaped latest.json and artifact directory.
      const artifactName = decodeURIComponent(new URL(url).pathname.split("/").pop() || "");
      if (!artifactName || artifactName === "." || artifactName === ".." || /[\\/]/.test(artifactName)) {
        fail(`default/fixture URL does not name a safe artifact file: ${url}`);
      }
      const artifactsDir = path.join(workDir, "artifacts");
      fs.mkdirSync(artifactsDir);
      fs.writeFileSync(path.join(artifactsDir, artifactName), artifact);
      const legacyFile = path.join(workDir, "latest.json");
      fs.writeFileSync(
        legacyFile,
        `${JSON.stringify(
          {
            version,
            pub_date: options.pubDate ?? DEFAULT_PUB_DATE,
            platforms: {
              [platform]: { signature: "ephemeral-legacy-signature-not-for-release-use", url },
            },
          },
          null,
          2,
        )}\n`,
      );
      const outputFile = path.join(workDir, "latest-v2.json");
      runSigner(["sign", legacyFile, artifactsDir, outputFile], {
        SUNGRAZER_UPDATE_MLDSA65_PRIVATE_KEY: key.privateKeyBase64,
        SUNGRAZER_UPDATE_MLDSA65_PUBLIC_KEY: key.publicKeyBase64,
      });
      const manifestText = fs.readFileSync(outputFile, "utf8");
      const manifest = JSON.parse(manifestText);
      const entry = manifest?.platforms?.[platform];
      if (!entry) fail(`signing CLI did not emit a ${platform} entry`);
      if (entry.sha256 !== digestLower) {
        fail(`signing CLI sha256 ${entry.sha256} does not match local artifact sha256 ${digestLower}`);
      }
      if (
        !verifySignature(
          statement(version, platform, url, entry.sha256),
          Buffer.from(entry.signature, "base64"),
          key.publicKeyBase64,
          null,
        )
      ) {
        fail("signing CLI produced a signature Node could not verify");
      }
      return buildResult({
        version,
        platform,
        url,
        sha256: entry.sha256,
        signature: entry.signature,
        publicKeyBase64: key.publicKeyBase64,
        rawPublic: key.rawPublic,
        artifact,
        message: statement(version, platform, url, entry.sha256),
        selfVerified: true,
      });
    }

    // Negative path: same ephemeral CLI key, deliberately wrong statement or context.
    const message =
      options.signMessage !== undefined
        ? String(options.signMessage)
        : statement(version, platform, url, sha256);
    const context = options.context === undefined ? null : Buffer.from(String(options.context), "utf8");
    const signature = crypto.sign(
      null,
      Buffer.from(message, "utf8"),
      context && context.length ? { key: key.privateKey, context } : { key: key.privateKey, context: Buffer.alloc(0) },
    );
    return buildResult({
      version,
      platform,
      url,
      sha256,
      signature: signature.toString("base64"),
      publicKeyBase64: key.publicKeyBase64,
      rawPublic: key.rawPublic,
      artifact,
      message,
      selfVerified: verifySignature(
        message,
        signature,
        key.publicKeyBase64,
        context && context.length ? context : null,
      ),
    });
  } finally {
    fs.rmSync(workDir, { recursive: true, force: true });
  }
}

function statement(version, platform, url, sha256) {
  return `sungrazer-ssh-update-v2\n${version}\n${platform}\n${url}\n${sha256}\n`;
}

try {
  const mode = process.argv[2] || "fixture";
  let result;
  if (mode === "probe") {
    result = probe();
  } else if (mode === "fixture") {
    result = fixture();
  } else {
    fail(`unknown mode ${JSON.stringify(mode)} (expected "probe" or "fixture")`);
  }
  process.stdout.write(`${JSON.stringify(result)}\n`);
} catch (error) {
  process.stderr.write(`interop-ml-dsa: ${error && error.stack ? error.stack : String(error)}\n`);
  process.exit(1);
}
