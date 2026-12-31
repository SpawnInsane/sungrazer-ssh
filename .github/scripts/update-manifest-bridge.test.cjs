// Run with:
//   npm exec --yes --package=node@24.8.0 -- node .github/scripts/update-manifest-bridge.test.cjs
//   npm exec --yes --package=node@26 -- node .github/scripts/update-manifest-bridge.test.cjs
const assert = require("node:assert/strict");
const { execFileSync } = require("node:child_process");
const crypto = require("node:crypto");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");

const cli = path.join(__dirname, "update-manifest-bridge.cjs");
const workspace = fs.mkdtempSync(path.join(os.tmpdir(), "sungrazer-update-bridge-test-"));
const artifactDir = path.join(workspace, "artifacts");
fs.mkdirSync(artifactDir);

function run(args, env = {}, expectFailure = false) {
  const mergedEnv = { ...process.env, ...env };
  if (!("SUNGRAZER_UPDATE_MLDSA65_PRIVATE_KEY" in env)) {
    delete mergedEnv.SUNGRAZER_UPDATE_MLDSA65_PRIVATE_KEY;
  }
  if (!("SUNGRAZER_UPDATE_MLDSA65_PUBLIC_KEY" in env)) {
    delete mergedEnv.SUNGRAZER_UPDATE_MLDSA65_PUBLIC_KEY;
  }
  try {
    const stdout = execFileSync(process.execPath, [cli, ...args], {
      env: mergedEnv,
      encoding: "utf8",
      stdio: ["ignore", "pipe", "pipe"],
    });
    assert.equal(expectFailure, false, `expected failure for: ${args.join(" ")}`);
    return { stdout, stderr: "" };
  } catch (error) {
    if (!expectFailure) {
      throw new Error(
        `command failed (${args.join(" ")}):\nstdout: ${error.stdout || ""}\nstderr: ${error.stderr || ""}`,
      );
    }
    return { stdout: String(error.stdout || ""), stderr: String(error.stderr || "") };
  }
}

function generateEphemeralKeyPair() {
  const { publicKey, privateKey } = crypto.generateKeyPairSync("ml-dsa-65");
  const spki = publicKey.export({ type: "spki", format: "der" });
  // The SPKI prefix for ML-DSA-65 (OID 2.16.840.1.101.3.4.3.18) is 22 bytes;
  // the raw FIPS 204 public key is the final 1952 bytes.
  const rawPublic = spki.subarray(spki.length - 1952);
  assert.equal(rawPublic.length, 1952);
  return {
    privateKeyBase64: privateKey.export({ type: "pkcs8", format: "der" }).toString("base64"),
    publicKeyBase64: rawPublic.toString("base64"),
    rawPublic,
  };
}

function rawPublicKeyToObject(rawPublic) {
  const prefix = Buffer.from("308207b2300b0609608648016503040312038207a100", "hex");
  return crypto.createPublicKey({
    key: Buffer.concat([prefix, rawPublic]),
    format: "der",
    type: "spki",
  });
}

function statementFor(version, platform, url, sha256) {
  return `sungrazer-ssh-update-v2\n${version}\n${platform}\n${url}\n${sha256}\n`;
}

function sha256File(file) {
  return crypto.createHash("sha256").update(fs.readFileSync(file)).digest("hex");
}

const keyPair = generateEphemeralKeyPair();
const keyEnv = {
  SUNGRAZER_UPDATE_MLDSA65_PRIVATE_KEY: keyPair.privateKeyBase64,
  SUNGRAZER_UPDATE_MLDSA65_PUBLIC_KEY: keyPair.publicKeyBase64,
};

// Fixture generation: test-only, ephemeral, and cross-language consumable.
const fixtureDir = path.join(workspace, "fixture");
run(["fixture", fixtureDir]);
for (const name of [
  "fixture-artifact.bin",
  "latest.json",
  "latest-v2.json",
  "private-key.pk8.b64",
  "public-key.raw.b64",
  "vector.json",
]) {
  assert.ok(fs.existsSync(path.join(fixtureDir, name)), `fixture is missing ${name}`);
}
const vector = JSON.parse(fs.readFileSync(path.join(fixtureDir, "vector.json"), "utf8"));
const fixturePrivate = fs.readFileSync(path.join(fixtureDir, "private-key.pk8.b64"), "utf8").trim();
const fixturePublic = fs.readFileSync(path.join(fixtureDir, "public-key.raw.b64"), "utf8").trim();
assert.notEqual(fixturePrivate, keyPair.privateKeyBase64, "fixture must generate an ephemeral key");
assert.equal(vector.statement, statementFor(vector.version, vector.platform, vector.url, vector.sha256));
assert.equal(fs.readFileSync(path.join(fixtureDir, "fixture-artifact.bin")).length > 0, true);
assert.equal(sha256File(path.join(fixtureDir, "fixture-artifact.bin")), vector.sha256);
assert.equal(vector.version, "1.2.3");
assert.equal(vector.version.startsWith("v"), false);
assert.equal(Buffer.from(vector.signature, "base64").length, 3309);
const fixturePublicObject = rawPublicKeyToObject(Buffer.from(fixturePublic, "base64"));
assert.equal(
  crypto.verify(
    null,
    Buffer.from(vector.statement, "utf8"),
    { key: fixturePublicObject, context: Buffer.alloc(0) },
    Buffer.from(vector.signature, "base64"),
  ),
  true,
);
run(
  ["verify", path.join(fixtureDir, "latest-v2.json"), fixtureDir, path.join(fixtureDir, "latest.json")],
  { SUNGRAZER_UPDATE_MLDSA65_PUBLIC_KEY: fixturePublic },
);

// A second fixture run must not reuse the same key.
const fixtureDir2 = path.join(workspace, "fixture2");
run(["fixture", fixtureDir2]);
assert.notEqual(
  fs.readFileSync(path.join(fixtureDir2, "public-key.raw.b64"), "utf8").trim(),
  fixturePublic,
  "each fixture run must create an ephemeral key",
);

// Signing a legacy manifest must leave latest.json byte-for-byte unchanged and
// derive digests and signatures from the local artifact bytes.
const windowsName = "Sungrazer SSH_1.2.3_x64-setup.exe";
const macName = "Sungrazer SSH.app.tar.gz";
const linuxName = "Sungrazer SSH_1.2.3_amd64.AppImage";
fs.writeFileSync(path.join(artifactDir, windowsName), "windows-installer-bytes");
fs.writeFileSync(path.join(artifactDir, macName), "mac-universal-bundle-bytes");
fs.writeFileSync(path.join(artifactDir, linuxName), "linux-appimage-bytes");
const legacy = {
  version: "1.2.3",
  pub_date: "2026-01-02T03:04:05.000Z",
  platforms: {
    "windows-x86_64": {
      signature: "legacy-windows-signature",
      url: `https://github.com/SpawnInsane/sungrazer-ssh/releases/download/v1.2.3/${encodeURIComponent(windowsName)}`,
    },
    "darwin-x86_64": {
      signature: "legacy-mac-signature",
      url: `https://github.com/SpawnInsane/sungrazer-ssh/releases/download/v1.2.3/${encodeURIComponent(macName)}`,
    },
    "darwin-aarch64": {
      signature: "legacy-mac-signature",
      url: `https://github.com/SpawnInsane/sungrazer-ssh/releases/download/v1.2.3/${encodeURIComponent(macName)}`,
    },
    "linux-x86_64": {
      signature: "legacy-linux-signature",
      url: `https://github.com/SpawnInsane/sungrazer-ssh/releases/download/v1.2.3/${encodeURIComponent(linuxName)}`,
    },
  },
};
const legacyPath = path.join(workspace, "latest.json");
const legacyBytes = `${JSON.stringify(legacy, null, 2)}\n`;
fs.writeFileSync(legacyPath, legacyBytes);
const outputPath = path.join(workspace, "latest-v2.json");
run(["sign", legacyPath, artifactDir, outputPath], keyEnv);
assert.equal(fs.readFileSync(legacyPath, "utf8"), legacyBytes, "latest.json must stay unchanged");
const v2 = JSON.parse(fs.readFileSync(outputPath, "utf8"));
assert.deepEqual(Object.keys(v2), ["platforms"]);
assert.deepEqual(Object.keys(v2.platforms), Object.keys(legacy.platforms));
const expectedDigest = {
  "windows-x86_64": sha256File(path.join(artifactDir, windowsName)),
  "darwin-x86_64": sha256File(path.join(artifactDir, macName)),
  "darwin-aarch64": sha256File(path.join(artifactDir, macName)),
  "linux-x86_64": sha256File(path.join(artifactDir, linuxName)),
};
for (const [platform, entry] of Object.entries(v2.platforms)) {
  assert.deepEqual(Object.keys(entry), ["url", "version", "sha256", "signature"]);
  assert.equal(entry.url, legacy.platforms[platform].url);
  assert.equal(entry.version, "1.2.3");
  assert.equal(entry.version.startsWith("v"), false);
  assert.match(entry.sha256, /^[0-9a-f]{64}$/);
  assert.equal(entry.sha256, expectedDigest[platform]);
  assert.equal(entry.signature, randomizeBase64LengthCheck(entry.signature));
  const statement = statementFor(entry.version, platform, entry.url, entry.sha256);
  assert.equal(
    crypto.verify(
      null,
      Buffer.from(statement, "utf8"),
      { key: rawPublicKeyToObject(keyPair.rawPublic), context: Buffer.alloc(0) },
      Buffer.from(entry.signature, "base64"),
    ),
    true,
    `${platform} signature must verify over the exact statement`,
  );
}
function randomizeBase64LengthCheck(signature) {
  assert.match(signature, /^[A-Za-z0-9+/]+={0,2}$/);
  assert.equal(Buffer.from(signature, "base64").toString("base64"), signature);
  assert.equal(Buffer.from(signature, "base64").length, 3309);
  return signature;
}
run(["verify", outputPath, artifactDir, legacyPath], {
  SUNGRAZER_UPDATE_MLDSA65_PUBLIC_KEY: keyPair.publicKeyBase64,
});

// The same mac artifact yields different signatures because platform is signed.
assert.notEqual(
  v2.platforms["darwin-x86_64"].signature,
  v2.platforms["darwin-aarch64"].signature,
);

// Positive/negative CLI checks.
run(["sign", legacyPath, artifactDir, outputPath], {}, true); // no private key
run(["verify", outputPath, artifactDir], {}, true); // no public key
run(["verify", outputPath, artifactDir], { SUNGRAZER_UPDATE_MLDSA65_PUBLIC_KEY: "not base64!" }, true);

const alteredManifest = path.join(workspace, "altered.json");
function verifyAltered(mutator, env = { SUNGRAZER_UPDATE_MLDSA65_PUBLIC_KEY: keyPair.publicKeyBase64 }) {
  const copy = JSON.parse(JSON.stringify(v2));
  mutator(copy);
  fs.writeFileSync(alteredManifest, `${JSON.stringify(copy, null, 2)}\n`);
  run(["verify", alteredManifest, artifactDir, legacyPath], env, true);
}
verifyAltered((manifest) => {
  manifest.platforms["linux-x86_64"].version = "1.2.4";
});
verifyAltered((manifest) => {
  manifest.platforms["linux-x86_64"].url = manifest.platforms["linux-x86_64"].url.replace("v1.2.3", "v1.2.4");
});
verifyAltered((manifest) => {
  manifest.platforms["linux-x86_64"].sha256 = "0".repeat(64);
});
verifyAltered((manifest) => {
  const sig = Buffer.from(manifest.platforms["linux-x86_64"].signature, "base64");
  sig[0] ^= 0xff;
  manifest.platforms["linux-x86_64"].signature = sig.toString("base64");
});
verifyAltered((manifest) => {
  delete manifest.platforms["linux-x86_64"];
});
verifyAltered((manifest) => {
  manifest.platforms["darwin-aarch64"].signature = manifest.platforms["darwin-x86_64"].signature;
});
// Wrong public key must fail.
verifyAltered(
  () => {},
  { SUNGRAZER_UPDATE_MLDSA65_PUBLIC_KEY: generateEphemeralKeyPair().publicKeyBase64 },
);

// Altering the local artifact bytes must fail the digest check.
fs.writeFileSync(path.join(artifactDir, linuxName), "tampered-appimage-bytes");
run(
  ["verify", outputPath, artifactDir, legacyPath],
  { SUNGRAZER_UPDATE_MLDSA65_PUBLIC_KEY: keyPair.publicKeyBase64 },
  true,
);

fs.rmSync(workspace, { recursive: true, force: true });
console.log(`update-manifest-bridge tests passed on ${process.version}`);
