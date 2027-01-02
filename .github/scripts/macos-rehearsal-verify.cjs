#!/usr/bin/env node
// Verify the artifacts produced by the opt-in macos-26 installer rehearsal:
// universal slices, DMG integrity, app compatibility metadata, and updater
// packaging signed by the rehearsal's ephemeral key.
//
// Usage: node macos-rehearsal-verify.cjs <bundle-dir> <ephemeral-public-key-file>

const crypto = require("node:crypto");
const fs = require("node:fs");
const path = require("node:path");
const { spawnSync } = require("node:child_process");

// Tauri's default Info.plist minimumSystemVersion is 10.13, and Rust's default
// deployment targets are 10.12 (x86_64) and 11.0 (arm64). A rehearsal on
// macos-26 must not silently raise the compatibility floor to the runner OS.
const MAX_INFO_PLIST_MINIMUM_SYSTEM_VERSION = "10.13";
const MAX_SLICE_MIN_OS = { x86_64: "10.13", arm64: "11.0" };
const UNIVERSAL_ARCHS = ["arm64", "x86_64"];

function defaultRun(command, args) {
  const result = spawnSync(command, args, { encoding: "utf8" });
  if (result.error) throw new Error(`failed to run ${command}: ${result.error.message}`);
  if (result.status !== 0) {
    const detail = (result.stderr || result.stdout || "").trim();
    throw new Error(`${command} ${args.join(" ")} failed${detail ? `: ${detail}` : ""}`);
  }
  return result.stdout || "";
}

function parseVersion(value, label) {
  if (typeof value !== "string" || !/^\d+(?:\.\d+){1,2}$/.test(value)) {
    throw new Error(`${label} is not a macOS version: ${JSON.stringify(value)}`);
  }
  return value.split(".").map(Number);
}

function compareVersions(left, right) {
  const a = parseVersion(left, "version");
  const b = parseVersion(right, "version");
  for (let index = 0; index < Math.max(a.length, b.length); index += 1) {
    const difference = (a[index] || 0) - (b[index] || 0);
    if (difference !== 0) return Math.sign(difference);
  }
  return 0;
}

function decodeBase64File(filePath, label) {
  const encoded = fs.readFileSync(filePath, "utf8").trim();
  if (!encoded) throw new Error(`${label} is empty`);
  if (!/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(encoded)) {
    throw new Error(`${label} is not valid base64`);
  }
  const decoded = Buffer.from(encoded, "base64").toString("utf8").trim();
  if (!decoded) throw new Error(`${label} decodes to an empty value`);
  return decoded;
}

function parseMinisignPublicKey(filePath) {
  const lines = decodeBase64File(filePath, "ephemeral public key").split(/\r?\n/).filter(Boolean);
  if (lines.length < 2 || !lines[0].startsWith("untrusted comment:")) {
    throw new Error("ephemeral public key is not a minisign public key file");
  }
  const blob = Buffer.from(lines[1], "base64");
  if (blob.length !== 42 || blob.subarray(0, 2).toString("latin1") !== "Ed") {
    throw new Error("ephemeral public key is not an Ed25519 minisign key");
  }
  return { keyId: Buffer.from(blob.subarray(2, 10)), key: Buffer.from(blob.subarray(10, 42)) };
}

function parseMinisignSignature(filePath) {
  const lines = decodeBase64File(filePath, "updater signature").split(/\r?\n/).filter(Boolean);
  if (lines.length < 4 || !lines[0].startsWith("untrusted comment:") || !lines[2].startsWith("trusted comment: ")) {
    throw new Error("updater signature is not a minisign signature file");
  }
  const blob = Buffer.from(lines[1], "base64");
  if (blob.length !== 74) {
    throw new Error("updater signature blob has an unexpected length");
  }
  const algorithm = blob.subarray(0, 2).toString("latin1");
  if (algorithm !== "ED" && algorithm !== "Ed") {
    throw new Error(`updater signature uses unsupported minisign algorithm ${JSON.stringify(algorithm)}`);
  }
  return {
    algorithm,
    keyId: Buffer.from(blob.subarray(2, 10)),
    signature: Buffer.from(blob.subarray(10, 74)),
    trustedComment: lines[2],
  };
}

function findSingle(directory, predicate, label) {
  if (!fs.existsSync(directory)) throw new Error(`${label} directory not found: ${directory}`);
  const matches = fs.readdirSync(directory).filter(predicate);
  if (matches.length !== 1) {
    throw new Error(`expected exactly one ${label} in ${directory}, found ${matches.length}`);
  }
  return path.join(directory, matches[0]);
}

function parseSliceMinOS(output, arch) {
  const buildIndex = output.indexOf("LC_BUILD_VERSION");
  if (buildIndex !== -1) {
    const match = output.slice(buildIndex).match(/\bminos\s+([0-9]+(?:\.[0-9]+){1,2})/);
    if (match) return match[1];
  }
  const versionMatch = output.match(/LC_VERSION_MIN_MACOSX[\s\S]*?\bversion\s+([0-9]+(?:\.[0-9]+){1,2})/);
  if (versionMatch) return versionMatch[1];
  throw new Error(`could not read deployment target metadata for ${arch} slice`);
}

function verifyMacosRehearsal({ bundleDir, publicKeyPath, run = defaultRun, log = console.log }) {
  const macosDir = path.join(bundleDir, "macos");
  const appDir = findSingle(macosDir, (name) => name.endsWith(".app"), "macOS app bundle");
  const appStat = fs.statSync(appDir);
  if (!appStat.isDirectory()) throw new Error(`${path.basename(appDir)} is not an application directory`);

  // App compatibility metadata and main executable.
  const plistPath = path.join(appDir, "Contents", "Info.plist");
  if (!fs.existsSync(plistPath)) throw new Error(`missing Info.plist in ${path.basename(appDir)}`);
  const plist = JSON.parse(run("plutil", ["-convert", "json", "-o", "-", plistPath]));
  for (const key of ["CFBundleExecutable", "CFBundleIdentifier", "CFBundleShortVersionString", "LSMinimumSystemVersion"]) {
    if (typeof plist[key] !== "string" || !plist[key].trim()) {
      throw new Error(`Info.plist is missing required compatibility metadata ${key}`);
    }
  }
  if (!/^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?$/.test(plist.CFBundleShortVersionString)) {
    throw new Error(`Info.plist CFBundleShortVersionString is not a semantic version: ${plist.CFBundleShortVersionString}`);
  }
  if (compareVersions(plist.LSMinimumSystemVersion, MAX_INFO_PLIST_MINIMUM_SYSTEM_VERSION) > 0) {
    throw new Error(
      `Info.plist LSMinimumSystemVersion ${plist.LSMinimumSystemVersion} exceeds supported compatibility floor ${MAX_INFO_PLIST_MINIMUM_SYSTEM_VERSION}`,
    );
  }
  const binaryPath = path.join(appDir, "Contents", "MacOS", plist.CFBundleExecutable);
  if (!fs.existsSync(binaryPath)) throw new Error(`Info.plist CFBundleExecutable is missing: ${plist.CFBundleExecutable}`);

  // Universal slices and each slice's deployment target.
  const lipoOutput = run("lipo", ["-archs", binaryPath]).trim();
  const archs = [...new Set(lipoOutput.split(/\s+/).filter(Boolean))].sort();
  if (archs.length !== UNIVERSAL_ARCHS.length || archs.some((arch, index) => arch !== UNIVERSAL_ARCHS[index])) {
    throw new Error(`binary is not a universal x86_64 + arm64 build: lipo reported ${JSON.stringify(lipoOutput)}`);
  }
  const sliceSummary = [];
  for (const arch of archs) {
    const minOS = parseSliceMinOS(run("otool", ["-arch", arch, "-l", binaryPath]), arch);
    if (compareVersions(minOS, MAX_SLICE_MIN_OS[arch]) > 0) {
      throw new Error(
        `${arch} slice deployment target ${minOS} exceeds supported compatibility floor ${MAX_SLICE_MIN_OS[arch]}`,
      );
    }
    sliceSummary.push(`${arch} minos ${minOS}`);
  }
  log(`macOS app: ${path.basename(appDir)} (${plist.CFBundleIdentifier} ${plist.CFBundleShortVersionString})`);
  log(`universal slices: ${sliceSummary.join(", ")}`);
  log(`compatibility metadata: LSMinimumSystemVersion=${plist.LSMinimumSystemVersion}`);

  // DMG integrity and universal naming.
  const dmgDir = path.join(bundleDir, "dmg");
  const dmgPath = findSingle(dmgDir, (name) => name.endsWith(".dmg"), "DMG");
  if (!/_universal\.dmg$/i.test(path.basename(dmgPath))) {
    throw new Error(`expected a universal DMG, got ${path.basename(dmgPath)}`);
  }
  if (fs.statSync(dmgPath).size === 0) throw new Error(`DMG is empty: ${path.basename(dmgPath)}`);
  run("hdiutil", ["verify", dmgPath]);
  log(`DMG verified: ${path.basename(dmgPath)}`);

  // Updater archive, its signature, and the ephemeral key that produced it.
  const archivePath = findSingle(macosDir, (name) => name.endsWith(".app.tar.gz"), "updater archive");
  const signaturePath = `${archivePath}.sig`;
  if (!fs.existsSync(signaturePath)) {
    throw new Error(`missing updater signature ${path.basename(signaturePath)}`);
  }
  if (fs.statSync(archivePath).size === 0) throw new Error(`updater archive is empty: ${path.basename(archivePath)}`);
  const tarEntries = run("tar", ["-tzf", archivePath]).split(/\r?\n/).filter(Boolean);
  if (!tarEntries.some((entry) => entry.endsWith("Contents/Info.plist"))) {
    throw new Error("updater archive does not contain Contents/Info.plist");
  }
  if (!tarEntries.some((entry) => entry.endsWith(`Contents/MacOS/${plist.CFBundleExecutable}`))) {
    throw new Error("updater archive does not contain the app executable");
  }
  if (!publicKeyPath || !fs.existsSync(publicKeyPath)) {
    throw new Error(`missing ephemeral public key: ${publicKeyPath}`);
  }
  const publicKey = parseMinisignPublicKey(publicKeyPath);
  const signature = parseMinisignSignature(signaturePath);
  if (!signature.keyId.equals(publicKey.keyId)) {
    throw new Error(
      `updater signature key id ${signature.keyId.toString("hex")} does not match ephemeral public key ${publicKey.keyId.toString("hex")}`,
    );
  }
  const archiveName = path.basename(archivePath);
  if (!signature.trustedComment.includes(`file:${archiveName}`)) {
    throw new Error(`updater signature trusted comment does not name ${archiveName}`);
  }
  const archiveData = fs.readFileSync(archivePath);
  const signedPayload = signature.algorithm === "ED"
    ? crypto.createHash("blake2b512").update(archiveData).digest()
    : archiveData;
  const keyObject = crypto.createPublicKey({
    key: Buffer.concat([Buffer.from("302a300506032b6570032100", "hex"), publicKey.key]),
    format: "der",
    type: "spki",
  });
  if (!crypto.verify(null, signedPayload, keyObject, signature.signature)) {
    throw new Error("updater signature does not verify against the ephemeral public key");
  }
  log(`updater archive verified with ephemeral key id ${publicKey.keyId.toString("hex")}: ${archiveName}`);
}

if (require.main === module) {
  const [bundleDir, publicKeyPath] = process.argv.slice(2);
  if (!bundleDir || !publicKeyPath) {
    console.error("::error::usage: macos-rehearsal-verify.cjs <bundle-dir> <ephemeral-public-key-file>");
    process.exit(1);
  }
  try {
    verifyMacosRehearsal({ bundleDir, publicKeyPath });
  } catch (error) {
    console.error(`::error::${error.message}`);
    process.exit(1);
  }
}

module.exports = { verifyMacosRehearsal };
