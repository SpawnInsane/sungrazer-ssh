const { execFileSync } = require("node:child_process");
const { appendFileSync, existsSync, readFileSync } = require("node:fs");

function parseVersion(value) {
  const match = /^v?(\d+)\.(\d+)\.(\d+)$/.exec(value);
  if (!match) {
    return null;
  }
  return { major: Number(match[1]), minor: Number(match[2]), patch: Number(match[3]) };
}

function parseReleaseCandidate(value) {
  const match = /^v?(\d+)\.(\d+)\.(\d+)-(?:pre|rc\.(\d+))$/.exec(value);
  if (!match) {
    return null;
  }
  return {
    version: { major: Number(match[1]), minor: Number(match[2]), patch: Number(match[3]) },
    number: match[4] === undefined ? null : Number(match[4]),
    tag: value,
  };
}

function compareVersions(left, right) {
  return left.major - right.major || left.minor - right.minor || left.patch - right.patch;
}

function formatVersion(version) {
  return `${version.major}.${version.minor}.${version.patch}`;
}

function findLatestStableTag(tags) {
  return tags
    .map((tag) => ({ tag, version: parseVersion(tag) }))
    .filter(({ version }) => version !== null)
    .sort((left, right) => compareVersions(right.version, left.version))[0] || null;
}

function findLatestReleaseCandidate(mergedTags, stableVersion) {
  return mergedTags
    .map(parseReleaseCandidate)
    .filter((candidate) => {
      if (!candidate) return false;
      // A candidate at or below the published stable is not eligible for promotion.
      return compareVersions(candidate.version, stableVersion) > 0;
    })
    .sort((left, right) => compareVersions(right.version, left.version) || (right.number ?? -1) - (left.number ?? -1))[0] || null;
}

const BUMP_RANK = { patch: 1, minor: 2, major: 3 };

function commitBump(message) {
  const header = message.split(/\r?\n/, 1)[0];
  const conventional = /^([a-z][a-z0-9-]*)(?:\([^\r\n)]+\))?(!)?:/.exec(header);
  if ((conventional && conventional[2] === "!") || /(^|\r?\n)BREAKING(?: CHANGE|-CHANGE):/m.test(message)) {
    return "major";
  }
  if (!conventional) {
    return null;
  }
  if (conventional[1] === "feat") {
    return "minor";
  }
  return conventional[1] === "fix" ? "patch" : null;
}

function detectBump(messages) {
  let bump = null;
  for (const message of messages) {
    const candidate = commitBump(message);
    if (candidate && (!bump || BUMP_RANK[candidate] > BUMP_RANK[bump])) {
      bump = candidate;
    }
  }
  return bump;
}

function requiredBump(messages) {
  return detectBump(messages) || "patch";
}

function capMajorBump(bump) {
  return bump === "major" ? "minor" : bump;
}

function incrementVersion(version, bump) {
  if (bump === "major") {
    return { major: version.major + 1, minor: 0, patch: 0 };
  }
  if (bump === "minor") {
    return { major: version.major, minor: version.minor + 1, patch: 0 };
  }
  return { major: version.major, minor: version.minor, patch: version.patch + 1 };
}

function parseRequestedMajor(value) {
  if (value === null || value === undefined || value === "") {
    return null;
  }
  const text = String(value).trim();
  if (!/^[1-9]\d*$/.test(text)) {
    throw new Error(".github/release-major-version must contain a positive integer");
  }
  return Number(text);
}

function buildReleasePlan({ tags, mergedTags, messages, incomingMessages = [], channel, requestedMajor = null }) {
  if (channel !== "stable" && channel !== "rc") {
    throw new Error(`unsupported release channel: ${channel}`);
  }

  const latestStable = findLatestStableTag(tags);
  const stableVersion = latestStable ? latestStable.version : { major: 0, minor: 0, patch: 0 };
  const explicitMajor = parseRequestedMajor(requestedMajor);
  const requestedMajorVersion = explicitMajor && explicitMajor > stableVersion.major
    ? { major: explicitMajor, minor: 0, patch: 0 }
    : null;
  const conventionalBump = requiredBump(messages);
  const automaticBump = capMajorBump(conventionalBump);
  const previousCandidate = findLatestReleaseCandidate(mergedTags, stableVersion);
  let nextStable = requestedMajorVersion || incrementVersion(stableVersion, automaticBump);
  // The version of the newest release candidate is already what the release
  // being promoted will be called; never publish a lower stable version than
  // the candidate users are already running.
  if (previousCandidate && compareVersions(previousCandidate.version, nextStable) > 0) {
    nextStable = previousCandidate.version;
  }
  const nextStableText = formatVersion(nextStable);
  const existingStables = new Set(tags.map(parseVersion).filter(Boolean).map(formatVersion));

  if (channel === "stable") {
    // Stop rather than advance onto a different release if immutable tags conflict.
    if (existingStables.has(nextStableText)) {
      throw new Error(`Stable tag v${nextStableText} already exists`);
    }
    return {
      channel,
      latestStableTag: latestStable ? latestStable.tag : "",
      previousTag: latestStable ? latestStable.tag : "",
      stableVersion: nextStableText,
      newVersion: nextStableText,
      newTag: `v${nextStableText}`,
      releaseName: `Release v${nextStableText}`,
    };
  }

  let baseVersion = nextStable;
  if (previousCandidate) {
    // Without a candidate number, every promotion after the previous candidate
    // must move to a new version so its immutable tag is never reused. A bump
    // worthy merge advances by that bump; a program-only merge that asks for no
    // bump advances the patch component.
    const incomingBump = capMajorBump(detectBump(incomingMessages)) || "patch";
    const candidateBase = incrementVersion(previousCandidate.version, incomingBump);
    if (compareVersions(candidateBase, baseVersion) > 0) {
      baseVersion = candidateBase;
    }
  }
  // A candidate tag can also exist outside the merged history; advance until
  // the calculated tag is unused so a tag is never rewritten or republished.
  const existingBases = new Set(tags.flatMap((tag) => {
    const version = parseVersion(tag) || parseReleaseCandidate(tag)?.version;
    return version ? [formatVersion(version)] : [];
  }));
  while (existingBases.has(formatVersion(baseVersion))) {
    baseVersion = incrementVersion(baseVersion, "patch");
  }
  const baseText = formatVersion(baseVersion);
  const newVersion = `${baseText}-pre`;

  return {
    channel,
    latestStableTag: latestStable ? latestStable.tag : "",
    previousTag: previousCandidate ? previousCandidate.tag : latestStable ? latestStable.tag : "",
    stableVersion: baseText,
    newVersion,
    newTag: `v${newVersion}`,
    releaseName: `Release v${baseText}`,
  };
}

function git(args) {
  return execFileSync("git", args, { encoding: "utf8" }).trim();
}

function revisionMessages(range) {
  return git(["log", range, "--format=%B%x00"])
    .split("\0")
    .map((message) => message.trim())
    .filter(Boolean);
}

function writeOutput(name, value) {
  if (process.env.GITHUB_OUTPUT) {
    appendFileSync(process.env.GITHUB_OUTPUT, `${name}=${value}\n`);
  }
}

function main() {
  const channelArgument = process.argv.find((argument) => argument.startsWith("--channel="));
  const channel = channelArgument ? channelArgument.slice("--channel=".length) : "";
  const tags = git(["tag", "--list"]).split(/\r?\n/).filter(Boolean);
  const mergedTags = git(["tag", "--merged", "HEAD"]).split(/\r?\n/).filter(Boolean);
  const latestStable = findLatestStableTag(tags);
  const stableVersion = latestStable ? latestStable.version : { major: 0, minor: 0, patch: 0 };
  const messages = revisionMessages(latestStable ? `${latestStable.tag}..HEAD` : "HEAD");
  const previousCandidate = findLatestReleaseCandidate(mergedTags, stableVersion);
  const incomingMessages = previousCandidate ? revisionMessages(`${previousCandidate.tag}..HEAD`) : [];
  const majorVersionFile = ".github/release-major-version";
  const requestedMajor = existsSync(majorVersionFile) ? readFileSync(majorVersionFile, "utf8") : null;
  const plan = buildReleasePlan({ tags, mergedTags, messages, incomingMessages, channel, requestedMajor });

  for (const [name, value] of Object.entries({
    latest_stable_tag: plan.latestStableTag,
    previous_tag: plan.previousTag,
    stable_version: plan.stableVersion,
    new_version: plan.newVersion,
    new_tag: plan.newTag,
    release_name: plan.releaseName,
  })) {
    writeOutput(name, value);
  }
  process.stdout.write(`${JSON.stringify(plan)}\n`);
}

module.exports = {
  buildReleasePlan,
  compareVersions,
  detectBump,
  findLatestReleaseCandidate,
  findLatestStableTag,
  incrementVersion,
  parseReleaseCandidate,
  parseRequestedMajor,
  parseVersion,
  requiredBump,
};

if (require.main === module) {
  main();
}
