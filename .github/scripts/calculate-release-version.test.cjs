const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const {
  buildReleasePlan,
  detectBump,
  findLatestReleaseCandidate,
  findLatestStableTag,
  parseReleaseCandidate,
  parseRequestedMajor,
  requiredBump,
} = require("./calculate-release-version.cjs");

assert.equal(findLatestStableTag(["v0.2.9", "v0.10.0", "v0.10.1-rc.1"]).tag, "v0.10.0");
assert.equal(findLatestStableTag(["v0.2.9", "v0.10.0", "v0.10.1-pre"]).tag, "v0.10.0");
assert.equal(requiredBump(["fix: correct behavior"]), "patch");
assert.equal(requiredBump(["fix: correct behavior", "feat(ui): add filters"]), "minor");
assert.equal(requiredBump(["feat(api)!: replace response"]), "major");
assert.equal(requiredBump(["feat(api): replace response\n\nBREAKING CHANGE: response fields changed"]), "major");
assert.equal(requiredBump(["chore: refresh lockfile"]), "patch");
assert.equal(detectBump(["chore: refresh lockfile", "docs: explain setup"]), null);
assert.equal(detectBump([]), null);
assert.equal(detectBump(["fix: correct behavior", "feat(ui): add filters"]), "minor");
assert.equal(parseRequestedMajor("2\n"), 2);
assert.equal(parseRequestedMajor(""), null);
assert.throws(() => parseRequestedMajor("v2.0.0"), /positive integer/);

assert.deepEqual(parseReleaseCandidate("v0.4.0-pre"), {
  version: { major: 0, minor: 4, patch: 0 },
  number: null,
  tag: "v0.4.0-pre",
});
assert.deepEqual(parseReleaseCandidate("v0.4.0-rc.2"), {
  version: { major: 0, minor: 4, patch: 0 },
  number: 2,
  tag: "v0.4.0-rc.2",
});
assert.equal(parseReleaseCandidate("v0.4.0"), null);

assert.equal(
  findLatestReleaseCandidate(["v0.2.1", "v0.3.0-rc.2", "v0.4.0-pre"], { major: 0, minor: 2, patch: 1 }).tag,
  "v0.4.0-pre",
);
assert.equal(
  findLatestReleaseCandidate(["v0.2.1", "v0.3.0-rc.2"], { major: 0, minor: 2, patch: 1 }).tag,
  "v0.3.0-rc.2",
);

const cappedBreakingCandidate = buildReleasePlan({
  tags: ["v0.2.1"],
  mergedTags: ["v0.2.1"],
  messages: ["feat(api)!: replace response"],
  channel: "rc",
});
assert.equal(cappedBreakingCandidate.newTag, "v0.3.0-pre");
assert.equal(cappedBreakingCandidate.newVersion, "0.3.0-pre");
assert.equal(cappedBreakingCandidate.releaseName, "Release v0.3.0");

const explicitMajorCandidate = buildReleasePlan({
  tags: ["v0.2.1"],
  mergedTags: ["v0.2.1"],
  messages: ["fix: prepare milestone"],
  channel: "rc",
  requestedMajor: "1",
});
assert.equal(explicitMajorCandidate.newTag, "v1.0.0-pre");
assert.equal(explicitMajorCandidate.releaseName, "Release v1.0.0");

const completedMajorRequest = buildReleasePlan({
  tags: ["v1.0.0"],
  mergedTags: ["v1.0.0"],
  messages: ["fix: start the next cycle"],
  channel: "stable",
  requestedMajor: "1",
});
assert.equal(completedMajorRequest.newTag, "v1.0.1");

const firstCandidate = buildReleasePlan({
  tags: ["v0.2.1"],
  mergedTags: ["v0.2.1"],
  messages: ["fix: correct behavior"],
  channel: "rc",
});
assert.equal(firstCandidate.newTag, "v0.2.2-pre");
assert.equal(firstCandidate.previousTag, "v0.2.1");
assert.equal(firstCandidate.releaseName, "Release v0.2.2");

// Legacy -rc.N candidates are still consumed, and the next candidate advances
// the patch version instead of reusing the tag.
const legacyCandidate = buildReleasePlan({
  tags: ["v0.2.1", "v0.2.2-rc.1"],
  mergedTags: ["v0.2.1", "v0.2.2-rc.1"],
  messages: ["fix: correct behavior"],
  incomingMessages: ["chore: refresh lockfile"],
  channel: "rc",
});
assert.equal(legacyCandidate.newTag, "v0.2.3-pre");
assert.equal(legacyCandidate.previousTag, "v0.2.2-rc.1");
assert.equal(legacyCandidate.releaseName, "Release v0.2.3");

// A program promotion after a candidate with no bump-worthy commits advances
// the patch version rather than reusing the existing -pre tag.
const nonBumpMerge = buildReleasePlan({
  tags: ["v0.2.1", "v0.3.0-pre"],
  mergedTags: ["v0.2.1", "v0.3.0-pre"],
  messages: ["feat: add capability", "chore: refresh lockfile"],
  incomingMessages: ["chore: refresh lockfile"],
  channel: "rc",
});
assert.equal(nonBumpMerge.newTag, "v0.3.1-pre");
assert.equal(nonBumpMerge.previousTag, "v0.3.0-pre");
assert.equal(nonBumpMerge.releaseName, "Release v0.3.1");

// A feat merged after a candidate escalates the candidate line.
const minorEscalation = buildReleasePlan({
  tags: ["v0.2.1", "v0.3.0-pre"],
  mergedTags: ["v0.2.1", "v0.3.0-pre"],
  messages: ["feat: add capability"],
  incomingMessages: ["feat: add capability"],
  channel: "rc",
});
assert.equal(minorEscalation.newTag, "v0.4.0-pre");
assert.equal(minorEscalation.previousTag, "v0.3.0-pre");
assert.equal(minorEscalation.releaseName, "Release v0.4.0");

// A fix merged after a candidate bumps the patch component.
const patchEscalation = buildReleasePlan({
  tags: ["v0.2.1", "v0.3.0-pre"],
  mergedTags: ["v0.2.1", "v0.3.0-pre"],
  messages: ["feat: add capability", "fix: correct behavior"],
  incomingMessages: ["fix: correct behavior"],
  channel: "rc",
});
assert.equal(patchEscalation.newTag, "v0.3.1-pre");
assert.equal(patchEscalation.previousTag, "v0.3.0-pre");
assert.equal(patchEscalation.releaseName, "Release v0.3.1");

// Breaking changes still never select a major version: they cap at minor.
const breakingEscalation = buildReleasePlan({
  tags: ["v0.2.1", "v0.3.0-pre"],
  mergedTags: ["v0.2.1", "v0.3.0-pre"],
  messages: ["feat(api)!: replace response"],
  incomingMessages: ["feat(api)!: replace response\n\nBREAKING CHANGE: response fields changed"],
  channel: "rc",
});
assert.equal(breakingEscalation.newTag, "v0.4.0-pre");

// The newest candidate line wins even when an older line has a legacy suffix.
const newerLineEscalation = buildReleasePlan({
  tags: ["v0.2.1", "v0.3.0-rc.2", "v0.4.0-pre"],
  mergedTags: ["v0.2.1", "v0.3.0-rc.2", "v0.4.0-pre"],
  messages: ["feat: first capability", "feat: second capability", "fix: correct behavior"],
  incomingMessages: ["fix: correct behavior"],
  channel: "rc",
});
assert.equal(newerLineEscalation.newTag, "v0.4.1-pre");
assert.equal(newerLineEscalation.previousTag, "v0.4.0-pre");

// A published stable tag becomes the fallback when no newer candidate exists.
const resetCandidate = buildReleasePlan({
  tags: ["v0.2.2-rc.1", "v0.3.0-rc.2", "v0.3.0"],
  mergedTags: ["v0.2.2-rc.1", "v0.3.0-rc.2"],
  messages: ["fix: start the next cycle"],
  channel: "rc",
});
assert.equal(resetCandidate.newTag, "v0.3.1-pre");
assert.equal(resetCandidate.previousTag, "v0.3.0");

// Existing prerelease tags outside the merged history are never reused.
const unmergedCandidateTag = buildReleasePlan({
  tags: ["v0.2.1", "v0.3.0-pre"],
  mergedTags: ["v0.2.1"],
  messages: ["feat: add capability"],
  channel: "rc",
});
assert.equal(unmergedCandidateTag.newTag, "v0.3.1-pre");
assert.equal(unmergedCandidateTag.previousTag, "v0.2.1");

const stableRelease = buildReleasePlan({
  tags: ["v0.2.1", "v0.2.2-rc.1", "v0.3.0-pre"],
  mergedTags: ["v0.2.1", "v0.2.2-rc.1", "v0.3.0-pre"],
  messages: ["fix: correct behavior", "feat: add capability"],
  channel: "stable",
});
assert.equal(stableRelease.newTag, "v0.3.0");
assert.equal(stableRelease.releaseName, "Release v0.3.0");
assert.equal(stableRelease.previousTag, "v0.2.1");

// A stable promotion publishes the escalated candidate's version instead of
// falling back to the bump computed from the last stable tag.
const escalatedStableRelease = buildReleasePlan({
  tags: ["v0.2.1", "v0.2.2-rc.1", "v0.3.0-rc.2", "v0.3.1-pre"],
  mergedTags: ["v0.2.1", "v0.2.2-rc.1", "v0.3.0-rc.2", "v0.3.1-pre"],
  messages: ["feat: add capability", "fix: correct behavior"],
  channel: "stable",
});
assert.equal(escalatedStableRelease.newTag, "v0.3.1");
assert.equal(escalatedStableRelease.newVersion, "0.3.1");

// A stale candidate for an already published stable version is not a candidate:
// candidates must sort above the latest stable, so this promotes the next patch.
const publishedStable = buildReleasePlan({
  tags: ["v0.2.1", "v0.3.0", "v0.3.0-pre"],
  mergedTags: ["v0.2.1", "v0.3.0-pre"],
  messages: ["fix: promote after stable publication"],
  channel: "stable",
});
assert.equal(
  findLatestReleaseCandidate(["v0.3.0-pre"], { major: 0, minor: 3, patch: 0 }),
  null,
);
assert.equal(publishedStable.newTag, "v0.3.1");
// A published stable also consumes its version on the candidate path.
const publishedStablePrerelease = buildReleasePlan({
  tags: ["v0.2.1", "v0.3.0", "v0.3.0-pre"],
  mergedTags: ["v0.2.1", "v0.3.0-pre"],
  messages: ["fix: prepare next candidate"],
  channel: "rc",
});
assert.equal(publishedStablePrerelease.newTag, "v0.3.1-pre");
const stableWithFeatureWithoutCandidateTag = buildReleasePlan({
  tags: ["v0.2.1", "v0.3.0"],
  mergedTags: ["v0.2.1"],
  messages: ["feat: prepare candidate"],
  channel: "rc",
});
assert.equal(stableWithFeatureWithoutCandidateTag.newTag, "v0.4.0-pre");

const repoRoot = path.join(__dirname, "..", "..");
const workflow = (name) => fs.readFileSync(path.join(repoRoot, ".github", "workflows", name), "utf8").replace(/\r\n/g, "\n");
assert.match(workflow("pre-release.yml"), /git tag --points-at HEAD --list 'v\*-pre' 'v\*-rc\.\*'/);
assert.match(workflow("pre-release.yml"), /--prerelease \\/);
assert.match(workflow("bumpversion.yml"), /"\$CALCULATED_TAG"-pre\|"\$CALCULATED_TAG"-rc\.\*\)/);

console.log("release version tests passed");
