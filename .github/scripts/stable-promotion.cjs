const { execFileSync } = require("node:child_process");

function isStablePromotion({ baseRef, headRef, headRepoFullName, repository }) {
  return Boolean(repository && baseRef === "main" && headRef === "pre-release" && headRepoFullName === repository);
}

// The sync workflow and the read-only check must agree byte for byte.
function stableVersionFileContent(newTag) {
  return JSON.stringify({ version: newTag }, null, 2) + "\n";
}

function verifyStablePromotion(context) {
  if (!isStablePromotion(context)) return { promotion: false };
  const { cwd, headSha } = context;
  if (!headSha) throw new Error("Missing promotion head");
  // Trust note: this runs the checked-out merge tree's copy of
  // calculate-release-version.cjs, which a pull request can edit. The script is
  // read-only and only decides whether this read-only check reports the head as
  // ready; release publication recalculates on the merged commit.
  // Calculate on the merge tree, just as version sync does, but compare the
  // source branch blob: that's the file the sync job would actually change.
  const plan = execFileSync(process.execPath, [".github/scripts/calculate-release-version.cjs", "--channel=stable"], {
    cwd, encoding: "utf8", env: { ...process.env, GITHUB_OUTPUT: "" },
  });
  const { newTag } = JSON.parse(plan);
  if (!newTag) throw new Error("Missing stable version");
  const actual = execFileSync("git", ["show", `${headSha}:src/version.json`], { cwd, stdio: "pipe" });
  if (!actual.equals(Buffer.from(stableVersionFileContent(newTag)))) {
    return { promotion: true, ready: false, newTag, message: `Waiting for version sync to prepare ${newTag}. Check the updated head.` };
  }
  return { promotion: true, ready: true, newTag };
}

if (require.main === module) {
  const result = verifyStablePromotion({
    cwd: process.cwd(),
    baseRef: process.env.PR_BASE_REF,
    headRef: process.env.PR_HEAD_REF,
    headRepoFullName: process.env.PR_HEAD_REPO_FULL_NAME,
    repository: process.env.GITHUB_REPOSITORY,
    headSha: process.env.PR_HEAD_SHA,
  });
  if (result.promotion && !result.ready) {
    console.error(`::error::${result.message}`);
    process.exitCode = 1;
  } else if (result.promotion) {
    console.log(`Stable promotion head matches ${result.newTag}.`);
  }
}

module.exports = { isStablePromotion, stableVersionFileContent, verifyStablePromotion };
