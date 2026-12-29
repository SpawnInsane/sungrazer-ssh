// Stamps the latest published stable release tag into the static site's
// prerendered version slots before deploy, so a first visit never flashes an
// old fallback version while app.js asks GitHub for the live release.
//   node .github/scripts/stamp-site-release.cjs
const fs = require("node:fs");
const path = require("node:path");

const REPO_API = "https://api.github.com/repos/SpawnInsane/sungrazer-ssh";
const RELEASE_TAG = /^v\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?$/;
const VERSION_SLOT = /(<[a-zA-Z][^>]*\bdata-(?:release-)?version(?=[\s/>])[^>]*>)([^<]*)(<\/)/g;

function stampIndexHtml(html, version) {
  if (typeof version !== "string" || !RELEASE_TAG.test(version)) {
    throw new Error(`Refusing to stamp unexpected release version: ${version}`);
  }
  let count = 0;
  const stamped = html.replace(VERSION_SLOT, (_match, open, _oldContent, close) => {
    count += 1;
    return `${open}${version}${close}`;
  });
  if (count === 0) throw new Error("site/index.html has no version slots to stamp");
  return { html: stamped, count };
}

async function fetchLatestStableRelease({
  fetchImpl = fetch,
  token = process.env.GITHUB_TOKEN || process.env.GH_TOKEN,
} = {}) {
  const headers = {
    Accept: "application/vnd.github+json",
    "User-Agent": "sungrazer-site-stamp",
  };
  if (token) headers.Authorization = `Bearer ${token}`;
  const res = await fetchImpl(`${REPO_API}/releases/latest`, { headers });
  if (!res.ok) throw new Error(`GitHub responded ${res.status}`);
  const release = await res.json();
  if (!release || typeof release !== "object") throw new Error("Unexpected release payload");
  if (release.draft || release.prerelease) {
    throw new Error("GitHub latest release is not a published stable release");
  }
  if (typeof release.tag_name !== "string" || !release.tag_name) {
    throw new Error("GitHub latest release has no tag");
  }
  if (!RELEASE_TAG.test(release.tag_name)) {
    throw new Error(`Unexpected release tag: ${release.tag_name}`);
  }
  return release.tag_name;
}

async function main() {
  const repoRoot = path.resolve(__dirname, "..", "..");
  const indexPath = path.join(repoRoot, "site", "index.html");
  const version = await fetchLatestStableRelease();
  const original = fs.readFileSync(indexPath, "utf8");
  const { html, count } = stampIndexHtml(original, version);
  fs.writeFileSync(indexPath, html);
  console.log(`Stamped ${count} version slots in site/index.html with ${version}`);
}

if (require.main === module) {
  main().catch((error) => {
    console.error(`Could not stamp the latest release version into the site: ${error.message}`);
    process.exit(1);
  });
}

module.exports = { RELEASE_TAG, VERSION_SLOT, fetchLatestStableRelease, stampIndexHtml };
