// Run with: node .github/scripts/stamp-site-release.test.cjs
const assert = require("node:assert/strict");
const { RELEASE_TAG, fetchLatestStableRelease, stampIndexHtml } = require("./stamp-site-release.cjs");

const sample = `<!doctype html>
<a class="version-pill"><span data-version role="status">v0.8.0</span></a>
<span class="btn-version" data-version>v0.8.0</span>
<span data-release-version>v0.8.0</span>
<footer><span data-version>v0.8.0</span></footer>
`;

const stamped = stampIndexHtml(sample, "v0.11.0");
assert.equal(stamped.count, 4);
assert.equal((stamped.html.match(/v0\.11\.0/g) || []).length, 4);
assert.doesNotMatch(stamped.html, /v0\.8\.0/);
assert.equal(stampIndexHtml(stamped.html, "v0.11.0").html, stamped.html);

assert.throws(() => stampIndexHtml("<p>no version slots</p>", "v0.11.0"), /no version slots/);
assert.throws(() => stampIndexHtml(sample, 'v0.11.0"><script>'), /unexpected release version/i);
assert.throws(() => stampIndexHtml(sample, "0.11.0"), /unexpected release version/i);
assert.match("v0.11.1", RELEASE_TAG);
assert.match("v0.12.0-pre", RELEASE_TAG);
assert.doesNotMatch("nightly", RELEASE_TAG);

function fakeResponse(status, payload) {
  return { ok: status >= 200 && status < 300, status, json: async () => payload };
}

(async () => {
  let requested;
  const tag = await fetchLatestStableRelease({
    token: "test-token",
    fetchImpl: async (url, options) => {
      requested = { url, options };
      return fakeResponse(200, { tag_name: "v0.11.0", draft: false, prerelease: false });
    },
  });
  assert.equal(tag, "v0.11.0");
  assert.equal(requested.url, "https://api.github.com/repos/SpawnInsane/sungrazer-ssh/releases/latest");
  assert.equal(requested.options.headers.Authorization, "Bearer test-token");
  assert.equal(requested.options.headers.Accept, "application/vnd.github+json");

  await assert.rejects(
    () => fetchLatestStableRelease({ token: "", fetchImpl: async () => fakeResponse(403, {}) }),
    /GitHub responded 403/,
  );
  await assert.rejects(
    () =>
      fetchLatestStableRelease({
        token: "",
        fetchImpl: async () => fakeResponse(200, { tag_name: "v0.12.0-rc.1", draft: false, prerelease: true }),
      }),
    /not a published stable release/,
  );
  await assert.rejects(
    () =>
      fetchLatestStableRelease({
        token: "",
        fetchImpl: async () => fakeResponse(200, { tag_name: "v0.12.0-pre", draft: false, prerelease: true }),
      }),
    /not a published stable release/,
  );
  await assert.rejects(
    () =>
      fetchLatestStableRelease({
        token: "",
        fetchImpl: async () => fakeResponse(200, { tag_name: "nightly", draft: false, prerelease: false }),
      }),
    /Unexpected release tag/,
  );
  await assert.rejects(
    () => fetchLatestStableRelease({ token: "", fetchImpl: async () => fakeResponse(200, null) }),
    /Unexpected release payload/,
  );
  console.log("stamp-site-release tests passed");
})().catch((error) => {
  console.error(error);
  process.exit(1);
});
