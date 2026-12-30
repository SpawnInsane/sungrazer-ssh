// Run with: node .github/scripts/reset-release-notes.test.cjs
const assert = require("node:assert/strict");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { execFileSync } = require("node:child_process");
const { subtractReleasedNotes } = require("./reset-release-notes.cjs");

const header = "# Release notes\n";
const notes = (...bullets) => `${header}${bullets.map((bullet) => `- ${bullet}\n`).join("")}`;

// The three bullets published in v0.11.1.
const shippedInV0111 = [
  "The website's feature tour now shows the Command Dock in place of the retired Command Library pane, with an up-to-date Settings screenshot.",
  "A release build whose macOS installer job is cancelled before GitHub assigns it a hosted runner is now retried automatically, up to eight attempts, instead of waiting for a manual re-run; a run that also carries a build that actually failed is left alone.",
  "The README's Windows x64, macOS universal, and Linux x64 installer badges now show whether the latest main-branch build of each installer passed or failed, instead of a fixed platform label.",
];

// The two bullets merged to develop while the v0.11.1 release was building
// (#275, #276).
const mergedDuringV0111 = [
  "The Settings window is larger, and its panes no longer clip controls or show a horizontal scrollbar when their content is taller than the window.",
  "The website now shows the latest stable release version from the first paint instead of briefly flashing an older version while the live release data loads.",
];

// Regression: develop's body.md at dbc07cd held the two new bullets followed
// by the three already-shipped ones. Subtracting the published notes must
// leave only the two new bullets, so v0.11.2 could not repeat the old ones.
{
  const released = notes(...shippedInV0111);
  const develop = notes(...mergedDuringV0111, ...shippedInV0111);
  const result = subtractReleasedNotes(released, develop);
  assert.deepEqual(result, {
    content: notes(...mergedDuringV0111),
    removed: 3,
    remaining: 2,
  });
}

// Develop unchanged since the release: every bullet is reset.
{
  const released = notes(...shippedInV0111);
  assert.deepEqual(subtractReleasedNotes(released, released), {
    content: header,
    removed: 3,
    remaining: 0,
  });
}

// Develop already reset and holding newer notes: nothing is removed and the
// develop text is returned byte-for-byte, so the workflow skips the commit.
{
  const released = notes(...shippedInV0111);
  const develop = notes(mergedDuringV0111[0]);
  assert.deepEqual(subtractReleasedNotes(released, develop), {
    content: develop,
    removed: 0,
    remaining: 1,
  });
}

// A release with no bullets leaves an already-reset develop note untouched.
{
  assert.deepEqual(subtractReleasedNotes(header, header), {
    content: header,
    removed: 0,
    remaining: 0,
  });
}

// Bullets are matched on their exact text (ignoring line endings and trailing
// spaces), other lines survive, and an empty result collapses to the
// placeholder.
{
  const released = `# Release notes\r\n- Shipped note  \r\n- Another shipped note\r\n`;
  const develop = `# Release notes\nNote kept between bullets\n- Shipped note\n- Brand new note \n- Another shipped note\n`;
  const result = subtractReleasedNotes(released, develop);
  assert.equal(result.content, "# Release notes\nNote kept between bullets\n- Brand new note \n");
  assert.equal(result.removed, 2);
  assert.equal(result.remaining, 1);
}

// The CLI prints the next body.md on stdout and the summary on stderr.
{
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "reset-release-notes-"));
  try {
    const releasedPath = path.join(dir, "released.md");
    const developPath = path.join(dir, "develop.md");
    fs.writeFileSync(releasedPath, notes(...shippedInV0111));
    fs.writeFileSync(developPath, notes(...mergedDuringV0111, ...shippedInV0111));
    const stdout = execFileSync(process.execPath, [path.join(__dirname, "reset-release-notes.cjs"), releasedPath, developPath], {
      encoding: "utf8",
      stdio: ["ignore", "pipe", "pipe"],
    });
    assert.equal(stdout, notes(...mergedDuringV0111));
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

console.log("reset-release-notes tests passed");
