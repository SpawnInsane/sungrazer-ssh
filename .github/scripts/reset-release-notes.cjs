// Removes the release-note bullets that a just-published release already
// contains from develop's body.md, so notes merged while the release was
// building stay for the next cycle without repeating shipped entries.
//   node .github/scripts/reset-release-notes.cjs <released-body.md> <develop-body.md>
const fs = require("node:fs");

const HEADER = "# Release notes";
const PLACEHOLDER = `${HEADER}\n`;
const BULLET = /^\s*- /;

function isBullet(line) {
  return BULLET.test(line);
}

function bulletKey(line) {
  return line.trimEnd();
}

function subtractReleasedNotes(releasedText, developText) {
  const releasedBullets = new Set(
    releasedText
      .replace(/\r\n/g, "\n")
      .split("\n")
      .filter(isBullet)
      .map(bulletKey),
  );

  const keptLines = [];
  let removed = 0;
  for (const line of developText.replace(/\r\n/g, "\n").split("\n")) {
    if (isBullet(line) && releasedBullets.has(bulletKey(line))) {
      removed += 1;
      continue;
    }
    keptLines.push(line);
  }

  if (removed === 0) {
    return { content: developText, removed: 0, remaining: keptLines.filter(isBullet).length };
  }

  while (keptLines.length > 0 && keptLines[keptLines.length - 1] === "") keptLines.pop();
  const remaining = keptLines.filter(isBullet).length;
  const hasBody = keptLines.some((line) => {
    const trimmed = line.trim();
    return trimmed !== "" && trimmed !== HEADER;
  });
  return {
    content: hasBody ? `${keptLines.join("\n")}\n` : PLACEHOLDER,
    removed,
    remaining,
  };
}

function main() {
  const [releasedPath, developPath] = process.argv.slice(2);
  if (!releasedPath || !developPath) {
    console.error("Usage: node reset-release-notes.cjs <released-body.md> <develop-body.md>");
    process.exit(1);
  }
  const released = fs.readFileSync(releasedPath, "utf8");
  const develop = fs.readFileSync(developPath, "utf8");
  const { content, removed, remaining } = subtractReleasedNotes(released, develop);
  process.stdout.write(content);
  console.error(`Removed ${removed} released release-note line(s); ${remaining} remain.`);
}

if (require.main === module) main();

module.exports = { subtractReleasedNotes };
