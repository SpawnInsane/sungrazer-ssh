import { describe, expect, it } from "vitest";
import { describeUpdate, downloadProgress, formatReleaseNotes, parseReleaseNotes, parseUpdatePreferences, publishedLabel, releasePageUrl, stripHtmlComments, type UpdateInfo } from "./updates";

const release = (overrides: Partial<UpdateInfo> = {}): UpdateInfo => ({
  tag: "v0.2.0",
  name: "Sungrazer SSH 0.2.0",
  url: "https://github.com/SpawnInsane/sungrazer-ssh/releases/tag/v0.2.0",
  publishedAt: "2026-12-01T10:00:00Z",
  notes: "- Fix a bug",
  prerelease: false,
  ...overrides,
});

describe("update preferences", () => {
  it("defaults to checking automatically without pre-releases", () => {
    expect(parseUpdatePreferences(null)).toEqual({ auto: true, prereleases: false });
  });

  it("reads stored preferences and ignores malformed values", () => {
    expect(parseUpdatePreferences(JSON.stringify({ auto: false, prereleases: true }))).toEqual({ auto: false, prereleases: true });
    expect(parseUpdatePreferences(JSON.stringify({ auto: "no", prereleases: "yes" }))).toEqual({ auto: true, prereleases: false });
    expect(parseUpdatePreferences("{oops")).toEqual({ auto: true, prereleases: false });
  });
});

describe("update presentation", () => {
  it("describes an available update and the up-to-date state", () => {
    expect(describeUpdate(release(), "v0.1.0-rc.5")).toBe("Update available: v0.2.0 (installed v0.1.0-rc.5).");
    expect(describeUpdate(release({ tag: "v0.2.0-rc.1", prerelease: true }), "v0.1.0")).toContain("pre-release");
    expect(describeUpdate(null, "v0.1.0")).toBe("Sungrazer SSH is up to date (v0.1.0).");
  });

  it("keeps release notes readable and complete", () => {
    expect(formatReleaseNotes("<!-- hidden -->\n- one\n\n\n\n- two  \n")).toBe("- one\n\n- two");
    const long = `- ${"x".repeat(4000)}`;
    expect(formatReleaseNotes(long)).toBe(long);
  });

  it("drops the generated commit list and full changelog link", () => {
    const notes = [
      "# Release notes",
      "- A real change",
      "",
      "## What's Changed",
      "* docs: add badges by @someone in https://example.test/pull/1",
      "",
      "## New Contributors",
      "* @someone made their first contribution in https://example.test/pull/2",
      "",
      "**Full Changelog**: https://example.test/compare/v1...v2",
    ].join("\n");
    expect(formatReleaseNotes(notes)).toBe("# Release notes\n- A real change");
    expect(formatReleaseNotes("- A change\r\n\r\n**Full Changelog**: https://example.test/compare/v1...v2"))
      .toBe("- A change");
    expect(formatReleaseNotes("- A change\n\n## What's Changed\n* one commit")).toBe("- A change");
  });

  it("removes comments that only become matchable after an earlier removal", () => {
    // One pass leaves a complete `<!-- -->` behind: deleting the inner comment
    // joins the surrounding text into a new one. CodeQL
    // js/incomplete-multi-character-sanitization.
    expect(stripHtmlComments("<!-<!--x-->- -->")).toBe("");
    expect(stripHtmlComments("a <!-- b --> c")).toBe("a  c");
    expect(formatReleaseNotes("<!-<!--x-->- -->\n- note")).toBe("- note");
  });

  it("keeps the release note Markdown formatting", () => {
    const notes = [
      "# Release notes",
      "",
      "- **Bold** text and `code`",
      "- A [link](https://example.test/docs)",
      "",
      "1. First",
      "2. Second",
      "",
      "A wrapped",
      "paragraph",
      "",
      "## What's Changed",
      "* commit",
    ].join("\n");
    expect(parseReleaseNotes(notes)).toEqual([
      { kind: "heading", level: 1, content: [{ kind: "text", value: "Release notes" }] },
      {
        kind: "list",
        ordered: false,
        items: [
          [{ kind: "bold", value: "Bold" }, { kind: "text", value: " text and " }, { kind: "code", value: "code" }],
          [{ kind: "text", value: "A " }, { kind: "link", text: "link", href: "https://example.test/docs" }],
        ],
      },
      {
        kind: "list",
        ordered: true,
        items: [
          [{ kind: "text", value: "First" }],
          [{ kind: "text", value: "Second" }],
        ],
      },
      { kind: "paragraph", content: [{ kind: "text", value: "A wrapped paragraph" }] },
    ]);
  });

  it("leaves unsafe links as text and returns no blocks for empty notes", () => {
    expect(parseReleaseNotes("- [bad](javascript:alert(1))")).toEqual([
      { kind: "list", ordered: false, items: [[{ kind: "text", value: "[bad](javascript:alert(1))" }]] },
    ]);
    expect(parseReleaseNotes("   \n\n")).toEqual([]);
  });

  it("reports download progress with and without a total size", () => {
    expect(downloadProgress(0, 100)).toEqual({ percent: 0, text: "Downloading… 0%" });
    expect(downloadProgress(42, 100)).toEqual({ percent: 42, text: "Downloading… 42%" });
    expect(downloadProgress(150, 100)).toEqual({ percent: 100, text: "Downloading… 100%" });
    expect(downloadProgress(2 * 1024 * 1024, null)).toEqual({ percent: null, text: "Downloading… 2.0 MB" });
    expect(downloadProgress(-5, 0).percent).toBeNull();
  });

  it("formats the publish date", () => {
    expect(publishedLabel("2026-12-01T10:00:00Z")).toBe("Published 2026-12-01");
    expect(publishedLabel(null)).toBe("");
    expect(publishedLabel("not a date")).toBe("");
  });
});

describe("release page target", () => {
  it("opens the available update's page, or the installed version's page when up to date", () => {
    expect(releasePageUrl(release(), "0.3.0")).toBe("https://github.com/SpawnInsane/sungrazer-ssh/releases/tag/v0.2.0");
    expect(releasePageUrl(null, "0.3.0")).toBe("https://github.com/SpawnInsane/sungrazer-ssh/releases/tag/v0.3.0");
    expect(releasePageUrl(null, "v0.3.0")).toBe("https://github.com/SpawnInsane/sungrazer-ssh/releases/tag/v0.3.0");
  });
});
