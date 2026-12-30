import { describe, expect, it } from "vitest";
import indexHtml from "../index.html?raw";

describe("File transfer panel markup", () => {
  it("has unique element ids", () => {
    const ids = [...indexHtml.matchAll(/\bid=["']([^"']+)["']/g)].map((match) => match[1]);
    expect(ids.length).toBeGreaterThan(0);
    expect(new Set(ids).size).toBe(ids.length);
  });

  it("includes every control the transfer panel binds", () => {
    const required = [
      "open-transfer", "transfer-expand", "transfer-panel", "transfer-close", "transfer-session",
      "transfer-status", "transfer-up", "transfer-refresh", "transfer-new-folder", "transfer-upload",
      "transfer-path-form", "transfer-path", "transfer-list", "transfer-queue",
      "transfer-edits-section", "transfer-edits", "transfer-resizer",
      "transfer-name-dialog", "transfer-name-form", "transfer-name-title", "transfer-name-input",
      "transfer-name-submit", "transfer-name-error",
      "transfer-delete-dialog", "transfer-delete-title", "transfer-delete-name",
      "transfer-delete-confirm", "transfer-delete-error",
      "transfer-diff-dialog", "transfer-diff-title", "transfer-diff-note", "transfer-diff-output",
    ];
    for (const id of required) {
      expect(indexHtml, id).toContain(`id="${id}"`);
    }
  });

  it("hides the panel by default and labels the expand button", () => {
    expect(indexHtml).toMatch(/id="transfer-panel"[^>]*\bhidden\b/);
    expect(indexHtml).not.toMatch(/id="transfer-expand"[^>]*\bhidden\b/);
    expect(indexHtml).toContain('<span class="transfer-expand-label">Files</span>');
    expect(indexHtml).toContain("Show File transfer");
  });

  it("offers the Tools menu entry", () => {
    expect(indexHtml).toContain('id="open-transfer"');
    expect(indexHtml).toContain("File transfer");
  });
});
