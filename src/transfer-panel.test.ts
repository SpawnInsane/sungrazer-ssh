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
      "transfer-path-form", "transfer-path", "transfer-search", "transfer-search-info",
      "transfer-selection", "transfer-selection-count", "transfer-download-selected",
      "transfer-clear-selection",
      "transfer-list", "transfer-queue",
      "transfer-edits-section", "transfer-edits", "transfer-resizer",
      "transfer-name-dialog", "transfer-name-form", "transfer-name-title", "transfer-name-input",
      "transfer-name-submit", "transfer-name-error",
      "transfer-delete-dialog", "transfer-delete-title", "transfer-delete-name",
      "transfer-delete-confirm", "transfer-delete-error",
      "transfer-diff-dialog", "transfer-diff-title", "transfer-diff-note", "transfer-diff-output",
      "transfer-auth-dialog", "transfer-auth-form", "transfer-auth-title", "transfer-auth-prompt",
      "transfer-auth-input", "transfer-auth-error", "transfer-auth-cancel", "transfer-auth-submit",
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

  it("marks up the folder search field and its status line", () => {
    expect(indexHtml).toContain('<label class="search transfer-search">');
    expect(indexHtml).toContain('<span data-icon="search"></span>');
    const input = indexHtml.match(/<input[^>]*id="transfer-search"[^>]*>/)?.[0] ?? "";
    expect(input).toContain('type="search"');
    expect(input).toContain('placeholder="Search this folder and subfolders"');
    expect(input).toContain('aria-label="Search this folder and subfolders"');
    expect(input).toContain('autocomplete="off"');
    expect(input).toContain('spellcheck="false"');
    expect(input).toContain('maxlength="200"');
    const info = indexHtml.match(/<p[^>]*id="transfer-search-info"[^>]*>/)?.[0] ?? "";
    expect(info).toContain('role="status"');
    expect(info).toContain('aria-live="polite"');
    expect(info).toContain("hidden");
    const form = indexHtml.indexOf('id="transfer-path-form"');
    const search = indexHtml.indexOf('id="transfer-search"');
    const list = indexHtml.indexOf('id="transfer-list"');
    expect(form).toBeGreaterThan(-1);
    expect(search).toBeGreaterThan(form);
    expect(list).toBeGreaterThan(search);
  });

  it("marks up the file selection bar between search info and the list header", () => {
    expect(indexHtml).toMatch(/id="transfer-selection"[^>]*\bhidden\b/);
    expect(indexHtml).toContain('<div id="transfer-selection" class="transfer-selection" hidden>');
    const count = indexHtml.match(/<span[^>]*id="transfer-selection-count"[^>]*>/)?.[0] ?? "";
    expect(count).toContain('role="status"');
    expect(count).toContain('aria-live="polite"');
    const download = indexHtml.match(/<button[^>]*id="transfer-download-selected"[^>]*>([^<]*)</);
    expect(download?.[0]).toContain('type="button"');
    expect(download?.[0]).toContain('class="button small primary"');
    expect(download?.[1]).toBe("Download selected");
    const clear = indexHtml.match(/<button[^>]*id="transfer-clear-selection"[^>]*>([^<]*)</);
    expect(clear?.[0]).toContain('type="button"');
    expect(clear?.[0]).toContain('class="button small secondary"');
    expect(clear?.[1]).toBe("Clear");
    const searchInfo = indexHtml.indexOf('id="transfer-search-info"');
    const selection = indexHtml.indexOf('id="transfer-selection"');
    const header = indexHtml.indexOf('class="transfer-list-header"');
    expect(searchInfo).toBeGreaterThan(-1);
    expect(selection).toBeGreaterThan(searchInfo);
    expect(header).toBeGreaterThan(selection);
  });

  it("offers the Tools menu entry", () => {
    expect(indexHtml).toContain('id="open-transfer"');
    expect(indexHtml).toContain("File transfer");
  });

  it("marks up the authentication prompt dialog", () => {
    expect(indexHtml).toContain('id="transfer-auth-dialog"');
    expect(indexHtml).toContain('aria-labelledby="transfer-auth-title"');
    expect(indexHtml).toContain('<h2 id="transfer-auth-title">');
    expect(indexHtml).toContain('id="transfer-auth-prompt"');
    const input = indexHtml.match(/<input[^>]*id="transfer-auth-input"[^>]*>/)?.[0] ?? "";
    expect(input).toContain('type="password"');
    expect(input).toContain('maxlength="4096"');
    expect(input).toContain('autocomplete="off"');
    expect(input).toContain('spellcheck="false"');
    expect(input).toContain('aria-label="Authentication response"');
    expect(indexHtml).toMatch(/id="transfer-auth-error"[^>]*\bhidden\b/);
    expect(indexHtml).toMatch(/id="transfer-auth-cancel"[^>]*>Cancel</);
    expect(indexHtml).toMatch(/id="transfer-auth-submit"[^>]*>Sign in</);
    expect(indexHtml).toContain("signs in separately from the terminal");
  });
});
