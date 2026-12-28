import { describe, expect, it } from "vitest";
import indexHtml from "../index.html?raw";
import { clampCommandDockWidth } from "./command-dock";
import { icon } from "./icons";

describe("Command Dock panel markup", () => {
  it("has unique element ids", () => {
    const ids = [...indexHtml.matchAll(/\bid=["']([^"']+)["']/g)].map((match) => match[1]);
    expect(ids.length).toBeGreaterThan(0);
    expect(new Set(ids).size).toBe(ids.length);
  });

  it("includes every control the panel module binds", () => {
    const required = [
      "command-dock", "command-dock-tree", "command-dock-status", "command-dock-resizer",
      "command-dock-send", "new-command", "cut-command", "copy-command", "paste-command",
      "delete-command", "command-properties", "new-command-folder", "command-filter",
      "command-properties-form", "command-name", "command-folder", "command-body",
      "command-body-label", "command-body-caption", "command-append-enter", "command-append-enter-label",
      "command-description", "command-icon-color", "command-function", "command-escape-hint",
      "command-choice-row", "command-choice-label", "command-choice", "command-credential-send-label",
      "command-credential-send", "command-path-field", "command-path-label", "command-path",
      "command-arguments-field", "command-arguments", "command-function-hint",
      "command-folder-dialog", "command-folder-form", "command-folder-name",
      "import-commands", "export-commands", "command-import-file",
      "command-dock-minimize", "command-dock-expand",
    ];
    for (const id of required) {
      expect(indexHtml, id).toContain(`id="${id}"`);
    }
  });

  it("only uses icons the icon set defines", () => {
    for (const match of indexHtml.matchAll(/data-icon=["']([^"']+)["']/g)) {
      const svg = icon(match[1] as Parameters<typeof icon>[0]);
      expect(svg, match[1]).toContain("<svg");
      expect(svg, match[1]).not.toContain("undefined");
    }
  });

  it("labels the panel Command Dock and provides minimize and restore controls", () => {
    expect(indexHtml).toContain("<h2>Command Dock</h2>");
    expect(indexHtml).toContain("Minimize the Command Dock");
    expect(indexHtml).toContain("Show the Command Dock");
    expect(indexHtml).toContain('<span class="command-dock-expand-label">Commands</span>');
    expect(indexHtml).not.toContain("Open Command Dock");
    expect(indexHtml).not.toContain('id="open-command-dock"');
    expect(indexHtml).not.toContain('id="command-dock-toggle"');
    expect(indexHtml).not.toContain('id="command-dock-close"');
    expect(indexHtml).not.toMatch(/id="command-dock-expand"[^>]*\bhidden\b/);
  });

  it("keeps the command window form and the command properties form separate", () => {
    expect(indexHtml).toContain('<form id="command-form" class="command-form">');
    expect(indexHtml).toContain('<form id="command-properties-form">');
  });
});

describe("Command Dock width", () => {
  it("clamps to the readable range", () => {
    expect(clampCommandDockWidth(100, 1440)).toBe(220);
    expect(clampCommandDockWidth(360, 1440)).toBe(360);
    expect(clampCommandDockWidth(900, 1440)).toBe(520);
  });

  it("follows a narrow viewport", () => {
    expect(clampCommandDockWidth(400, 700)).toBe(315);
    expect(clampCommandDockWidth(400, 400)).toBe(220);
  });

  it("falls back to the minimum for a non-finite width", () => {
    expect(clampCommandDockWidth(Number.NaN, 1440)).toBe(220);
  });
});
