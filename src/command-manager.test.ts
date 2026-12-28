import { describe, expect, it } from "vitest";
import indexHtml from "../index.html?raw";
import { clampCommandManagerWidth } from "./command-manager";
import { icon } from "./icons";

describe("Command Manager panel markup", () => {
  it("has unique element ids", () => {
    const ids = [...indexHtml.matchAll(/\bid=["']([^"']+)["']/g)].map((match) => match[1]);
    expect(ids.length).toBeGreaterThan(0);
    expect(new Set(ids).size).toBe(ids.length);
  });

  it("includes every control the panel module binds", () => {
    const required = [
      "command-manager", "command-manager-tree", "command-manager-status", "command-manager-resizer",
      "command-manager-send", "new-command", "cut-command", "copy-command", "paste-command",
      "delete-command", "command-properties", "new-command-folder", "command-filter",
      "command-properties-form", "command-name", "command-folder", "command-body",
      "command-append-enter", "command-description", "command-icon-color", "command-function",
      "command-folder-dialog", "command-folder-form", "command-folder-name",
      "open-command-manager", "import-commands", "export-commands", "command-import-file",
      "command-manager-toggle",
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

  it("keeps the command window form and the command properties form separate", () => {
    expect(indexHtml).toContain('<form id="command-form" class="command-form">');
    expect(indexHtml).toContain('<form id="command-properties-form">');
  });
});

describe("Command Manager width", () => {
  it("clamps to the readable range", () => {
    expect(clampCommandManagerWidth(100, 1440)).toBe(220);
    expect(clampCommandManagerWidth(360, 1440)).toBe(360);
    expect(clampCommandManagerWidth(900, 1440)).toBe(520);
  });

  it("follows a narrow viewport", () => {
    expect(clampCommandManagerWidth(400, 700)).toBe(315);
    expect(clampCommandManagerWidth(400, 400)).toBe(220);
  });

  it("falls back to the minimum for a non-finite width", () => {
    expect(clampCommandManagerWidth(Number.NaN, 1440)).toBe(220);
  });
});
