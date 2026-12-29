import { describe, expect, it } from "vitest";
// @ts-ignore node:fs is available at test time; @types/node is not installed.
import { readFileSync } from "node:fs";
import {
  clampUiFontSize,
  clampUiLineHeight,
  DEFAULT_UI_APPEARANCE,
  parseUiAppearance,
  parseUiDensity,
  UI_DENSITIES,
  UI_FONT_SIZE_MAX,
  UI_FONT_SIZE_MIN,
  UI_LINE_HEIGHT_MAX,
  UI_LINE_HEIGHT_MIN,
} from "./ui-appearance";

const styleCss: string = readFileSync(new URL("./style.css", import.meta.url), "utf8");

describe("UI appearance", () => {
  it("clamps font size and line height to their allowed ranges", () => {
    expect(clampUiFontSize(4)).toBe(UI_FONT_SIZE_MIN);
    expect(clampUiFontSize(99)).toBe(UI_FONT_SIZE_MAX);
    expect(clampUiFontSize("16")).toBe(16);
    expect(clampUiFontSize("nonsense")).toBe(DEFAULT_UI_APPEARANCE.fontSize);
    expect(clampUiLineHeight(0.5)).toBe(UI_LINE_HEIGHT_MIN);
    expect(clampUiLineHeight(4)).toBe(UI_LINE_HEIGHT_MAX);
    expect(clampUiLineHeight(1.6)).toBe(1.6);
    expect(clampUiLineHeight(undefined)).toBe(DEFAULT_UI_APPEARANCE.lineHeight);
  });

  it("parses densities and defaults unknown values to comfortable", () => {
    for (const density of UI_DENSITIES) expect(parseUiDensity(density)).toBe(density);
    expect(parseUiDensity("dense")).toBe("comfortable");
    expect(parseUiDensity(undefined)).toBe("comfortable");
  });

  it("parses stored objects per field and falls back for junk", () => {
    expect(parseUiAppearance(null)).toEqual(DEFAULT_UI_APPEARANCE);
    expect(parseUiAppearance("nonsense")).toEqual(DEFAULT_UI_APPEARANCE);
    expect(parseUiAppearance([1, 2])).toEqual(DEFAULT_UI_APPEARANCE);
    expect(parseUiAppearance({ fontSize: 18, lineHeight: 1.7, density: "compact" })).toEqual({
      fontSize: 18,
      lineHeight: 1.7,
      density: "compact",
    });
    expect(parseUiAppearance({ fontSize: 99, lineHeight: "x", density: "dense" })).toEqual({
      fontSize: UI_FONT_SIZE_MAX,
      lineHeight: DEFAULT_UI_APPEARANCE.lineHeight,
      density: "comfortable",
    });
  });

  it("defines the UI sizing tokens and density attribute styling in the stylesheet", () => {
    expect(styleCss).toContain("--ui-font-size: 14px");
    expect(styleCss).toContain("--ui-line-height: 1.45");
    expect(styleCss).toContain("font-size: var(--ui-font-size)");
    expect(styleCss).toContain("line-height: var(--ui-line-height)");
    expect(styleCss).toContain(':root[data-density="compact"]');
    // Existing sidebar compact rules remain intact for the name-only toggle.
    expect(styleCss).toContain(".sidebar.compact-devices .device-connect");
  });

  it("packs filtered shortcut rows to the top of the scroll pane", () => {
    const rule = styleCss.match(/\.shortcut-list\s*\{([^}]*)\}/);
    expect(rule?.[1]).toContain("align-content: start");
  });
});
