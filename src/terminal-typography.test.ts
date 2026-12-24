import { describe, expect, it } from "vitest";
import {
  clampCursorWidth,
  clampFontWeight,
  clampFontWeightBold,
  clampLetterSpacing,
  clampLineHeight,
  clampTerminalPadding,
  cursorInactiveStyles,
  cursorStyles,
  BUNDLED_FONT_FAMILY,
  DEFAULT_FONT_FAMILY,
  SYSTEM_FONT_FAMILY,
  DEFAULT_TERMINAL_APPEARANCE,
  FONT_FAMILY_SUGGESTIONS,
  parseCursorInactiveStyle,
  parseCursorStyle,
  terminalFontFamily,
} from "./terminal-typography";

describe("terminal typography", () => {
  it("keeps the bundled stack as the default font family", () => {
    expect(terminalFontFamily(undefined)).toBe(DEFAULT_FONT_FAMILY);
    expect(terminalFontFamily("")).toBe(DEFAULT_FONT_FAMILY);
    expect(DEFAULT_FONT_FAMILY).toContain(BUNDLED_FONT_FAMILY);
    expect(terminalFontFamily(undefined, false)).toBe(SYSTEM_FONT_FAMILY);
    expect(terminalFontFamily(undefined, false)).not.toContain(BUNDLED_FONT_FAMILY);
    expect(terminalFontFamily("   ")).toBe(DEFAULT_FONT_FAMILY);
    expect(DEFAULT_FONT_FAMILY.endsWith("monospace")).toBe(true);
  });

  it("quotes a single family with spaces and keeps monospace as the tail", () => {
    expect(terminalFontFamily("JetBrains Mono")).toBe('"JetBrains Mono", monospace');
    expect(terminalFontFamily("Consolas")).toBe("Consolas, monospace");
    expect(terminalFontFamily('"My Font"')).toBe('"My Font", monospace');
  });

  it("treats a value with commas as a stack", () => {
    expect(terminalFontFamily("Menlo, Monaco")).toBe("Menlo, Monaco, monospace");
    expect(terminalFontFamily("Menlo, monospace")).toBe("Menlo, monospace");
    expect(terminalFontFamily("Menlo, ui-monospace")).toBe("Menlo, ui-monospace");
  });

  it("offers curated family suggestions without duplicates", () => {
    expect(FONT_FAMILY_SUGGESTIONS.length).toBeGreaterThan(3);
    expect(new Set(FONT_FAMILY_SUGGESTIONS).size).toBe(FONT_FAMILY_SUGGESTIONS.length);
  });

  it("clamps numeric options and falls back to defaults for junk", () => {
    expect(clampFontWeight(900)).toBe(900);
    expect(clampFontWeight(50)).toBe(100);
    expect(clampFontWeight("not a number")).toBe(DEFAULT_TERMINAL_APPEARANCE.fontWeight);
    expect(clampFontWeightBold(300)).toBe(300);
    expect(clampLineHeight(0.5)).toBe(0.8);
    expect(clampLineHeight(3)).toBe(2);
    expect(clampLineHeight(1.3000000001)).toBe(1.3);
    expect(clampLetterSpacing(-9)).toBe(-1);
    expect(clampLetterSpacing(9)).toBe(5);
    expect(clampCursorWidth(0)).toBe(1);
    expect(clampCursorWidth(99)).toBe(10);
    expect(clampTerminalPadding(-3)).toBe(0);
    expect(clampTerminalPadding(50)).toBe(24);
  });

  it("parses cursor styles and ignores unknown values", () => {
    for (const style of cursorStyles) expect(parseCursorStyle(style)).toBe(style);
    expect(parseCursorStyle("triangle")).toBe(DEFAULT_TERMINAL_APPEARANCE.cursorStyle);
    for (const style of cursorInactiveStyles) expect(parseCursorInactiveStyle(style)).toBe(style);
    expect(parseCursorInactiveStyle("blink")).toBe(DEFAULT_TERMINAL_APPEARANCE.cursorInactiveStyle);
  });
});
