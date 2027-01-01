import { describe, expect, it } from "vitest";
// @ts-ignore node:fs is available at test time; @types/node is not installed.
import { readFileSync } from "node:fs";
import { contrastRatio } from "./contrast";
import {
  appearanceModes,
  darkTokens,
  DEFAULT_APPEARANCE_MODE,
  isAppearanceMode,
  lightTokens,
  parseAppearanceMode,
  resolveAppearance,
  themeColor,
  tokensFor,
} from "./app-appearance";

const styleCss: string = readFileSync(new URL("./style.css", import.meta.url), "utf8");

const hex = /^#(?:[0-9a-fA-F]{3}|[0-9a-fA-F]{4}|[0-9a-fA-F]{6}|[0-9a-fA-F]{8})$/;

describe("app appearance", () => {
  it("parses only known modes and falls back to the default", () => {
    for (const mode of appearanceModes) expect(parseAppearanceMode(mode)).toBe(mode);
    expect(parseAppearanceMode("purple")).toBe(DEFAULT_APPEARANCE_MODE);
    expect(parseAppearanceMode(null)).toBe(DEFAULT_APPEARANCE_MODE);
    expect(isAppearanceMode("light")).toBe(true);
    expect(isAppearanceMode("blue")).toBe(false);
  });

  it("resolves system mode by the OS preference", () => {
    expect(resolveAppearance("system", true)).toBe("dark");
    expect(resolveAppearance("system", false)).toBe("light");
    expect(resolveAppearance("dark", false)).toBe("dark");
    expect(resolveAppearance("light", true)).toBe("light");
  });

  it("reports a theme colour matching the background token", () => {
    expect(themeColor("dark")).toBe(darkTokens["--bg"]);
    expect(themeColor("light")).toBe(lightTokens["--bg"]);
    expect(tokensFor("dark")).toBe(darkTokens);
    expect(tokensFor("light")).toBe(lightTokens);
  });

  it("defines the same token names in both palettes with colour values", () => {
    expect(Object.keys(lightTokens).sort()).toEqual(Object.keys(darkTokens).sort());
    for (const tokens of [darkTokens, lightTokens]) {
      for (const [name, value] of Object.entries(tokens)) {
        const valid = hex.test(value) || /^rgba?\(/.test(value);
        expect(valid, `${name}: ${value}`).toBe(true);
      }
    }
  });

  it("keeps the stylesheet in step with the token maps", () => {
    // Layout variables are runtime-measured (e.g. --sidebar-width) and not colour tokens.
    const layoutVars = new Set([
      "--sidebar-width", "--command-dock-width", "--agent-dock-width", "--terminal-padding", "--ui-font-size", "--ui-line-height",
      "--terminal-bg-image", "--terminal-bg-size", "--terminal-bg-repeat", "--terminal-bg-blur", "--terminal-bg-dim",
    ]);
    const used = new Set([...styleCss.matchAll(/var\((--[a-z0-9-]+)/g)].map((match) => match[1]));
    for (const name of used) {
      if (layoutVars.has(name)) continue;
      expect(darkTokens[name], `dark token ${name}`).toBeDefined();
      expect(lightTokens[name], `light token ${name}`).toBeDefined();
    }
  });

  it("has no colour literals outside the token blocks in the stylesheet", () => {
    // Strip the two :root blocks, then no hex or rgb/rgba literal may remain.
    const stripped = styleCss.replace(/:root(?:\[data-theme="light"\])?\s*\{[^}]*\}/g, "");
    const literal = /#[0-9a-fA-F]{3,8}\b|rgba?\(/g;
    expect(stripped.match(literal)).toBeNull();
  });

  it("passes WCAG AA for text and controls in both palettes", () => {
    for (const [label, tokens] of [["dark", darkTokens], ["light", lightTokens]] as const) {
      const pair = (foreground: string, background: string): number =>
        contrastRatio(tokens[foreground], tokens[background]);
      // Body text on the window, panels, and dialogs.
      expect(pair("--text", "--bg"), `${label} text/bg`).toBeGreaterThanOrEqual(4.5);
      expect(pair("--text", "--panel"), `${label} text/panel`).toBeGreaterThanOrEqual(4.5);
      expect(pair("--text", "--surface"), `${label} text/surface`).toBeGreaterThanOrEqual(4.5);
      expect(pair("--text-strong", "--surface-3"), `${label} strong/surface-3`).toBeGreaterThanOrEqual(4.5);
      // Secondary text stays readable too.
      expect(pair("--muted", "--bg"), `${label} muted/bg`).toBeGreaterThanOrEqual(4.5);
      expect(pair("--muted", "--panel"), `${label} muted/panel`).toBeGreaterThanOrEqual(4.5);
      expect(pair("--muted-dim", "--rail"), `${label} muted-dim/rail`).toBeGreaterThanOrEqual(4.5);
      // Accent text and accent-ink on an accent button.
      expect(pair("--accent", "--bg"), `${label} accent/bg`).toBeGreaterThanOrEqual(4.5);
      expect(pair("--accent-ink", "--accent"), `${label} accent-ink/accent`).toBeGreaterThanOrEqual(4.5);
      // Status colours.
      expect(pair("--danger", "--panel"), `${label} danger/panel`).toBeGreaterThanOrEqual(4.5);
      expect(pair("--danger", "--danger-bg"), `${label} danger/danger-bg`).toBeGreaterThanOrEqual(4.5);
      expect(pair("--danger-text", "--panel"), `${label} danger-text/panel`).toBeGreaterThanOrEqual(4.5);
      expect(pair("--warn", "--warn-bg"), `${label} warn/warn-bg`).toBeGreaterThanOrEqual(4.5);
      expect(pair("--success", "--success-bg"), `${label} success/success-bg`).toBeGreaterThanOrEqual(4.5);
      // Focus ring and borders need the non-text 3:1 floor.
      expect(pair("--focus-ring", "--bg"), `${label} focus/bg`).toBeGreaterThanOrEqual(3);
      expect(pair("--line-strong", "--surface"), `${label} line/surface`).toBeGreaterThanOrEqual(1.2);
    }
  });
});
