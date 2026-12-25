import { describe, expect, it } from "vitest";
import { contrastRatio } from "./contrast";
import {
  accentContrastWarning,
  accentPresets,
  appThemeChoices,
  appThemeIds,
  appThemes,
  DEFAULT_APP_THEME_ID,
  deriveAccentInk,
  isAppThemeId,
  normalizeHexColor,
  parseAccent,
  parseAppThemeId,
  resolveAppTheme,
  themeFromLegacyMode,
  withAccent,
} from "./app-themes";

const hex = /^#[0-9a-f]{3,4}(?:[0-9a-f]{2}){0,2}$/;

describe("app themes", () => {
  it("ships the named themes with complete token sets", () => {
    expect(appThemeChoices).toEqual(["midnight", "graphite", "paper", "high-contrast"]);
    for (const id of appThemeChoices) {
      const theme = appThemes[id];
      expect(theme.name.trim()).not.toBe("");
      expect(theme.description.trim()).not.toBe("");
      expect(Object.keys(theme.tokens).sort()).toEqual(Object.keys(appThemes.midnight.tokens).sort());
      for (const [name, value] of Object.entries(theme.tokens)) {
        expect(hex.test(value) || /^rgba?\(/.test(value), `${id} ${name}`).toBe(true);
      }
    }
    expect(appThemes.midnight.tokens).toEqual(appThemes.midnight.tokens);
    expect(appThemes.paper.base).toBe("light");
    expect(appThemes.graphite.base).toBe("dark");
  });

  it("parses theme ids and maps legacy appearance modes", () => {
    for (const id of appThemeIds) expect(parseAppThemeId(id)).toBe(id);
    expect(parseAppThemeId("unknown")).toBe(DEFAULT_APP_THEME_ID);
    expect(parseAppThemeId(null)).toBe(DEFAULT_APP_THEME_ID);
    expect(isAppThemeId("graphite")).toBe(true);
    expect(isAppThemeId("solarized")).toBe(false);
    expect(themeFromLegacyMode("dark")).toBe("midnight");
    expect(themeFromLegacyMode("light")).toBe("paper");
    expect(themeFromLegacyMode("system")).toBe("system");
    expect(themeFromLegacyMode("anything")).toBe(DEFAULT_APP_THEME_ID);
  });

  it("resolves system mode to Midnight or Paper", () => {
    expect(resolveAppTheme("system", true).id).toBe("midnight");
    expect(resolveAppTheme("system", false).id).toBe("paper");
    expect(resolveAppTheme("graphite", false).id).toBe("graphite");
  });

  it("passes WCAG AA for text and accents in every theme", () => {
    for (const id of appThemeChoices) {
      const tokens = appThemes[id].tokens;
      const ratio = (a: string, b: string) => contrastRatio(tokens[a], tokens[b]);
      expect(ratio("--text", "--bg"), `${id} text/bg`).toBeGreaterThanOrEqual(4.5);
      expect(ratio("--text", "--panel"), `${id} text/panel`).toBeGreaterThanOrEqual(4.5);
      expect(ratio("--muted", "--bg"), `${id} muted/bg`).toBeGreaterThanOrEqual(4.5);
      expect(ratio("--muted-dim", "--rail"), `${id} muted-dim/rail`).toBeGreaterThanOrEqual(4.5);
      expect(ratio("--accent", "--bg"), `${id} accent/bg`).toBeGreaterThanOrEqual(4.5);
      expect(ratio("--accent-ink", "--accent"), `${id} accent-ink/accent`).toBeGreaterThanOrEqual(4.5);
      expect(ratio("--danger", "--panel"), `${id} danger/panel`).toBeGreaterThanOrEqual(4.5);
      expect(ratio("--warn", "--warn-bg"), `${id} warn/warn-bg`).toBeGreaterThanOrEqual(4.5);
      expect(ratio("--success", "--success-bg"), `${id} success/success-bg`).toBeGreaterThanOrEqual(4.5);
    }
  });
});

describe("accent colour", () => {
  it("normalises hex colours and rejects junk", () => {
    expect(normalizeHexColor("#ABC")).toBe("#aabbcc");
    expect(normalizeHexColor("#A1B2C3")).toBe("#a1b2c3");
    expect(normalizeHexColor("red")).toBeNull();
    expect(normalizeHexColor("#12345")).toBeNull();
    expect(parseAccent("#6BE6B7")).toBe("#6be6b7");
    expect(parseAccent("not-a-colour")).toBe("");
    expect(parseAccent(undefined)).toBe("");
  });

  it("derives a readable ink colour for presets and opaque custom colours", () => {
    for (const preset of accentPresets) {
      expect(normalizeHexColor(preset.value), preset.name).not.toBeNull();
      const ink = deriveAccentInk(preset.value);
      expect(contrastRatio(preset.value, ink), preset.name).toBeGreaterThanOrEqual(4.5);
    }
    // A very light accent gets dark ink; a very dark accent gets white ink.
    expect(deriveAccentInk("#ffffff")).toBe("#06121f");
    expect(deriveAccentInk("#000000")).toBe("#ffffff");
  });

  it("overrides the accent tokens without mutating the theme", () => {
    const base = appThemes.midnight.tokens;
    const custom = withAccent(base, "#7AA2F7");
    expect(custom["--accent"]).toBe("#7aa2f7");
    expect(custom["--accent-ink"]).toBe(deriveAccentInk("#7aa2f7"));
    expect(custom["--focus-ring"]).toBe("#7aa2f7");
    expect(base["--accent"]).toBe("#6be6b7");
    expect(withAccent(base, "")).toBe(base);
  });

  it("warns when a custom accent misses the contrast floor", () => {
    const tokens = appThemes.midnight.tokens;
    expect(accentContrastWarning("", tokens)).toBeNull();
    expect(accentContrastWarning("#6be6b7", tokens)).toBeNull();
    const warning = accentContrastWarning("#1a3a55", tokens);
    expect(warning).not.toBeNull();
    expect(warning).toMatch(/contrast/i);
    const paperWarning = accentContrastWarning("#ffffff", appThemes.paper.tokens);
    expect(paperWarning).not.toBeNull();
  });
});
