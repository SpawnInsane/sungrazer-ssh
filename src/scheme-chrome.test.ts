import { describe, expect, it } from "vitest";
import { contrastRatio } from "./contrast";
import { colourSchemes } from "./terminal-schemes";
import { chromeBaseForScheme, chromeTokensForScheme, isLightScheme } from "./scheme-chrome";

const schemes = Object.values(colourSchemes);

describe("chrome tokens from terminal schemes", () => {
  it("derives a complete token set for every bundled scheme", () => {
    for (const scheme of schemes) {
      const tokens = chromeTokensForScheme(scheme);
      expect(Object.keys(tokens).sort()).toEqual(Object.keys(chromeTokensForScheme(colourSchemes.dark)).sort());
      for (const [name, value] of Object.entries(tokens)) {
        expect(value, `${scheme.id} ${name}`).toMatch(/^#|^rgba?\(/);
      }
      expect(tokens["--bg"]).toBe(scheme.theme.background);
    }
  });

  it("classifies schemes as dark or light", () => {
    expect(isLightScheme(colourSchemes.dark)).toBe(false);
    expect(isLightScheme(colourSchemes.solarized)).toBe(false);
    expect(isLightScheme(colourSchemes.light)).toBe(true);
    expect(chromeBaseForScheme(colourSchemes.light)).toBe("light");
    expect(chromeBaseForScheme(colourSchemes.dark)).toBe("dark");
  });

  it("keeps text, muted text, accent, and accent ink readable against each scheme", () => {
    for (const scheme of schemes) {
      const tokens = chromeTokensForScheme(scheme);
      const ratio = (a: string, b: string) => contrastRatio(tokens[a], tokens[b]);
      expect(ratio("--text", "--bg"), `${scheme.id} text/bg`).toBeGreaterThanOrEqual(4.5);
      expect(ratio("--text", "--panel"), `${scheme.id} text/panel`).toBeGreaterThanOrEqual(4.5);
      expect(ratio("--muted", "--bg"), `${scheme.id} muted/bg`).toBeGreaterThanOrEqual(4.5);
      expect(ratio("--muted", "--panel"), `${scheme.id} muted/panel`).toBeGreaterThanOrEqual(4.5);
      expect(ratio("--muted-dim", "--rail"), `${scheme.id} muted-dim/rail`).toBeGreaterThanOrEqual(4.5);
      expect(ratio("--placeholder", "--field"), `${scheme.id} placeholder/field`).toBeGreaterThanOrEqual(4.5);
      expect(ratio("--accent", "--bg"), `${scheme.id} accent/bg`).toBeGreaterThanOrEqual(3);
      expect(contrastRatio(tokens["--accent-ink"], tokens["--accent"]), `${scheme.id} accent-ink`).toBeGreaterThanOrEqual(4.5);
      expect(ratio("--focus-ring", "--bg"), `${scheme.id} focus/bg`).toBeGreaterThanOrEqual(3);
    }
  });

  it("repairs text colours for a custom scheme whose foreground is unreadable", () => {
    const hostile = {
      id: "dark" as const,
      name: "Hostile",
      provenance: "test",
      theme: {
        ...colourSchemes.dark.theme,
        background: "#202020",
        foreground: "#252525",
        cursor: "#222222",
        blue: "#232323",
        green: "#242424",
      },
    };
    const tokens = chromeTokensForScheme(hostile);
    expect(contrastRatio(tokens["--text"], tokens["--bg"])).toBeGreaterThanOrEqual(4.5);
    expect(contrastRatio(tokens["--muted"], tokens["--bg"])).toBeGreaterThanOrEqual(4.5);
    expect(contrastRatio(tokens["--accent"], tokens["--bg"])).toBeGreaterThanOrEqual(3);
    expect(contrastRatio(tokens["--accent-ink"], tokens["--accent"])).toBeGreaterThanOrEqual(4.5);
  });
});
