import { describe, expect, it } from "vitest";
import { contrastRatio } from "./contrast";
import {
  ansiSlots,
  colourSchemes,
  DEFAULT_SCHEME,
  findScheme,
  getTheme,
  isKnownSchemeId,
  resolveScheme,
  SYSTEM_SCHEME,
  themeSlots,
} from "./terminal-schemes";

const hex = /^#[0-9a-fA-F]{6}$/;

describe("colour-scheme registry", () => {
  it("keeps every legacy stored scheme id resolvable", () => {
    // Existing installs store one of these under keys.settings; none may disappear.
    for (const id of ["dark", "light", "solarized", "system"]) {
      expect(isKnownSchemeId(id)).toBe(true);
    }
    expect(DEFAULT_SCHEME).toBe("dark");
  });

  it("bundles a complete ITheme for every scheme", () => {
    const schemes = Object.values(colourSchemes);
    expect(schemes.length).toBeGreaterThanOrEqual(3);
    for (const scheme of schemes) {
      expect(scheme.name.trim()).not.toBe("");
      expect(scheme.provenance.trim()).not.toBe("");
      for (const slot of [...themeSlots, ...ansiSlots]) {
        const value = scheme.theme[slot];
        expect(value, `${scheme.id}.${slot}`).toBeDefined();
        expect(value, `${scheme.id}.${slot}`).toMatch(hex);
      }
    }
  });

  it("defines the full 16 ANSI slots", () => {
    expect(ansiSlots).toHaveLength(16);
    for (const scheme of Object.values(colourSchemes)) {
      for (const slot of ansiSlots) {
        expect(scheme.theme[slot], `${scheme.id}.${slot}`).toMatch(hex);
      }
    }
  });

  it("passes the legibility floor", () => {
    for (const scheme of Object.values(colourSchemes)) {
      const { foreground, background, selectionForeground, selectionBackground, cursor } = scheme.theme;
      // Body text clears WCAG AA (4.5:1) on the scheme's own background.
      expect(contrastRatio(foreground!, background!), `${scheme.id} foreground`).toBeGreaterThanOrEqual(4.5);
      // Selected text stays readable against the selection background.
      expect(contrastRatio(selectionForeground!, selectionBackground!), `${scheme.id} selection`).toBeGreaterThanOrEqual(4.5);
      // The cursor is a UI indicator, so it clears the 3:1 non-text floor.
      expect(contrastRatio(cursor!, background!), `${scheme.id} cursor`).toBeGreaterThanOrEqual(3);
    }
  });

  it("resolves the system mode by the OS preference", () => {
    expect(resolveScheme(SYSTEM_SCHEME, true).id).toBe("dark");
    expect(resolveScheme(SYSTEM_SCHEME, false).id).toBe("light");
    expect(resolveScheme("solarized", true).id).toBe("solarized");
  });

  it("falls back to the default scheme for an unknown id", () => {
    expect(findScheme("does-not-exist")).toBeUndefined();
    expect(resolveScheme("does-not-exist", true).id).toBe(DEFAULT_SCHEME);
    expect(getTheme("dark")).toBe(colourSchemes.dark.theme);
    expect(isKnownSchemeId("does-not-exist")).toBe(false);
  });

  it("does not treat inherited prototype keys as scheme ids", () => {
    for (const id of ["toString", "constructor", "hasOwnProperty", "__proto__", "valueOf"]) {
      expect(isKnownSchemeId(id), id).toBe(false);
      expect(findScheme(id), id).toBeUndefined();
      expect(resolveScheme(id, true).id, id).toBe(DEFAULT_SCHEME);
    }
  });
});
