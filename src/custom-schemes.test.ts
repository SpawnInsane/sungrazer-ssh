import { describe, expect, it } from "vitest";
import {
  baseThemeFor,
  completeTheme,
  createCustomScheme,
  importScheme,
  isKnownScheme,
  mergeCustomSchemes,
  parseCustomSchemes,
  parseItermColors,
  parseSchemeJson,
  resetSchemeSlot,
  resolveSchemeWithCustom,
  schemeIdFor,
  schemeShareJson,
  setSchemeSlot,
} from "./custom-schemes";
import { ansiSlots, themeSlots } from "./terminal-schemes";

const iterm = `<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0">
<dict>
  <key>Ansi 0 Color</key><dict><key>Red Component</key><real>0.1</real><key>Green Component</key><real>0.1</real><key>Blue Component</key><real>0.1</real></dict>
  <key>Ansi 1 Color</key><dict><key>Red Component</key><real>1</real><key>Green Component</key><real>0</real><key>Blue Component</key><real>0</real></dict>
  <key>Foreground Color</key><dict><key>Red Component</key><real>0.9</real><key>Green Component</key><real>0.9</real><key>Blue Component</key><real>0.9</real></dict>
  <key>Background Color</key><dict><key>Red Component</key><real>0.05</real><key>Green Component</key><real>0.05</real><key>Blue Component</key><real>0.05</real></dict>
  <key>Cursor Color</key><dict><key>Red Component</key><real>0</real><key>Green Component</key><real>1</real><key>Blue Component</key><real>0.5</real></dict>
</dict>
</plist>`;

describe("custom colour schemes", () => {
  it("parses .itermcolors plists and completes missing slots", () => {
    const parsed = parseItermColors(iterm, "Softy");
    expect(parsed.name).toBe("Softy");
    expect(parsed.theme.foreground).toBe("#e6e6e6");
    expect(parsed.theme.background).toBe("#0d0d0d");
    expect(parsed.theme.cursor).toBe("#00ff80");
    expect(parsed.theme.red).toBe("#ff0000");
    for (const slot of [...themeSlots, ...ansiSlots]) expect(parsed.theme[slot], slot).toMatch(/^#[0-9a-f]{6}$/);
  });

  it("rejects malformed .itermcolors files", () => {
    expect(() => parseItermColors(iterm.replace(/Ansi 1 Color[\s\S]*?<\/dict>/, ""))).not.toThrow();
    expect(() => parseItermColors("<plist><dict><key>Ansi 0 Color</key><dict><key>Red Component</key><real>2</real></dict></dict></plist>"))
      .toThrow(/out-of-range/i);
    expect(() => parseItermColors("<plist></plist>")).toThrow(/No colour entries/i);
  });

  it("parses Windows Terminal schemes and plain ANSI JSON", () => {
    const wt = parseSchemeJson({
      name: "Camp",
      foreground: "#eeeeee",
      background: "#111111",
      cursorColor: "#ffcc00",
      purple: "#aa66ff",
      brightPurple: "#cc99ff",
      red: "#ff0000",
    });
    expect(wt.name).toBe("Camp");
    expect(wt.theme.cursor).toBe("#ffcc00");
    expect(wt.theme.magenta).toBe("#aa66ff");
    expect(wt.theme.brightMagenta).toBe("#cc99ff");
    expect(wt.theme.background).toBe("#111111");
    expect(wt.theme.green).toBeTruthy();
    const plain = parseSchemeJson({ theme: { foreground: "#fff", background: "#000", blue: "#00f" }, name: "Plain" });
    expect(plain.theme.foreground).toBe("#ffffff");
    expect(plain.theme.blue).toBe("#0000ff");
    const wrapped = parseSchemeJson({ schemes: [{ name: "Inside", background: "#202020", foreground: "#dddddd" }] });
    expect(wrapped.name).toBe("Inside");
  });

  it("rejects invalid colours and empty payloads instead of half-applying", () => {
    expect(() => parseSchemeJson({ red: "not-a-colour" })).toThrow(/Invalid colour for "red"/);
    expect(() => parseSchemeJson({ red: 123 })).toThrow(/Invalid colour for "red"/);
    expect(() => parseSchemeJson({ name: "Empty" })).toThrow(/No colour entries/i);
    expect(() => completeTheme({ nope: "#fff" })).toThrow(/Unknown colour slot/);
    expect(() => importScheme("")).toThrow(/Paste a colour scheme/i);
    expect(() => importScheme("{not json")).toThrow(/not a valid colour-scheme JSON/i);
  });

  it("detects formats, derives names, and honours an explicit name", () => {
    expect(importScheme(iterm, { filename: "my-iterm_file.itermcolors" }).name).toBe("my iterm file");
    const pasted = importScheme(iterm, { name: "Override" });
    expect(pasted.name).toBe("Override");
    const shared = schemeShareJson("Shared", { ...baseThemeFor("#000000"), blue: "#123456" });
    const parsed = importScheme(shared);
    expect(parsed.name).toBe("Shared");
    expect(parsed.theme.blue).toBe("#123456");
  });

  it("generates unique custom ids and validates stored lists", () => {
    expect(schemeIdFor("My Cool Scheme!", [])).toBe("custom-my-cool-scheme");
    expect(schemeIdFor("My Cool Scheme!", ["custom-my-cool-scheme"])).toBe("custom-my-cool-scheme-2");
    const scheme = createCustomScheme({ name: "Mine", theme: baseThemeFor("#000000") }, []);
    expect(parseCustomSchemes([scheme])).toEqual([scheme]);
    expect(parseCustomSchemes(null)).toEqual([]);
    expect(() => parseCustomSchemes([{ id: "bad", name: "X", theme: {} }])).toThrow(/id/i);
    expect(() => parseCustomSchemes("nope")).toThrow(/Invalid custom colour schemes/i);
    expect(() => parseCustomSchemes([{ id: "custom-x", name: "X", theme: {} }, { id: "custom-x", name: "Y", theme: {} }])).toThrow(/id/i);
  });

  it("edits and resets individual slots", () => {
    const base = baseThemeFor("#0b111a");
    const updated = setSchemeSlot(base, "foreground", "#ABCDEF");
    expect(updated.foreground).toBe("#abcdef");
    expect(() => setSchemeSlot(base, "foreground", "purple")).toThrow(/Invalid colour/);
    const reset = resetSchemeSlot({ ...base, foreground: "#123456" }, "foreground");
    expect(reset.foreground).toBe(baseThemeFor("#0b111a").foreground);
  });

  it("merges imported schemes without replacing local ones", () => {
    const local = createCustomScheme({ name: "Local", theme: baseThemeFor("#111111") }, []);
    const fresh = createCustomScheme({ name: "Fresh", theme: baseThemeFor("#fafafa") }, [local.id]);
    const clash = { id: local.id, name: "Imported clash", theme: baseThemeFor("#00ff00") };
    const merged = mergeCustomSchemes([local], [local, clash, fresh], 100);
    expect(merged.schemes[0]).toEqual(local);
    expect(merged.added).toBe(2);
    expect(merged.skipped).toBe(1);
    expect(merged.dropped).toEqual([]);
    expect(merged.remappedIds[local.id]).toBe("custom-imported-clash");
    expect(merged.schemes.some((scheme) => scheme.id === "custom-imported-clash")).toBe(true);
    expect(merged.schemes.some((scheme) => scheme.id === fresh.id)).toBe(true);

    const capped = mergeCustomSchemes([local], [fresh, clash], 1);
    expect(capped.schemes).toEqual([local]);
    expect(capped.added).toBe(0);
    expect(capped.skipped).toBe(2);
    expect(capped.dropped).toEqual([fresh.id, local.id]);
  });

  it("resolves bundled, custom, and system schemes", () => {
    const scheme = createCustomScheme({ name: "Mine", theme: parseSchemeJson({ background: "#101010", foreground: "#f0f0f0" }, "Mine").theme }, []);
    expect(resolveSchemeWithCustom([scheme], scheme.id, true).theme).toEqual(scheme.theme);
    expect(resolveSchemeWithCustom([scheme], "system", false).id).toBe("light");
    expect(resolveSchemeWithCustom([scheme], "missing", true).id).toBe("dark");
    expect(isKnownScheme(scheme.id, [scheme])).toBe(true);
    expect(isKnownScheme(scheme.id, [])).toBe(false);
  });
});
