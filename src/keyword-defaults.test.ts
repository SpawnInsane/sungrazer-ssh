import { describe, expect, it } from "vitest";
import type { KeywordSet } from "./highlight";
import {
  builtInKeywordProfiles,
  createBuiltInKeywordSets,
  mergeBuiltInKeywordSets,
} from "./keyword-defaults";

const neutralIni = (name: string) => [
  'D:"Match Case"=00000000',
  'D:"Regex Line Mode"=00000000',
  `S:"List Name"=${name}`,
  'Z:"Keyword List V3"=00000001',
  ' "ALPHA",0000ffff,00000002,00000002',
].join("\r\n");

const sources = Object.fromEntries(
  builtInKeywordProfiles.map((profile) => [
    `./keyword-defaults/${profile.name}.ini`,
    neutralIni(profile.name),
  ]),
);

describe("built-in keyword profiles", () => {
  it("offers only the five approved vendor names", () => {
    expect(builtInKeywordProfiles.map((profile) => profile.name)).toEqual([
      "Juniper", "Nokia", "Adtran", "Cisco", "Arista",
    ]);
    const aliases = builtInKeywordProfiles.flatMap((profile) => profile.aliases);
    expect(aliases).toEqual(expect.arrayContaining([
      "Junos", "SR OS", "TiMOS", "SR Linux", "AOS",
      "IOS XE", "IOS-XE", "NX-OS", "IOS XR", "EOS",
    ]));
  });

  it("parses bundled sources with the existing .ini parser and stable ids", () => {
    const first = createBuiltInKeywordSets(sources);
    const second = createBuiltInKeywordSets(sources);
    expect(first).toEqual(second);
    expect(first.map((set) => set.id)).toEqual([
      "builtin-juniper", "builtin-nokia", "builtin-adtran", "builtin-cisco", "builtin-arista",
    ]);
    expect(new Set(first.map((set) => set.id)).size).toBe(5);
    for (const set of first) {
      expect(set.enabled, set.name).toBe(false);
      expect(set.rules).toHaveLength(1);
      expect(set.rules[0]).toMatchObject({ pattern: "ALPHA", color: "#ffff00", bold: true });
      expect(set.detectionTerms?.length, set.name).toBeGreaterThan(0);
    }
    expect(first.find((set) => set.name === "Juniper")?.detectionTerms).toContain("Junos");
    expect(first.find((set) => set.name === "Nokia")?.detectionTerms).toEqual(
      expect.arrayContaining(["SR OS", "TiMOS", "SR Linux"]),
    );
    expect(first.find((set) => set.name === "Adtran")?.detectionTerms).toContain("AOS");
    expect(first.find((set) => set.name === "Cisco")?.detectionTerms).toEqual(
      expect.arrayContaining(["IOS XE", "IOS-XE", "NX-OS", "IOS XR"]),
    );
    expect(first.find((set) => set.name === "Arista")?.detectionTerms).toContain("EOS");
  });

  it("accepts bare filenames and skips missing bundled files", () => {
    const parsed = createBuiltInKeywordSets({ "Juniper.ini": neutralIni("Ignored name") });
    expect(parsed).toHaveLength(1);
    expect(parsed[0]).toMatchObject({ id: "builtin-juniper", name: "Juniper", enabled: false });
  });

  it("adds defaults without overwriting an equivalent user set by name or alias", () => {
    const defaults = createBuiltInKeywordSets(sources);
    const byName: KeywordSet = {
      id: "mine",
      name: "juniper",
      enabled: true,
      rules: [{ pattern: "MINE", color: "#112233", bold: false, caseSensitive: false }],
    };
    const byAlias: KeywordSet = {
      id: "other",
      name: "Lab list",
      enabled: false,
      rules: [],
      detectionTerms: ["Junos"],
    };
    const merged = mergeBuiltInKeywordSets([byName, byAlias], defaults);
    expect(merged[0]).toBe(byName);
    expect(merged[1]).toBe(byAlias);
    expect(merged.filter((set) => set.id === "builtin-juniper")).toHaveLength(0);
    expect(merged.filter((set) => set.id === "builtin-cisco")).toHaveLength(1);

    const embeddedName: KeywordSet = { id: "named", name: "My Juniper list", enabled: false, rules: [] };
    const byWord = mergeBuiltInKeywordSets([embeddedName], defaults);
    expect(byWord.find((set) => set.id === "builtin-juniper")).toBeUndefined();
    expect(byWord.find((set) => set.id === "builtin-arista")).toBeDefined();
  });

  it("does not duplicate a default whose id is already stored, even when renamed", () => {
    const defaults = createBuiltInKeywordSets(sources);
    const renamed: KeywordSet = {
      id: "builtin-cisco",
      name: "My routers",
      enabled: true,
      rules: [],
    };
    const merged = mergeBuiltInKeywordSets([renamed], defaults);
    expect(merged).toHaveLength(5);
    expect(merged.find((set) => set.id === "builtin-cisco")).toBe(renamed);
    expect(merged.find((set) => set.id === "builtin-cisco")?.enabled).toBe(true);
    expect(mergeBuiltInKeywordSets(merged, defaults).map((set) => set.id)).toEqual(
      merged.map((set) => set.id),
    );
  });
});
