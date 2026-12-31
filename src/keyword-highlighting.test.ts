import { afterAll, beforeEach, describe, expect, it, vi } from "vitest";
import type { KeywordRule, KeywordSet } from "./highlight";
import { highlightText } from "./highlight";
import {
  createBuiltInKeywordSets,
  builtInKeywordProfiles,
} from "./keyword-defaults";
import {
  findImportedKeywordSet,
  formatDetectionTerms,
  formatRules,
  importedKeywordSet,
  keywordFileStem,
  KeywordStore,
  keywords,
  parseDetectionTerms,
  parseRules,
  uniqueKeywordSetName,
} from "./keyword-highlighting";
import { parseKeywordIni } from "./keyword-ini";

describe("keyword set editor", () => {
  it("parses pattern, colour, and style flags", () => {
    const { rules, error } = parseRules("ERROR | #ff0000 | bold reverse case regex");
    expect(error).toBeNull();
    expect(rules).toEqual([{
      pattern: "ERROR",
      color: "#ff0000",
      bold: true,
      reverse: true,
      underline: false,
      blink: false,
      caseSensitive: true,
      regex: true,
    }]);
  });

  it("keeps pipes inside a regular expression", () => {
    const { rules, error } = parseRules("up|down|testing | #00ff00 | regex");
    expect(error).toBeNull();
    expect(rules[0]).toMatchObject({ pattern: "up|down|testing", color: "#00ff00", regex: true });
  });

  it("round-trips every flag through the editor", () => {
    const { rules } = parseRules("WARN | #ffff00 | bold reverse underline blink case regex");
    const text = formatRules(rules);
    expect(text).toBe("WARN | #ffff00 | bold | reverse | underline | blink | case | regex");
    expect(parseRules(text).rules[0]).toEqual(rules[0]);
  });

  it("defaults a colour and reports long patterns", () => {
    expect(parseRules("plain").rules[0].color).toMatch(/^#[0-9a-f]{6}$/);
    expect(parseRules("x".repeat(2049)).error).toMatch(/2048/);
  });

  it("rejects regular expressions that can backtrack catastrophically", () => {
    const nested = parseRules("ERR\\d+ | regex\n(a+)+$ | regex");
    expect(nested.error).toBe("Line 2 uses a regular expression that can backtrack catastrophically.");
    const backref = parseRules("(a)\\1 | regex");
    expect(backref.error).toBe("Line 1 uses a regular expression that can backtrack catastrophically.");
    expect(backref.rules).toHaveLength(0);
  });

  it("accepts safe regular expressions", () => {
    const { rules, error } = parseRules("ERR\\d+ | regex\n(up|down) | regex\n(a+)+");
    expect(error).toBeNull();
    expect(rules).toHaveLength(3);
    expect(rules[2]).toMatchObject({ pattern: "(a+)+", regex: false });
  });
});

function rule(pattern: string, color: string, overrides: Partial<KeywordRule> = {}): KeywordRule {
  return {
    pattern,
    color,
    bold: false,
    reverse: false,
    underline: false,
    blink: false,
    caseSensitive: false,
    regex: false,
    ...overrides,
  };
}

const storage = new Map<string, string>();
beforeEach(() => {
  storage.clear();
  vi.stubGlobal("localStorage", {
    getItem: (key: string) => storage.get(key) ?? null,
    setItem: (key: string, value: string) => storage.set(key, String(value)),
    removeItem: (key: string) => storage.delete(key),
    clear: () => storage.clear(),
    key: () => null,
    get length() { return storage.size; },
  });
  keywords.reload();
});
afterAll(() => vi.unstubAllGlobals());

const globalSet: KeywordSet = {
  id: "global",
  name: "Global",
  enabled: true,
  rules: [rule("ERROR", "#ff0000")],
};
const scopedSet: KeywordSet = {
  id: "scoped",
  name: "Scoped",
  enabled: false,
  rules: [rule("ERROR", "#00ff00"), rule("WARN", "#ffff00")],
};
const bothSet: KeywordSet = {
  id: "both",
  name: "Both",
  enabled: true,
  rules: [rule("WARN", "#ffff00")],
};
const offSet: KeywordSet = {
  id: "off",
  name: "Off",
  enabled: false,
  rules: [rule("INFO", "#0000ff")],
};

function useSets() {
  keywords.replace([globalSet, scopedSet, bothSet, offSet]);
}

describe("scoped keyword rule selection", () => {
  it("defaults to globally enabled sets", () => {
    useSets();
    expect(keywords.rules().map((entry) => entry.pattern)).toEqual(["ERROR", "WARN"]);
    expect(keywords.rules("global").map((entry) => entry.pattern)).toEqual(["ERROR", "WARN"]);
    expect(keywords.rules("off")).toEqual([]);
  });

  it("includes selected sets even when they are not globally enabled", () => {
    useSets();
    expect(keywords.rules({ ids: ["scoped"], includeGlobal: false }).map((entry) => entry.pattern))
      .toEqual(["ERROR", "WARN"]);
    expect(keywords.rules({ ids: ["off"], includeGlobal: false }).map((entry) => entry.pattern))
      .toEqual(["INFO"]);
  });

  it("adds globals without duplicating selected sets and ignores unknown ids", () => {
    useSets();
    const patterns = keywords.rules({ ids: ["both", "scoped", "both", "missing"], includeGlobal: true })
      .map((entry) => `${entry.pattern}:${entry.color}`);
    expect(patterns).toEqual(["WARN:#ffff00", "ERROR:#00ff00", "ERROR:#ff0000"]);
  });

  it("deduplicates identical rules and drops unsafe regular expressions", () => {
    const unsafe = rule("(a+)+$", "#ffffff", { regex: true });
    keywords.replace([
      { id: "global", name: "Global", enabled: true, rules: [rule("ERROR", "#ff0000"), rule("ERROR", "#ff0000")] },
      { ...scopedSet, rules: [rule("ERROR", "#ff0000"), rule("ERR\\d+", "#00ff00", { regex: true }), unsafe] },
    ]);
    const selected = keywords.rules({ ids: ["scoped"], includeGlobal: true });
    expect(selected.map((entry) => entry.pattern)).toEqual(["ERROR", "ERR\\d+"]);
  });

  it("gives selected set rules precedence over globals when highlighting", () => {
    useSets();
    const output = highlightText("ERROR here", keywords.rules({ ids: ["scoped"], includeGlobal: true }));
    // Selected set's green rule wins over the global red rule for the same text.
    expect(output).toContain("\u001b[38;2;0;255;0mERROR");
    expect(output).not.toContain("\u001b[38;2;255;0;0mERROR");
  });
});

describe("bundled keyword defaults", () => {
  const neutralIni = (name: string) => [
    'D:"Match Case"=00000000',
    'D:"Regex Line Mode"=00000000',
    `S:"List Name"=${name}`,
    'Z:"Keyword List V3"=00000001',
    ' "ALPHA",0000ffff,00000002,00000002',
  ].join("\r\n");
  const bundled = createBuiltInKeywordSets(Object.fromEntries(
    builtInKeywordProfiles.map((profile) => [
      `./keyword-defaults/${profile.name}.ini`,
      neutralIni(profile.name),
    ]),
  ));
  const freshStore = () => new KeywordStore(() => bundled);

  it("loads defaults on a fresh store without writing or enabling them globally", () => {
    const set = vi.spyOn(localStorage, "setItem");
    const store = freshStore();
    const names = store.sets.map((entry) => entry.name);
    expect(names).toEqual(["Juniper", "Nokia", "Adtran", "Cisco", "Arista"]);
    expect(store.sets.every((entry) => !entry.enabled)).toBe(true);
    expect(store.rules()).toEqual([]);
    expect(set).not.toHaveBeenCalled();
    expect(storage.has("sungrazer-ssh-keywords-v1")).toBe(false);
  });

  it("adds defaults to an upgraded store without touching user sets", () => {
    const userSet: KeywordSet = {
      id: "user",
      name: "My words",
      enabled: true,
      rules: [rule("ERROR", "#ff0000")],
    };
    storage.set("sungrazer-ssh-keywords-v1", JSON.stringify([userSet]));
    const store = freshStore();
    expect(store.sets[0]).toEqual(userSet);
    expect(store.sets).toHaveLength(6);
    expect(store.sets.slice(1).every((entry) => entry.id.startsWith("builtin-"))).toBe(true);
    expect(store.rules().map((entry) => entry.pattern)).toEqual(["ERROR"]);
    expect(JSON.parse(storage.get("sungrazer-ssh-keywords-v1")!)).toEqual([userSet]);
  });

  it("keeps an equivalent user set or alias instead of adding a duplicate default", () => {
    const userSet: KeywordSet = {
      id: "mine",
      name: "My Juniper list",
      enabled: false,
      rules: [rule("MINE", "#112233")],
      detectionTerms: ["Junos"],
    };
    storage.set("sungrazer-ssh-keywords-v1", JSON.stringify([userSet]));
    const store = freshStore();
    expect(store.sets.filter((entry) => entry.name === "Juniper")).toHaveLength(0);
    expect(store.sets.find((entry) => entry.id === "mine")).toEqual(userSet);
    expect(store.sets).toHaveLength(5);
  });

  it("does not resurrect a deleted default after reload or sync", () => {
    const store = freshStore();
    store.replace(store.sets.filter((entry) => entry.id !== "builtin-cisco"));
    expect(store.sets.some((entry) => entry.name === "Cisco")).toBe(false);

    store.reload();
    expect(store.sets.some((entry) => entry.name === "Cisco")).toBe(false);
    expect(store.sets.map((entry) => entry.name)).toEqual(["Juniper", "Nokia", "Adtran", "Arista"]);

    // A synced copy of the same workspace data carries the sentinel with it.
    const synced = storage.get("sungrazer-ssh-keywords-v1")!;
    storage.clear();
    storage.set("sungrazer-ssh-keywords-v1", synced);
    store.reload();
    expect(store.sets.some((entry) => entry.name === "Cisco")).toBe(false);
  });

  it("does not re-add defaults after the user removes every set", () => {
    const store = freshStore();
    store.replace([]);
    store.reload();
    expect(store.sets).toEqual([]);
  });
});

describe("keyword set import merge", () => {
  const parsed = parseKeywordIni([
    'D:"Match Case"=00000000',
    'D:"Regex Line Mode"=00000000',
    'S:"List Name"=Lab words',
    'Z:"Keyword List V3"=00000001',
    ' "ERROR",000000ff,00000001,00000001',
  ].join("\r\n"));

  it("defaults a new set to scoped rather than globally enabled", () => {
    const set = importedKeywordSet(undefined, parsed, false);
    expect(set.enabled).toBe(false);
    expect(set.name).toBe("Lab words");
    expect(set.rules).toHaveLength(1);
    expect(set.id).toBeTruthy();
  });

  it("enables a new set globally only when explicitly chosen", () => {
    expect(importedKeywordSet(undefined, parsed, true).enabled).toBe(true);
  });

  it("parses optional comma-separated detection aliases as literal identifiers", () => {
    expect(parseDetectionTerms(" Cisco IOS, ios-xe , , NX-OS, cisco ios ")).toEqual(["Cisco IOS", "ios-xe", "NX-OS"]);
    expect(parseDetectionTerms("   ")).toEqual([]);
    expect(formatDetectionTerms(["Cisco IOS", "NX-OS"])).toBe("Cisco IOS, NX-OS");
    expect(formatDetectionTerms(undefined)).toBe("");
  });

  it("derives the filename stem without its extension or folders", () => {
    expect(keywordFileStem("Cisco IOS.ini")).toBe("Cisco IOS");
    expect(keywordFileStem("C:/profiles/NX-OS.v3.ini")).toBe("NX-OS.v3");
    expect(keywordFileStem("plain")).toBe("plain");
  });

  it("adds the filename stem as a detection alias only when it differs from the list name", () => {
    const renamed = importedKeywordSet(undefined, parsed, false, "Cisco IOS.ini");
    expect(renamed.name).toBe("Lab words");
    expect(renamed.detectionTerms).toEqual(["Cisco IOS"]);

    const sameName = importedKeywordSet(undefined, parsed, false, "Lab words.ini");
    expect(sameName.detectionTerms).toBeUndefined();

    const caseOnly = importedKeywordSet(undefined, parsed, false, "lab words.ini");
    expect(caseOnly.detectionTerms).toBeUndefined();
  });

  it("preserves edited detection aliases and id when re-importing the same file", () => {
    const existing: KeywordSet = {
      id: "keep-me",
      name: "Lab words",
      enabled: false,
      rules: [rule("OLD", "#000000")],
      detectionTerms: ["Lab words", "Vendor X"],
    };
    const reimported = importedKeywordSet(existing, parsed, false, "Cisco IOS.ini");
    expect(reimported.id).toBe("keep-me");
    expect(reimported.detectionTerms).toEqual(["Lab words", "Vendor X", "Cisco IOS"]);

    const again = importedKeywordSet(reimported, parsed, false, "Cisco IOS.ini");
    expect(again.detectionTerms).toEqual(["Lab words", "Vendor X", "Cisco IOS"]);
  });

  it("keeps different files with the same internal list name apart", () => {
    const first = importedKeywordSet(undefined, parsed, false, "ios.ini");
    const sets = [first];
    expect(findImportedKeywordSet(sets, parsed.name, "ios.ini")?.id).toBe(first.id);
    expect(findImportedKeywordSet(sets, parsed.name, "nxos.ini")).toBeUndefined();

    const secondName = uniqueKeywordSetName(sets, parsed.name, "nxos.ini");
    expect(secondName).toBe("Lab words (nxos)");
    const second = importedKeywordSet(undefined, { ...parsed, name: secondName }, false, "nxos.ini");
    expect(second.id).not.toBe(first.id);
    expect(second.detectionTerms).toEqual(["nxos"]);
    expect(findImportedKeywordSet([first, second], parsed.name, "nxos.ini")?.id).toBe(second.id);
  });

  it("matches a set by its filename alias after the display name is edited", () => {
    const existing: KeywordSet = {
      id: "renamed",
      name: "My Cisco list",
      enabled: false,
      rules: [rule("ERROR", "#ff0000")],
      detectionTerms: ["Cisco IOS"],
    };
    expect(findImportedKeywordSet([existing], "Old list name", "Cisco IOS.ini")?.id).toBe("renamed");
  });

  it("preserves the id and global state when re-importing an existing set", () => {
    const existing: KeywordSet = {
      id: "keep-me",
      name: "Old name",
      enabled: true,
      rules: [rule("OLD", "#000000")],
    };
    const reimported = importedKeywordSet(existing, parsed, false);
    expect(reimported.id).toBe("keep-me");
    expect(reimported.enabled).toBe(true);
    expect(reimported.rules[0].pattern).toBe("ERROR");

    const disabledExisting = { ...existing, enabled: false, id: "still-off" };
    const keptOff = importedKeywordSet(disabledExisting, parsed, false);
    expect(keptOff.id).toBe("still-off");
    expect(keptOff.enabled).toBe(false);
    expect(importedKeywordSet(disabledExisting, parsed, true).enabled).toBe(true);
  });
});
