import { afterAll, beforeEach, describe, expect, it, vi } from "vitest";
import type { KeywordRule, KeywordSet } from "./highlight";
import { highlightText } from "./highlight";
import { formatRules, importedKeywordSet, keywords, parseRules } from "./keyword-highlighting";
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
