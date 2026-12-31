import { describe, expect, it } from "vitest";
import type { KeywordRule } from "./highlight";
import { colorRefToHex, formatKeywordIni, parseKeywordIni, splitKeywordRecord } from "./keyword-ini";

interface ListOptions {
  name?: string;
  matchCase?: number;
  lineMode?: number;
  version?: 2 | 3;
  declared?: number;
}

function keywordFile(records: string[], options: ListOptions = {}) {
  const { name = "Lab words", matchCase = 0, lineMode = 0, version = 3, declared } = options;
  const key = version === 3 ? "Keyword List V3" : "Keyword List V2";
  const count = (declared ?? records.length).toString(16).padStart(8, "0");
  return [
    "\uFEFFD:\"Match Case\"=" + matchCase.toString(16).padStart(8, "0"),
    `D:"Regex Line Mode"=${lineMode.toString(16).padStart(8, "0")}`,
    `S:"List Name"=${name}`,
    `Z:"${key}"=${count}`,
    ...records.map((record) => ` ${record}`),
  ].join("\r\n");
}

// COLORREF 0x00BBGGRR: 0x000000ff is red, 0x0000ffff is yellow.
const red = "000000ff";
const yellow = "0000ffff";

describe("keyword list .ini files", () => {
  it("reads the list name, match case, and COLORREF colours", () => {
    const list = parseKeywordIni(keywordFile([
      `"ERROR",${red},00000001,00000001`,
      `"Embedded-Service-Engine\\d\\/\\d",004241ac,00000001,00000001`,
    ], { matchCase: 1 }));
    expect(list).toMatchObject({ name: "Lab words", matchCase: true, regexLineMode: false, skipped: 0 });
    expect(list.rules).toHaveLength(2);
    expect(list.rules[0]).toMatchObject({ pattern: "ERROR", color: "#ff0000", regex: true, caseSensitive: true });
    expect(list.rules[1].color).toBe("#ac4142");
    expect(list.rules[1].pattern).toBe("Embedded-Service-Engine\\d\\/\\d");
  });

  it("never mistakes a comma inside a quoted keyword for a field separator", () => {
    const fields = splitKeywordRecord(` "a{1,3},b",00ffffff,00000001,00000001`);
    expect(fields).toEqual(["a{1,3},b", "00ffffff", "00000001", "00000001"]);
    const list = parseKeywordIni(keywordFile([` "a{1,3}",${red},00000001,00000001`]));
    expect(list.rules[0].pattern).toBe("a{1,3}");
  });

  it("honours escaped and doubled quotes in a keyword", () => {
    expect(splitKeywordRecord(` "say \\"hi\\"",00ffffff,00000001`)).toEqual(["say \"hi\"", "00ffffff", "00000001"]);
    expect(splitKeywordRecord(` "say ""hi""",00ffffff,00000001`)).toEqual(["say \"hi\"", "00ffffff", "00000001"]);
  });

  it("maps the style mask to bold, reverse video, underline, and blink", () => {
    const list = parseKeywordIni(keywordFile([`"warning",${yellow},0000001f,0000001f`]));
    expect(list.rules[0]).toMatchObject({
      color: "#ffff00",
      bold: true,
      reverse: true,
      underline: true,
      blink: true,
    });
    const plain = parseKeywordIni(keywordFile([`"warning",${yellow},00000001,00000001`]));
    expect(plain.rules[0]).toMatchObject({ bold: false, reverse: false, underline: false, blink: false });
  });

  it("treats Regex Line Mode as making every keyword a regular expression", () => {
    const list = parseKeywordIni(keywordFile([`"(?#errors)(up|down)",${red},0000001e,0000001f`], { lineMode: 1 }));
    expect(list.regexLineMode).toBe(true);
    expect(list.rules[0]).toMatchObject({ regex: true, pattern: "(up|down)" });
  });

  it("falls back to the V2 record shape and the file name", () => {
    const list = parseKeywordIni(keywordFile([`"legacy",${red},00000001`], { version: 2, name: "" }), "C:\\Keywords\\Lab.ini");
    expect(list.name).toBe("Lab");
    expect(list.rules[0]).toMatchObject({ pattern: "legacy", regex: true, color: "#ff0000" });
  });

  it("skips records it cannot render and reports the count", () => {
    const list = parseKeywordIni(keywordFile([
      `"good",${red},00000001,00000001`,
      `"(",${red},00000001,00000001`,
      `"",${red},00000001,00000001`,
    ]));
    expect(list.rules).toHaveLength(1);
    expect(list.skipped).toBe(2);
  });

  it("skips regular expressions that can backtrack catastrophically", () => {
    const list = parseKeywordIni(keywordFile([
      `"safe",${red},00000001,00000001`,
      `"ERR\\d+",${yellow},00000001,00000001`,
      `"(a+)+$",${red},00000001,00000001`,
      `"(a)\\1",${red},00000001,00000001`,
    ]));
    expect(list.rules.map((rule) => rule.pattern)).toEqual(["safe", "ERR\\d+"]);
    expect(list.skipped).toBe(2);
  });

  it("rejects files without a keyword list or with too many records", () => {
    expect(() => parseKeywordIni("not a keyword list file")).toThrow(/keyword list/i);
    expect(() => parseKeywordIni(`D:"Match Case"=00000000`)).toThrow(/keyword list/i);
    expect(() => parseKeywordIni(keywordFile([], { declared: 501 }))).toThrow(/at most 500/);
  });

  it("converts COLORREF to a CSS colour", () => {
    expect(colorRefToHex(0x000000ff)).toBe("#ff0000");
    expect(colorRefToHex(0x00ff0000)).toBe("#0000ff");
    expect(colorRefToHex(0x0000ffff)).toBe("#ffff00");
  });
});

function rule(overrides: Partial<KeywordRule>): KeywordRule {
  return {
    pattern: "ERROR",
    color: "#ff0000",
    bold: false,
    reverse: false,
    underline: false,
    blink: false,
    caseSensitive: false,
    regex: false,
    ...overrides,
  };
}

describe("keyword list .ini export", () => {
  it("round-trips names, colours, styles, regexes, and quoted patterns", () => {
    const rules = [
      rule({ pattern: "ERROR", color: "#ff0000", bold: true, caseSensitive: true }),
      rule({ pattern: 'say "hi"', color: "#00ff00", reverse: true, underline: true, blink: true, caseSensitive: true }),
      rule({ pattern: "C:\\\\Logs\\\\app.log", color: "#0000ff", caseSensitive: true }),
      rule({ pattern: "a{1,3},b", color: "#ffff00", regex: true, caseSensitive: true }),
      rule({ pattern: "(up|down)", color: "#ac4142", regex: true, bold: true, caseSensitive: true }),
    ];
    const text = formatKeywordIni("Lab words", rules);
    const parsed = parseKeywordIni(text, "ignored.ini");
    expect(parsed.name).toBe("Lab words");
    expect(parsed.matchCase).toBe(true);
    expect(parsed.regexLineMode).toBe(false);
    expect(parsed.skipped).toBe(0);
    expect(parsed.rules).toEqual(rules);
  });

  it("doubles embedded quotes instead of escaping them with backslashes", () => {
    const rules = [
      rule({ pattern: 'say "hi"', caseSensitive: true }),
      rule({ pattern: '\\\\"', caseSensitive: true }),
      rule({ pattern: "C:\\Logs\\app.log", caseSensitive: true }),
    ];
    const text = formatKeywordIni("Quotes", rules);
    const records = text.split("\r\n").filter((line) => line.startsWith(' "'));
    expect(records[0]).toContain('"say ""hi"""');
    expect(records[0]).not.toContain('\\"');
    expect(records[1]).toContain('"\\\\"""');
    expect(records[2]).toContain('"C:\\Logs\\app.log"');
    expect(parseKeywordIni(text).rules).toEqual(rules);
  });

  it("keeps per-rule case sensitivity and regex flags when all rules share a case mode", () => {
    const rules = [
      rule({ pattern: "literal", color: "#112233", caseSensitive: false, regex: false }),
      rule({ pattern: "ERR\\\\d+", color: "#445566", caseSensitive: false, regex: true }),
    ];
    const parsed = parseKeywordIni(formatKeywordIni("Lower", rules));
    expect(parsed.rules).toEqual(rules);
    expect(parseKeywordIni(formatKeywordIni("Lower", rules)).matchCase).toBe(false);
  });

  it("refuses mixed case sensitivity instead of silently changing matches", () => {
    const rules = [
      rule({ pattern: "upper", caseSensitive: true }),
      rule({ pattern: "lower", caseSensitive: false }),
    ];
    expect(() => formatKeywordIni("Mixed", rules)).toThrow(/case/i);
  });

  it("refuses rules the format cannot carry instead of dropping them", () => {
    expect(() => formatKeywordIni("Empty", [])).toThrow(/keyword/i);
    expect(() => formatKeywordIni("Blank", [rule({ pattern: "   " })])).toThrow(/blank|empty/i);
    expect(() => formatKeywordIni("Spaced", [rule({ pattern: " ERROR" })])).toThrow(/whitespace|trim/i);
    expect(() => formatKeywordIni("Long", [rule({ pattern: "x".repeat(2049) })])).toThrow(/2048/);
    expect(() => formatKeywordIni("Unsafe", [rule({ pattern: "(a+)+$", regex: true })])).toThrow(/regular expression/i);
    expect(() => formatKeywordIni("Invalid", [rule({ pattern: "(", regex: true })])).toThrow(/regular expression/i);
    expect(() => formatKeywordIni("Comment", [rule({ pattern: "(?#note)ERR", regex: true })])).toThrow(/comment/i);
    expect(() => formatKeywordIni("Slash", [rule({ pattern: 'say \\"hi' })])).toThrow(/escape/i);
    expect(() => formatKeywordIni("Trailing", [rule({ pattern: "ends" + String.fromCharCode(92) })])).toThrow(/escape/i);
  });

  it("refuses sets beyond the file limits", () => {
    const many = Array.from({ length: 501 }, (_, index) => rule({ pattern: `word${index}` }));
    expect(() => formatKeywordIni("Too many", many)).toThrow(/500/);
    const longest = Array.from({ length: 500 }, (_, index) => rule({ pattern: `${index}`.padStart(2048, "x") }));
    expect(parseKeywordIni(formatKeywordIni("Longest", longest)).rules).toHaveLength(500);
  });

  it("rejects invalid colours and regex comment stripping", () => {
    expect(() => formatKeywordIni("Colour", [rule({ color: "red" })])).toThrow(/colour/i);
  });
});
