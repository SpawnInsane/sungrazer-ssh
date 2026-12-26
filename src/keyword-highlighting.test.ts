import { describe, expect, it } from "vitest";
import { formatRules, parseRules } from "./keyword-highlighting";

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
