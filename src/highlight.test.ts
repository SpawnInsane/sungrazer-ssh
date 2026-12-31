import { describe, expect, it } from "vitest";
import { createHighlighter, highlightText, regexSafetyError, type KeywordRule } from "./highlight";

const encoder = new TextEncoder();
const decoder = new TextDecoder();
const decode = (bytes: Uint8Array) => decoder.decode(bytes);

const errorRule: KeywordRule = { pattern: "ERROR", color: "#ff0000", bold: true, caseSensitive: false };
const warnRule: KeywordRule = { pattern: "warning", color: "#ffcc00", bold: false, caseSensitive: false };

describe("highlightText", () => {
  it("returns text unchanged when there are no rules", () => {
    expect(highlightText("show version", [])).toBe("show version");
    expect(highlightText("show version", [{ ...errorRule, pattern: "" }])).toBe("show version");
  });

  it("wraps matches and restores the default pen", () => {
    expect(highlightText("an ERROR happened", [errorRule])).toBe(
      "an \u001b[1;38;2;255;0;0mERROR\u001b[22;24;25;27;39m happened",
    );
  });

  it("combines reverse video, underline, and blink with the colour", () => {
    const output = highlightText("ERROR", [{
      ...errorRule, bold: false, reverse: true, underline: true, blink: true,
    }]);
    expect(output).toBe("\u001b[4;5;7;38;2;255;0;0mERROR\u001b[22;24;25;27;39m");
  });

  it("matches case-insensitively unless the rule asks otherwise", () => {
    expect(highlightText("warning: fan", [warnRule])).toContain("\u001b[38;2;255;204;0mwarning");
    expect(highlightText("Warning: fan", [{ ...warnRule, caseSensitive: true }])).toBe("Warning: fan");
  });

  it("prefers the longest match at the same position", () => {
    const rules = [
      { pattern: "ERR", color: "#111111", bold: false, caseSensitive: true },
      { pattern: "ERROR", color: "#222222", bold: false, caseSensitive: true },
    ];
    const output = highlightText("ERROR", rules);
    expect(output).toContain("38;2;34;34;34");
    expect(output).toContain("ERROR");
  });

  it("falls back to a readable colour for malformed colours", () => {
    expect(highlightText("x", [{ ...errorRule, pattern: "x", color: "not-a-colour" }])).toContain("\u001b[1;33m");
  });

  it("matches regular expressions when a rule asks for them", () => {
    const rule: KeywordRule = { pattern: "ERR\\d+", color: "#00ff00", bold: false, caseSensitive: false, regex: true };
    const output = highlightText("got ERR42 and err7", [rule]);
    expect(output).toContain("38;2;0;255;0mERR42");
    expect(output).toContain("38;2;0;255;0merr7");
  });

  it("does not loop on a zero-length regular expression match", () => {
    const rule: KeywordRule = { pattern: "^", color: "#00ff00", bold: false, caseSensitive: true, regex: true };
    expect(highlightText("plain", [rule])).toBe("plain");
  });

  it("skips regular expressions the browser cannot compile", () => {
    const rule: KeywordRule = { pattern: "(", color: "#00ff00", bold: false, caseSensitive: true, regex: true };
    expect(highlightText("plain", [rule])).toBe("plain");
  });

  it("rejects unsafe regular expressions before compiling them", () => {
    for (const pattern of ["(a+)+$", "(a*)*", "(a+)*", "(?:a+){1,}", "(\\w+)+", "(a+){2,}", "(a{1,3})+", "(a)\\1", "\\k<name>", "((a|aa))+", "(?:(a|aa))+", "((a|aa)|b)+"]) {
      expect(regexSafetyError(pattern), pattern).not.toBeNull();
    }
    for (const pattern of ["ERR\\d+", "(up|down)", "a{1,3}", "Embedded-Service-Engine\\d\\/\\d", "[A-Z]+", "\\(a\\+\\)\\+", "[+*]", "[a+]", "(a|b)+", "((a|b))+", "(?:(up|down))+", "a{1}", "(\\d{1,3}\\.){3}\\d{1,3}", "(a+){2}"]) {
      expect(regexSafetyError(pattern), pattern).toBeNull();
    }
  });

  it("skips catastrophic regular expressions and returns long input unchanged", () => {
    const crafted = "a".repeat(200) + "!";
    const rules: KeywordRule[] = [
      { pattern: "(a+)+$", color: "#ff0000", bold: false, caseSensitive: true, regex: true },
      { pattern: "(a*)*", color: "#00ff00", bold: false, caseSensitive: true, regex: true },
      { pattern: "(a+){2,}", color: "#0000ff", bold: false, caseSensitive: true, regex: true },
      { pattern: "(a)\\1", color: "#ff00ff", bold: false, caseSensitive: true, regex: true },
    ];
    const started = performance.now();
    expect(highlightText(crafted, rules)).toBe(crafted);
    expect(performance.now() - started).toBeLessThan(1000);
  });

  it("still highlights with safe regular expressions", () => {
    const rules: KeywordRule[] = [
      { pattern: "ERR\\d+", color: "#00ff00", bold: false, caseSensitive: false, regex: true },
      { pattern: "(up|down)", color: "#0000ff", bold: false, caseSensitive: true, regex: true },
      { pattern: "a{1,3}", color: "#ff0000", bold: false, caseSensitive: true, regex: true },
    ];
    const output = highlightText("ERR42 up down aaa", rules);
    expect(output).toContain("38;2;0;255;0mERR42");
    expect(output).toContain("38;2;0;0;255mup");
    expect(output).toContain("38;2;0;0;255mdown");
    expect(output).toContain("38;2;255;0;0maaa");
  });

  it("does not reject nested shapes inside character classes or escaped literals", () => {
    const classRule: KeywordRule = { pattern: "[+*]", color: "#00ff00", bold: false, caseSensitive: true, regex: true };
    expect(highlightText("a+b", [classRule])).toContain("38;2;0;255;0m+");
    const escapedRule: KeywordRule = { pattern: "\\(a\\+\\)\\+", color: "#00ff00", bold: false, caseSensitive: true, regex: true };
    expect(highlightText("x(a+)+y", [escapedRule])).toContain("38;2;0;255;0m(a+)+");
  });
});

describe("createHighlighter", () => {
  it("streams plain text through unchanged without rules", () => {
    const highlighter = createHighlighter(() => []);
    expect(decode(highlighter.feed(encoder.encode("hello\r\nthere")))).toBe("hello\r\nthere");
  });

  it("keeps escape sequences intact while highlighting printable runs", () => {
    const highlighter = createHighlighter(() => [errorRule]);
    const output = decode(highlighter.feed(encoder.encode("\u001b[32mERROR\u001b[0m\r\n")));
    expect(output.startsWith("\u001b[32m")).toBe(true);
    expect(output).toContain("38;2;255;0;0mERROR");
    expect(output).toContain("\u001b[0m");
  });

  it("reassembles an escape sequence split across chunks", () => {
    const highlighter = createHighlighter(() => [errorRule]);
    expect(decode(highlighter.feed(encoder.encode("\u001b[3")))).toBe("\u001b[3");
    const rest = decode(highlighter.feed(encoder.encode("1mERROR")));
    expect(rest).toContain("1m");
    expect(rest).toContain("ERROR");
  });

  it("does not split a multibyte character across chunks", () => {
    const highlighter = createHighlighter(() => []);
    const bytes = encoder.encode("é");
    const first = highlighter.feed(bytes.subarray(0, 1));
    const second = highlighter.feed(bytes.subarray(1));
    expect(decode(first)).toBe("");
    expect(decode(second)).toBe("é");
  });

  it("highlights only the printable parts of a mixed stream", () => {
    const highlighter = createHighlighter(() => [errorRule]);
    const output = decode(highlighter.feed(encoder.encode("a\u001b]0;ERROR\u0007ERROR")));
    expect(output).toContain("\u001b]0;ERROR\u0007");
    expect(output.indexOf("38;2;255;0;0m")).toBeGreaterThan(output.indexOf("\u0007"));
  });

  it("reads rules on every flush so toggling a set takes effect", () => {
    let rules: KeywordRule[] = [];
    const highlighter = createHighlighter(() => rules);
    expect(decode(highlighter.feed(encoder.encode("ERROR\n")))).toBe("ERROR\n");
    rules = [errorRule];
    expect(decode(highlighter.feed(encoder.encode("ERROR\n")))).toContain("38;2;255;0;0mERROR");
  });

  it("reports a clean boundary between complete sequences and characters", () => {
    const highlighter = createHighlighter(() => []);
    expect(highlighter.atBoundary()).toBe(true);
    highlighter.feed(encoder.encode("\u001b[32mhello\r\n"));
    expect(highlighter.atBoundary()).toBe(true);
    highlighter.feed(encoder.encode("\u001b[3"));
    expect(highlighter.atBoundary()).toBe(false);
    highlighter.feed(encoder.encode("2mdone"));
    expect(highlighter.atBoundary()).toBe(true);
    const bytes = encoder.encode("é");
    highlighter.feed(bytes.subarray(0, 1));
    expect(highlighter.atBoundary()).toBe(false);
    highlighter.feed(bytes.subarray(1));
    expect(highlighter.atBoundary()).toBe(true);
    highlighter.feed(encoder.encode("\u001b]0;title"));
    expect(highlighter.atBoundary()).toBe(false);
    highlighter.feed(encoder.encode("\u0007"));
    expect(highlighter.atBoundary()).toBe(true);
  });
});
