/**
 * Streaming keyword highlighting.
 *
 * Incoming terminal bytes are split into escape sequences and printable text.
 * Only printable runs are matched against keyword rules, so escapes are never
 * corrupted and split sequences across chunks are preserved byte-for-byte.
 */

export interface KeywordRule {
  pattern: string;
  /** CSS hex colour, e.g. `#ffcc00`. */
  color: string;
  bold: boolean;
  caseSensitive: boolean;
  /** Match `pattern` as a JavaScript regular expression instead of a literal substring. */
  regex?: boolean;
  reverse?: boolean;
  underline?: boolean;
  blink?: boolean;
}

export interface KeywordSet {
  id: string;
  name: string;
  enabled: boolean;
  rules: KeywordRule[];
  /** Optional literal vendor/OS identifiers used to auto-select this set. */
  detectionTerms?: string[];
}

/** The profile format rejects keywords longer than 0x801 characters. */
const PATTERN_LIMIT = 2048;

const ESC = 0x1b;
const RESET = "\u001b[22;24;25;27;39m";

type State = "data" | "esc" | "csi" | "string" | "stringEsc";

function sgr(rule: KeywordRule): string {
  const match = /^#?([0-9a-f]{6})$/i.exec(rule.color.trim());
  const codes: string[] = [];
  if (rule.bold) codes.push("1");
  if (rule.underline) codes.push("4");
  if (rule.blink) codes.push("5");
  if (rule.reverse) codes.push("7");
  const prefix = codes.length ? `${codes.join(";")};` : "";
  if (!match) return `\u001b[${prefix}33m`;
  const value = Number.parseInt(match[1], 16);
  return `\u001b[${prefix}38;2;${(value >> 16) & 0xff};${(value >> 8) & 0xff};${value & 0xff}m`;
}

/**
 * Conservatively reject patterns that can backtrack catastrophically
 * (regular-expression denial of service) before they are compiled or run.
 *
 * This is a small static scanner, not a regex engine. It tracks escapes,
 * character classes, and a stack of groups to reject:
 * - backreferences (`\1`..`\9`, `\k<name>`) outside character classes;
 * - an unbounded quantifier (`+`, `*`, `{m,}`, and their lazy variants)
 *   applied to a group that contains an ambiguous quantifier (`+`, `*`, `?`,
 *   `{m,}`, or `{m,n}` with n > m), so `(a+)+`, `(a*)*`, `(\w+)+`,
 *   `(a+){2,}`, and `(a{1,3})+` are rejected; and
 * - an unbounded quantifier applied to a group with alternation whose literal
 *   branches overlap by prefix, such as `(a|aa)+` or `(a|)+`.
 *
 * Bounded quantifiers with a finite repetition count do not nest unbounded
 * backtracking, so common patterns such as the IPv4 shape
 * `(\d{1,3}\.){3}\d{1,3}` and `(a+){2}` stay accepted. Patterns inside
 * character classes (such as `[+*]`) and escaped literals (such as
 * `\(a\+\)\+`) are not flagged. The heuristic does not prove a pattern is
 * linear-time; it rejects the known dangerous shapes while accepting common
 * safe patterns like `ERR\d+`, `(up|down)`, and `a{1,3}`.
 * Returns a human-readable reason, or `null` when the pattern is accepted.
 */
export function regexSafetyError(pattern: string): string | null {
  interface Frame {
    /** The group contains a quantifier whose match length can vary. */
    hasAmbiguousQuantifier: boolean;
    hasAlternation: boolean;
    branches: (string | null)[];
    literal: string | null;
  }
  const makeFrame = (): Frame => ({
    hasAmbiguousQuantifier: false,
    hasAlternation: false,
    branches: [],
    literal: "",
  });
  const stack: Frame[] = [makeFrame()];
  const current = () => stack[stack.length - 1];
  let index = 0;

  interface Quantifier {
    end: number;
    /** The quantifier has no finite upper repetition bound (`+`, `*`, `{m,}`). */
    unbounded: boolean;
    /** The quantifier can match a variable number of repetitions. */
    ambiguous: boolean;
    /** `{1}` matches exactly one repetition and changes nothing. */
    any: boolean;
  }

  const readQuantifier = (at: number): Quantifier | null => {
    const character = pattern[at];
    if (character === "*" || character === "+") {
      let end = at + 1;
      if (pattern[end] === "?") end += 1;
      return { end, unbounded: true, ambiguous: true, any: true };
    }
    if (character === "?") {
      let end = at + 1;
      if (pattern[end] === "?") end += 1;
      return { end, unbounded: false, ambiguous: true, any: true };
    }
    if (character === "{") {
      const match = /^\{(\d+)(,(\d*)?)?\}/.exec(pattern.slice(at));
      if (!match) return null;
      const min = Number.parseInt(match[1], 10);
      const hasComma = match[2] !== undefined;
      const hasMax = hasComma && match[3] !== undefined && match[3] !== "";
      const max = hasMax ? Number.parseInt(match[3], 10) : undefined;
      let end = at + match[0].length;
      if (pattern[end] === "?") end += 1;
      // `{1}` is a no-op, not a quantifier.
      const any = !(!hasComma && min === 1);
      const unbounded = hasComma && !hasMax;
      const ambiguous = hasComma ? !hasMax || max! > min : false;
      return { end, unbounded, ambiguous, any };
    }
    return null;
  };

  const prefixOverlap = (branches: (string | null)[]) => {
    const literals = branches.filter((value): value is string => value !== null);
    for (let a = 0; a < literals.length; a += 1) {
      for (let b = 0; b < literals.length; b += 1) {
        if (a !== b && literals[b].startsWith(literals[a])) return true;
      }
    }
    return false;
  };

  /** Consume an optional quantifier following an atom and check nesting. */
  const finishAtom = (group: Frame | null): string | null => {
    const quantifier = readQuantifier(index);
    if (!quantifier) return null;
    const frame = current();
    if (quantifier.ambiguous) frame.hasAmbiguousQuantifier = true;
    if (group && quantifier.unbounded) {
      if (group.hasAmbiguousQuantifier) {
        return "Nested quantifiers can cause catastrophic backtracking.";
      }
      if (group.hasAlternation && prefixOverlap(group.branches)) {
        return "A quantified alternation with overlapping alternatives can cause catastrophic backtracking.";
      }
    }
    frame.literal = null;
    index = quantifier.end;
    return null;
  };

  while (index < pattern.length) {
    const character = pattern[index];
    if (character === "\\") {
      const next = pattern[index + 1];
      if (next === undefined) {
        index += 1;
        continue;
      }
      if ((next >= "1" && next <= "9") || next === "k") {
        return "Backreferences are not allowed in keyword regular expressions.";
      }
      current().literal = null;
      index += 2;
      const error = finishAtom(null);
      if (error) return error;
      continue;
    }
    if (character === "[") {
      let end = index + 1;
      if (pattern[end] === "^") end += 1;
      while (end < pattern.length) {
        if (pattern[end] === "\\" && end + 1 < pattern.length) {
          end += 2;
          continue;
        }
        if (pattern[end] === "]") {
          end += 1;
          break;
        }
        end += 1;
      }
      current().literal = null;
      index = end;
      const error = finishAtom(null);
      if (error) return error;
      continue;
    }
    if (character === "(") {
      index += 1;
      if (pattern[index] === "?") {
        index += 1;
        const next = pattern[index];
        if (next === ":" || next === "=" || next === "!") {
          index += 1;
        } else if (next === "<") {
          const after = pattern[index + 1];
          if (after === "=" || after === "!") {
            index += 2;
          } else {
            const close = pattern.indexOf(">", index + 1);
            index = close >= 0 ? close + 1 : index + 1;
          }
        } else if (next !== undefined) {
          // Inline flag groups such as `(?i:...)`.
          while (index < pattern.length && pattern[index] !== ":" && pattern[index] !== ")") index += 1;
          if (pattern[index] === ":") index += 1;
        }
      }
      current().literal = null;
      stack.push(makeFrame());
      continue;
    }
    if (character === ")") {
      index += 1;
      if (stack.length > 1) {
        const group = stack.pop()!;
        group.branches.push(group.literal);
        const parent = current();
        if (group.hasAmbiguousQuantifier) parent.hasAmbiguousQuantifier = true;
        if (group.hasAlternation) {
          parent.hasAlternation = true;
          parent.branches.push(...group.branches);
        }
        parent.literal = null;
        const error = finishAtom(group);
        if (error) return error;
      }
      continue;
    }
    if (character === "|") {
      const frame = current();
      frame.branches.push(frame.literal);
      frame.hasAlternation = true;
      frame.literal = "";
      index += 1;
      continue;
    }
    if (character === "*" || character === "+" || character === "?") {
      // A quantifier without a preceding atom is invalid; let RegExp reject it.
      current().literal = null;
      index += 1;
      continue;
    }
    if (character === "{") {
      const quantifier = readQuantifier(index);
      if (quantifier) {
        if (quantifier.ambiguous) current().hasAmbiguousQuantifier = true;
        current().literal = null;
        index = quantifier.end;
        continue;
      }
    }
    const frame = current();
    if (frame.literal !== null) frame.literal += character;
    index += 1;
    const error = finishAtom(null);
    if (error) return error;
  }
  return null;
}

const regexCache = new Map<string, RegExp>();

function compileRegex(rule: KeywordRule) {
  if (regexSafetyError(rule.pattern)) throw new Error("Unsafe keyword regular expression.");
  const key = `${rule.caseSensitive ? "c" : "i"}\u0000${rule.pattern}`;
  let compiled = regexCache.get(key);
  if (!compiled) {
    if (regexCache.size > 500) regexCache.clear();
    compiled = new RegExp(rule.pattern, rule.caseSensitive ? "g" : "gi");
    regexCache.set(key, compiled);
  }
  return compiled;
}

export function highlightText(input: string, rules: KeywordRule[]): string {
  const usable = rules.filter((rule) =>
    rule.pattern.length > 0
    && rule.pattern.length <= PATTERN_LIMIT
    && !(rule.regex && regexSafetyError(rule.pattern)),
  );
  if (!usable.length) return input;
  const lower = input.toLowerCase();
  let index = 0;
  let output = "";
  while (index < input.length) {
    let best: { index: number; length: number; markup: string } | null = null;
    for (const rule of usable) {
      let found = -1;
      let length = 0;
      if (rule.regex) {
        let compiled: RegExp;
        try {
          compiled = compileRegex(rule);
        } catch {
          continue;
        }
        compiled.lastIndex = index;
        const match = compiled.exec(input);
        // Zero-length matches would never advance the cursor.
        if (match && match[0].length) {
          found = match.index;
          length = match[0].length;
        }
      } else {
        const needle = rule.caseSensitive ? rule.pattern : rule.pattern.toLowerCase();
        found = (rule.caseSensitive ? input : lower).indexOf(needle, index);
        length = needle.length;
      }
      if (found < 0) continue;
      if (!best || found < best.index || (found === best.index && length > best.length)) {
        best = { index: found, length, markup: sgr(rule) };
      }
    }
    if (!best) {
      output += input.slice(index);
      break;
    }
    output += input.slice(index, best.index) + best.markup
      + input.slice(best.index, best.index + best.length) + RESET;
    index = best.index + best.length;
  }
  return output;
}

/** Number of trailing bytes that form an incomplete UTF-8 sequence. */
function incompleteTail(bytes: number[]): number {
  let index = bytes.length - 1;
  let continuations = 0;
  while (index >= 0 && (bytes[index] & 0xc0) === 0x80 && continuations < 3) {
    continuations += 1;
    index -= 1;
  }
  if (index < 0) return continuations;
  const lead = bytes[index];
  const needed = lead >= 0xf0 ? 4 : lead >= 0xe0 ? 3 : lead >= 0xc0 ? 2 : 0;
  if (needed === 0) return 0;
  return needed > continuations + 1 ? continuations + 1 : 0;
}

export interface Highlighter {
  feed(chunk: Uint8Array): Uint8Array;
  /**
   * True when no escape sequence or partial character is pending at the end of
   * the stream: a VT sequence written now would start in a clean parser state.
   */
  atBoundary(): boolean;
}

/**
 * Create a stateful highlighter. Rules are read on every flush so enabling a
 * keyword set takes effect without recreating the session.
 */
export function createHighlighter(rules: () => KeywordRule[]): Highlighter {
  const decoder = new TextDecoder();
  const encoder = new TextEncoder();
  let state: State = "data";
  let text: number[] = [];

  function flush(output: number[]) {
    if (!text.length) return;
    const keep = incompleteTail(text);
    const ready = keep ? text.slice(0, text.length - keep) : text;
    text = keep ? text.slice(text.length - keep) : [];
    if (!ready.length) return;
    const decoded = decoder.decode(Uint8Array.from(ready));
    const highlighted = highlightText(decoded, rules());
    for (const byte of encoder.encode(highlighted)) output.push(byte);
  }

  return {
    atBoundary: () => state === "data" && text.length === 0,
    feed(chunk: Uint8Array): Uint8Array {
      const output: number[] = [];
      for (const byte of chunk) {
        switch (state) {
          case "data":
            if (byte === ESC) {
              flush(output);
              state = "esc";
              output.push(byte);
            } else if (byte < 0x20 || byte === 0x7f) {
              flush(output);
              output.push(byte);
            } else {
              text.push(byte);
            }
            break;
          case "esc":
            output.push(byte);
            if (byte === 0x5b) state = "csi";
            else if (byte === 0x5d || byte === 0x50 || byte === 0x58 || byte === 0x5e || byte === 0x5f) {
              state = "string";
            } else if (byte >= 0x20 && byte <= 0x2f) {
              state = "esc";
            } else {
              state = "data";
            }
            break;
          case "csi":
            output.push(byte);
            if (byte >= 0x40 && byte <= 0x7e) state = "data";
            break;
          case "string":
            output.push(byte);
            if (byte === 0x07) state = "data";
            else if (byte === ESC) state = "stringEsc";
            break;
          case "stringEsc":
            output.push(byte);
            if (byte === 0x5c) state = "data";
            else if (byte !== ESC) state = "string";
            break;
        }
      }
      flush(output);
      return Uint8Array.from(output);
    },
  };
}

export function emptyKeywordSet(name: string): KeywordSet {
  return { id: crypto.randomUUID(), name, enabled: true, rules: [] };
}
