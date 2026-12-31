import { regexSafetyError, type KeywordRule } from "./highlight";

/**
 * Reads a keyword-list `.ini` profile into a Sungrazer SSH keyword set.
 *
 * The file is an INI profile: `D:"Match Case"` and `D:"Regex Line Mode"` are
 * dwords, `S:"List Name"` is the display name, and `Z:"Keyword List V3"`
 * carries a hex record count followed by that many comma-separated records.
 * Each record is `"pattern",colour,flags,mask`; the colour is a Win32
 * COLORREF (`0x00BBGGRR`), bit 0 of `flags` marks a regular expression, and
 * bits 1-4 of `flags`, when set in `mask`, turn bold, reverse video,
 * underline, and blink on for that keyword. Older V2 lists omit the mask.
 *
 * Records that this app cannot render (empty, longer than the format's
 * 2048-character limit, not a valid JavaScript regular expression, or a
 * regular expression that can backtrack catastrophically) are skipped and
 * counted so the caller can report them.
 */

/** The profile format rejects keywords longer than 0x801 characters. */
const patternLimit = 2048;
const recordLimit = 500;
const fileLimit = 1024 * 1024;

export interface KeywordIniList {
  name: string;
  matchCase: boolean;
  regexLineMode: boolean;
  rules: KeywordRule[];
  skipped: number;
}

function clean(value: string) {
  return value.replace(/[\u0000-\u001f\u007f]/g, "").trim();
}

function clamp(value: string, limit: number) {
  const characters = [...value];
  return characters.length > limit ? characters.slice(0, limit).join("") : value;
}

/** Win32 COLORREF stores blue in the high byte and red in the low byte. */
export function colorRefToHex(value: number) {
  const red = value & 0xff;
  const green = (value >>> 8) & 0xff;
  const blue = (value >>> 16) & 0xff;
  return `#${[red, green, blue].map((part) => part.toString(16).padStart(2, "0")).join("")}`;
}

function hexToColorRef(color: string) {
  const value = Number.parseInt(color.slice(1), 16);
  const red = (value >>> 16) & 0xff;
  const green = (value >>> 8) & 0xff;
  const blue = value & 0xff;
  return ((blue << 16) | (green << 8) | red) >>> 0;
}

function hex8(value: number) {
  return (value >>> 0).toString(16).padStart(8, "0");
}

/** A run of backslashes directly before a quote or the closing quote cannot be quoted safely. */
function backslashRunBefore(pattern: string, index: number) {
  let count = 0;
  for (let at = index - 1; at >= 0 && pattern[at] === "\\"; at -= 1) count += 1;
  return count;
}

function quotePattern(pattern: string, label: string) {
  if (pattern.includes("\r") || pattern.includes("\n")) {
    throw new Error(`${label} cannot contain line breaks.`);
  }
  if (pattern !== pattern.trim()) {
    throw new Error(`${label} starts or ends with whitespace that the .ini format would trim.`);
  }
  for (let index = 0; index < pattern.length; index += 1) {
    if (pattern[index] !== "\"") continue;
    if (backslashRunBefore(pattern, index) % 2 === 1) {
      throw new Error(`${label} has a backslash before a quote that the .ini escape rules cannot carry.`);
    }
  }
  if (backslashRunBefore(pattern, pattern.length) % 2 === 1) {
    throw new Error(`${label} ends with a backslash that the .ini escape rules cannot carry.`);
  }
  // INI quoted values carry an embedded quote by doubling it, so backslashes
  // stay literal and cannot change where the record's quoted field ends.
  return pattern.replace(/"/g, '""');
}

/**
 * Writes a keyword set as a V3 `.ini` profile that {@link parseKeywordIni} reads
 * back identically. Rules the format cannot represent exactly are refused with
 * an error instead of being dropped or silently changed.
 */
export function formatKeywordIni(name: string, rules: KeywordRule[]): string {
  if (!rules.length) throw new Error("Add at least one keyword before exporting.");
  if (rules.length > recordLimit) throw new Error(`Export at most ${recordLimit} keywords.`);
  if (rules.some((rule) => rule.caseSensitive) && rules.some((rule) => !rule.caseSensitive)) {
    throw new Error("Keyword list .ini files share one Match Case setting; export case-sensitive and case-insensitive rules in separate sets.");
  }
  const records: string[] = [];
  for (const [index, rule] of rules.entries()) {
    const label = `Keyword ${index + 1}`;
    if (!rule.pattern.trim()) throw new Error(`${label} is blank.`);
    if (rule.pattern.length > patternLimit) {
      throw new Error(`${label} is longer than ${patternLimit} characters.`);
    }
    if (!colorPattern.test(rule.color)) {
      throw new Error(`${label} needs a #rrggbb colour to export.`);
    }
    if (rule.regex) {
      if (stripRegexComments(rule.pattern) !== rule.pattern) {
        throw new Error(`${label} uses regular-expression comments that this app strips on import.`);
      }
      const unsafe = regexSafetyError(rule.pattern);
      if (unsafe) throw new Error(`${label} uses an unsafe regular expression: ${unsafe}`);
      try {
        new RegExp(rule.pattern);
      } catch {
        throw new Error(`${label} is not a valid regular expression.`);
      }
    }
    const flags = (rule.regex ? 1 : 0)
      | (rule.bold ? 2 : 0)
      | (rule.reverse ? 4 : 0)
      | (rule.underline ? 8 : 0)
      | (rule.blink ? 16 : 0);
    records.push(` "${quotePattern(rule.pattern, label)}",${hex8(hexToColorRef(rule.color))},${hex8(flags)},${hex8(flags)}`);
  }
  const label = clamp(clean(name), 60) || "Keyword set";
  const text = [
    `D:"Match Case"=${hex8(rules.every((rule) => rule.caseSensitive) ? 1 : 0)}`,
    `D:"Regex Line Mode"=${hex8(0)}`,
    `S:"List Name"=${label}`,
    `Z:"Keyword List V3"=${hex8(records.length)}`,
    ...records,
  ].join("\r\n");
  if (text.length > fileLimit) throw new Error("Choose a keyword list under 1 MB; export fewer or shorter keywords.");
  return text;
}

const colorPattern = /^#[0-9a-f]{6}$/i;

/** The profile's regex dialect accepts `(?#comment)` groups; JavaScript does not. */
export function stripRegexComments(pattern: string) {
  return pattern.replace(/\(\?#[^)]*\)/g, "");
}

function hexValue(token: string) {
  return /^[0-9a-f]{1,8}$/i.test(token) ? Number.parseInt(token, 16) : Number.NaN;
}

/**
 * Split `"pattern",a,b,c` into its fields. The quoted pattern may contain
 * commas, doubled quotes, and backslash escapes, so it cannot be split on
 * commas directly.
 */
export function splitKeywordRecord(line: string): string[] | null {
  const start = line.indexOf("\"");
  if (start < 0) return null;
  let pattern = "";
  let index = start + 1;
  let closed = false;
  while (index < line.length) {
    const character = line[index];
    if (character === "\\" && index + 1 < line.length) {
      const next = line[index + 1];
      if (next === "\"") pattern += "\"";
      else pattern += character + next;
      index += 2;
      continue;
    }
    if (character === "\"") {
      if (line[index + 1] === "\"") {
        pattern += "\"";
        index += 2;
        continue;
      }
      index += 1;
      closed = true;
      break;
    }
    pattern += character;
    index += 1;
  }
  if (!closed) return null;
  const rest = line.slice(index).split(",").map((token) => token.trim());
  if (rest[0] === "") rest.shift();
  if (!rest.length) return null;
  return [pattern, ...rest];
}

function numericFields(fields: string[], expected: number) {
  if (fields.length < expected) return null;
  const values = fields.slice(0, expected).map(hexValue);
  return values.every(Number.isFinite) ? values : null;
}

function ruleFromRecord(pattern: string, color: number, flags: number, mask: number | null, matchCase: boolean, regexLineMode: boolean, skipped: { count: number }): KeywordRule | null {
  const trimmed = pattern.trim();
  if (!trimmed || trimmed.length > patternLimit) {
    skipped.count += 1;
    return null;
  }
  const regex = regexLineMode || (flags & 1) !== 0;
  const source = regex ? stripRegexComments(trimmed) : trimmed;
  if (!source) {
    skipped.count += 1;
    return null;
  }
  if (regex) {
    if (regexSafetyError(source)) {
      skipped.count += 1;
      return null;
    }
    try {
      new RegExp(source);
    } catch {
      skipped.count += 1;
      return null;
    }
  }
  return {
    pattern: source,
    color: colorRefToHex(color),
    bold: mask !== null && (mask & 2) !== 0 && (flags & 2) !== 0,
    reverse: mask !== null && (mask & 4) !== 0 && (flags & 4) !== 0,
    underline: mask !== null && (mask & 8) !== 0 && (flags & 8) !== 0,
    blink: mask !== null && (mask & 16) !== 0 && (flags & 16) !== 0,
    caseSensitive: matchCase,
    regex,
  };
}

export function parseKeywordIni(text: string, fileName = ""): KeywordIniList {
  if (text.length > fileLimit) throw new Error("Choose a keyword list .ini file under 1 MB.");
  const source = text.replace(/^\uFEFF/, "");
  const lines = source.split(/\r?\n/);
  let name = clamp(clean(fileName.replace(/^.*[\\/]/, "").replace(/\.ini$/i, "")), 60);
  let matchCase = false;
  let regexLineMode = false;
  let version = 3;
  let recordStart = -1;
  let recordCount = 0;

  for (const [index, line] of lines.entries()) {
    const match = /^([A-Za-z]):"([^"]+)"=(.*)$/.exec(line);
    if (!match) continue;
    const [, type, key, raw] = match;
    const value = raw.trim();
    if (type === "S" && key === "List Name") {
      const label = clamp(clean(value), 60);
      if (label) name = label;
      continue;
    }
    if (type === "D" || type === "B") {
      const parsed = hexValue(value);
      if (!Number.isFinite(parsed)) continue;
      if (key === "Match Case") matchCase = parsed !== 0;
      else if (key === "Regex Line Mode") regexLineMode = parsed !== 0;
      continue;
    }
    if (type === "Z" && (key === "Keyword List V3" || key === "Keyword List V2" || key === "Keyword List")) {
      if (recordStart >= 0 && version === 3) continue;
      const parsed = hexValue(value);
      if (!Number.isFinite(parsed) || parsed < 0 || parsed > recordLimit) {
        throw new Error(`This keyword file declares ${parsed} records; import at most ${recordLimit}.`);
      }
      version = key === "Keyword List V3" ? 3 : 2;
      recordStart = index + 1;
      recordCount = parsed;
      if (version === 3) break;
    }
  }

  if (recordStart < 0) throw new Error("Choose a keyword list .ini file.");
  if (!recordCount) throw new Error("This keyword file has no keywords.");
  if (!name) name = "Imported keywords";

  const rules: KeywordRule[] = [];
  const skipped = { count: 0 };
  let consumed = 0;
  for (let index = recordStart; index < lines.length && consumed < recordCount; index += 1) {
    const raw = lines[index].trim();
    if (!raw) continue;
    // Once the announced records are consumed, ignore trailing keys.
    if (!raw.startsWith("\"") && !lines[index].startsWith(" ")) break;
    const fields = splitKeywordRecord(lines[index]);
    if (!fields) {
      skipped.count += 1;
      consumed += 1;
      continue;
    }
    consumed += 1;
    const numbers = numericFields(fields.slice(1), version === 3 ? 3 : 2);
    if (!numbers || !Number.isFinite(numbers[0])) {
      skipped.count += 1;
      continue;
    }
    const [color, flags, mask] = numbers;
    const rule = ruleFromRecord(fields[0], color, flags, version === 3 ? mask : null, matchCase, regexLineMode, skipped);
    if (rule) rules.push(rule);
  }

  if (!rules.length) throw new Error("This keyword file has no usable keywords for this app.");
  return { name, matchCase, regexLineMode, rules, skipped: skipped.count };
}
