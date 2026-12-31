import type { KeywordChoice } from "./device-library";
import type { KeywordSet } from "./highlight";

/**
 * Passive vendor detection for keyword highlighting.
 *
 * A detector accumulates only the early printable output of one session (the
 * SSH banner, login banner, and startup identifiers). It never sends input and
 * holds no shared state, so nothing crosses sessions. When {@link KeywordDetector.choice}
 * runs, it derives vendor tokens from each candidate set's name and optional
 * `detectionTerms`, then looks for whole-token matches in a strong banner or
 * software-identifier context. A single clear winner selects that set plus the
 * global sets; no match or any ambiguity falls back to the global default.
 *
 * Vendor names are never listed here: the vocabulary comes entirely from the
 * keyword sets passed in.
 */

/** A keyword set that may optionally name extra literal detection terms. */
export type DetectionKeywordSet = KeywordSet & { detectionTerms?: string[] };

/** Normalized banner text kept for one session. */
const OBSERVATION_BYTE_LIMIT = 32 * 1024;
const MAX_LINE_LENGTH = 512;
const MAX_STORED_LINES = 256;
const MAX_STORED_CHARS = 16 * 1024;
const MAX_TERMS_PER_SET = 24;
const MAX_SOFTWARE_LINES = 8;
const MAX_TERM_LENGTH = 64;
const MAX_SCORE_PER_SET = 12;
const MIN_SCORE = 2;

/** Words too generic to identify a vendor on their own. */
const GENERIC_NAME_WORDS = new Set([
  "os", "system", "systems", "software", "firmware", "kernel", "runtime",
  "router", "routers", "switch", "switches", "gateway", "gateways", "firewall",
  "firewalls", "appliance", "appliances", "device", "devices", "network",
  "networks", "networking", "platform", "platforms", "series", "family",
  "version", "versions", "release", "releases", "image", "images", "build",
  "keyword", "keywords", "list", "lists", "profile", "profiles", "rule",
  "rules", "set", "sets", "config", "configuration", "default", "defaults",
  "custom", "global", "vendor", "vendors", "highlight", "highlighting",
  "alert", "alerts", "error", "errors", "warning", "warnings", "log", "logs",
  "the", "and", "of", "for", "to", "my", "new", "old", "basic", "standard",
  "advanced", "test", "sample", "demo", "inc", "ltd", "llc", "corp",
  "corporation", "company", "access", "server", "servers", "client", "clients",
]);

/** Unit words allowed around a product name on a standalone heading line. */
const HEADING_WORDS = new Set([
  "os", "system", "systems", "software", "firmware", "kernel", "runtime",
  "router", "routers", "switch", "switches", "gateway", "gateways", "firewall",
  "firewalls", "appliance", "appliances", "device", "devices", "network",
  "networks", "networking", "platform", "platforms", "series", "family",
  "version", "versions", "release", "releases", "the", "a", "an",
]);

/** Generic banner phrases, independent of any vendor vocabulary. */
const STRONG_BANNER_CUE =
  /\b(?:welcome\s+to|welcome|copyright|banner|booting|boot|initializing|initialized|operating\s+system|powered\s+by|firmware\s+version|software\s+version|system\s+software)\b/;
const WEAK_BANNER_CUE =
  /\b(?:version|release|software|firmware|system|image|build|built|running|ready|kernel|platform|product)\b/;

/** A version-like token directly after a product name. */
const VERSION_AFTER = /^[^a-z0-9]*(?:(?:release|version|ver|v)\s*)?\d+(?:\.\d+)+/;
const VERSION_WORD_AFTER = /^[^a-z0-9]*(?:release|version|ver|v)\s*\d+/;

const COMMAND_VERB =
  /^(?:show|display|get|set|cat|less|more|grep|egrep|fgrep|find|ls|dir|ping|traceroute|ssh|scp|sftp|curl|wget|echo|printf|tail|head|vi|vim|nano|edit|configure|config|commit|run|exec|python|python3|node|sudo|do|request|monitor|debug|hostname|uname)\b/;
const PROMPT_ECHO = /\$\s|#\s/;
const LOGIN_LINE = /\b(?:login|password)\s*:\s*$/;

type EscapeState = "text" | "esc" | "csi" | "string" | "stringEsc";

function isAsciiLetterOrDigit(ch: string): boolean {
  return (ch >= "a" && ch <= "z") || (ch >= "0" && ch <= "9");
}

function isIdentifierChar(ch: string): boolean {
  return (
    isAsciiLetterOrDigit(ch) ||
    ch === "_" ||
    ch === "@" ||
    ch === "/" ||
    ch === "\\" ||
    ch === "-" ||
    ch === ":" ||
    ch === "<" ||
    ch === ">"
  );
}

/**
 * A match may touch only separators or decorative punctuation. Hostnames,
 * paths, options, prompts, and dot-separated identifiers are rejected; a
 * sentence-ending period is allowed.
 */
function hasCleanBoundaries(line: string, start: number, end: number): boolean {
  if (start > 0) {
    const before = line[start - 1];
    if (isIdentifierChar(before) || before === ".") return false;
  }
  if (end < line.length) {
    const after = line[end];
    if (isIdentifierChar(after)) return false;
    if (after === "." && end + 1 < line.length && isAsciiLetterOrDigit(line[end + 1])) {
      return false;
    }
  }
  return true;
}

function normalizeLine(raw: string): string {
  return raw.toLowerCase().replace(/\s+/g, " ").trim();
}

function looksLikeCommandOrPrompt(line: string): boolean {
  if (PROMPT_ECHO.test(line)) return true;
  if (COMMAND_VERB.test(line)) return true;
  if (LOGIN_LINE.test(line)) return true;
  return false;
}

function hasVersionAfter(line: string, from: number): boolean {
  const tail = line.slice(from, from + 64);
  return VERSION_AFTER.test(tail) || VERSION_WORD_AFTER.test(tail);
}

function isHeadingLine(line: string, term: string): boolean {
  const words = line.replace(/[^a-z0-9]+/g, " ").trim().split(" ").filter(Boolean);
  if (words.length === 0 || words.length > 8) return false;
  const termWords = term.replace(/[^a-z0-9]+/g, " ").trim().split(" ").filter(Boolean);
  if (termWords.length === 0) return false;
  for (const word of termWords) {
    if (!words.includes(word)) return false;
  }
  for (const word of words) {
    if (!termWords.includes(word) && !HEADING_WORDS.has(word)) return false;
  }
  return true;
}

function scoreOccurrence(line: string, term: string, end: number): number {
  let score = 0;
  if (STRONG_BANNER_CUE.test(line)) score += 2;
  else if (WEAK_BANNER_CUE.test(line)) score += 1;
  if (hasVersionAfter(line, end)) score += 2;
  if (isHeadingLine(line, term)) score += 2;
  return score;
}

/** Highest banner-context score for one literal term on one normalized line. */
function scoreTermOnLine(line: string, term: string): number {
  if (term.length > line.length) return 0;
  let best = 0;
  let from = 0;
  while (from <= line.length - term.length) {
    const index = line.indexOf(term, from);
    if (index < 0) break;
    from = index + 1;
    const end = index + term.length;
    if (!hasCleanBoundaries(line, index, end)) continue;
    const score = scoreOccurrence(line, term, end);
    if (score > best) best = score;
  }
  return best;
}

function nameWords(normalized: string): string[] {
  return normalized.split(/[^a-z0-9]+/).filter(Boolean);
}

/** Derives literal, whole-token detection terms from a set's own metadata. */
function detectionTermsFor(set: KeywordSet): string[] {
  const rawName = typeof set.name === "string" ? set.name : "";
  const terms = new Set<string>();
  const add = (value: string) => {
    if (terms.size >= MAX_TERMS_PER_SET) return;
    if (value.length > MAX_TERM_LENGTH) return;
    terms.add(value);
  };

  const whole = normalizeLine(rawName);
  if (whole.length >= 3 && /[a-z]/.test(whole)) {
    const words = nameWords(whole);
    if (words.some((word) => !GENERIC_NAME_WORDS.has(word) && /[a-z]/.test(word))) {
      add(whole);
    }
  }
  for (const word of nameWords(whole)) {
    if (word.length < 3 || !/[a-z]/.test(word)) continue;
    if (GENERIC_NAME_WORDS.has(word)) continue;
    add(word);
  }

  const extra = (set as DetectionKeywordSet).detectionTerms;
  if (Array.isArray(extra)) {
    for (const candidate of extra) {
      if (typeof candidate !== "string") continue;
      const cleaned = candidate
        .replace(/[\u0000-\u001f\u007f]/g, "")
        .toLowerCase()
        .replace(/\s+/g, " ")
        .trim();
      if (cleaned.length < 2 || cleaned.length > MAX_TERM_LENGTH) continue;
      if (!/[a-z0-9]/.test(cleaned)) continue;
      add(cleaned);
    }
  }

  return [...terms];
}

/**
 * Passive per-session detector. Construct one per terminal session; feed it
 * incoming output chunks with {@link observe} (and, separately, the SSH
 * software string with {@link observeSoftware}), then ask {@link choice} for
 * the keyword selection to apply.
 */
export class KeywordDetector {
  private readonly decoder = new TextDecoder("utf-8", { fatal: false });
  private readonly lines: string[] = [];
  private readonly softwareLines: string[] = [];
  private storedSoftwareChars = 0;
  private storedChars = 0;
  private bytesFed = 0;
  private closed = false;
  private current = "";
  private overflow = false;
  private atLineStart = false;
  private escape: EscapeState = "text";

  /**
   * Records one incoming terminal-output chunk. Only the first bounded window
   * of each session is examined; later chunks are ignored.
   */
  observe(chunk: Uint8Array): void {
    if (!(chunk instanceof Uint8Array) || chunk.length === 0 || this.closed) return;
    const remaining = OBSERVATION_BYTE_LIMIT - this.bytesFed;
    if (remaining <= 0) {
      this.closed = true;
      return;
    }
    const truncated = chunk.length > remaining;
    const slice = truncated ? chunk.subarray(0, remaining) : chunk;
    this.bytesFed += slice.length;
    const text = this.decoder.decode(slice, { stream: true });
    for (const ch of text) this.consume(ch);
    if (this.bytesFed >= OBSERVATION_BYTE_LIMIT) {
      this.closed = true;
      if (truncated) {
        // The cut could split a token, so drop the unfinished line and escape state.
        this.current = "";
        this.overflow = false;
        this.atLineStart = false;
        this.escape = "text";
      }
    }
  }

  /**
   * Records the software string from an SSH version exchange (for example
   * `ExampleOS_7.2` or `SSH-2.0-ExampleOS_7.2`). It is parsed and normalized
   * independently of the byte window and stride, so it still counts when it
   * arrives after the early-output window has closed. Raw input is not kept.
   */
  observeSoftware(software: string): void {
    if (typeof software !== "string" || software.length === 0) return;
    const bounded = software.slice(0, MAX_LINE_LENGTH);
    const printable = bounded
      .replace(/\u001b\][^\u0007]*(?:\u0007|\u001b\\)/g, " ")
      .replace(/\u001b\[[0-?]*[ -/]*[@-~]/g, " ")
      .replace(/[\u0000-\u001f\u007f]/g, " ");
    const withoutProtocol = printable.replace(/^\s*ssh-\d+(?:\.\d+)*[\s-]+/i, "");
    const normalized = normalizeLine(
      withoutProtocol.replace(/[^a-zA-Z0-9.]+/g, " "),
    );
    this.storeSoftwareLine(normalized);
  }

  /**
   * Returns `{ ids: [winner], includeGlobal: true }` when exactly one candidate
   * set is clearly identified, otherwise `"global"`.
   *
   * @remarks Treat `sets` as immutable. After the observation window closes,
   * results are cached by `sets` array identity and software-line count, so
   * callers that edit a set's name or detection terms must pass a new array.
   */
  choice(sets: readonly KeywordSet[]): KeywordChoice {
    // Editing names or aliases replaces the store array. Once startup ends,
    // only a new array or a late SSH identifier can change the result.
    if (!this.closed) return this.match(sets);
    if (this.cached?.sets === sets && this.cached.count === this.softwareLines.length) return this.cached.result;
    const result = this.match(sets);
    this.cached = { sets, count: this.softwareLines.length, result };
    return result;
  }

  private cached?: { sets: readonly KeywordSet[]; count: number; result: KeywordChoice };

  private match(sets: readonly KeywordSet[]): KeywordChoice {
    if (!Array.isArray(sets) || sets.length === 0) return "global";

    const bannerLines = [...this.lines];
    if (this.current && !this.overflow) {
      const pending = normalizeLine(this.current);
      if (pending) bannerLines.push(pending);
    }
    if (bannerLines.length === 0 && this.softwareLines.length === 0) return "global";

    const scores = new Map<string, number>();
    const order: string[] = [];
    for (const set of sets) {
      if (!set || typeof set.id !== "string" || !set.id) continue;
      const terms = detectionTermsFor(set);
      if (terms.length === 0) continue;

      let score = 0;
      // Command/prompt filtering applies only to terminal output. Software
      // identifiers come from the SSH version exchange and may start with a
      // command verb, so they are scored without that filter.
      const consider = (line: string): boolean => {
        let best = 0;
        for (const term of terms) {
          const value = scoreTermOnLine(line, term);
          if (value > best) best = value;
        }
        score += best;
        if (score >= MAX_SCORE_PER_SET) {
          score = MAX_SCORE_PER_SET;
          return true;
        }
        return false;
      };
      let capped = false;
      for (const line of bannerLines) {
        if (looksLikeCommandOrPrompt(line)) continue;
        if (consider(line)) {
          capped = true;
          break;
        }
      }
      if (!capped) {
        for (const line of this.softwareLines) {
          if (consider(line)) break;
        }
      }
      if (score <= 0) continue;
      if (!scores.has(set.id)) order.push(set.id);
      const previous = scores.get(set.id) ?? 0;
      scores.set(set.id, Math.max(previous, score));
    }

    let winner: string | null = null;
    let winnerScore = 0;
    let tied = false;
    for (const id of order) {
      const score = scores.get(id) ?? 0;
      if (score > winnerScore) {
        winner = id;
        winnerScore = score;
        tied = false;
      } else if (score === winnerScore) {
        tied = true;
      }
    }
    if (!winner || winnerScore < MIN_SCORE || tied) return "global";
    return { ids: [winner], includeGlobal: true };
  }

  private consume(ch: string): void {
    switch (this.escape) {
      case "text":
        if (ch === "\u001b") {
          this.escape = "esc";
          return;
        }
        if (ch === "\n") {
          this.finishLine();
          return;
        }
        if (ch === "\r") {
          // A carriage return rewinds to column 0; a following newline keeps
          // the line for CRLF, while new text overwrites the old line.
          this.atLineStart = true;
          return;
        }
        if (ch === "\b") {
          this.atLineStart = false;
          if (!this.overflow) this.current = this.current.slice(0, -1);
          return;
        }
        if (ch < " " || ch === "\u007f") return;
        if (this.atLineStart) {
          this.atLineStart = false;
          this.current = "";
          this.overflow = false;
        }
        if (this.overflow) return;
        if (this.current.length >= MAX_LINE_LENGTH) {
          this.overflow = true;
          return;
        }
        this.current += ch;
        return;
      case "esc":
        if (ch === "[") {
          this.escape = "csi";
        } else if (ch === "]" || ch === "P" || ch === "^" || ch === "_" || ch === "X") {
          this.escape = "string";
        } else if (ch >= " " && ch <= "/") {
          // Intermediate byte of a multi-byte escape; keep waiting for the final.
        } else {
          this.escape = "text";
        }
        return;
      case "csi":
        if (ch >= "@" && ch <= "~") this.escape = "text";
        return;
      case "string":
        if (ch === "\u0007") this.escape = "text";
        else if (ch === "\u001b") this.escape = "stringEsc";
        return;
      case "stringEsc":
        if (ch === "\\") this.escape = "text";
        else if (ch !== "\u001b") this.escape = "string";
        return;
    }
  }

  private finishLine(): void {
    if (!this.overflow) {
      const normalized = normalizeLine(this.current);
      this.storeLine(normalized);
    }
    this.current = "";
    this.overflow = false;
    this.atLineStart = false;
  }

  private storeLine(normalized: string): void {
    if (!normalized) return;
    if (this.lines.length >= MAX_STORED_LINES) return;
    if (this.storedChars + normalized.length > MAX_STORED_CHARS) return;
    this.lines.push(normalized);
    this.storedChars += normalized.length;
  }

  /** Software identifiers have their own small budget so a loud banner cannot crowd them out. */
  private storeSoftwareLine(normalized: string): void {
    if (!normalized) return;
    if (this.softwareLines.length >= MAX_SOFTWARE_LINES) return;
    if (this.storedSoftwareChars + normalized.length > MAX_LINE_LENGTH * 2) return;
    this.softwareLines.push(normalized);
    this.storedSoftwareChars += normalized.length;
  }
}
