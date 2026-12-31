import type { KeywordSet } from "./highlight";
import { parseKeywordIni } from "./keyword-ini";

/**
 * Built-in keyword highlighting profiles bundled with the app.
 *
 * The `.ini` files live in `./keyword-defaults/` and are read through the
 * same import path as user-imported profiles. This module only describes the
 * stable identity and detection aliases of each bundled vendor profile; the
 * rules themselves always come from those files.
 */

export interface BuiltInKeywordProfile {
  /** Stable id so edits to a bundled set survive reloads and sync. */
  id: string;
  /** Display name and expected `.ini` file stem. */
  name: string;
  /** Literal vendor/OS identifiers used for automatic selection. */
  aliases: readonly string[];
}

export const builtInKeywordProfiles: readonly BuiltInKeywordProfile[] = [
  { id: "builtin-juniper", name: "Juniper", aliases: ["Junos", "Junos OS"] },
  {
    id: "builtin-nokia",
    name: "Nokia",
    aliases: ["SR OS", "TiMOS", "SR Linux", "SR-OS", "SR-Linux"],
  },
  { id: "builtin-adtran", name: "Adtran", aliases: ["AOS", "ADTRAN OS"] },
  {
    id: "builtin-cisco",
    name: "Cisco",
    aliases: ["IOS", "IOS XE", "IOS-XE", "NX-OS", "IOS XR", "IOS-XR"],
  },
  { id: "builtin-arista", name: "Arista", aliases: ["EOS"] },
];

const bundledSources = import.meta.glob<string>("./keyword-defaults/*.ini", {
  eager: true,
  query: "?raw",
  import: "default",
});

/** Basename without folders or the final extension, lower-cased. */
function sourceStem(path: string) {
  const base = path.split(/[\\/]/).pop() ?? "";
  const dot = base.lastIndexOf(".");
  return (dot > 0 ? base.slice(0, dot) : base).trim().toLowerCase();
}

function uniqueTerms(values: readonly string[]): string[] {
  const terms: string[] = [];
  const seen = new Set<string>();
  for (const raw of values) {
    const term = raw.trim();
    if (!term) continue;
    const key = term.toLowerCase();
    if (seen.has(key)) continue;
    seen.add(key);
    terms.push(term);
  }
  return terms;
}

/**
 * Parse bundled `.ini` text into keyword sets. Sources are injectable so tests
 * can supply a neutral sample without depending on the shipped profiles.
 */
export function createBuiltInKeywordSets(sources: Record<string, string>): KeywordSet[] {
  const byStem = new Map<string, string>();
  for (const [path, text] of Object.entries(sources)) {
    const stem = sourceStem(path);
    if (!byStem.has(stem)) byStem.set(stem, text);
  }
  const sets: KeywordSet[] = [];
  for (const profile of builtInKeywordProfiles) {
    const text = byStem.get(profile.name.toLowerCase());
    if (typeof text !== "string") continue;
    const parsed = parseKeywordIni(text, `${profile.name}.ini`);
    sets.push({
      id: profile.id,
      name: profile.name,
      enabled: false,
      rules: parsed.rules,
      detectionTerms: uniqueTerms(profile.aliases),
    });
  }
  return sets;
}

let cachedBundled: KeywordSet[] | null = null;

/** Bundled defaults from the shipped `.ini` files, parsed once per session. */
export function builtInKeywordSets(): KeywordSet[] {
  if (!cachedBundled) cachedBundled = createBuiltInKeywordSets(bundledSources);
  return cachedBundled;
}

function normalizedWords(value: string): string[] {
  return value
    .replace(/[^a-z0-9]+/gi, " ")
    .trim()
    .toLowerCase()
    .split(/\s+/)
    .filter(Boolean);
}

function identityValues(set: KeywordSet): string[] {
  const values: string[] = [];
  if (typeof set.name === "string") values.push(set.name);
  if (Array.isArray(set.detectionTerms)) {
    for (const term of set.detectionTerms) {
      if (typeof term === "string") values.push(term);
    }
  }
  return values
    .map((value) => value.trim().replace(/\s+/g, " ").toLowerCase())
    .filter(Boolean);
}

function containsPhrase(words: readonly string[], phrase: readonly string[]): boolean {
  if (phrase.length === 0 || phrase.length > words.length) return false;
  for (let start = 0; start <= words.length - phrase.length; start += 1) {
    if (phrase.every((word, offset) => words[start + offset] === word)) return true;
  }
  return false;
}

/**
 * Append defaults that the store does not already contain or represent.
 * Existing sets (including edited bundled sets and user aliases) are never
 * overwritten, and defaults are never globally enabled.
 */
export function mergeBuiltInKeywordSets(
  sets: readonly KeywordSet[],
  defaults: readonly KeywordSet[],
): KeywordSet[] {
  const existingIds = new Set<string>();
  const existingSets: string[][] = [];
  for (const set of sets) {
    if (typeof set.id === "string") existingIds.add(set.id);
    for (const value of identityValues(set)) existingSets.push(normalizedWords(value));
  }
  const matchesExisting = (value: string) => {
    const phrase = normalizedWords(value);
    return phrase.length > 0 && existingSets.some((words) => containsPhrase(words, phrase));
  };
  const merged = [...sets];
  for (const fallback of defaults) {
    if (existingIds.has(fallback.id)) continue;
    const tokens = [fallback.name, ...(fallback.detectionTerms ?? [])];
    if (tokens.some(matchesExisting)) continue;
    merged.push({ ...fallback, enabled: false, rules: [...fallback.rules] });
    existingIds.add(fallback.id);
    for (const value of identityValues(fallback)) existingSets.push(normalizedWords(value));
  }
  return merged;
}

/** Version of the bundled-defaults merge, stored alongside the keyword sets. */
export const KEYWORD_DEFAULTS_VERSION = 1;
const KEYWORD_STORE_VERSION = 2;

export interface ParsedKeywordStore {
  sets: KeywordSet[];
  /** Version of the bundled defaults already merged into this store. */
  defaultsVersion: number;
}

function validSets(value: unknown): KeywordSet[] {
  if (!Array.isArray(value)) return [];
  return value.filter(
    (set): set is KeywordSet =>
      Boolean(set) && typeof (set as KeywordSet).name === "string" && Array.isArray((set as KeywordSet).rules),
  );
}

/**
 * Reads either the current object envelope or the legacy bare array. A legacy
 * store or a missing store reports no defaults version so defaults are merged
 * in memory without writing to storage.
 */
export function parseKeywordStore(raw: string | null): ParsedKeywordStore {
  if (raw === null) return { sets: [], defaultsVersion: 0 };
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    return { sets: [], defaultsVersion: 0 };
  }
  if (Array.isArray(parsed)) return { sets: validSets(parsed), defaultsVersion: 0 };
  if (typeof parsed === "object" && parsed !== null) {
    const data = parsed as Record<string, unknown>;
    if (Array.isArray(data.sets)) {
      return {
        sets: validSets(data.sets),
        defaultsVersion: typeof data.defaultsVersion === "number" ? data.defaultsVersion : 0,
      };
    }
  }
  return { sets: [], defaultsVersion: 0 };
}

/** Serializes the keyword sets with the defaults sentinel so it syncs with them. */
export function formatKeywordStore(sets: KeywordSet[], defaultsVersion = KEYWORD_DEFAULTS_VERSION): string {
  return JSON.stringify({
    version: KEYWORD_STORE_VERSION,
    defaultsVersion,
    sets,
  });
}
