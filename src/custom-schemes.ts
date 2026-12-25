/**
 * Pure module: custom colour schemes — import, edit, validate, and resolve.
 *
 * Supports iTerm2 `.itermcolors` XML plists (regex-parsed, no DOM), Windows
 * Terminal scheme JSON, plain ANSI-slot JSON, and this app's share format.
 * Importers complete every colour slot from a matching built-in base and
 * reject malformed colours with a clear message instead of half-applying.
 */
import type { ITheme } from "@xterm/xterm";
import { ansiSlots, colourSchemes, SYSTEM_SCHEME, themeSlots, type ColourScheme } from "./terminal-schemes";

export interface CustomScheme {
  id: string;
  name: string;
  theme: ITheme;
}

export interface ParsedScheme {
  name: string;
  theme: ITheme;
}

export const CUSTOM_SCHEME_PREFIX = "custom-";
export const MAX_CUSTOM_SCHEMES = 100;
export const MAX_SCHEME_NAME = 80;

/** Slots the per-slot editor exposes. */
export const EDITABLE_SLOTS = ["foreground", "background", "cursor", "cursorAccent", "selectionBackground", "selectionForeground", ...ansiSlots] as const;
export type EditableSlot = (typeof EDITABLE_SLOTS)[number];

const allSlots = [...themeSlots, ...ansiSlots] as const;

function normaliseHex(value: unknown, label: string): string {
  if (typeof value !== "string") throw new Error(`Invalid colour for "${label}": expected a hex colour.`);
  const trimmed = value.trim().toLowerCase();
  const short = trimmed.match(/^#([0-9a-f]{3})$/);
  if (short) return `#${short[1].split("").map((digit) => digit + digit).join("")}`;
  if (/^#[0-9a-f]{6}$/.test(trimmed)) return trimmed;
  throw new Error(`Invalid colour for "${label}": "${String(value)}".`);
}

function luminance(hex: string): number {
  const digits = hex.slice(1);
  const channel = (offset: number): number => {
    const value = parseInt(digits.slice(offset, offset + 2), 16) / 255;
    return value <= 0.03928 ? value / 12.92 : Math.pow((value + 0.055) / 1.055, 2.4);
  };
  return 0.2126 * channel(0) + 0.7152 * channel(2) + 0.0722 * channel(4);
}

/** The bundled palette (dark or light) that best matches a scheme background. */
export function baseThemeFor(background?: string): ITheme {
  if (!background) return colourSchemes.dark.theme;
  try {
    return luminance(normaliseHex(background, "background")) > 0.4
      ? colourSchemes.light.theme
      : colourSchemes.dark.theme;
  } catch {
    return colourSchemes.dark.theme;
  }
}

/** Validate the given slots and fill every missing one from the matching base. */
export function completeTheme(input: Record<string, unknown>): ITheme {
  const colours: Record<string, string> = {};
  for (const [key, raw] of Object.entries(input)) {
    if (!(allSlots as readonly string[]).includes(key)) throw new Error(`Unknown colour slot "${key}".`);
    colours[key] = normaliseHex(raw, key);
  }
  const base = baseThemeFor(colours.background);
  return { ...base, ...colours } as ITheme;
}

const itermSlots: Record<string, string> = {
  "Ansi 0 Color": "black",
  "Ansi 1 Color": "red",
  "Ansi 2 Color": "green",
  "Ansi 3 Color": "yellow",
  "Ansi 4 Color": "blue",
  "Ansi 5 Color": "magenta",
  "Ansi 6 Color": "cyan",
  "Ansi 7 Color": "white",
  "Ansi 8 Color": "brightBlack",
  "Ansi 9 Color": "brightRed",
  "Ansi 10 Color": "brightGreen",
  "Ansi 11 Color": "brightYellow",
  "Ansi 12 Color": "brightBlue",
  "Ansi 13 Color": "brightMagenta",
  "Ansi 14 Color": "brightCyan",
  "Ansi 15 Color": "brightWhite",
  "Foreground Color": "foreground",
  "Background Color": "background",
  "Cursor Color": "cursor",
  "Cursor Text Color": "cursorAccent",
  "Selection Color": "selectionBackground",
  "Selected Text Color": "selectionForeground",
};

/** Parse an iTerm2 `.itermcolors` XML plist. */
export function parseItermColors(text: string, fallbackName = "Imported scheme"): ParsedScheme {
  const colours: Record<string, string> = {};
  const blocks = /<key>\s*([^<]+?)\s*<\/key>\s*<dict>([\s\S]*?)<\/dict>/g;
  for (const match of text.matchAll(blocks)) {
    const key = match[1].trim();
    const slot = itermSlots[key];
    if (!slot) continue;
    const body = match[2];
    const component = (name: string): string => {
      const found = body.match(new RegExp(`<key>\\s*${name}\\s*</key>\\s*<(?:real|integer)>\\s*([^<]+?)\\s*</(?:real|integer)>`));
      if (!found) throw new Error(`Invalid .itermcolors file: "${key}" is missing its ${name} component.`);
      const value = Number(found[1]);
      if (!Number.isFinite(value) || value < 0 || value > 1) {
        throw new Error(`Invalid .itermcolors file: "${key}" has an out-of-range ${name}.`);
      }
      return Math.round(value * 255).toString(16).padStart(2, "0");
    };
    colours[slot] = `#${component("Red Component")}${component("Green Component")}${component("Blue Component")}`;
  }
  if (!Object.keys(colours).length) throw new Error("No colour entries were found in this .itermcolors file.");
  return { name: fallbackName, theme: completeTheme(colours) };
}

const jsonSlots: Record<string, string> = {
  foreground: "foreground",
  background: "background",
  cursor: "cursor",
  cursorColor: "cursor",
  cursorAccent: "cursorAccent",
  selectionBackground: "selectionBackground",
  selectionForeground: "selectionForeground",
  selectionInactiveBackground: "selectionInactiveBackground",
  scrollbarSliderBackground: "scrollbarSliderBackground",
  scrollbarSliderHoverBackground: "scrollbarSliderHoverBackground",
  scrollbarSliderActiveBackground: "scrollbarSliderActiveBackground",
  black: "black",
  red: "red",
  green: "green",
  yellow: "yellow",
  blue: "blue",
  magenta: "magenta",
  purple: "magenta",
  cyan: "cyan",
  white: "white",
  brightBlack: "brightBlack",
  brightRed: "brightRed",
  brightGreen: "brightGreen",
  brightYellow: "brightYellow",
  brightBlue: "brightBlue",
  brightMagenta: "brightMagenta",
  brightPurple: "brightMagenta",
  brightCyan: "brightCyan",
  brightWhite: "brightWhite",
};

function isRecord(value: unknown): value is Record<string, unknown> {
  return Boolean(value) && typeof value === "object" && !Array.isArray(value);
}

function clampName(value: string, fallback: string): string {
  const cleaned = value.replace(/[\u0000-\u001f\u007f]/g, " ").replace(/\s+/g, " ").trim();
  if (!cleaned) return fallback;
  return [...cleaned].slice(0, MAX_SCHEME_NAME).join("").trim() || fallback;
}

/** Parse Windows Terminal scheme JSON, plain ANSI-slot JSON, or our share format. */
export function parseSchemeJson(value: unknown, fallbackName = "Imported scheme"): ParsedScheme {
  if (!isRecord(value)) throw new Error("A scheme JSON must be an object.");
  let name = fallbackName;
  let source: Record<string, unknown> = value;
  if (isRecord(value.theme)) {
    // Share format written by this app: { format, version, name, theme }.
    source = value.theme;
    if (typeof value.name === "string") name = clampName(value.name, fallbackName);
  } else if (Array.isArray(value.schemes)) {
    const first = value.schemes[0];
    if (!isRecord(first)) throw new Error("This Windows Terminal file has no scheme to import.");
    source = first;
  }
  if (typeof source.name === "string") name = clampName(source.name, fallbackName);
  const colours: Record<string, string> = {};
  for (const [key, raw] of Object.entries(source)) {
    const slot = jsonSlots[key];
    if (!slot) continue;
    colours[slot] = normaliseHex(raw, key);
  }
  if (!Object.keys(colours).length) throw new Error("No colour entries were found in this scheme JSON.");
  return { name, theme: completeTheme(colours) };
}

function nameFromFilename(filename?: string): string {
  if (!filename) return "Imported scheme";
  const base = filename.split(/[\\/]/).pop() ?? "";
  const stem = base.replace(/\.[^.]+$/, "").replace(/[-_]+/g, " ").trim();
  return clampName(stem, "Imported scheme");
}

/** Detect the format and parse a pasted or uploaded scheme. */
export function importScheme(text: string, options: { filename?: string; name?: string } = {}): ParsedScheme {
  const trimmed = text.replace(/^\uFEFF/, "").trim();
  if (!trimmed) throw new Error("Paste a colour scheme or choose a file first.");
  const fallback = nameFromFilename(options.filename);
  let parsed: ParsedScheme;
  if (trimmed.startsWith("<") || trimmed.includes("<plist") || /<key>\s*Ansi 0 Color\s*<\/key>/.test(trimmed)) {
    parsed = parseItermColors(trimmed, fallback);
  } else {
    let json: unknown;
    try {
      json = JSON.parse(trimmed);
    } catch {
      throw new Error("This is not a valid colour-scheme JSON or .itermcolors file.");
    }
    parsed = parseSchemeJson(json, fallback);
  }
  const override = options.name?.trim();
  return { ...parsed, name: override ? clampName(override, parsed.name) : parsed.name };
}

/** Build the shareable JSON for a scheme (full, normalised slots). */
export function schemeShareJson(name: string, theme: ITheme): string {
  const complete = completeTheme(theme as unknown as Record<string, unknown>);
  return JSON.stringify({ format: "sungrazer-scheme", version: 1, name: clampName(name, "Scheme"), theme: complete }, null, 2);
}

export function schemeIdFor(name: string, existingIds: readonly string[]): string {
  const slug = name.toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-+|-+$/g, "") || "scheme";
  const base = `${CUSTOM_SCHEME_PREFIX}${slug}`;
  let id = base;
  let suffix = 2;
  while (existingIds.includes(id) || id === SYSTEM_SCHEME || Object.hasOwn(colourSchemes, id)) id = `${base}-${suffix++}`;
  return id;
}

export function createCustomScheme(parsed: ParsedScheme, existingIds: readonly string[]): CustomScheme {
  const name = clampName(parsed.name, "Imported scheme");
  return { id: schemeIdFor(name, existingIds), name, theme: completeTheme(parsed.theme as unknown as Record<string, unknown>) };
}

/** Validate a stored custom-scheme list; throws on malformed entries. */
export function parseCustomSchemes(value: unknown): CustomScheme[] {
  if (value == null) return [];
  if (!Array.isArray(value)) throw new Error("Invalid custom colour schemes.");
  if (value.length > MAX_CUSTOM_SCHEMES) throw new Error(`Store up to ${MAX_CUSTOM_SCHEMES} custom colour schemes.`);
  const seen = new Set<string>();
  const schemes: CustomScheme[] = [];
  for (const entry of value) {
    if (!isRecord(entry)) throw new Error("Invalid custom colour scheme.");
    const { id, name, theme } = entry;
    if (typeof id !== "string" || !/^custom-[a-z0-9-]+$/.test(id) || seen.has(id)) {
      throw new Error("Invalid custom colour scheme id.");
    }
    if (typeof name !== "string" || !name.trim() || [...name].length > MAX_SCHEME_NAME) {
      throw new Error("Invalid custom colour scheme name.");
    }
    if (!isRecord(theme)) throw new Error("Invalid custom colour scheme colours.");
    seen.add(id);
    schemes.push({ id, name: clampName(name, "Scheme"), theme: completeTheme(theme) });
  }
  return schemes;
}

/** Set one editable slot, validating the colour. */
export function setSchemeSlot(theme: ITheme, slot: EditableSlot, value: string): ITheme {
  if (!(EDITABLE_SLOTS as readonly string[]).includes(slot)) throw new Error(`Unknown colour slot "${slot}".`);
  return { ...theme, [slot]: normaliseHex(value, slot) };
}

/** Restore one slot to the bundled base value for this scheme. */
export function resetSchemeSlot(theme: ITheme, slot: EditableSlot): ITheme {
  const base = baseThemeFor(typeof theme.background === "string" ? theme.background : undefined);
  return { ...theme, [slot]: base[slot] };
}

/** Resolve a scheme id against bundled schemes, custom schemes, and system mode. */
export function resolveSchemeWithCustom(custom: readonly CustomScheme[], id: string, prefersDark: boolean): ColourScheme {
  if (id === SYSTEM_SCHEME) return colourSchemes[prefersDark ? "dark" : "light"];
  const own = custom.find((scheme) => scheme.id === id);
  if (own) return { id: own.id, name: own.name, provenance: "Custom scheme imported or edited by you.", theme: own.theme };
  const bundled = Object.hasOwn(colourSchemes, id)
    ? colourSchemes[id as Exclude<keyof typeof colourSchemes, never>]
    : undefined;
  return bundled ?? colourSchemes.dark;
}

export function isKnownScheme(id: string, custom: readonly CustomScheme[]): boolean {
  return id === SYSTEM_SCHEME || Object.hasOwn(colourSchemes, id) || custom.some((scheme) => scheme.id === id);
}

function sameScheme(left: CustomScheme, right: CustomScheme): boolean {
  return left.name === right.name && JSON.stringify(left.theme) === JSON.stringify(right.theme);
}

export interface CustomSchemeMergeResult {
  schemes: CustomScheme[];
  /** Old imported id -> new local id when an id collided with a different scheme. */
  remappedIds: Record<string, string>;
  /** Incoming scheme ids that could not be imported because the library is full. */
  dropped: string[];
  added: number;
  skipped: number;
}

/**
 * Merge schemes carried by an imported backup into the local library instead
 * of replacing it. Existing schemes stay untouched; identical duplicates are
 * skipped; a colliding id with different colours gets a fresh id and is
 * recorded in `remappedIds`; anything over `max` is counted as skipped.
 */
export function mergeCustomSchemes(
  existing: readonly CustomScheme[],
  incoming: readonly CustomScheme[],
  max = MAX_CUSTOM_SCHEMES,
): CustomSchemeMergeResult {
  const limit = Math.max(0, Math.floor(max));
  const schemes: CustomScheme[] = existing.map((scheme) => ({
    id: scheme.id,
    name: scheme.name,
    theme: { ...scheme.theme },
  }));
  const ids = new Set(schemes.map((scheme) => scheme.id));
  const remappedIds: Record<string, string> = {};
  const dropped: string[] = [];
  let added = 0;
  let skipped = 0;
  for (const scheme of incoming) {
    const current = schemes.find((item) => item.id === scheme.id);
    if (current) {
      if (sameScheme(current, scheme)) {
        skipped += 1;
      } else if (schemes.length >= limit) {
        skipped += 1;
        dropped.push(scheme.id);
      } else {
        const id = schemeIdFor(scheme.name, [...ids]);
        schemes.push({ id, name: scheme.name, theme: { ...scheme.theme } });
        ids.add(id);
        remappedIds[scheme.id] = id;
        added += 1;
      }
      continue;
    }
    if (schemes.length >= limit) {
      skipped += 1;
      dropped.push(scheme.id);
      continue;
    }
    schemes.push({ id: scheme.id, name: scheme.name, theme: { ...scheme.theme } });
    ids.add(scheme.id);
    added += 1;
  }
  return { schemes, remappedIds, dropped, added, skipped };
}
