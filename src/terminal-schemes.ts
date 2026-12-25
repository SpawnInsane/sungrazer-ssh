/**
 * Pure module: colour-scheme registry.
 *
 * Replaces the theme enum with a named registry of complete `ITheme`
 * objects. Each scheme defines the full 16 ANSI slots plus
 * foreground, background, cursor, cursorAccent, selectionBackground,
 * selectionForeground, selectionInactiveBackground, and the three
 * scrollbar slider slots. `system` remains a mode that picks a
 * registered scheme (dark or light) by prefers-color-scheme rather
 * than a palette itself.
 *
 * Registry keys intentionally match the legacy `theme` values stored
 * in settings ("dark", "light", "solarized", "system") so existing
 * installs keep their chosen scheme on upgrade.
 */
import type { ITheme } from "@xterm/xterm";

/** Scheme identifiers. Matches the legacy stored `theme` values. */
export type SchemeId = "dark" | "light" | "solarized" | "system";

/** A complete colour scheme with provenance notes. */
export interface ColourScheme {
  /** Registry key; bundled ids match the legacy stored `theme` value. */
  id: string;
  /** Human-readable scheme name shown in the settings UI. */
  name: string;
  /** Where the palette comes from. */
  provenance: string;
  /** The full xterm theme. */
  theme: ITheme;
}

/**
 * Bundled schemes, keyed by id. All three ship with the app.
 *  - dark: Sungrazer SSH dark, the default scheme (bundled).
 *  - light: a light scheme for bright rooms (bundled).
 *  - solarized: the classic Solarized dark palette (bundled).
 */
export const colourSchemes: Record<Exclude<SchemeId, "system">, ColourScheme> = {
  dark: {
    id: "dark",
    name: "Sungrazer SSH dark",
    provenance: "Bundled with Sungrazer SSH; the default scheme.",
    theme: {
      foreground: "#d7e1ee",
      background: "#0b111a",
      cursor: "#6be6b7",
      cursorAccent: "#0b111a",
      selectionBackground: "#2a4456",
      selectionForeground: "#d7e1ee",
      selectionInactiveBackground: "#1c2a3a",
      scrollbarSliderBackground: "#1b2735",
      scrollbarSliderHoverBackground: "#2a3b4d",
      scrollbarSliderActiveBackground: "#3a4d63",
      black: "#1b2735",
      red: "#f48586",
      green: "#81deb3",
      yellow: "#f1cb87",
      blue: "#88b7f3",
      magenta: "#c6a8ee",
      cyan: "#83d4e4",
      white: "#e8edf4",
      brightBlack: "#5b6b7d",
      brightRed: "#f9b3b4",
      brightGreen: "#a8ecc9",
      brightYellow: "#f7ddaa",
      brightBlue: "#b0ccf7",
      brightMagenta: "#dcc6f5",
      brightCyan: "#b3e6f0",
      brightWhite: "#f8fafc",
    },
  },
  light: {
    id: "light",
    name: "Light",
    provenance: "Bundled with Sungrazer SSH; pairs with a light system appearance.",
    theme: {
      foreground: "#102033",
      background: "#f6f8fb",
      cursor: "#0c6149",
      cursorAccent: "#f6f8fb",
      selectionBackground: "#c1d9ef",
      selectionForeground: "#102033",
      selectionInactiveBackground: "#dbe7f3",
      scrollbarSliderBackground: "#b8c6d6",
      scrollbarSliderHoverBackground: "#9db0c6",
      scrollbarSliderActiveBackground: "#829cb8",
      black: "#163047",
      red: "#a42232",
      green: "#287044",
      yellow: "#775400",
      blue: "#245ea6",
      magenta: "#754694",
      cyan: "#146376",
      white: "#3a4a5a",
      brightBlack: "#4a5c6e",
      brightRed: "#c94a5a",
      brightGreen: "#4a9a66",
      brightYellow: "#9a7a1a",
      brightBlue: "#4a82c6",
      brightMagenta: "#956ab4",
      brightCyan: "#34849a",
      brightWhite: "#6a7a8a",
    },
  },
  solarized: {
    id: "solarized",
    name: "Solarized dark",
    provenance: "Bundled with Sungrazer SSH; the classic Solarized dark palette.",
    theme: {
      foreground: "#93a1a1",
      background: "#002b36",
      cursor: "#eee8d5",
      cursorAccent: "#002b36",
      selectionBackground: "#294f58",
      selectionForeground: "#eee8d5",
      selectionInactiveBackground: "#1a3a44",
      scrollbarSliderBackground: "#073642",
      scrollbarSliderHoverBackground: "#134a58",
      scrollbarSliderActiveBackground: "#1d5a68",
      black: "#073642",
      red: "#dc322f",
      green: "#859900",
      yellow: "#b58900",
      blue: "#268bd2",
      magenta: "#d33682",
      cyan: "#2aa198",
      white: "#eee8d5",
      brightBlack: "#586e75",
      brightRed: "#f25c54",
      brightGreen: "#aeb800",
      brightYellow: "#e6b716",
      brightBlue: "#58aef2",
      brightMagenta: "#ee6aae",
      brightCyan: "#54c9c0",
      brightWhite: "#fdf6e3",
    },
  },
};

/** Scheme id stored when the user has never chosen one. */
export const DEFAULT_SCHEME: SchemeId = "dark";

/** Contrast floor used when the user has not chosen one (off). */
export const DEFAULT_MINIMUM_CONTRAST_RATIO = 0;

/** Draw bold text in the bright ANSI colours, matching xterm's default. */
export const DEFAULT_BRIGHT_BOLD = true;

/** Offered contrast floors, in xterm `minimumContrastRatio` units. */
export const contrastFloorChoices = [0, 4.5, 7] as const;

/** The `system` mode; not a palette itself. */
export const SYSTEM_SCHEME: SchemeId = "system";

/** Every slot a complete scheme must define, other than the ANSI colours. */
export const themeSlots = [
  "foreground", "background", "cursor", "cursorAccent",
  "selectionBackground", "selectionForeground", "selectionInactiveBackground",
  "scrollbarSliderBackground", "scrollbarSliderHoverBackground", "scrollbarSliderActiveBackground",
] as const;

/** The 16 ANSI colour slots a complete scheme must define. */
export const ansiSlots = [
  "black", "red", "green", "yellow", "blue", "magenta", "cyan", "white",
  "brightBlack", "brightRed", "brightGreen", "brightYellow",
  "brightBlue", "brightMagenta", "brightCyan", "brightWhite",
] as const;

/** Look up a registered scheme by id. `system` is a mode, not a palette. */
export function findScheme(id: string): ColourScheme | undefined {
  // Own-property check: `colourSchemes` inherits Object.prototype, so a plain
  // index lookup would return `toString`, `constructor` and friends.
  if (id === SYSTEM_SCHEME || !Object.hasOwn(colourSchemes, id)) return undefined;
  return colourSchemes[id as Exclude<SchemeId, "system">];
}

/** Look up a complete theme by scheme id. `system` resolves via resolveScheme instead. */
export function getTheme(id: Exclude<SchemeId, "system">): ITheme {
  return colourSchemes[id].theme;
}

/** Is this scheme id a registry key the settings may store? */
export function isKnownSchemeId(id: string): boolean {
  return id === SYSTEM_SCHEME || Object.hasOwn(colourSchemes, id);
}

/**
 * Resolve a scheme id (or the `system` mode) to a complete scheme.
 * @param id the stored scheme id, possibly `system`
 * @param prefersDark true when the OS prefers a dark colour scheme
 */
export function resolveScheme(id: string, prefersDark: boolean): ColourScheme {
  if (id === SYSTEM_SCHEME) return colourSchemes[prefersDark ? "dark" : "light"];
  return findScheme(id) ?? colourSchemes.dark;
}
