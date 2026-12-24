/**
 * Pure module: named app themes and the accent colour control.
 *
 * Themes are token sets layered on the dark and light palettes from
 * `app-appearance.ts`. An accent colour is validated, given a derived ink
 * colour that keeps button labels readable, and flagged when it misses the
 * contrast floor against the window background.
 */
import { contrastRatio } from "./contrast";
import { darkTokens, lightTokens, type AppearanceTokens, type ResolvedAppearance } from "./app-appearance";

export type AppThemeId = "midnight" | "graphite" | "paper" | "high-contrast" | "system";

export const appThemeIds: readonly AppThemeId[] = ["midnight", "graphite", "paper", "high-contrast", "system"];
export const appThemeChoices: readonly Exclude<AppThemeId, "system">[] = ["midnight", "graphite", "paper", "high-contrast"];

/** A stored theme choice: a named theme/mode, or `terminal` to follow the terminal scheme. */
export type ThemeSelection = AppThemeId | "terminal";

export function isThemeSelection(value: unknown): value is ThemeSelection {
  return value === "terminal" || isAppThemeId(value);
}

export function parseThemeSelection(value: unknown): ThemeSelection {
  return isThemeSelection(value) ? value : DEFAULT_APP_THEME_ID;
}

export interface AppTheme {
  id: Exclude<AppThemeId, "system">;
  name: string;
  description: string;
  /** Whether the theme is fundamentally dark or light. */
  base: ResolvedAppearance;
  tokens: AppearanceTokens;
}

/** Warm, low-glare dark neutrals for dim rooms. */
const graphiteOverrides: Partial<AppearanceTokens> = {
  "--bg": "#14161a",
  "--panel": "#1b1e24",
  "--chrome": "#191c21",
  "--rail": "#171a1f",
  "--surface": "#20242b",
  "--surface-2": "#2a2f37",
  "--surface-3": "#242932",
  "--panel-deep": "#1c2027",
  "--bar": "#181b20",
  "--field": "#1a1d23",
  "--field-deep": "#15181d",
  "--line": "#343a44",
  "--line-soft": "#282d35",
  "--line-mid": "#3a414c",
  "--line-strong": "#4a525f",
  "--line-hover": "#7d8a9c",
  "--line-accent": "#5b6675",
  "--text": "#e6e8ec",
  "--text-strong": "#ffffff",
  "--text-soft": "#c4c9d2",
  "--muted": "#a3abb8",
  "--muted-dim": "#8a92a0",
  "--placeholder": "#8f97a5",
  "--accent-tint": "#1d2b28",
  "--accent-tint-strong": "#24413a",
  "--accent-tint-border": "#3a6659",
  "--hover": "#2e333c",
  "--hover-soft": "#262b33",
  "--hover-strong": "#343a45",
  "--hover-menu": "#303640",
  "--selected": "#3a4250",
  "--selected-strong": "#444d5d",
  "--code-bg": "#242932",
  "--welcome-glow": "#1d2b28",
};

/** Maximum-contrast dark theme for bright light or low-vision use. */
const highContrastOverrides: Partial<AppearanceTokens> = {
  "--bg": "#000000",
  "--panel": "#0a0a0a",
  "--chrome": "#050505",
  "--rail": "#060606",
  "--surface": "#101010",
  "--surface-2": "#1c1c1c",
  "--surface-3": "#161616",
  "--panel-deep": "#0f0f0f",
  "--bar": "#080808",
  "--field": "#0c0c0c",
  "--field-deep": "#050505",
  "--line": "#6a6a6a",
  "--line-soft": "#3a3a3a",
  "--line-mid": "#555555",
  "--line-strong": "#8a8a8a",
  "--line-hover": "#ffffff",
  "--line-accent": "#b0b0b0",
  "--text": "#ffffff",
  "--text-strong": "#ffffff",
  "--text-soft": "#f0f0f0",
  "--muted": "#e0e0e0",
  "--muted-dim": "#cfcfcf",
  "--placeholder": "#c4c4c4",
  "--accent": "#5fffd0",
  "--accent-bright": "#8affde",
  "--accent-border": "#8affde",
  "--accent-ink": "#00120c",
  "--accent-tint": "#003829",
  "--accent-tint-strong": "#00523c",
  "--accent-tint-border": "#5fffd0",
  "--accent-soft": "rgba(95, 255, 208, .2)",
  "--accent-selected-border": "#5fffd0",
  "--hover": "#2a2a2a",
  "--hover-soft": "#1e1e1e",
  "--hover-strong": "#333333",
  "--hover-menu": "#2c2c2c",
  "--selected": "#3a3a3a",
  "--selected-strong": "#4a4a4a",
  "--danger": "#ffd0d0",
  "--danger-bg": "#3a0000",
  "--danger-bg-hover": "#520000",
  "--danger-border": "#ff8080",
  "--danger-text": "#ffd0d0",
  "--danger-soft": "#ffd0d0",
  "--danger-soft-bg": "#3a0000",
  "--danger-soft-border": "#ff8080",
  "--warn": "#ffe08a",
  "--warn-bg": "#3a2a00",
  "--warn-border": "#c0a000",
  "--success": "#5fffd0",
  "--success-bg": "#003829",
  "--success-border": "#5fffd0",
  "--pq": "#9ff6ff",
  "--pq-border": "#9ff6ff",
  "--pq-bg": "#002b33",
  "--code-bg": "#1c1c1c",
  "--focus-ring": "#ffffff",
};

export const appThemes: Record<Exclude<AppThemeId, "system">, AppTheme> = {
  midnight: {
    id: "midnight",
    name: "Midnight",
    description: "The default dark theme with mint accents.",
    base: "dark",
    tokens: { ...darkTokens },
  },
  graphite: {
    id: "graphite",
    name: "Graphite",
    description: "Warm, low-glare dark neutrals for dim rooms.",
    base: "dark",
    tokens: { ...darkTokens, ...graphiteOverrides } as AppearanceTokens,
  },
  paper: {
    id: "paper",
    name: "Paper",
    description: "A light theme for bright rooms.",
    base: "light",
    tokens: { ...lightTokens },
  },
  "high-contrast": {
    id: "high-contrast",
    name: "High contrast",
    description: "Maximum-contrast dark colours for bright light or low vision.",
    base: "dark",
    tokens: { ...darkTokens, ...highContrastOverrides } as AppearanceTokens,
  },
};

export const DEFAULT_APP_THEME_ID: AppThemeId = "midnight";

export function isAppThemeId(value: unknown): value is AppThemeId {
  return typeof value === "string" && (appThemeIds as readonly string[]).includes(value);
}

export function parseAppThemeId(value: unknown): AppThemeId {
  return isAppThemeId(value) ? value : DEFAULT_APP_THEME_ID;
}

/** Map a stored appearance mode from before themes existed to a theme id. */
export function themeFromLegacyMode(mode: unknown): AppThemeId {
  if (mode === "light") return "paper";
  if (mode === "system") return "system";
  if (mode === "dark") return "midnight";
  return DEFAULT_APP_THEME_ID;
}

/** Resolve a theme id, with `system` choosing Midnight or Paper by the OS. */
export function resolveAppTheme(themeId: AppThemeId, prefersDark: boolean): AppTheme {
  if (themeId === "system") return appThemes[prefersDark ? "midnight" : "paper"];
  return appThemes[themeId as Exclude<AppThemeId, "system">] ?? appThemes[DEFAULT_APP_THEME_ID as Exclude<AppThemeId, "system">];
}

export interface AccentPreset {
  name: string;
  value: string;
}

export const accentPresets: readonly AccentPreset[] = [
  { name: "Mint", value: "#6be6b7" },
  { name: "Blue", value: "#7aa2f7" },
  { name: "Violet", value: "#c8a2ff" },
  { name: "Amber", value: "#f7a072" },
  { name: "Pink", value: "#f471b5" },
];

/** Normalise a `#rgb` or `#rrggbb` value to lowercase `#rrggbb`, or null. */
export function normalizeHexColor(value: unknown): string | null {
  if (typeof value !== "string") return null;
  const trimmed = value.trim().toLowerCase();
  const short = trimmed.match(/^#([0-9a-f]{3})$/);
  if (short) return `#${short[1].split("").map((digit) => digit + digit).join("")}`;
  return /^#[0-9a-f]{6}$/.test(trimmed) ? trimmed : null;
}

/** A stored custom accent: empty when the theme's own accent is used. */
export function parseAccent(value: unknown): string {
  return normalizeHexColor(value) ?? "";
}

/** Pick the ink colour that reads better on top of an accent colour. */
export function deriveAccentInk(accent: string): string {
  const dark = "#06121f";
  const light = "#ffffff";
  return contrastRatio(accent, light) >= contrastRatio(accent, dark) ? light : dark;
}

/** Apply a custom accent to a token set without mutating the source. */
export function withAccent(tokens: AppearanceTokens, accent: string): AppearanceTokens {
  const colour = normalizeHexColor(accent);
  if (!colour) return tokens;
  return {
    ...tokens,
    "--accent": colour,
    "--accent-bright": colour,
    "--accent-border": colour,
    "--accent-selected-border": colour,
    "--focus-ring": colour,
    "--accent-ink": deriveAccentInk(colour),
  };
}

/** Warn when a custom accent has too little contrast against the window. */
export function accentContrastWarning(accent: string, tokens: AppearanceTokens): string | null {
  const colour = normalizeHexColor(accent);
  if (!colour) return null;
  const ratio = contrastRatio(colour, tokens["--bg"]);
  if (ratio >= 4.5) return null;
  return `This accent has only ${ratio.toFixed(1)}:1 contrast against the window background (below 4.5:1); text using it may be hard to read.`;
}
