/**
 * Pure module: app appearance (dark / light / follow system).
 *
 * The colour tokens live here as data so the settings window and tests can
 * reason about them without a browser. `src/style.css` carries the same dark
 * values as first-paint defaults; tests assert the two stay in step.
 */

export type AppearanceMode = "dark" | "light" | "system";
export type ResolvedAppearance = "dark" | "light";

/** Stored when the user has never chosen an appearance. */
export const DEFAULT_APPEARANCE_MODE: AppearanceMode = "dark";

export const appearanceModes: readonly AppearanceMode[] = ["dark", "light", "system"];

export type AppearanceTokens = Record<string, string>;

/** Dark appearance tokens — the app's original palette. */
export const darkTokens: AppearanceTokens = {
  "--bg": "#0b111a",
  "--panel": "#111a26",
  "--chrome": "#101925",
  "--rail": "#0f1823",
  "--surface": "#131d2a",
  "--surface-2": "#182435",
  "--surface-3": "#16202e",
  "--panel-deep": "#0d1622",
  "--bar": "#0e1723",
  "--field": "#0d1520",
  "--field-deep": "#0b1420",
  "--line": "#263243",
  "--line-soft": "#1f2a38",
  "--line-mid": "#2c3a4c",
  "--line-strong": "#344357",
  "--line-hover": "#4d6b8d",
  "--line-accent": "#33506f",
  "--text": "#dce6f2",
  "--text-strong": "#eff6fe",
  "--text-soft": "#c6d7e9",
  "--muted": "#9aaec4",
  "--muted-dim": "#7f93a9",
  "--placeholder": "#849ab2",
  "--accent": "#6be6b7",
  "--accent-bright": "#a0f4d3",
  "--accent-border": "#8af0c9",
  "--accent-ink": "#092219",
  "--accent-tint": "#122d29",
  "--accent-tint-strong": "#163a2e",
  "--accent-tint-border": "#2d685b",
  "--accent-soft": "rgba(107, 230, 183, .15)",
  "--accent-selected-border": "#448876",
  "--hover": "#243245",
  "--hover-soft": "#1f2b3a",
  "--hover-strong": "#263549",
  "--hover-menu": "#24364b",
  "--selected": "#203952",
  "--selected-strong": "#22334a",
  "--danger": "#ffcaca",
  "--danger-bg": "#36232d",
  "--danger-bg-hover": "#4b303b",
  "--danger-border": "#704653",
  "--danger-text": "#ffb4b4",
  "--danger-soft": "#f2a09c",
  "--danger-soft-bg": "#241313",
  "--danger-soft-border": "#5c2f2d",
  "--warn": "#f1cb87",
  "--warn-bg": "#241d10",
  "--warn-border": "#5c4a24",
  "--success": "#6be6b7",
  "--success-bg": "#10241c",
  "--success-border": "#2f5c4b",
  "--pq": "#86e7f5",
  "--pq-border": "#2f7383",
  "--pq-bg": "#0a2029",
  "--pq-glow": "rgba(74, 210, 230, .38)",
  "--pq-glow-strong": "rgba(74, 210, 230, .75)",
  "--pq-text-glow": "rgba(90, 225, 240, .55)",
  "--backdrop": "#060b14b8",
  "--shadow-soft": "#0007",
  "--shadow-strong": "#0009",
  "--welcome-glow": "#102e2c",
  "--dot": "#8192a5",
  "--code-bg": "#162233",
  "--qr-bg": "#ffffff",
  "--focus-ring": "#6be6b7",
  "--command-color-red": "#ff9c9c",
  "--command-color-orange": "#ffbe7d",
  "--command-color-yellow": "#f3dc7c",
  "--command-color-green": "#86e8ae",
  "--command-color-teal": "#6be6b7",
  "--command-color-blue": "#82beff",
  "--command-color-purple": "#c9a3ff",
  "--command-color-pink": "#ffa4d2",
};

/** Light appearance tokens, trimmed for contrast against a bright shell. */
export const lightTokens: AppearanceTokens = {
  "--bg": "#f4f7fb",
  "--panel": "#ffffff",
  "--chrome": "#eef2f7",
  "--rail": "#f8fafc",
  "--surface": "#ffffff",
  "--surface-2": "#e7eef7",
  "--surface-3": "#eef3f9",
  "--panel-deep": "#eef3f9",
  "--bar": "#e9eff6",
  "--field": "#ffffff",
  "--field-deep": "#f7f9fc",
  "--line": "#c9d5e3",
  "--line-soft": "#dde5ee",
  "--line-mid": "#c1cfdd",
  "--line-strong": "#a9bacd",
  "--line-hover": "#3f6ea0",
  "--line-accent": "#8fb4d6",
  "--text": "#102033",
  "--text-strong": "#06121f",
  "--text-soft": "#2a3d55",
  "--muted": "#4a5d73",
  "--muted-dim": "#5a6d82",
  "--placeholder": "#61758a",
  "--accent": "#0c6b52",
  "--accent-bright": "#0a5742",
  "--accent-border": "#0c6b52",
  "--accent-ink": "#ffffff",
  "--accent-tint": "#e2f4ee",
  "--accent-tint-strong": "#cdeee2",
  "--accent-tint-border": "#8bc9b5",
  "--accent-soft": "rgba(12, 107, 82, .15)",
  "--accent-selected-border": "#0c6b52",
  "--hover": "#e4ebf3",
  "--hover-soft": "#edf2f8",
  "--hover-strong": "#d7e2ee",
  "--hover-menu": "#e0e9f3",
  "--selected": "#cfe1f4",
  "--selected-strong": "#bcd7f0",
  "--danger": "#9b1c1c",
  "--danger-bg": "#fde8e8",
  "--danger-bg-hover": "#f9d4d4",
  "--danger-border": "#d99a9a",
  "--danger-text": "#9b1c1c",
  "--danger-soft": "#9b1c1c",
  "--danger-soft-bg": "#fde8e8",
  "--danger-soft-border": "#d99a9a",
  "--warn": "#7a5200",
  "--warn-bg": "#fdf3d8",
  "--warn-border": "#cfae5c",
  "--success": "#0c6b52",
  "--success-bg": "#e2f4ee",
  "--success-border": "#8bc9b5",
  "--pq": "#085e73",
  "--pq-border": "#6fb4c6",
  "--pq-bg": "#e0f4f8",
  "--pq-glow": "rgba(8, 94, 115, .25)",
  "--pq-glow-strong": "rgba(8, 94, 115, .5)",
  "--pq-text-glow": "rgba(8, 94, 115, .25)",
  "--backdrop": "rgba(10, 25, 45, .45)",
  "--shadow-soft": "rgba(15, 30, 55, .12)",
  "--shadow-strong": "rgba(15, 30, 55, .22)",
  "--welcome-glow": "rgba(12, 107, 82, .18)",
  "--dot": "#7b8ea3",
  "--code-bg": "#e8eef6",
  "--qr-bg": "#ffffff",
  "--focus-ring": "#0c6b52",
  "--command-color-red": "#b42318",
  "--command-color-orange": "#a84a00",
  "--command-color-yellow": "#7a5a00",
  "--command-color-green": "#17653c",
  "--command-color-teal": "#0c6b52",
  "--command-color-blue": "#1d5fa8",
  "--command-color-purple": "#6236a8",
  "--command-color-pink": "#9c2f6f",
};

export function isAppearanceMode(value: unknown): value is AppearanceMode {
  return typeof value === "string" && (appearanceModes as readonly string[]).includes(value);
}

/** Parse a stored mode, falling back to the default for unknown values. */
export function parseAppearanceMode(value: unknown): AppearanceMode {
  return isAppearanceMode(value) ? value : DEFAULT_APPEARANCE_MODE;
}

/** Resolve a mode to the palette actually shown. */
export function resolveAppearance(mode: AppearanceMode, prefersDark: boolean): ResolvedAppearance {
  if (mode === "system") return prefersDark ? "dark" : "light";
  return mode;
}

export function tokensFor(resolved: ResolvedAppearance): AppearanceTokens {
  return resolved === "light" ? lightTokens : darkTokens;
}

/** The window's base colour, used for the browser theme-color meta tag. */
export function themeColor(resolved: ResolvedAppearance): string {
  return tokensFor(resolved)["--bg"];
}
