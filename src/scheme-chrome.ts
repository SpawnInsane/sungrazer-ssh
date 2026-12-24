/**
 * Pure module: derive app chrome tokens from a terminal colour scheme.
 *
 * "Match app chrome to the terminal colour scheme" is a conservative
 * derivation: surfaces are tinted from the scheme's background and foreground,
 * the accent comes from the scheme's cursor (falling back to its blue when the
 * cursor is not visible enough), and text and muted colours are computed to
 * keep WCAG AA contrast against the scheme's background.
 */
import { contrastRatio } from "./contrast";
import { darkTokens, lightTokens, type AppearanceTokens, type ResolvedAppearance } from "./app-appearance";
import { deriveAccentInk } from "./app-themes";
import type { ColourScheme } from "./terminal-schemes";

interface Rgb {
  r: number;
  g: number;
  b: number;
}

function parseHex(hex: string): Rgb {
  const match = hex.match(/^#([0-9a-fA-F]{3}|[0-9a-fA-F]{6})$/);
  if (!match) throw new Error(`Invalid hex colour: ${hex}`);
  const digits = match[1].length === 3
    ? match[1].split("").map((digit) => digit + digit).join("")
    : match[1];
  return {
    r: parseInt(digits.slice(0, 2), 16),
    g: parseInt(digits.slice(2, 4), 16),
    b: parseInt(digits.slice(4, 6), 16),
  };
}

function toHex({ r, g, b }: Rgb): string {
  const channel = (value: number): string => Math.round(Math.min(255, Math.max(0, value))).toString(16).padStart(2, "0");
  return `#${channel(r)}${channel(g)}${channel(b)}`;
}

/** Mix `amount` of `toward` into `from` (0 keeps `from`, 1 returns `toward`). */
function mix(from: string, toward: string, amount: number): string {
  const a = parseHex(from);
  const b = parseHex(toward);
  const clamp = Math.min(1, Math.max(0, amount));
  return toHex({
    r: a.r + (b.r - a.r) * clamp,
    g: a.g + (b.g - a.g) * clamp,
    b: a.b + (b.b - a.b) * clamp,
  });
}

function luminance(hex: string): number {
  const { r, g, b } = parseHex(hex);
  const linear = (value: number): number => {
    const channel = value / 255;
    return channel <= 0.03928 ? channel / 12.92 : Math.pow((channel + 0.055) / 1.055, 2.4);
  };
  return 0.2126 * linear(r) + 0.7152 * linear(g) + 0.0722 * linear(b);
}

/** Whether the scheme's background is light. */
export function isLightScheme(scheme: Pick<ColourScheme, "theme">): boolean {
  return luminance(scheme.theme.background ?? "#000000") > 0.4;
}

/** The app appearance base (`dark` or `light`) that matches a scheme. */
export function chromeBaseForScheme(scheme: Pick<ColourScheme, "theme">): ResolvedAppearance {
  return isLightScheme(scheme) ? "light" : "dark";
}

/** A readable text colour on `background`, preferring `preferred`. */
function readableOn(preferred: string | undefined, background: string, fallback: string): string {
  if (preferred && contrastRatio(preferred, background) >= 4.5) return preferred;
  if (contrastRatio(fallback, background) >= 4.5) return fallback;
  return luminance(background) > 0.4 ? "#102033" : "#f4f8ff";
}

/**
 * Mix `text` toward `background` by up to `preferred`, retreating toward full
 * text until it clears `floor`. Falls back to full text when even that misses.
 */
function dimmed(text: string, background: string, floor = 4.5, preferred = 0.4): string {
  const candidate = (amount: number): string => mix(text, background, amount);
  if (contrastRatio(candidate(0), background) < floor) return text;
  if (contrastRatio(candidate(preferred), background) >= floor) return candidate(preferred);
  let low = 0;
  let high = preferred;
  for (let step = 0; step < 14; step += 1) {
    const mid = (low + high) / 2;
    if (contrastRatio(candidate(mid), background) >= floor) low = mid;
    else high = mid;
  }
  return candidate(low);
}

function pickAccent(scheme: ColourScheme, background: string, fallback: string): string {
  const candidates = [scheme.theme.cursor, scheme.theme.blue, scheme.theme.green, scheme.theme.foreground];
  for (const candidate of candidates) {
    if (candidate && contrastRatio(candidate, background) >= 3) return candidate;
  }
  return fallback;
}

/** Build complete app tokens that follow a terminal colour scheme. */
export function chromeTokensForScheme(scheme: ColourScheme): AppearanceTokens {
  const base = isLightScheme(scheme) ? lightTokens : darkTokens;
  const background = scheme.theme.background ?? base["--bg"];
  const text = readableOn(scheme.theme.foreground, background, base["--text"]);
  const textStrong = contrastRatio(base["--text-strong"], background) >= 4.5 ? base["--text-strong"] : text;
  // Each dimmed colour is measured against the lightest surface it appears on.
  const muted = dimmed(text, mix(background, text, 0.08), 4.6, 0.4);
  const mutedDim = dimmed(text, mix(background, text, 0.04), 4.6, 0.52);
  const placeholder = dimmed(text, mix(background, text, 0.055), 4.6, 0.5);
  const accent = pickAccent(scheme, background, base["--accent"]);
  const accentInk = deriveAccentInk(accent);
  const accentBright = isLightScheme(scheme)
    ? mix(accent, "#000000", 0.15)
    : mix(accent, "#ffffff", 0.2);
  const accentSoft = (() => {
    const { r, g, b } = parseHex(accent);
    return `rgba(${r}, ${g}, ${b}, .15)`;
  })();
  return {
    ...base,
    "--bg": background,
    "--panel": mix(background, text, 0.05),
    "--chrome": mix(background, text, 0.035),
    "--rail": mix(background, text, 0.04),
    "--surface": mix(background, text, 0.075),
    "--surface-2": mix(background, text, 0.11),
    "--surface-3": mix(background, text, 0.09),
    "--panel-deep": mix(background, text, 0.05),
    "--bar": mix(background, text, 0.04),
    "--field": mix(background, text, 0.055),
    "--field-deep": mix(background, text, 0.02),
    "--line": mix(background, text, 0.18),
    "--line-soft": mix(background, text, 0.1),
    "--line-mid": mix(background, text, 0.26),
    "--line-strong": mix(background, text, 0.36),
    "--line-hover": mix(background, text, 0.58),
    "--line-accent": mix(background, accent, 0.55),
    "--text": text,
    "--text-strong": textStrong,
    "--text-soft": dimmed(text, background, 4.6, 0.12),
    "--muted": muted,
    "--muted-dim": mutedDim,
    "--placeholder": placeholder,
    "--accent": accent,
    "--accent-bright": accentBright,
    "--accent-border": accent,
    "--accent-ink": accentInk,
    "--accent-tint": mix(background, accent, 0.16),
    "--accent-tint-strong": mix(background, accent, 0.26),
    "--accent-tint-border": mix(background, accent, 0.5),
    "--accent-soft": accentSoft,
    "--accent-selected-border": accent,
    "--hover": mix(background, text, 0.14),
    "--hover-soft": mix(background, text, 0.11),
    "--hover-strong": mix(background, text, 0.16),
    "--hover-menu": mix(background, text, 0.15),
    "--selected": mix(background, accent, 0.22),
    "--selected-strong": mix(background, accent, 0.3),
    "--focus-ring": accent,
    "--code-bg": mix(background, text, 0.1),
    "--welcome-glow": mix(background, accent, 0.2),
  };
}
