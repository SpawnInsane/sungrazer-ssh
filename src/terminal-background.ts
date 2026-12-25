/**
 * Pure module: terminal background opacity, blur, image, fit, and dim.
 *
 * Keeps validation and the legibility safeguards in one place: background
 * images must be raster data URLs (never SVG or remote URLs), opacity/blur/dim
 * are clamped, and any translucency or image automatically raises the minimum
 * contrast floor to WCAG AA and floors the text background opacity.
 */

export type BackgroundFit = "cover" | "contain" | "stretch" | "tile";
export const BACKGROUND_FITS: readonly BackgroundFit[] = ["cover", "contain", "stretch", "tile"];

export interface TerminalBackground {
  /** Overall terminal background opacity, 0.2–1. */
  opacity: number;
  /** CSS blur radius applied to the background layer, 0–40 px. */
  blur: number;
  /** How much the background image is dimmed toward black, 0–0.9. */
  dim: number;
  /** How the image is fitted into the pane. */
  fit: BackgroundFit;
  /** Raster image as a data URL, or "" for none. */
  image: string;
}

export const OPACITY_MIN = 0.2;
export const BLUR_MAX = 40;
export const DIM_MAX = 0.9;
export const IMAGE_MIN_OPACITY = 0.6;
export const AA_CONTRAST_FLOOR = 4.5;
/** Longest accepted data URL (characters) — keeps settings storage small. */
export const MAX_BACKGROUND_IMAGE_LENGTH = 2_000_000;

export const DEFAULT_TERMINAL_BACKGROUND: TerminalBackground = {
  opacity: 1,
  blur: 0,
  dim: 0.35,
  fit: "cover",
  image: "",
};

function clamp(value: number, min: number, max: number, fallback: number): number {
  if (!Number.isFinite(value)) return fallback;
  return Math.min(max, Math.max(min, Math.round(value * 100) / 100));
}

export function clampBackgroundOpacity(value: unknown): number {
  return Number.isFinite(Number(value)) && value !== "" && value != null
    ? clamp(Number(value), OPACITY_MIN, 1, 1)
    : 1;
}

export function clampBackgroundBlur(value: unknown): number {
  return Number.isFinite(Number(value)) && value !== "" && value != null
    ? clamp(Number(value), 0, BLUR_MAX, 0)
    : 0;
}

export function clampBackgroundDim(value: unknown): number {
  return Number.isFinite(Number(value)) && value !== "" && value != null
    ? clamp(Number(value), 0, DIM_MAX, DEFAULT_TERMINAL_BACKGROUND.dim)
    : DEFAULT_TERMINAL_BACKGROUND.dim;
}

export function parseBackgroundFit(value: unknown): BackgroundFit {
  return typeof value === "string" && (BACKGROUND_FITS as readonly string[]).includes(value)
    ? value as BackgroundFit
    : DEFAULT_TERMINAL_BACKGROUND.fit;
}

const RASTER_DATA_URL = /^data:image\/(png|jpeg|webp|gif);base64,[A-Za-z0-9+/]+={0,2}$/;

/** Validate a background image value; throws with a user-facing message. */
export function validateBackgroundImage(value: unknown): string {
  if (value == null || value === "") return "";
  if (typeof value !== "string") throw new Error("Background images must be a PNG, JPEG, WebP, or GIF data URL.");
  if (value.length > MAX_BACKGROUND_IMAGE_LENGTH) throw new Error("That image is too large to use as a terminal background.");
  const match = RASTER_DATA_URL.exec(value);
  if (!match) {
    throw new Error("Background images must be a PNG, JPEG, WebP, or GIF data URL (SVG and remote URLs are not allowed).");
  }
  const declared = match[1];
  const binary = globalThis.atob(value.slice(value.indexOf(",") + 1));
  const bytes = Array.from(binary.slice(0, 12), (character) => character.charCodeAt(0));
  const ascii = (start: number, end: number) => String.fromCharCode(...bytes.slice(start, end));
  const isPng = bytes[0] === 0x89 && ascii(1, 4) === "PNG" && bytes[4] === 0x0d && bytes[5] === 0x0a && bytes[6] === 0x1a && bytes[7] === 0x0a;
  const isJpeg = bytes[0] === 0xff && bytes[1] === 0xd8 && bytes[2] === 0xff;
  const isGif = (ascii(0, 6) === "GIF87a" || ascii(0, 6) === "GIF89a");
  const isWebp = ascii(0, 4) === "RIFF" && ascii(8, 12) === "WEBP";
  const detected = isPng ? "png" : isJpeg ? "jpeg" : isGif ? "gif" : isWebp ? "webp" : null;
  if (!detected || detected !== declared) {
    throw new Error("Background images must be a PNG, JPEG, WebP, or GIF data URL whose bytes match the image type.");
  }
  return value;
}

/** Stored or exported value: invalid images become "none" instead of breaking startup. */
export function parseBackgroundImage(value: unknown): string {
  try {
    return validateBackgroundImage(value);
  } catch {
    return "";
  }
}

export function normalizeTerminalBackground(input: Partial<TerminalBackground> = {}): TerminalBackground {
  return {
    opacity: clampBackgroundOpacity(input.opacity),
    blur: clampBackgroundBlur(input.blur),
    dim: clampBackgroundDim(input.dim),
    fit: parseBackgroundFit(input.fit),
    image: parseBackgroundImage(input.image),
  };
}

export function hasBackgroundImage(background: TerminalBackground): boolean {
  return background.image !== "";
}

/** True when the terminal pane should be treated as translucent. */
export function isTranslucent(background: TerminalBackground): boolean {
  return background.opacity < 1 || hasBackgroundImage(background);
}

/**
 * Alpha applied to the terminal theme background. With an image the opacity is
 * floored at IMAGE_MIN_OPACITY so text never sits directly on a photograph.
 */
export function effectiveThemeAlpha(background: TerminalBackground): number {
  const opacity = clampBackgroundOpacity(background.opacity);
  if (hasBackgroundImage(background)) return Math.max(IMAGE_MIN_OPACITY, opacity);
  return opacity;
}

/** Minimum contrast ratio: translucency or an image enforces at least WCAG AA. */
export function effectiveContrastFloor(configured: number, background: TerminalBackground): number {
  if (!isTranslucent(background)) return configured;
  return Math.max(configured || 0, AA_CONTRAST_FLOOR);
}

/** Convert `#rrggbb` plus alpha to a CSS `rgba()` string. */
export function backgroundWithAlpha(hex: string, alpha: number): string {
  const digits = hex.trim().replace(/^#/, "");
  const full = digits.length === 3 ? digits.split("").map((digit) => digit + digit).join("") : digits;
  if (!/^[0-9a-fA-F]{6}$/.test(full)) return hex;
  const channel = (offset: number) => parseInt(full.slice(offset, offset + 2), 16);
  const clamped = Math.min(1, Math.max(0, Math.round(alpha * 1000) / 1000));
  return `rgba(${channel(0)}, ${channel(2)}, ${channel(4)}, ${clamped})`;
}

export interface BackgroundLayerStyle {
  image: string;
  size: string;
  repeat: string;
  blur: string;
  dim: string;
}

/** CSS values for the `::before` background layer of a terminal pane. */
export function backgroundLayerStyle(background: TerminalBackground): BackgroundLayerStyle {
  const image = background.image ? `url("${background.image}")` : "none";
  const size = background.fit === "stretch" ? "100% 100%" : background.fit === "tile" ? "auto" : background.fit;
  return {
    image,
    size,
    repeat: background.fit === "tile" ? "repeat" : "no-repeat",
    blur: `${clampBackgroundBlur(background.blur)}px`,
    dim: hasBackgroundImage(background) ? String(clampBackgroundDim(background.dim)) : "0",
  };
}
