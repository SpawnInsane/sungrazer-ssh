/**
 * Pure module: UI font size, line height, and density.
 *
 * Values are clamped and parsed here so the settings window and main.ts only
 * have to write CSS custom properties and the density attribute.
 */
import { keys, readStored } from "./workspace";

export type UiDensity = "comfortable" | "compact";

export const UI_DENSITIES: readonly UiDensity[] = ["comfortable", "compact"];
export const UI_FONT_SIZE_MIN = 12;
export const UI_FONT_SIZE_MAX = 18;
export const UI_LINE_HEIGHT_MIN = 1.2;
export const UI_LINE_HEIGHT_MAX = 1.8;

export interface UiAppearance {
  fontSize: number;
  lineHeight: number;
  density: UiDensity;
}

export const DEFAULT_UI_APPEARANCE: UiAppearance = {
  fontSize: 14,
  lineHeight: 1.45,
  density: "comfortable",
};

export function clampUiFontSize(value: unknown, fallback = DEFAULT_UI_APPEARANCE.fontSize): number {
  const number = typeof value === "string" && value.trim() !== "" ? Number(value) : value;
  if (typeof number !== "number" || !Number.isFinite(number)) return fallback;
  return Math.round(Math.min(UI_FONT_SIZE_MAX, Math.max(UI_FONT_SIZE_MIN, number)));
}

export function clampUiLineHeight(value: unknown, fallback = DEFAULT_UI_APPEARANCE.lineHeight): number {
  const number = typeof value === "string" && value.trim() !== "" ? Number(value) : value;
  if (typeof number !== "number" || !Number.isFinite(number)) return fallback;
  return Math.round(Math.min(UI_LINE_HEIGHT_MAX, Math.max(UI_LINE_HEIGHT_MIN, number)) * 100) / 100;
}

export function parseUiDensity(value: unknown): UiDensity {
  return value === "compact" ? "compact" : "comfortable";
}

/** Parse a stored UI appearance object, falling back per field. */
export function parseUiAppearance(value: unknown): UiAppearance {
  if (!value || typeof value !== "object" || Array.isArray(value)) return { ...DEFAULT_UI_APPEARANCE };
  const data = value as Record<string, unknown>;
  return {
    fontSize: clampUiFontSize(data.fontSize),
    lineHeight: clampUiLineHeight(data.lineHeight),
    density: parseUiDensity(data.density),
  };
}

export function readUiAppearance(): UiAppearance {
  return parseUiAppearance(readStored<unknown>(keys.ui, null));
}
