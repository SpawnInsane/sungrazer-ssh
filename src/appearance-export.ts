/**
 * Pure module: appearance settings in the device/settings backup.
 *
 * Export writes the current app theme, accent colour, and UI size/density.
 * Import validates strictly: unknown keys, unknown themes, invalid colours,
 * and out-of-range numbers are rejected with a clear message instead of
 * falling back silently. Appearance never touches credentials or connections.
 */
import { isThemeSelection, normalizeHexColor, type ThemeSelection } from "./app-themes";
import {
  UI_DENSITIES,
  UI_FONT_SIZE_MAX,
  UI_FONT_SIZE_MIN,
  UI_LINE_HEIGHT_MAX,
  UI_LINE_HEIGHT_MIN,
  type UiDensity,
} from "./ui-appearance";

export interface ExportedAppearance {
  theme: ThemeSelection;
  /** Custom accent as `#rrggbb`, or "" for the theme's own accent. */
  accent: string;
  ui: {
    fontSize: number;
    lineHeight: number;
    density: UiDensity;
  };
}

const topKeys = new Set(["theme", "accent", "ui"]);
const uiKeys = new Set(["fontSize", "lineHeight", "density"]);

function requireObject(value: unknown, label: string): Record<string, unknown> {
  if (!value || typeof value !== "object" || Array.isArray(value)) {
    throw new Error(`Invalid ${label}: expected an object.`);
  }
  return value as Record<string, unknown>;
}

function rejectUnknownKeys(data: Record<string, unknown>, allowed: Set<string>, prefix: string): void {
  for (const key of Object.keys(data)) {
    if (!allowed.has(key)) throw new Error(`Unknown ${prefix} setting "${key}".`);
  }
}

/** Validate an exported appearance block strictly. Throws on any problem. */
export function parseExportedAppearance(value: unknown): ExportedAppearance {
  const data = requireObject(value, "appearance settings");
  rejectUnknownKeys(data, topKeys, "appearance");
  const theme = data.theme;
  if (typeof theme !== "string" || !isThemeSelection(theme)) {
    throw new Error(`Unknown appearance theme "${String(theme)}".`);
  }
  const accent = data.accent;
  if (typeof accent !== "string" || (accent !== "" && normalizeHexColor(accent) === null)) {
    throw new Error(`Invalid accent colour "${String(accent)}".`);
  }
  const ui = requireObject(data.ui, "appearance.ui settings");
  rejectUnknownKeys(ui, uiKeys, "appearance.ui");
  const fontSize = ui.fontSize;
  if (typeof fontSize !== "number" || !Number.isInteger(fontSize)
    || fontSize < UI_FONT_SIZE_MIN || fontSize > UI_FONT_SIZE_MAX) {
    throw new Error(`UI font size must be a whole number between ${UI_FONT_SIZE_MIN} and ${UI_FONT_SIZE_MAX}.`);
  }
  const lineHeight = ui.lineHeight;
  if (typeof lineHeight !== "number" || !Number.isFinite(lineHeight)
    || lineHeight < UI_LINE_HEIGHT_MIN || lineHeight > UI_LINE_HEIGHT_MAX) {
    throw new Error(`UI line height must be between ${UI_LINE_HEIGHT_MIN} and ${UI_LINE_HEIGHT_MAX}.`);
  }
  const density = ui.density;
  if (typeof density !== "string" || !(UI_DENSITIES as readonly string[]).includes(density)) {
    throw new Error(`Unknown UI density "${String(density)}".`);
  }
  return {
    theme: theme as ThemeSelection,
    accent: normalizeHexColor(accent) ?? "",
    ui: {
      fontSize,
      lineHeight,
      density: density as UiDensity,
    },
  };
}

/** Build the appearance block an export carries from the current settings. */
export function appearanceForExport(state: {
  theme: ThemeSelection;
  accent: string;
  fontSize: number;
  lineHeight: number;
  density: UiDensity;
}): ExportedAppearance {
  return parseExportedAppearance({
    theme: state.theme,
    accent: normalizeHexColor(state.accent) ?? "",
    ui: { fontSize: state.fontSize, lineHeight: state.lineHeight, density: state.density },
  });
}
