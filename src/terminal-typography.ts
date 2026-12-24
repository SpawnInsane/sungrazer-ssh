/**
 * Pure module: terminal typography, cursor, and padding defaults and helpers.
 *
 * The settings window edits these fields; `terminalOptions()` in main.ts merges
 * them into xterm's options. Nothing here touches the DOM so it stays testable
 * in plain node.
 */

/** Name of the bundled monospace face declared in style.css. */
export const BUNDLED_FONT_FAMILY = "Sungrazer Mono";

/** The bundled face first, followed by the system stacks as fallbacks. */
export const DEFAULT_FONT_FAMILY =
  '"Sungrazer Mono", "Cascadia Mono", "SFMono-Regular", Consolas, "Liberation Mono", monospace';

/** The fallback stack used when the bundled face is turned off. */
export const SYSTEM_FONT_FAMILY =
  '"Cascadia Mono", "SFMono-Regular", Consolas, "Liberation Mono", monospace';

/** Curated families offered as suggestions in the font family field. */
export const FONT_FAMILY_SUGGESTIONS = [
  "Cascadia Mono",
  "Cascadia Code",
  "JetBrains Mono",
  "Fira Code",
  "Source Code Pro",
  "DejaVu Sans Mono",
  "Liberation Mono",
  "Consolas",
  "Menlo",
  "Monaco",
  "Courier New",
];

export type TerminalCursorStyle = "bar" | "block" | "underline";
export type TerminalCursorInactiveStyle = "outline" | "block" | "bar" | "underline" | "none";

export const cursorStyles: readonly TerminalCursorStyle[] = ["bar", "block", "underline"];
export const cursorInactiveStyles: readonly TerminalCursorInactiveStyle[] = [
  "outline", "block", "bar", "underline", "none",
];

export const DEFAULT_TERMINAL_APPEARANCE = {
  fontFamily: "",
  fontWeight: 400,
  fontWeightBold: 700,
  lineHeight: 1.24,
  letterSpacing: 0,
  cursorStyle: "bar" as TerminalCursorStyle,
  cursorBlink: true,
  cursorWidth: 1,
  cursorInactiveStyle: "outline" as TerminalCursorInactiveStyle,
  padding: 4,
} as const;

function clamp(value: unknown, fallback: number, min: number, max: number): number {
  const number = typeof value === "string" && value.trim() !== "" ? Number(value) : value;
  if (typeof number !== "number" || !Number.isFinite(number)) return fallback;
  return Math.min(max, Math.max(min, number));
}

export function clampFontWeight(value: unknown, fallback: number = DEFAULT_TERMINAL_APPEARANCE.fontWeight): number {
  return Math.round(clamp(value, fallback, 100, 900));
}

export function clampFontWeightBold(value: unknown, fallback: number = DEFAULT_TERMINAL_APPEARANCE.fontWeightBold): number {
  return Math.round(clamp(value, fallback, 100, 900));
}

export function clampLineHeight(value: unknown, fallback: number = DEFAULT_TERMINAL_APPEARANCE.lineHeight): number {
  return Math.round(clamp(value, fallback, 0.8, 2) * 100) / 100;
}

export function clampLetterSpacing(value: unknown, fallback: number = DEFAULT_TERMINAL_APPEARANCE.letterSpacing): number {
  return Math.round(clamp(value, fallback, -1, 5) * 10) / 10;
}

export function clampCursorWidth(value: unknown, fallback: number = DEFAULT_TERMINAL_APPEARANCE.cursorWidth): number {
  return Math.round(clamp(value, fallback, 1, 10));
}

export function clampTerminalPadding(value: unknown, fallback: number = DEFAULT_TERMINAL_APPEARANCE.padding): number {
  return Math.round(clamp(value, fallback, 0, 24));
}

export function parseCursorStyle(value: unknown): TerminalCursorStyle {
  return cursorStyles.includes(value as TerminalCursorStyle)
    ? value as TerminalCursorStyle
    : DEFAULT_TERMINAL_APPEARANCE.cursorStyle;
}

export function parseCursorInactiveStyle(value: unknown): TerminalCursorInactiveStyle {
  return cursorInactiveStyles.includes(value as TerminalCursorInactiveStyle)
    ? value as TerminalCursorInactiveStyle
    : DEFAULT_TERMINAL_APPEARANCE.cursorInactiveStyle;
}

/**
 * Turn the stored font family choice into an xterm `fontFamily` value.
 * An empty value selects the bundled stack. A single family is quoted when it
 * contains spaces and always keeps `monospace` as the fallback tail; a value
 * with commas is treated as a stack and only gets `monospace` appended when
 * no generic family ends it.
 */
export function terminalFontFamily(custom: string | undefined, bundled = true): string {
  const defaultStack = bundled ? DEFAULT_FONT_FAMILY : SYSTEM_FONT_FAMILY;
  const trimmed = (custom ?? "").trim();
  if (!trimmed) return defaultStack;
  if (trimmed.includes(",")) {
    const last = trimmed.split(",").pop()?.trim().toLowerCase() ?? "";
    const generic = ["monospace", "serif", "sans-serif", "cursive", "fantasy", "system-ui", "ui-monospace"];
    return generic.includes(last) ? trimmed : `${trimmed}, monospace`;
  }
  const needsQuotes = /\s/.test(trimmed) && !/^["'].*["']$/.test(trimmed);
  return `${needsQuotes ? `"${trimmed}"` : trimmed}, monospace`;
}
