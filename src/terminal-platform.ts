/**
 * xterm.js compatibility hints for the local PTY backend.
 */
import type { SessionKind } from "./desktop";

/** ConPTY reflows and repaints its own screen on resize; xterm.js needs its build. */
export interface ConptyCompatibility {
  backend: "conpty";
  buildNumber: number;
}

/** Session kinds that run under a Windows pseudoconsole (PTY-backed). */
const CONPTY_KINDS: readonly SessionKind[] = ["ssh", "sftp", "local"];

/**
 * Whether a session kind runs under ConPTY on Windows. Telnet, raw TCP, and
 * serial sessions use their own transports instead of a PTY, so xterm.js keeps
 * its plain resize behaviour for them.
 */
export function sessionUsesConpty(kind: SessionKind): boolean {
  return CONPTY_KINDS.includes(kind);
}

/**
 * Build the xterm.js `windowsPty` option from the host's Windows build number.
 *
 * ConPTY (the Windows pseudoconsole SSH, SFTP, and local shell sessions run
 * under) reflows and repaints its screen itself when the window resizes, and
 * on a taller window it fills the bottom with blank rows instead of pulling
 * scrollback back. Without this hint xterm.js reflows its own buffer
 * independently, so the two layouts disagree and earlier output loses or
 * rearranges characters. For ConPTY builds before 21376 xterm.js disables its
 * own reflow, because those versions re-send wrapped lines themselves; for
 * 21376 and later it keeps reflow enabled and adjusts its scrollback handling.
 */
export function conptyCompatibility(windowsBuild: number | null | undefined): ConptyCompatibility | undefined {
  if (typeof windowsBuild !== "number" || !Number.isInteger(windowsBuild) || windowsBuild <= 0) return undefined;
  return { backend: "conpty", buildNumber: windowsBuild };
}
