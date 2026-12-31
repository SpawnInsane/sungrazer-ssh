import type { DiagnosticLogInfo } from "./desktop";

/** Format a byte count for the diagnostic log status line. */
export function logSize(bytes: number): string {
  if (bytes < 1024) return `${bytes} bytes`;
  if (bytes < 1024 * 1024) return `${Math.round(bytes / 1024)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
}

/** Describe the diagnostic log file state, including whether Debug mode is on. */
export function describeDiagnosticStatus(info: DiagnosticLogInfo): string {
  const base = info.exists
    ? `${logSize(info.size)}, newest records last`
    : "The log is created on the next launch or error.";
  return info.debug ? `${base} · debug mode on` : base;
}
