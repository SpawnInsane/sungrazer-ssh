export const SFTP_DOWNLOAD_WORKERS_DEFAULT = 4;
export const SFTP_DOWNLOAD_WORKERS_MIN = 1;
export const SFTP_DOWNLOAD_WORKERS_MAX = 8;

function parseWorkersNumber(value: unknown): number | null {
  if (typeof value === "number") return Number.isFinite(value) ? value : null;
  if (typeof value === "string") {
    const trimmed = value.trim();
    if (!trimmed) return null;
    const parsed = Number(trimmed);
    return Number.isFinite(parsed) ? parsed : null;
  }
  return null;
}

function clampWorkers(value: number): number {
  return Math.min(SFTP_DOWNLOAD_WORKERS_MAX, Math.max(SFTP_DOWNLOAD_WORKERS_MIN, Math.round(value)));
}

/** Clamp to an integer 1..8; non-finite/blank/non-numeric falls back. */
export function clampSftpDownloadWorkers(
  value: unknown,
  fallback: number = SFTP_DOWNLOAD_WORKERS_DEFAULT,
): number {
  const parsed = parseWorkersNumber(value);
  if (parsed !== null) return clampWorkers(parsed);
  const fallbackParsed = parseWorkersNumber(fallback);
  return clampWorkers(fallbackParsed ?? SFTP_DOWNLOAD_WORKERS_DEFAULT);
}
