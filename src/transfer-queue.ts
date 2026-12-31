import type { SftpEntry } from "./desktop";

export type TransferDirection = "upload" | "download";
export type TransferState = "queued" | "running" | "done" | "failed" | "cancelled" | "exists";

export interface TransferJob {
  id: string;
  direction: TransferDirection;
  remotePath: string;
  localPath: string;
  name: string;
  size: number;
  transferred: number;
  state: TransferState;
  /** Connection the job runs on; reset when the transfer connection changes. */
  connectionId: string;
  /** Send overwrite=true to the backend on the next attempt. */
  overwrite: boolean;
  /** Continue from a partial file on the next attempt. */
  resume: boolean;
  error?: string;
  sha256?: string;
  resumedFrom?: number;
}

/** The result fields a job takes from the backend, or a local failure. */
export interface TransferOutcome {
  status: "done" | "cancelled" | "exists" | "error";
  path?: string;
  size?: number;
  sha256?: string;
  resumedFrom?: number;
  transferred?: number;
  total?: number;
  error?: string;
}

const MAX_NAME_LENGTH = 255;
const CONTROL_CHARS = /[\u0000-\u001f\u007f-\u009f\u202a-\u202e\u2066-\u2069]/u;

/** Join a remote POSIX directory and a single entry name. */
export function remoteJoin(dir: string, name: string): string {
  const trimmed = name.replace(/^\/+/, "");
  const base = dir.trim();
  if (!base || base === "/") return `/${trimmed}`;
  return `${base.replace(/\/+$/, "")}/${trimmed}`;
}

/** The parent of a remote POSIX path; root stays root. */
export function remoteParent(path: string): string {
  const trimmed = path.trim().replace(/\/+$/, "");
  if (!trimmed || trimmed === "/") return "/";
  const index = trimmed.lastIndexOf("/");
  if (index < 0) return "/";
  if (index === 0) return "/";
  return trimmed.slice(0, index);
}

/**
 * The path of `path` relative to the remote folder `parent`, for display in
 * search results. Paths outside `parent`, or equal to it, are returned as-is.
 */
export function relativePath(parent: string, path: string): string {
  const trimmedParent = parent.trim();
  const target = path.trim();
  if (!trimmedParent) return target;
  const base = trimmedParent.replace(/\/+$/, "");
  if (!target.startsWith(`${base}/`)) return target;
  const remainder = target.slice(base.length + 1).replace(/^\/+/, "");
  return remainder || target;
}

/** The final component of a local path using either separator. */
export function localBaseName(path: string): string {
  const trimmed = path.trim().replace(/[\\/]+$/, "");
  if (!trimmed) return "";
  const parts = trimmed.split(/[\\/]/);
  return parts[parts.length - 1] ?? "";
}

/** Join a local folder and an entry name with the folder's separator style. */
export function localJoin(folder: string, name: string): string {
  const base = folder.trim().replace(/[\\/]+$/, "");
  if (!base) return name;
  const separator = base.includes("\\") && !base.includes("/") ? "\\" : "/";
  return `${base}${separator}${name}`;
}

/**
 * The inclusive slice of `filePaths` between `anchor` and `target`, in either
 * direction. A missing anchor (or one not in the list) selects only `target`.
 */
export function rangeSelection(filePaths: readonly string[], anchor: string | null, target: string): string[] {
  const anchorIndex = anchor === null ? -1 : filePaths.indexOf(anchor);
  if (anchorIndex < 0) return [target];
  const targetIndex = filePaths.indexOf(target);
  if (targetIndex < 0) return [target];
  const start = Math.min(anchorIndex, targetIndex);
  const end = Math.max(anchorIndex, targetIndex);
  return filePaths.slice(start, end + 1);
}

export interface SelectionDownloadItem {
  name: string;
  relative?: string;
  path: string;
  size: number;
}

export interface SelectionDownloadTarget {
  name: string;
  remotePath: string;
  localPath: string;
  size: number;
}

function splitNameExtension(name: string): { base: string; extension: string } {
  const dot = name.lastIndexOf(".");
  if (dot <= 0 || dot === name.length - 1) return { base: name, extension: "" };
  return { base: name.slice(0, dot), extension: name.slice(dot) };
}

const UNSAFE_LOCAL_CHARS = /[\\/:*?"<>|\u0000-\u001f\u007f-\u009f\u202a-\u202e\u2066-\u2069]/gu;

function fitLocalNameLength(name: string): string {
  const chars = [...name];
  if (chars.length <= MAX_NAME_LENGTH) return name;
  const { base, extension } = splitNameExtension(name);
  const extensionChars = [...extension];
  const budget = MAX_NAME_LENGTH - extensionChars.length;
  if (extensionChars.length > 0 && budget >= 1) {
    return `${[...base].slice(0, budget).join("")}${extension}`;
  }
  return chars.slice(0, MAX_NAME_LENGTH).join("");
}

/** Turn a remote relative path into one safe local file-name component. */
function safeLocalName(raw: string): string {
  const components = raw.split("/").map((component) => {
    const cleaned = component.replace(UNSAFE_LOCAL_CHARS, "_").trim();
    if (!cleaned || cleaned === "." || cleaned === "..") return "_";
    return cleaned;
  });
  const joined = components.join("_").trim();
  const candidate = !joined || joined === "." || joined === ".."
    ? "_"
    : fitLocalNameLength(joined);
  return validEntryName(candidate) ? candidate : "_";
}

function localNameWithSuffix(name: string, ordinal: number): string {
  const { base, extension } = splitNameExtension(name);
  const suffix = `-${ordinal}`;
  const extensionChars = [...extension];
  const suffixLength = [...suffix].length;
  const fittedExtension = extensionChars.length + suffixLength < MAX_NAME_LENGTH
    ? extension
    : "";
  const budget = MAX_NAME_LENGTH - suffixLength - [...fittedExtension].length;
  const next = `${[...base].slice(0, Math.max(0, budget)).join("")}${suffix}${fittedExtension}`;
  return validEntryName(next) ? next : `download-${ordinal}`;
}

/**
 * Local download targets for a multi-file selection. Items that share a base
 * name are flattened with their relative folder paths so they stay distinct;
 * any remaining collision gets a stable numeric suffix before the extension.
 */
export function selectionDownloadTargets(
  items: readonly SelectionDownloadItem[],
  folder: string,
): SelectionDownloadTarget[] {
  const nameCounts = new Map<string, number>();
  for (const item of items) {
    nameCounts.set(item.name, (nameCounts.get(item.name) ?? 0) + 1);
  }

  const candidates = items.map((item) => {
    const colliding = (nameCounts.get(item.name) ?? 0) > 1;
    if (colliding && item.relative) {
      return safeLocalName(item.relative);
    }
    return safeLocalName(item.name);
  });

  const used = new Map<string, number>();
  const names: string[] = [];
  for (const candidate of candidates) {
    const seen = used.get(candidate) ?? 0;
    if (seen === 0 && validEntryName(candidate)) {
      used.set(candidate, 1);
      names.push(candidate);
      continue;
    }
    let ordinal = Math.max(seen, 0) + 1;
    let next = localNameWithSuffix(candidate, ordinal);
    while (used.has(next)) {
      ordinal += 1;
      next = localNameWithSuffix(candidate, ordinal);
    }
    used.set(candidate, ordinal);
    used.set(next, 1);
    names.push(next);
  }

  return items.map((item, index) => {
    const name = names[index] ?? safeLocalName(item.name);
    return {
      name,
      remotePath: item.path,
      localPath: localJoin(folder, name),
      size: item.size,
    };
  });
}

/** True when a name is a single safe file or folder component. */
export function validEntryName(name: string): boolean {
  if (!name || name !== name.trim()) return false;
  if (name === "." || name === "..") return false;
  if ([...name].length > MAX_NAME_LENGTH) return false;
  if (CONTROL_CHARS.test(name)) return false;
  if (name.includes("/") || name.includes("\\") || name.includes(":")) return false;
  return true;
}

/** Human-readable byte count with binary units. */
export function formatBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes <= 0) return "0 B";
  const units = ["B", "KB", "MB", "GB", "TB", "PB"];
  let value = bytes;
  let unit = 0;
  while (value >= 1024 && unit < units.length - 1) {
    value /= 1024;
    unit += 1;
  }
  if (unit === 0) return `${Math.round(value)} B`;
  const rounded = value >= 10 ? value.toFixed(0) : value.toFixed(1);
  const text = rounded.endsWith(".0") ? rounded.slice(0, -2) : rounded;
  return `${text} ${units[unit]}`;
}

/** Completion percentage clamped between 0 and 100. */
export function transferPercent(transferred: number, total: number): number {
  if (!Number.isFinite(transferred) || !Number.isFinite(total) || total <= 0) return 0;
  if (transferred <= 0) return 0;
  return Math.min(100, Math.max(0, Math.round((transferred / total) * 100)));
}

/** Directories first, then case-insensitive name order. */
export function sortEntries<T extends Pick<SftpEntry, "name" | "kind">>(entries: readonly T[]): T[] {
  return [...entries].sort((left, right) => {
    const leftDir = left.kind === "directory" ? 0 : 1;
    const rightDir = right.kind === "directory" ? 0 : 1;
    if (leftDir !== rightDir) return leftDir - rightDir;
    const insensitive = left.name.localeCompare(right.name, undefined, { sensitivity: "base" });
    if (insensitive !== 0) return insensitive;
    return left.name < right.name ? -1 : left.name > right.name ? 1 : 0;
  });
}

export function enqueue(jobs: readonly TransferJob[], job: TransferJob): TransferJob[] {
  return [...jobs, { ...job }];
}

/** The next job to run, or null while another job is still running. */
export function nextQueued(jobs: readonly TransferJob[]): TransferJob | null {
  if (jobs.some((job) => job.state === "running")) return null;
  return jobs.find((job) => job.state === "queued") ?? null;
}

export function startJob(jobs: readonly TransferJob[], id: string): TransferJob[] {
  return jobs.map((job) => {
    if (job.id !== id) return job;
    return {
      ...job,
      state: "running",
      error: undefined,
      sha256: undefined,
      transferred: job.resume ? job.transferred : 0,
    };
  });
}

export function applyProgress(
  jobs: readonly TransferJob[],
  id: string,
  progress: { transferred: number; total: number },
): TransferJob[] {
  return jobs.map((job) => {
    if (job.id !== id) return job;
    const total = Number.isFinite(progress.total) && progress.total > 0 ? progress.total : job.size;
    const transferred = Number.isFinite(progress.transferred) && progress.transferred >= 0
      ? progress.transferred
      : job.transferred;
    return { ...job, size: total, transferred };
  });
}

export function applyResult(jobs: readonly TransferJob[], id: string, outcome: TransferOutcome): TransferJob[] {
  return jobs.map((job) => {
    if (job.id !== id) return job;
    const reportedSize = outcome.size !== undefined && Number.isFinite(outcome.size) ? outcome.size : job.size;
    const reportedTransferred = outcome.transferred !== undefined && Number.isFinite(outcome.transferred)
      ? outcome.transferred
      : job.transferred;
    switch (outcome.status) {
      case "done":
        return {
          ...job,
          state: "done",
          size: reportedSize,
          transferred: reportedTransferred || reportedSize,
          sha256: outcome.sha256 ?? "",
          resumedFrom: outcome.resumedFrom ?? job.resumedFrom,
          error: undefined,
        };
      case "cancelled":
        return {
          ...job,
          state: "cancelled",
          size: reportedSize,
          transferred: reportedTransferred,
          sha256: undefined,
          resumedFrom: outcome.resumedFrom ?? job.resumedFrom,
          error: undefined,
        };
      case "exists":
        return {
          ...job,
          state: "exists",
          size: reportedSize,
          transferred: 0,
          sha256: undefined,
          error: undefined,
        };
      default:
        return {
          ...job,
          state: "failed",
          transferred: reportedTransferred,
          error: outcome.error || "The transfer failed.",
        };
    }
  });
}

/** Requeue a failed or cancelled job, keeping its partial data. */
export function retryJob(jobs: readonly TransferJob[], id: string): TransferJob[] {
  return jobs.map((job) => {
    if (job.id !== id) return job;
    return {
      ...job,
      state: "queued",
      resume: true,
      error: undefined,
      sha256: undefined,
    };
  });
}

/**
 * Accept the existing destination and requeue with overwrite enabled. The
 * transfer restarts from the beginning: the existing remote file is a complete
 * file, not a partial upload to continue into.
 */
export function overwriteJob(jobs: readonly TransferJob[], id: string): TransferJob[] {
  return jobs.map((job) => {
    if (job.id !== id) return job;
    return {
      ...job,
      state: "queued",
      overwrite: true,
      resume: false,
      error: undefined,
      sha256: undefined,
    };
  });
}

export function removeJob(jobs: readonly TransferJob[], id: string): TransferJob[] {
  return jobs.filter((job) => job.id !== id);
}

export function setJobConnection(jobs: readonly TransferJob[], id: string, connectionId: string): TransferJob[] {
  return jobs.map((job) => (job.id === id ? { ...job, connectionId } : job));
}

/** Re-bind every unfinished job to a new connection. */
export function reassignConnection(jobs: readonly TransferJob[], connectionId: string): TransferJob[] {
  return jobs.map((job) => (job.state === "done" || job.state === "failed" || job.state === "cancelled" || job.state === "exists"
    ? job
    : { ...job, connectionId }));
}
