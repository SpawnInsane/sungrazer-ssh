import { describe, expect, it } from "vitest";
import {
  applyProgress,
  applyResult,
  enqueue,
  formatBytes,
  localBaseName,
  localJoin,
  nextQueued,
  overwriteJob,
  reassignConnection,
  relativePath,
  remoteJoin,
  remoteParent,
  removeJob,
  retryJob,
  setJobConnection,
  sortEntries,
  startJob,
  transferPercent,
  validEntryName,
  type TransferJob,
} from "./transfer-queue";

function job(overrides: Partial<TransferJob> = {}): TransferJob {
  return {
    id: "job-1",
    direction: "download",
    remotePath: "/home/user/file.txt",
    localPath: "C:\\Users\\user\\file.txt",
    name: "file.txt",
    size: 100,
    transferred: 0,
    state: "queued",
    connectionId: "conn-1",
    overwrite: false,
    resume: false,
    ...overrides,
  };
}

describe("transfer path helpers", () => {
  it("joins remote POSIX paths", () => {
    expect(remoteJoin("/home/user", "notes.txt")).toBe("/home/user/notes.txt");
    expect(remoteJoin("/", "etc")).toBe("/etc");
    expect(remoteJoin("", "tmp")).toBe("/tmp");
    expect(remoteJoin("/home/user/", "a.txt")).toBe("/home/user/a.txt");
  });

  it("finds remote parents with root as the ceiling", () => {
    expect(remoteParent("/home/user/file.txt")).toBe("/home/user");
    expect(remoteParent("/home/user/")).toBe("/home");
    expect(remoteParent("/home")).toBe("/");
    expect(remoteParent("/")).toBe("/");
    expect(remoteParent("")).toBe("/");
  });

  it("renders paths relative to the searched folder", () => {
    expect(relativePath("/home/operator/configs", "/home/operator/configs/backups/a.cfg"))
      .toBe("backups/a.cfg");
    expect(relativePath("/home/operator/configs", "/home/operator/configs/a.cfg")).toBe("a.cfg");
    expect(relativePath("/", "/etc/hosts")).toBe("etc/hosts");
    expect(relativePath("/home/operator/configs/", "/home/operator/configs/backups/a.cfg"))
      .toBe("backups/a.cfg");
    expect(relativePath("/home/operator/configs", "/home/operator/configs//backups//a.cfg"))
      .toBe("backups//a.cfg");
    expect(relativePath("/home/operator/configs", "/home/operator/configs2/a.cfg"))
      .toBe("/home/operator/configs2/a.cfg");
    expect(relativePath("/home/operator/configs", "/home/operator/configs"))
      .toBe("/home/operator/configs");
    expect(relativePath("/home/operator/configs", "/home/operator/configs/"))
      .toBe("/home/operator/configs/");
    expect(relativePath("/home/operator/configs", "/etc/hosts")).toBe("/etc/hosts");
  });

  it("reads local base names and joins local folders", () => {
    expect(localBaseName("C:\\Users\\me\\report.pdf")).toBe("report.pdf");
    expect(localBaseName("/home/me/report.pdf")).toBe("report.pdf");
    expect(localBaseName("C:\\Users\\me\\folder\\")).toBe("folder");
    expect(localBaseName("")).toBe("");
    expect(localJoin("C:\\Users\\me\\Downloads", "report.pdf")).toBe("C:\\Users\\me\\Downloads\\report.pdf");
    expect(localJoin("C:\\Users\\me\\Downloads\\", "report.pdf")).toBe("C:\\Users\\me\\Downloads\\report.pdf");
    expect(localJoin("/home/me/downloads", "report.pdf")).toBe("/home/me/downloads/report.pdf");
    expect(localJoin("", "report.pdf")).toBe("report.pdf");
  });
});

describe("entry name validation", () => {
  it("accepts safe single components", () => {
    expect(validEntryName("report.pdf")).toBe(true);
    expect(validEntryName(".env")).toBe(true);
    expect(validEntryName("My Folder 2")).toBe(true);
  });

  it("rejects separators, traversal, drives, control characters and blanks", () => {
    for (const bad of ["", " ", "..", ".", "a/b", "a\\b", "C:name", "C:\\name", "bad\u0000name", " padded", "padded "]) {
      expect(validEntryName(bad), JSON.stringify(bad)).toBe(false);
    }
    expect(validEntryName("x".repeat(256))).toBe(false);
  });
});

describe("byte and percent formatting", () => {
  it("formats bytes with binary units", () => {
    expect(formatBytes(0)).toBe("0 B");
    expect(formatBytes(-5)).toBe("0 B");
    expect(formatBytes(Number.NaN)).toBe("0 B");
    expect(formatBytes(1023)).toBe("1023 B");
    expect(formatBytes(1024)).toBe("1 KB");
    expect(formatBytes(1536)).toBe("1.5 KB");
    expect(formatBytes(12 * 1024 * 1024)).toBe("12 MB");
    expect(formatBytes(5 * 1024 * 1024 * 1024)).toBe("5 GB");
  });

  it("clamps transfer percentages", () => {
    expect(transferPercent(0, 100)).toBe(0);
    expect(transferPercent(50, 100)).toBe(50);
    expect(transferPercent(100, 100)).toBe(100);
    expect(transferPercent(200, 100)).toBe(100);
    expect(transferPercent(-10, 100)).toBe(0);
    expect(transferPercent(50, 0)).toBe(0);
    expect(transferPercent(1, 3)).toBe(33);
  });
});

describe("entry sorting", () => {
  it("puts directories first and then sorts names case-insensitively", () => {
    const entries = [
      { name: "zeta.txt", kind: "file" as const },
      { name: "Beta", kind: "directory" as const },
      { name: "alpha.txt", kind: "file" as const },
      { name: "beta", kind: "directory" as const },
      { name: "link", kind: "symlink" as const },
    ];
    const sorted = sortEntries(entries);
    expect(sorted.map((entry) => entry.name)).toEqual(["Beta", "beta", "alpha.txt", "link", "zeta.txt"]);
    expect(entries[0]?.name).toBe("zeta.txt");
  });
});

describe("transfer queue transitions", () => {
  it("runs one job at a time in enqueue order", () => {
    let jobs = enqueue([], job({ id: "a" }));
    jobs = enqueue(jobs, job({ id: "b" }));
    expect(nextQueued(jobs)?.id).toBe("a");

    jobs = startJob(jobs, "a");
    expect(jobs[0]?.state).toBe("running");
    expect(nextQueued(jobs)).toBeNull();

    jobs = applyResult(jobs, "a", { status: "done", size: 100, sha256: "abc", transferred: 100, total: 100 });
    expect(jobs[0]?.state).toBe("done");
    expect(nextQueued(jobs)?.id).toBe("b");
  });

  it("applies progress to the matching job only", () => {
    let jobs = startJob(enqueue([], job({ id: "a" })), "a");
    jobs = enqueue(jobs, job({ id: "b" }));
    jobs = applyProgress(jobs, "a", { transferred: 25, total: 200 });
    expect(jobs[0]).toMatchObject({ transferred: 25, size: 200 });
    expect(jobs[1]).toMatchObject({ transferred: 0, size: 100 });
  });

  it("maps done, cancelled and exists results", () => {
    const base = enqueue([], job({ id: "a" }));
    const done = applyResult(base, "a", {
      status: "done", size: 100, sha256: "deadbeef", resumedFrom: 10, transferred: 100, total: 100,
    })[0]!;
    expect(done).toMatchObject({ state: "done", size: 100, transferred: 100, sha256: "deadbeef", resumedFrom: 10 });
    expect(done.error).toBeUndefined();

    const cancelled = applyResult(base, "a", {
      status: "cancelled", size: 100, sha256: "", resumedFrom: 0, transferred: 40, total: 100,
    })[0]!;
    expect(cancelled).toMatchObject({ state: "cancelled", size: 100, transferred: 40, resumedFrom: 0 });
    expect(cancelled.sha256).toBeUndefined();

    const exists = applyResult(base, "a", { status: "exists", size: 512, sha256: "", transferred: 0, total: 0 })[0]!;
    expect(exists).toMatchObject({ state: "exists", size: 512, transferred: 0 });
    expect(exists.error).toBeUndefined();
  });

  it("maps errors to a failed job with a message", () => {
    const jobs = applyResult(enqueue([], job({ id: "a" })), "a", { status: "error", error: "Permission denied" });
    expect(jobs[0]).toMatchObject({ state: "failed", error: "Permission denied" });
    const fallback = applyResult(enqueue([], job({ id: "a" })), "a", { status: "error" })[0]!;
    expect(fallback.error).toBe("The transfer failed.");
  });

  it("keeps partial data and resume flags on retry", () => {
    let jobs = startJob(enqueue([], job({ id: "a", size: 100 })), "a");
    jobs = applyProgress(jobs, "a", { transferred: 40, total: 100 });
    jobs = applyResult(jobs, "a", { status: "cancelled", size: 100, transferred: 40, total: 100, resumedFrom: 0 });
    jobs = retryJob(jobs, "a");
    expect(jobs[0]).toMatchObject({ state: "queued", resume: true, transferred: 40, size: 100 });
    jobs = startJob(jobs, "a");
    expect(jobs[0]).toMatchObject({ state: "running", transferred: 40 });
  });

  it("starts fresh jobs at zero even when a previous attempt left bytes", () => {
    const jobs = startJob([job({ id: "a", transferred: 80, resume: false })], "a");
    expect(jobs[0]).toMatchObject({ state: "running", transferred: 0 });
  });

  it("overwrite requeues with overwrite enabled and restarts the transfer", () => {
    const jobs = overwriteJob([job({ id: "a", state: "exists", size: 10, resume: true })], "a");
    expect(jobs[0]).toMatchObject({ state: "queued", overwrite: true, resume: false });
  });

  it("removes jobs and updates per-job connection ids", () => {
    let jobs = enqueue(enqueue([], job({ id: "a" })), job({ id: "b" }));
    jobs = setJobConnection(jobs, "a", "conn-2");
    expect(jobs.map((entry) => entry.connectionId)).toEqual(["conn-2", "conn-1"]);
    jobs = removeJob(jobs, "a");
    expect(jobs.map((entry) => entry.id)).toEqual(["b"]);
  });

  it("reassigns only unfinished jobs to a new connection", () => {
    const jobs = reassignConnection([
      job({ id: "a", state: "queued" }),
      job({ id: "b", state: "done", connectionId: "conn-old" }),
      job({ id: "c", state: "cancelled", connectionId: "conn-old" }),
    ], "conn-new");
    expect(jobs[0]?.connectionId).toBe("conn-new");
    expect(jobs[1]?.connectionId).toBe("conn-old");
    expect(jobs[2]?.connectionId).toBe("conn-old");
  });
});
