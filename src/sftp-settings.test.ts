import { describe, it, expect } from "vitest";
import {
  SFTP_DOWNLOAD_WORKERS_DEFAULT,
  SFTP_DOWNLOAD_WORKERS_MAX,
  SFTP_DOWNLOAD_WORKERS_MIN,
  clampSftpDownloadWorkers,
} from "./sftp-settings";

describe("sftp download workers constants", () => {
  it("exposes the documented bounds and default", () => {
    expect(SFTP_DOWNLOAD_WORKERS_DEFAULT).toBe(4);
    expect(SFTP_DOWNLOAD_WORKERS_MIN).toBe(1);
    expect(SFTP_DOWNLOAD_WORKERS_MAX).toBe(8);
  });
});

describe("clampSftpDownloadWorkers", () => {
  it("accepts in-range integers", () => {
    expect(clampSftpDownloadWorkers(1)).toBe(1);
    expect(clampSftpDownloadWorkers(4)).toBe(4);
    expect(clampSftpDownloadWorkers(8)).toBe(8);
  });

  it("clamps out-of-range numbers to 1..8", () => {
    expect(clampSftpDownloadWorkers(0)).toBe(1);
    expect(clampSftpDownloadWorkers(-1)).toBe(1);
    expect(clampSftpDownloadWorkers(-100)).toBe(1);
    expect(clampSftpDownloadWorkers(9)).toBe(8);
    expect(clampSftpDownloadWorkers(100)).toBe(8);
  });

  it("rounds to the nearest integer before clamping", () => {
    expect(clampSftpDownloadWorkers(4.6)).toBe(5);
    expect(clampSftpDownloadWorkers(4.4)).toBe(4);
    expect(clampSftpDownloadWorkers(2.5)).toBe(3);
    expect(clampSftpDownloadWorkers(0.4)).toBe(1);
    expect(clampSftpDownloadWorkers(8.6)).toBe(8);
  });

  it("accepts numeric strings, trimming surrounding whitespace", () => {
    expect(clampSftpDownloadWorkers("6")).toBe(6);
    expect(clampSftpDownloadWorkers(" 6 ")).toBe(6);
    expect(clampSftpDownloadWorkers("4.6")).toBe(5);
    expect(clampSftpDownloadWorkers("0")).toBe(1);
    expect(clampSftpDownloadWorkers("99")).toBe(8);
  });

  it("falls back to the default 4 for invalid values", () => {
    for (const invalid of [NaN, Infinity, -Infinity, "", "   ", "abc", "4x", true, false, null, undefined, {}, [], () => 3]) {
      expect(clampSftpDownloadWorkers(invalid)).toBe(SFTP_DOWNLOAD_WORKERS_DEFAULT);
    }
  });

  it("uses and clamps a custom fallback when the value is invalid", () => {
    expect(clampSftpDownloadWorkers("abc", 6)).toBe(6);
    expect(clampSftpDownloadWorkers(undefined, 2)).toBe(2);
    expect(clampSftpDownloadWorkers(null, 0)).toBe(1);
    expect(clampSftpDownloadWorkers("bad", 99)).toBe(8);
    expect(clampSftpDownloadWorkers("bad", 2.6)).toBe(3);
    expect(clampSftpDownloadWorkers("bad", NaN)).toBe(SFTP_DOWNLOAD_WORKERS_DEFAULT);
    expect(clampSftpDownloadWorkers("bad", "7" as unknown as number)).toBe(7);
  });

  it("prefers a valid value over the fallback", () => {
    expect(clampSftpDownloadWorkers(3, 7)).toBe(3);
    expect(clampSftpDownloadWorkers("5", 1)).toBe(5);
  });
});
