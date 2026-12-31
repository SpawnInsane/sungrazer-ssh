import { describe, expect, it } from "vitest";
import type { DiagnosticLogInfo } from "./desktop";
import { describeDiagnosticStatus, logSize } from "./diagnostics";

const info = (overrides: Partial<DiagnosticLogInfo> = {}): DiagnosticLogInfo => ({
  path: "/home/user/.local/share/sungrazer/logs/sungrazer.log",
  directory: "/home/user/.local/share/sungrazer/logs",
  exists: true,
  size: 0,
  debug: false,
  ...overrides,
});

describe("logSize", () => {
  it("formats bytes, kilobytes, and megabytes", () => {
    expect(logSize(0)).toBe("0 bytes");
    expect(logSize(512)).toBe("512 bytes");
    expect(logSize(1024)).toBe("1 KB");
    expect(logSize(1024 * 1024)).toBe("1.0 MB");
    expect(logSize(5 * 1024 * 1024)).toBe("5.0 MB");
  });
});

describe("describeDiagnosticStatus", () => {
  it("describes an existing log with its size", () => {
    expect(describeDiagnosticStatus(info({ size: 2048 }))).toBe("2 KB, newest records last");
  });

  it("describes a missing log", () => {
    expect(describeDiagnosticStatus(info({ exists: false }))).toBe("The log is created on the next launch or error.");
  });

  it("notes when debug mode is on", () => {
    expect(describeDiagnosticStatus(info({ size: 512, debug: true }))).toBe("512 bytes, newest records last · debug mode on");
  });

  it("notes debug mode even when the log is missing", () => {
    expect(describeDiagnosticStatus(info({ exists: false, debug: true }))).toBe("The log is created on the next launch or error. · debug mode on");
  });

  it("omits the debug suffix when debug mode is off", () => {
    expect(describeDiagnosticStatus(info({ size: 1024 * 1024 }))).not.toContain("debug mode on");
  });
});
