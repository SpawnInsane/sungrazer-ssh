import { describe, expect, it } from "vitest";
import { exportResultMessage, exportSummary, validateExportPassphrase } from "./device-export";

describe("device export passphrase", () => {
  it("requires a passphrase of at least eight characters", () => {
    expect(validateExportPassphrase("", "")).toMatch(/enter a passphrase/i);
    expect(validateExportPassphrase("short", "short")).toMatch(/at least 8/i);
  });

  it("requires the confirmation to match", () => {
    expect(validateExportPassphrase("correct horse", "correct hors")).toMatch(/do not match/i);
    expect(validateExportPassphrase("correct horse", "correct horse")).toBe("");
  });
});

describe("device export copy", () => {
  it("names the device count in the export summary", () => {
    expect(exportSummary(1)).toBe("Export 1 device to a JSON backup.");
    expect(exportSummary(3)).toBe("Export 3 devices to a JSON backup.");
  });

  it("reports saved logins only when the backup included them", () => {
    expect(exportResultMessage({ saved: true, devices: 2, credentials: 0 })).toBe("Exported 2 devices.");
    expect(exportResultMessage({ saved: true, devices: 1, credentials: 1 }))
      .toBe("Exported 1 device and 1 saved login.");
    expect(exportResultMessage({ saved: true, devices: 2, credentials: 3 }))
      .toBe("Exported 2 devices and 3 saved logins.");
  });
});
