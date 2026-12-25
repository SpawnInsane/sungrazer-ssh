import { describe, expect, it } from "vitest";
import { appearanceForExport, parseExportedAppearance, type ExportedAppearance } from "./appearance-export";
import { createCustomScheme, importScheme } from "./custom-schemes";
import { buildDeviceBackup, parseDevices } from "./workspace";

const valid: ExportedAppearance = {
  theme: "graphite",
  accent: "#7aa2f7",
  ui: { fontSize: 16, lineHeight: 1.6, density: "compact" },
};

describe("exported appearance settings", () => {
  it("builds and parses a valid appearance block", () => {
    const exported = appearanceForExport({
      theme: "graphite",
      accent: "#7AA2F7",
      fontSize: 16,
      lineHeight: 1.6,
      density: "compact",
    });
    expect(exported).toEqual(valid);
    expect(parseExportedAppearance(exported)).toEqual(valid);
    expect(parseExportedAppearance({ ...valid, accent: "" }).accent).toBe("");
  });

  it("accepts the terminal-following theme and keeps it on round-trip", () => {
    const terminalTheme: ExportedAppearance = { ...valid, theme: "terminal" };
    expect(parseExportedAppearance(terminalTheme)).toEqual(terminalTheme);
    const exported = appearanceForExport({
      theme: "terminal",
      accent: "#7AA2F7",
      fontSize: 16,
      lineHeight: 1.6,
      density: "compact",
    });
    expect(exported.theme).toBe("terminal");
    expect(parseExportedAppearance(exported).theme).toBe("terminal");
    const backup = buildDeviceBackup([], false, terminalTheme);
    expect(parseDevices(backup, "backup.json").appearance?.theme).toBe("terminal");
  });

  it("rejects unknown keys, themes, and densities instead of falling back", () => {
    expect(() => parseExportedAppearance({ ...valid, extra: true })).toThrow(/Unknown appearance setting "extra"/);
    expect(() => parseExportedAppearance({ ...valid, theme: "solarized" })).toThrow(/Unknown appearance theme/);
    expect(() => parseExportedAppearance({ ...valid, ui: { ...valid.ui, mystery: 1 } }))
      .toThrow(/Unknown appearance\.ui setting "mystery"/);
    expect(() => parseExportedAppearance({ ...valid, ui: { ...valid.ui, density: "dense" } }))
      .toThrow(/Unknown UI density/);
  });

  it("rejects invalid colours and out-of-range UI values", () => {
    expect(() => parseExportedAppearance({ ...valid, accent: "blue" })).toThrow(/Invalid accent colour/);
    expect(() => parseExportedAppearance({ ...valid, accent: "#12345" })).toThrow(/Invalid accent colour/);
    expect(() => parseExportedAppearance({ ...valid, ui: { ...valid.ui, fontSize: 11 } })).toThrow(/font size/);
    expect(() => parseExportedAppearance({ ...valid, ui: { ...valid.ui, fontSize: 14.5 } })).toThrow(/font size/);
    expect(() => parseExportedAppearance({ ...valid, ui: { ...valid.ui, lineHeight: 2.5 } })).toThrow(/line height/);
    expect(() => parseExportedAppearance(null)).toThrow(/expected an object/);
    expect(() => parseExportedAppearance([])).toThrow(/expected an object/);
  });

  it("round-trips appearance through a device backup", () => {
    const backup = buildDeviceBackup([], false, valid);
    const parsed = parseDevices(backup, "backup.json");
    expect(parsed.devices).toEqual([]);
    expect(parsed.appearance).toEqual(valid);
  });

  it("carries custom colour schemes in the appearance block", () => {
    const scheme = createCustomScheme(importScheme(JSON.stringify({ name: "Soft", background: "#101010", foreground: "#eeeeee" })), []);
    const exported = appearanceForExport({
      theme: "midnight",
      accent: "",
      fontSize: 14,
      lineHeight: 1.45,
      density: "comfortable",
      customSchemes: [scheme],
    });
    expect(exported.customSchemes).toEqual([scheme]);
    expect(parseExportedAppearance(exported).customSchemes).toEqual([scheme]);
    expect(() => parseExportedAppearance({ ...valid, customSchemes: [{ id: "bad", name: "X", theme: {} }] }))
      .toThrow(/id/i);
    expect(() => parseExportedAppearance({ ...valid, customSchemes: [{ ...scheme, extra: true }] }))
      .toThrow(/Unknown custom colour scheme setting/);
  });

  it("keeps backups without appearance valid and unchanged", () => {
    const backup = JSON.stringify({ version: 1, devices: [] });
    expect(parseDevices(backup, "backup.json").appearance).toBeUndefined();
  });

  it("rejects a backup whose appearance block is invalid", () => {
    const backup = JSON.stringify({ version: 1, devices: [], appearance: { ...valid, theme: "nope" } });
    expect(() => parseDevices(backup, "backup.json")).toThrow(/Unknown appearance theme/);
  });
});
