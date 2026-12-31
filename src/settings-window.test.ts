import { describe, it, expect } from "vitest";
import { settingsSections, settingsLastSectionKey, filterSettings } from "./settings-window";
import indexHtml from "../index.html?raw";

const paneIds = new Set<string>();
const idSet = new Set<string>();
const paneRegex = /data-settings-pane=["']([^"']+)["']/g;
let paneMatch;
while ((paneMatch = paneRegex.exec(indexHtml)) !== null) {
  paneIds.add(paneMatch[1]);
}
const idRegex = /id=["']([^"']+)["']/g;
let idMatch;
while ((idMatch = idRegex.exec(indexHtml)) !== null) {
  idSet.add(idMatch[1]);
}

describe("Settings registry integrity", () => {
  it("section ids are unique", () => {
    const ids = settingsSections.map(s => s.id);
    expect(new Set(ids).size).toBe(ids.length);
  });

  it("each settings group gives its sections distinct icons", () => {
    // Icons are read within a group, so a repeat between groups is fine.
    const seen = new Map<string, string>();
    for (const section of settingsSections) {
      const previous = seen.get(`${section.group}/${section.icon}`);
      expect(previous).toBeUndefined();
      seen.set(`${section.group}/${section.icon}`, section.id);
    }
  });

  it("section ids match pane markup", () => {
    for (const section of settingsSections) {
      expect(paneIds.has(section.id)).toBe(true);
    }
  });

  it("each section has required fields", () => {
    for (const section of settingsSections) {
      expect(section.label).not.toBe("");
      expect(section.group).not.toBe("");
      expect(section.hint).not.toBe("");
      expect(Array.isArray(section.items)).toBe(true);
      expect(section.items.length).toBeGreaterThan(0);
      for (const item of section.items) {
        expect(item.label).not.toBe("");
        expect(item.anchor).not.toBe("");
      }
    }
  });

  it("every anchor exists as an id in index.html", () => {
    for (const section of settingsSections) {
      for (const item of section.items) {
        expect(idSet.has(item.anchor)).toBe(true);
      }
    }
  });

  it("no anchor appears in two sections", () => {
    const anchorMap = new Map<string, string[]>();
    for (const section of settingsSections) {
      for (const item of section.items) {
        const anchors = anchorMap.get(item.anchor) ?? [];
        anchors.push(section.id);
        anchorMap.set(item.anchor, anchors);
      }
    }
    for (const sections of anchorMap.values()) {
      expect(sections.length).toBe(1);
    }
  });

  it("registry covers the expected section ids", () => {
    const expectedIds = ["appearance", "schemes", "terminal", "connection", "agent", "mcp", "sftp", "commands", "keywords", "vault", "known-hosts", "transfer", "updates", "diagnostics"];
    for (const id of expectedIds) {
      expect(settingsSections.some(s => s.id === id)).toBe(true);
    }
  });

  it("registry anchors the controls the settings panes own", () => {
    const settingsIds = [
      "appearance-theme","appearance-accent-preset","appearance-accent-custom","ui-font-size","ui-line-height","ui-density",
      "scheme-import-text","scheme-import","scheme-import-file","scheme-import-name","custom-scheme-select","scheme-duplicate","scheme-copy","scheme-delete",
      "terminal-theme","terminal-font-family","terminal-line-height","terminal-font-weight","terminal-font-weight-bold","terminal-letter-spacing","terminal-font-size","terminal-scrollback","terminal-padding","terminal-cursor-style","terminal-cursor-inactive","terminal-cursor-width","terminal-cursor-blink","terminal-contrast-floor","terminal-bright-bold","terminal-bundled-font","terminal-ligatures","terminal-unicode11","terminal-webgl","reopen-devices",
      "terminal-theme","terminal-font-family","terminal-line-height","terminal-font-weight","terminal-font-weight-bold","terminal-letter-spacing","terminal-font-size","terminal-scrollback","terminal-padding","terminal-cursor-style","terminal-cursor-inactive","terminal-cursor-width","terminal-cursor-blink","terminal-contrast-floor","terminal-bright-bold","terminal-bg-opacity","terminal-bg-blur","terminal-bg-dim","terminal-bg-fit","terminal-bg-image","terminal-bg-image-clear","reopen-devices",
      "connection-options","device-terminal-options","dialog-submit","reset-connection-defaults",
      "sftp-download-workers",
      "import-commands","export-commands","keyword-sets","vault-entries","known-hosts-list",
      "import-devices","export-devices","update-check","update-auto","update-prereleases",
      "diagnostic-log-path","reveal-diagnostic-log","diagnostic-debug-mode"
    ];
    const allAnchors = new Set<string>();
    for (const section of settingsSections) {
      for (const item of section.items) {
        allAnchors.add(item.anchor);
      }
    }
    for (const id of settingsIds) {
      expect(allAnchors.has(id)).toBe(true);
    }
  });

  it("section id type is a stable string", () => {
    for (const section of settingsSections) {
      expect(typeof section.id).toBe("string");
      expect(section.id.length).toBeGreaterThan(0);
    }
  });

  it("keeps the persisted last-section storage key stable", () => {
    // Changing this key silently drops the section a user last had open; it is
    // tied to the product name so a rename carries it over deliberately.
    expect(settingsLastSectionKey).toBe("sungrazer-ssh.settings.section");
  });

  it("lists File transfer in App preferences with its download connections row", () => {
    const ids = settingsSections.map((section) => section.id);
    const sftpIndex = ids.indexOf("sftp");
    expect(sftpIndex).toBeGreaterThanOrEqual(0);
    expect(sftpIndex).toBeGreaterThan(ids.indexOf("connection"));
    expect(sftpIndex).toBeLessThan(ids.indexOf("commands"));
    const sftp = settingsSections[sftpIndex];
    expect(sftp.label).toBe("File transfer");
    expect(sftp.group).toBe("App preferences");
    expect(sftp.icon).toBe("transfer");
    expect(sftp.items).toContainEqual({
      anchor: "sftp-download-workers",
      label: "Parallel download connections",
      terms: expect.arrayContaining(["sftp", "download", "workers", "connections", "streams", "segments", "parallel", "speed"]),
    });
  });

  it("renders the File transfer pane with a bounded download connections input", () => {
    const paneMatch = indexHtml.match(/<section[^>]*data-settings-pane="sftp"[^>]*>[\s\S]*?<\/section>/);
    expect(paneMatch).not.toBeNull();
    const pane = paneMatch![0];
    expect(pane).toContain('id="settings-pane-sftp"');
    expect(pane).toContain('aria-labelledby="settings-pane-sftp-title"');
    expect(pane).toContain("File transfer");
    expect(pane).toContain("Parallel download connections for the File transfer pane.");
    const inputMatch = pane.match(/<input[^>]*id="sftp-download-workers"[^>]*>/);
    expect(inputMatch).not.toBeNull();
    const input = inputMatch![0];
    expect(input).toContain('type="number"');
    expect(input).toContain('min="1"');
    expect(input).toContain('max="8"');
    expect(input).toContain('step="1"');
    expect(input).toContain("required");
  });
});

describe("filterSettings", () => {
  it("empty or whitespace-only query returns all sections with empty items", () => {
    const result = filterSettings("");
    expect(result).toHaveLength(settingsSections.length);
    for (const entry of result) {
      expect(entry.items).toHaveLength(0);
    }
  });

  it("single-token query matches section labels case-insensitively", () => {
    const result = filterSettings("terminal");
    expect(result.some(entry => entry.section.id === "terminal")).toBe(true);
    const terminalEntry = result.find(entry => entry.section.id === "terminal");
    expect(terminalEntry).not.toBeUndefined();
    // sectionMatch = true, but items still lists matching rows (all rows match because section.label is in itemWords)
    expect(terminalEntry!.items.length).toBeGreaterThan(0);
  });

  it("query matching rows returns only sections with matching rows", () => {
    const result = filterSettings("font");
    expect(result.length).toBeGreaterThan(0);
    // Every listed section must carry at least one matching row.
    for (const entry of result) expect(entry.items.length).toBeGreaterThan(0);
    const terminalEntry = result.find((entry) => entry.section.id === "terminal");
    expect(terminalEntry?.items.filter((item) => item.anchor === "terminal-font-size")).toHaveLength(1);
  });

  it("multi-token query requires every token to match", () => {
    const result = filterSettings("scrollback lines");
    expect(result).toHaveLength(1);
    const section = result[0];
    expect(section.section.id).toBe("terminal");
    expect(section.items.find(item => item.anchor === "terminal-scrollback")).not.toBeUndefined();
  });

  it("query matching terms works", () => {
    const fingerprintResult = filterSettings("fingerprint");
    expect(fingerprintResult).toHaveLength(1);
    expect(fingerprintResult[0].section.id).toBe("known-hosts");
  });

  it("query matching passphrase works", () => {
    const passphraseResult = filterSettings("passphrase");
    expect(passphraseResult.map((entry) => entry.section.id)).toEqual(["sync", "transfer"]);
  });

  it("query matching sync finds the sync section", () => {
    const syncResult = filterSettings("sync");
    expect(syncResult.some((entry) => entry.section.id === "sync")).toBe(true);
  });

  it("unmatchable query returns empty array", () => {
    const result = filterSettings("xyz123");
    expect(result).toHaveLength(0);
  });

  it("filterSettings does not mutate settingsSections", () => {
    const original = settingsSections.map(s => s.id);
    const result = filterSettings("font");
    expect(settingsSections.map(s => s.id)).toEqual(original);
  });

  it("results preserve registry order", () => {
    const resultIds = filterSettings("terminal").map(entry => entry.section.id);
    const registryOrder = settingsSections.map(s => s.id).filter(id => resultIds.includes(id));
    expect(resultIds).toEqual(registryOrder);
  });
});