import { beforeEach, describe, expect, it, vi } from "vitest";
import {
  backupAgentConfirmText,
  bindDeviceExport,
  exportResultMessage,
  exportSummary,
  validateExportPassphrase,
} from "./device-export";
import type { Profile } from "./desktop";

const desktopMock = vi.hoisted(() => ({
  isDesktop: vi.fn(() => true),
  exportDeviceBackup: vi.fn(),
  saveText: vi.fn(async () => true),
}));

vi.mock("./desktop", async (importOriginal) => {
  const actual = await importOriginal<typeof import("./desktop")>();
  return {
    ...actual,
    isDesktop: desktopMock.isDesktop,
    exportDeviceBackup: desktopMock.exportDeviceBackup,
    saveText: desktopMock.saveText,
  };
});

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

  it("reports saved logins and AI agent settings only when included", () => {
    expect(exportResultMessage({ saved: true, devices: 2, credentials: 0, agent: false }))
      .toBe("Exported 2 devices.");
    expect(exportResultMessage({ saved: true, devices: 1, credentials: 1, agent: false }))
      .toBe("Exported 1 device and 1 saved login.");
    expect(exportResultMessage({ saved: true, devices: 2, credentials: 3, agent: false }))
      .toBe("Exported 2 devices and 3 saved logins.");
    expect(exportResultMessage({ saved: true, devices: 2, credentials: 0, agent: true }))
      .toBe("Exported 2 devices and AI agent settings.");
    expect(exportResultMessage({ saved: true, devices: 2, credentials: 3, agent: true }))
      .toBe("Exported 2 devices, 3 saved logins and AI agent settings.");
    expect(exportResultMessage({ saved: true, devices: 1, credentials: 1, agent: true }))
      .toBe("Exported 1 device, 1 saved login and AI agent settings.");
  });

  it("describes what restoring an AI agent backup replaces", () => {
    const text = backupAgentConfirmText({ profiles: 2, instructions: true, keys: 3 });
    expect(text).toContain("2 provider profiles");
    expect(text).toContain("instructions file including its policy");
    expect(text).toContain("3 saved API keys");
    expect(text).toContain("replaces the local AI agent configuration");

    const empty = backupAgentConfirmText({ profiles: 1, instructions: false, keys: 1 });
    expect(empty).toContain("1 provider profile,");
    expect(empty).toContain("no instructions file");
    expect(empty).toContain("1 saved API key.");
  });
});

const exportElementIds = [
  "device-export-dialog",
  "device-export-form",
  "device-export-summary",
  "device-export-credentials",
  "device-export-agent",
  "device-export-passphrase-fields",
  "device-export-passphrase",
  "device-export-passphrase-confirm",
  "device-export-error",
  "cancel-device-export",
  "confirm-device-export",
];

class FakeElement {
  hidden = false;
  disabled = false;
  required = false;
  focused = 0;
  textContent = "";
  value = "";
  checked = false;
  open = false;
  listeners = new Map<string, Array<(event: unknown) => unknown>>();

  constructor(readonly id: string) {}

  addEventListener(type: string, listener: (event: unknown) => unknown): void {
    const handlers = this.listeners.get(type) ?? [];
    handlers.push(listener);
    this.listeners.set(type, handlers);
  }

  async dispatch(type: string, event: unknown = {}): Promise<void> {
    for (const handler of this.listeners.get(type) ?? []) {
      await handler(event);
    }
  }

  showModal(): void {
    this.open = true;
  }

  close(): void {
    this.open = false;
  }

  reset(): void {}

  focus(): void {
    this.focused += 1;
  }
}

function installExportDom(): Map<string, FakeElement> {
  const elements = new Map<string, FakeElement>();
  for (const id of exportElementIds) elements.set(id, new FakeElement(id));
  const form = elements.get("device-export-form")!;
  form.reset = () => {
    for (const element of elements.values()) {
      element.value = "";
      element.checked = false;
      element.required = false;
    }
  };
  elements.get("device-export-passphrase-fields")!.hidden = true;
  (globalThis as unknown as { document: unknown }).document = {
    getElementById: (id: string) => elements.get(id) ?? null,
  };
  return elements;
}

const target: Profile = {
  id: "p1",
  name: "Core",
  group: "",
  host: "core.example",
  username: "",
  port: null,
};

function submitForm(elements: Map<string, FakeElement>): Promise<void> {
  return elements.get("device-export-form")!.dispatch("submit", { preventDefault() {} });
}

describe("device export binding", () => {
  beforeEach(() => {
    desktopMock.isDesktop.mockReturnValue(true);
    desktopMock.exportDeviceBackup.mockReset();
    desktopMock.saveText.mockReset();
    desktopMock.saveText.mockResolvedValue(true);
    installExportDom();
  });

  it("starts with both checkboxes unchecked and reveals the passphrase for either", async () => {
    const elements = installExportDom();
    const messages: string[] = [];
    const ui = bindDeviceExport({ message: (text) => messages.push(text) });
    const opened = ui.open([target]);

    expect(elements.get("device-export-credentials")!.checked).toBe(false);
    expect(elements.get("device-export-agent")!.checked).toBe(false);
    expect(elements.get("device-export-passphrase-fields")!.hidden).toBe(true);

    elements.get("device-export-agent")!.checked = true;
    await elements.get("device-export-agent")!.dispatch("change");
    expect(elements.get("device-export-passphrase-fields")!.hidden).toBe(false);
    expect(elements.get("device-export-passphrase")!.required).toBe(true);
    expect(elements.get("device-export-passphrase-confirm")!.required).toBe(true);
    expect(elements.get("device-export-passphrase")!.focused).toBeGreaterThan(0);

    // Unticking clears the secrets and hides the fields again.
    elements.get("device-export-agent")!.checked = false;
    await elements.get("device-export-agent")!.dispatch("change");
    expect(elements.get("device-export-passphrase-fields")!.hidden).toBe(true);
    expect(elements.get("device-export-passphrase")!.required).toBe(false);

    await elements.get("cancel-device-export")!.dispatch("click");
    expect(await opened).toBe(false);
    expect(messages).toEqual([]);
  });

  it("validates the passphrase when only the AI agent box is ticked", async () => {
    const elements = installExportDom();
    const ui = bindDeviceExport({ message: () => {} });
    const opened = ui.open([target]);
    elements.get("device-export-agent")!.checked = true;
    await elements.get("device-export-agent")!.dispatch("change");

    await submitForm(elements);
    const error = elements.get("device-export-error")!;
    expect(error.hidden).toBe(false);
    expect(error.textContent).toMatch(/enter a passphrase/i);
    expect(desktopMock.exportDeviceBackup).not.toHaveBeenCalled();

    elements.get("device-export-passphrase")!.value = "correct horse";
    elements.get("device-export-passphrase-confirm")!.value = "correct hors";
    await submitForm(elements);
    expect(elements.get("device-export-error")!.textContent).toMatch(/do not match/i);
    expect(desktopMock.exportDeviceBackup).not.toHaveBeenCalled();

    // Close the open promise so the test leaves no dialog pending.
    desktopMock.exportDeviceBackup.mockResolvedValue({
      saved: true,
      devices: 1,
      credentials: 0,
      agent: true,
    });
    elements.get("device-export-passphrase-confirm")!.value = "correct horse";
    await submitForm(elements);
    expect(await opened).toBe(true);
  });

  it("sends includeAgent with the shared passphrase and reports the result", async () => {
    const elements = installExportDom();
    const messages: string[] = [];
    desktopMock.exportDeviceBackup.mockResolvedValue({
      saved: true,
      devices: 1,
      credentials: 0,
      agent: true,
    });
    const ui = bindDeviceExport({ message: (text) => messages.push(text) });
    const opened = ui.open([target]);
    elements.get("device-export-agent")!.checked = true;
    await elements.get("device-export-agent")!.dispatch("change");
    elements.get("device-export-passphrase")!.value = "correct horse";
    elements.get("device-export-passphrase-confirm")!.value = "correct horse";
    await submitForm(elements);

    expect(await opened).toBe(true);
    expect(desktopMock.exportDeviceBackup).toHaveBeenCalledWith(expect.objectContaining({
      ids: ["p1"],
      includeCredentials: false,
      includeAgent: true,
      passphrase: "correct horse",
    }));
    expect(messages).toEqual(["Exported 1 device and AI agent settings."]);
    expect(elements.get("device-export-passphrase")!.value).toBe("");
  });

  it("refuses the AI agent export outside the desktop app", async () => {
    const elements = installExportDom();
    desktopMock.isDesktop.mockReturnValue(false);
    const ui = bindDeviceExport({ message: () => {} });
    const opened = ui.open([target]);
    elements.get("device-export-agent")!.checked = true;
    await elements.get("device-export-agent")!.dispatch("change");
    elements.get("device-export-passphrase")!.value = "correct horse";
    elements.get("device-export-passphrase-confirm")!.value = "correct horse";
    await submitForm(elements);

    expect(elements.get("device-export-error")!.textContent)
      .toBe("Open the desktop app to export AI agent settings.");
    expect(desktopMock.saveText).not.toHaveBeenCalled();
    await elements.get("cancel-device-export")!.dispatch("click");
    expect(await opened).toBe(false);
  });
});
