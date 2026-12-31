import { describe, expect, it } from "vitest";
import {
  assembleSyncSetup,
  bindSyncSettings,
  syncProviderFieldIds,
  syncProviderLabel,
  syncProviderTag,
  syncRunSummary,
  syncStatusSummary,
  validatePassphrase,
  validateSyncForm,
  type SyncFormValues,
  type SyncSettingsDeps,
} from "./sync-settings";
import type { SyncStatus } from "./desktop";

const base: SyncFormValues = {
  provider: "folder",
  action: "create",
  folder: "",
  webdavUrl: "",
  username: "",
  secret: "",
  relayUrl: "https://sync.sungrazer.dev",
  relayKey: "",
  passphrase: "correct horse battery",
  passphraseConfirm: "correct horse battery",
  joinPassphrase: "",
  deviceName: "",
  includeCredentials: false,
  includeAgent: false,
  useRecoveryCode: false,
};

describe("sync settings helpers", () => {
  it("labels each provider with its cost", () => {
    expect(syncProviderLabel("folder")).toContain("cloud folder");
    expect(syncProviderLabel("webdav")).toContain("WebDAV");
    expect(syncProviderLabel("relay")).toContain("Sungrazer Sync");
    expect(syncProviderTag("folder")).toContain("free");
    expect(syncProviderTag("webdav")).toContain("free");
    expect(syncProviderTag("relay")).toContain("$5/month");
  });

  it("shows only the fields the provider needs", () => {
    expect(syncProviderFieldIds("folder")).toEqual(["sync-field-folder"]);
    expect(syncProviderFieldIds("webdav")).toEqual([
      "sync-field-webdav-url",
      "sync-field-webdav-username",
      "sync-field-webdav-secret",
    ]);
    expect(syncProviderFieldIds("relay")).toEqual(["sync-field-relay-url", "sync-field-relay-key"]);
  });

  it("requires a passphrase of at least 10 characters for a new sync", () => {
    expect(validatePassphrase("")).toBe("Enter the sync passphrase.");
    expect(validatePassphrase("short")).toContain("at least 10");
    expect(validatePassphrase("long-enough")).toBeNull();
  });

  it("validates provider fields and create passphrase confirmation", () => {
    expect(validateSyncForm(base)).toBe("Choose the folder to sync.");
    const folder = { ...base, folder: "/home/me/Sync" };
    expect(validateSyncForm(folder)).toBeNull();
    expect(validateSyncForm({ ...folder, passphraseConfirm: "different passphrase" })).toBe(
      "Passphrases do not match.",
    );
    expect(validateSyncForm({ ...folder, passphrase: "short", passphraseConfirm: "short" })).toContain(
      "at least 10",
    );

    const webdav = { ...base, provider: "webdav" as const, webdavUrl: "https://cloud.example/dav/" };
    expect(validateSyncForm(webdav)).toBe("Enter the WebDAV username.");
    expect(validateSyncForm({ ...webdav, username: "alice" })).toBe("Enter the WebDAV password.");
    expect(validateSyncForm({ ...webdav, username: "alice", secret: "pw" })).toBeNull();

    const relay = { ...base, provider: "relay" as const };
    expect(validateSyncForm(relay)).toContain("account key");
    expect(validateSyncForm({ ...relay, relayKey: "key" })).toBeNull();
    expect(validateSyncForm({ ...relay, relayKey: "key", relayUrl: "" })).toBe(
      "Enter the relay server URL.",
    );
  });

  it("validates joining with a passphrase or recovery code", () => {
    const join = { ...base, action: "join" as const, folder: "/home/me/Sync" };
    expect(validateSyncForm(join)).toBe("Enter the sync passphrase.");
    expect(validateSyncForm({ ...join, joinPassphrase: "another passphrase" })).toBeNull();
    expect(validateSyncForm({ ...join, useRecoveryCode: true })).toBe("Enter the recovery code.");
    expect(
      validateSyncForm({ ...join, useRecoveryCode: true, joinPassphrase: "A1B2-C3D4" }),
    ).toBeNull();
  });

  it("builds the backend request without leaking other providers' fields", () => {
    const folder = assembleSyncSetup({
      ...base,
      folder: "  /home/me/Sync  ",
      webdavUrl: "https://ignored.example",
      secret: "ignored",
      relayKey: "ignored",
      deviceName: "  Laptop ",
    });
    expect(folder).toMatchObject({
      action: "create",
      provider: "folder",
      folder: "/home/me/Sync",
      webdavUrl: null,
      username: null,
      secret: null,
      relayUrl: null,
      passphrase: "correct horse battery",
      useRecoveryCode: false,
      includeCredentials: false,
      includeAgent: false,
      deviceName: "Laptop",
    });

    const webdav = assembleSyncSetup({
      ...base,
      provider: "webdav",
      webdavUrl: "https://cloud.example/dav/",
      username: " alice ",
      secret: "pass word ",
      includeCredentials: true,
    });
    expect(webdav).toMatchObject({
      webdavUrl: "https://cloud.example/dav/",
      username: "alice",
      secret: "pass word ",
      folder: null,
      relayUrl: null,
      includeCredentials: true,
      includeAgent: false,
    });

    const relay = assembleSyncSetup({
      ...base,
      provider: "relay",
      relayKey: "  account-key  ",
      secret: "stale-webdav-secret",
    });
    expect(relay).toMatchObject({
      provider: "relay",
      relayUrl: "https://sync.sungrazer.dev",
      secret: "account-key",
      webdavUrl: null,
      username: null,
      folder: null,
    });
  });

  it("joins with the join passphrase and sends the operator's saved-login and AI agent choices", () => {
    for (const includeCredentials of [false, true]) {
      for (const includeAgent of [false, true]) {
        const request = assembleSyncSetup({
          ...base,
          action: "join",
          passphrase: "create passphrase ignored",
          passphraseConfirm: "different ignored too",
          joinPassphrase: "shared passphrase",
          useRecoveryCode: true,
          includeCredentials,
          includeAgent,
        });
        expect(request).toMatchObject({
          action: "join",
          passphrase: "shared passphrase",
          useRecoveryCode: true,
          includeCredentials,
          includeAgent,
        });
      }
    }
  });

  it("formats status and run summaries", () => {
    const unconfigured: SyncStatus = {
      configured: false,
      provider: null,
      target: "",
      username: null,
      deviceName: "",
      includeCredentials: false,
      includeAgent: false,
      lastSyncAt: null,
      lastResult: null,
    };
    expect(syncStatusSummary(unconfigured)).toEqual(["Sync is not configured yet."]);

    const configured: SyncStatus = {
      configured: true,
      provider: "relay",
      target: "https://sync.sungrazer.dev",
      username: null,
      deviceName: "Laptop",
      includeCredentials: true,
      includeAgent: true,
      lastSyncAt: "2026-01-02T03:04:05Z",
      lastResult: "Synced: 2 pulled, 1 pushed",
    };
    const lines = syncStatusSummary(configured);
    expect(lines[0]).toContain("Sungrazer Sync");
    expect(lines).toContain("https://sync.sungrazer.dev");
    expect(lines).toContain("Device: Laptop");
    expect(lines).toContain("Saved logins sync: yes");
    expect(lines).toContain("AI agent sync: yes");
    expect(lines).toContain("Workspace settings and data: synced");
    expect(lines.at(-1)).toContain("Last sync: 2026-01-02T03:04:05Z");
    expect(lines.at(-1)).toContain("Synced: 2 pulled, 1 pushed");

    const noAgent = syncStatusSummary({ ...configured, includeCredentials: false, includeAgent: false });
    expect(noAgent).toContain("Saved logins sync: no");
    expect(noAgent).toContain("AI agent sync: no");
    expect(noAgent.indexOf("AI agent sync: no")).toBe(noAgent.indexOf("Saved logins sync: no") + 1);

    const failed: SyncStatus = {
      ...configured,
      lastSyncAt: null,
      lastResult: "Could not reach the sync server.",
      provider: "webdav",
      username: "alice",
    };
    const failedLines = syncStatusSummary(failed);
    expect(failedLines).toContain("Username: alice");
    expect(failedLines.at(-1)).toBe("Last result: Could not reach the sync server.");

    expect(
      syncRunSummary({ status: configured, pulled: 2, pushed: 1, conflicts: 1 }),
    ).toBe("Pulled 2 · Pushed 1 · Conflicts 1");
  });
});

const syncElementIds = [
  "sync-status-area",
  "sync-status-summary",
  "sync-setup-form",
  "sync-setup-error",
  "sync-provider",
  "sync-action-create",
  "sync-action-join",
  "sync-folder",
  "sync-webdav-url",
  "sync-webdav-username",
  "sync-webdav-secret",
  "sync-relay-url",
  "sync-relay-key",
  "sync-device-name",
  "sync-passphrase",
  "sync-passphrase-confirm",
  "sync-join-passphrase",
  "sync-join-passphrase-label",
  "sync-use-recovery-code",
  "sync-include-credentials",
  "sync-include-agent",
  "sync-browse-folder",
  "sync-now",
  "sync-disconnect",
  "sync-disconnect-dialog",
  "sync-disconnect-confirm",
  "sync-disconnect-cancel",
  "sync-recovery-code-dialog",
  "sync-recovery-code-warning",
  "sync-recovery-code-value",
  "sync-copy-recovery-code",
  "sync-recovery-code-done",
  "sync-field-folder",
  "sync-field-webdav-url",
  "sync-field-webdav-username",
  "sync-field-webdav-secret",
  "sync-field-relay-url",
  "sync-field-relay-key",
  "sync-field-passphrase",
  "sync-field-passphrase-confirm",
  "sync-create-only",
  "sync-field-include-credentials",
  "sync-field-include-agent",
  "sync-field-join-passphrase",
  "sync-join-only-note",
];

class FakeElement {
  hidden = false;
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
}

function installSyncDom(omitId?: string): Map<string, FakeElement> {
  const elements = new Map<string, FakeElement>();
  for (const id of syncElementIds) {
    if (id === omitId) continue;
    elements.set(id, new FakeElement(id));
  }
  elements.get("sync-provider")!.value = "folder";
  elements.get("sync-action-create")!.checked = true;
  (globalThis as unknown as { document: unknown }).document = {
    getElementById: (id: string) => elements.get(id) ?? null,
  };
  return elements;
}

function status(configured: boolean): SyncStatus {
  return {
    configured,
    provider: configured ? "folder" : null,
    target: configured ? "/home/me/Sync" : "",
    username: null,
    deviceName: configured ? "Laptop" : "",
    includeCredentials: false,
    includeAgent: false,
    lastSyncAt: null,
    lastResult: null,
  };
}

function testDeps(overrides: Partial<SyncSettingsDeps> = {}): SyncSettingsDeps {
  return {
    syncStatus: async () => status(false),
    syncSetup: async () => ({
      status: status(true),
      pulled: 0,
      pushed: 0,
      conflicts: 0,
      recoveryCode: null,
    }),
    syncNow: async () => ({ status: status(true), pulled: 0, pushed: 0, conflicts: 0 }),
    syncDisconnect: async () => status(false),
    ...overrides,
  };
}

function fillCreateForm(elements: Map<string, FakeElement>): void {
  elements.get("sync-folder")!.value = "/home/me/Sync";
  elements.get("sync-passphrase")!.value = "correct horse battery";
  elements.get("sync-passphrase-confirm")!.value = "correct horse battery";
}

function submitForm(elements: Map<string, FakeElement>): Promise<void> {
  return elements.get("sync-setup-form")!.dispatch("submit", { preventDefault() {} });
}

describe("sync settings binding", () => {
  it("names the missing element instead of attaching listeners to null", () => {
    const elements = installSyncDom("sync-now");
    expect(() => bindSyncSettings(testDeps())).toThrow(/#sync-now/);
    expect(elements.get("sync-setup-form")!.listeners.size).toBe(0);
    expect(elements.get("sync-provider")!.listeners.size).toBe(0);
  });

  it("shows the saved-login checkbox in join mode and submits its checked value", async () => {
    const elements = installSyncDom();
    elements.get("sync-action-create")!.checked = false;
    elements.get("sync-action-join")!.checked = true;
    await elements.get("sync-action-join")!.dispatch("change");
    let submitted: { includeCredentials?: boolean; action?: string } | null = null;
    const deps = testDeps({
      syncSetup: async (request) => {
        submitted = request;
        return {
          status: status(true),
          pulled: 0,
          pushed: 0,
          conflicts: 0,
          recoveryCode: null,
        };
      },
    });
    bindSyncSettings(deps);
    expect(elements.get("sync-field-include-credentials")!.hidden).toBe(false);
    expect(elements.get("sync-field-include-agent")!.hidden).toBe(false);
    elements.get("sync-folder")!.value = "/home/me/Sync";
    elements.get("sync-join-passphrase")!.value = "shared passphrase";
    elements.get("sync-include-credentials")!.checked = true;
    elements.get("sync-include-agent")!.checked = true;
    await submitForm(elements);
    expect(submitted).toMatchObject({ action: "join", includeCredentials: true, includeAgent: true });
  });

  it("starts with the AI agent checkbox unchecked and sends its checked state", async () => {
    const elements = installSyncDom();
    let submitted: { includeAgent?: boolean } | null = null;
    const deps = testDeps({
      syncSetup: async (request) => {
        submitted = request;
        return {
          status: status(true),
          pulled: 0,
          pushed: 0,
          conflicts: 0,
          recoveryCode: null,
        };
      },
    });
    bindSyncSettings(deps);
    expect(elements.get("sync-include-agent")!.checked).toBe(false);
    expect(elements.get("sync-field-include-agent")!.hidden).toBe(false);
    fillCreateForm(elements);
    await submitForm(elements);
    expect(submitted).toMatchObject({ includeAgent: false });

    elements.get("sync-include-agent")!.checked = true;
    await submitForm(elements);
    expect(submitted).toMatchObject({ includeAgent: true });
  });

  it("refreshes status before showing the recovery code", async () => {
    const elements = installSyncDom();
    const dialog = elements.get("sync-recovery-code-dialog")!;
    let dialogOpenDuringStatusRead: boolean | null = null;
    const deps = testDeps({
      syncStatus: async () => {
        dialogOpenDuringStatusRead = dialog.open;
        return status(true);
      },
      syncSetup: async () => ({
        status: status(true),
        pulled: 0,
        pushed: 0,
        conflicts: 0,
        recoveryCode: "ABCD-1234",
      }),
    });
    bindSyncSettings(deps);
    fillCreateForm(elements);
    await submitForm(elements);

    expect(dialogOpenDuringStatusRead).toBe(false);
    expect(dialog.open).toBe(true);
    expect(elements.get("sync-recovery-code-value")!.value).toBe("ABCD-1234");
    expect(elements.get("sync-status-area")!.hidden).toBe(false);
    expect(elements.get("sync-setup-error")!.hidden).toBe(true);
    expect(elements.get("sync-recovery-code-warning")!.hidden).toBe(true);
  });

  it("still shows the recovery code with a warning when status cannot be read back", async () => {
    const elements = installSyncDom();
    const dialog = elements.get("sync-recovery-code-dialog")!;
    let dialogOpenDuringStatusRead: boolean | null = null;
    const deps = testDeps({
      syncStatus: async () => {
        dialogOpenDuringStatusRead = dialog.open;
        throw new Error("Could not read sync status.");
      },
      syncSetup: async () => ({
        status: status(true),
        pulled: 0,
        pushed: 0,
        conflicts: 0,
        recoveryCode: "ABCD-1234",
      }),
    });
    bindSyncSettings(deps);
    fillCreateForm(elements);
    await submitForm(elements);

    const warning = elements.get("sync-recovery-code-warning")!;
    const error = elements.get("sync-setup-error")!;
    expect(dialogOpenDuringStatusRead).toBe(false);
    expect(dialog.open).toBe(true);
    expect(elements.get("sync-recovery-code-value")!.value).toBe("ABCD-1234");
    expect(warning.hidden).toBe(false);
    expect(warning.textContent).toContain("Setup succeeded");
    expect(warning.textContent).toContain("Could not read sync status.");
    expect(warning.textContent).toContain("Save this one-time recovery code now");
    expect(error.hidden).toBe(false);
    expect(error.textContent).toBe("Could not read sync status.");
  });

  it("still shows the recovery code with a warning when status does not report configured", async () => {
    const elements = installSyncDom();
    const dialog = elements.get("sync-recovery-code-dialog")!;
    let dialogOpenDuringStatusRead: boolean | null = null;
    const deps = testDeps({
      syncStatus: async () => {
        dialogOpenDuringStatusRead = dialog.open;
        return status(false);
      },
      syncSetup: async () => ({
        status: status(false),
        pulled: 0,
        pushed: 0,
        conflicts: 0,
        recoveryCode: "ABCD-1234",
      }),
    });
    bindSyncSettings(deps);
    fillCreateForm(elements);
    await submitForm(elements);

    const warning = elements.get("sync-recovery-code-warning")!;
    expect(dialogOpenDuringStatusRead).toBe(false);
    expect(dialog.open).toBe(true);
    expect(elements.get("sync-recovery-code-value")!.value).toBe("ABCD-1234");
    expect(warning.hidden).toBe(false);
    expect(warning.textContent).toContain("Setup succeeded");
    expect(warning.textContent).toContain("not configured");
    expect(warning.textContent).toContain("Save this one-time recovery code now");
    expect(elements.get("sync-setup-form")!.hidden).toBe(false);
  });

  it("clears a previous recovery warning when status reads back configured", async () => {
    const elements = installSyncDom();
    const warning = elements.get("sync-recovery-code-warning")!;
    warning.hidden = false;
    warning.textContent = "Stale warning";
    const deps = testDeps({
      syncStatus: async () => status(true),
      syncSetup: async () => ({
        status: status(true),
        pulled: 0,
        pushed: 0,
        conflicts: 0,
        recoveryCode: "ABCD-1234",
      }),
    });
    bindSyncSettings(deps);
    fillCreateForm(elements);
    await submitForm(elements);

    expect(elements.get("sync-recovery-code-dialog")!.open).toBe(true);
    expect(warning.hidden).toBe(true);
    expect(warning.textContent).toBe("");
  });

  it("notifies onSyncApplied after a successful disconnect so device data refreshes", async () => {
    const elements = installSyncDom();
    const dialog = elements.get("sync-disconnect-dialog")!;
    let applied = 0;
    let statusReads = 0;
    const deps = testDeps({
      syncStatus: async () => {
        statusReads += 1;
        return status(false);
      },
      syncDisconnect: async () => status(false),
      onSyncApplied: () => {
        applied += 1;
      },
    });
    bindSyncSettings(deps);
    await elements.get("sync-disconnect")!.dispatch("click");
    expect(dialog.open).toBe(true);
    await elements.get("sync-disconnect-confirm")!.dispatch("click");

    expect(dialog.open).toBe(false);
    expect(applied).toBe(1);
    expect(statusReads).toBe(1);
    expect(elements.get("sync-status-area")!.hidden).toBe(true);
    expect(elements.get("sync-setup-form")!.hidden).toBe(false);
    expect(elements.get("sync-setup-error")!.hidden).toBe(true);
  });

  it("shows the manual sync run summary after syncing", async () => {
    const elements = installSyncDom();
    let applied = 0;
    const deps = testDeps({
      syncStatus: async () => status(true),
      syncNow: async () => ({
        status: status(true),
        pulled: 2,
        pushed: 1,
        conflicts: 3,
      }),
      onSyncApplied: () => {
        applied += 1;
      },
    });
    bindSyncSettings(deps);
    await elements.get("sync-now")!.dispatch("click");

    const summary = elements.get("sync-status-summary")!.textContent;
    expect(summary).toContain("Pulled 2 · Pushed 1 · Conflicts 3");
    expect(summary).toContain("Device: Laptop");
    expect(applied).toBe(1);
    expect(elements.get("sync-setup-error")!.hidden).toBe(true);
  });
});
