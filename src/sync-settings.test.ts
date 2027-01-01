import { describe, expect, it } from "vitest";
import {
  assembleSyncSetup,
  bindSyncSettings,
  formatSyncActivityDate,
  formatSyncDeviceDate,
  syncActivityLabel,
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
import type {
  SyncActivityEventType,
  SyncDevicesRequest,
  SyncDevicesResponse,
  SyncMfaRequest,
  SyncMfaResponse,
  SyncStatus,
} from "./desktop";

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
  authorizationId: "",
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

  it("sends a short-lived MFA authorization instead of the relay account key", () => {
    const relay = assembleSyncSetup({
      ...base,
      provider: "relay",
      relayKey: "stale-account-key",
      authorizationId: "  authorization-123  ",
    });
    expect(relay).toMatchObject({
      provider: "relay",
      relayUrl: "https://sync.sungrazer.dev",
      secret: null,
      authorizationId: "authorization-123",
    });
    expect(validateSyncForm({ ...base, provider: "relay", relayKey: "", authorizationId: "authorization-123" })).toBeNull();
    expect(validateSyncForm({ ...base, provider: "relay", relayKey: "" })).toContain("account key");

    const folder = assembleSyncSetup({
      ...base,
      provider: "folder",
      folder: "/home/me/Sync",
      authorizationId: "stale-authorization",
    });
    expect(folder).not.toHaveProperty("authorizationId");
    const webdav = assembleSyncSetup({
      ...base,
      provider: "webdav",
      webdavUrl: "https://cloud.example/dav/",
      username: "alice",
      secret: "webdav-password",
      authorizationId: "stale-authorization",
    });
    expect(webdav).not.toHaveProperty("authorizationId");
    expect(webdav.secret).toBe("webdav-password");

    const customRelay = {
      ...base,
      provider: "relay" as const,
      relayUrl: "https://sync.example",
      relayKey: "",
      authorizationId: "stale-authorization",
    };
    expect(validateSyncForm(customRelay)).toContain("account key");
    const customSetup = assembleSyncSetup({
      ...customRelay,
      relayKey: "custom-account-key",
    });
    expect(customSetup).not.toHaveProperty("authorizationId");
    expect(customSetup.secret).toBe("custom-account-key");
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

  it("maps every security activity event to a clear label and formats timestamps", () => {
    const types: SyncActivityEventType[] = [
      "mfa_enabled",
      "device_authorized",
      "device_revoked",
      "other_devices_revoked",
      "device_signed_out",
      "recovery_codes_regenerated",
      "recovery_code_used",
      "mfa_disabled",
      "account_key_reset",
      "billing_accessed",
    ];
    const labels = types.map((type) => syncActivityLabel(type));
    for (const label of labels) {
      expect(label.length).toBeGreaterThan(0);
      expect(label).not.toContain("_");
    }
    expect(new Set(labels).size).toBe(types.length);
    expect(syncActivityLabel("mfa_enabled")).toContain("MFA");
    expect(syncActivityLabel("device_authorized")).toContain("device");
    expect(syncActivityLabel("billing_accessed")).toContain("Billing");
    expect(formatSyncActivityDate(1_767_225_600_000)).toBe(
      formatSyncDeviceDate(1_767_225_600_000),
    );
    expect(formatSyncActivityDate(Number.NaN)).toBe("unknown");
    expect(formatSyncActivityDate(0)).toBe("unknown");
    for (const bad of [
      -1,
      1.5,
      8_640_000_000_000_001,
      Number.POSITIVE_INFINITY,
      Number.NEGATIVE_INFINITY,
    ]) {
      expect(formatSyncDeviceDate(bad), String(bad)).toBe("unknown");
      expect(formatSyncActivityDate(bad), String(bad)).toBe("unknown");
    }
    expect(formatSyncDeviceDate(8_640_000_000_000_000)).not.toBe("unknown");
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
      mfaDeviceToken: false,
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
      mfaDeviceToken: true,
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
  "sync-mfa-setup",
  "sync-mfa-signin",
  "sync-mfa-status-setup",
  "sync-mfa-status-note",
  "sync-mfa-auth-note",
  "sync-mfa-dialog",
  "sync-mfa-title",
  "sync-mfa-error",
  "sync-mfa-account-step",
  "sync-mfa-account-key",
  "sync-mfa-account-submit",
  "sync-mfa-email-step",
  "sync-mfa-email-token",
  "sync-mfa-email-submit",
  "sync-mfa-qr-step",
  "sync-mfa-qr",
  "sync-mfa-manual-key",
  "sync-mfa-enroll-code",
  "sync-mfa-confirm",
  "sync-mfa-verify-step",
  "sync-mfa-verify-code-label",
  "sync-mfa-verify-code",
  "sync-mfa-use-recovery",
  "sync-mfa-verify-submit",
  "sync-mfa-recovery-step",
  "sync-mfa-recovery-intro",
  "sync-mfa-recovery-codes",
  "sync-mfa-recovery-ack",
  "sync-mfa-recovery-done",
  "sync-mfa-cancel",
  "sync-account-note",
  "sync-account-area",
  "sync-devices-refresh",
  "sync-devices-status",
  "sync-devices-error",
  "sync-devices-list",
  "sync-devices-empty",
  "sync-activity-refresh",
  "sync-activity-status",
  "sync-activity-error",
  "sync-activity-list",
  "sync-activity-empty",
  "sync-revoke-others",
  "sync-logout-this-device",
  "sync-device-confirm-dialog",
  "sync-device-confirm-title",
  "sync-device-confirm-message",
  "sync-device-confirm-error",
  "sync-device-confirm-cancel",
  "sync-device-confirm-submit",
  "sync-mfa-regenerate",
  "sync-mfa-disable",
  "sync-mfa-manage-dialog",
  "sync-mfa-manage-title",
  "sync-mfa-manage-error",
  "sync-mfa-manage-confirm-step",
  "sync-mfa-manage-intro",
  "sync-mfa-manage-account-key",
  "sync-mfa-manage-code-label",
  "sync-mfa-manage-code",
  "sync-mfa-manage-use-recovery",
  "sync-mfa-manage-submit",
  "sync-mfa-manage-codes-step",
  "sync-mfa-manage-codes-intro",
  "sync-mfa-manage-recovery-codes",
  "sync-mfa-manage-codes-ack",
  "sync-mfa-manage-done",
  "sync-mfa-manage-cancel",
];

class FakeElement {
  hidden = false;
  textContent = "";
  value = "";
  checked = false;
  open = false;
  disabled = false;
  innerHTML = "";
  className = "";
  placeholder = "";
  type = "";
  tagName = "div";
  dataset: Record<string, string> = {};
  attributes = new Map<string, string>();
  children: FakeElement[] = [];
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

  append(...nodes: FakeElement[]): void {
    this.children.push(...nodes);
  }

  replaceChildren(...nodes: FakeElement[]): void {
    this.children = [...nodes];
  }

  setAttribute(name: string, value: string): void {
    this.attributes.set(name, value);
  }

  removeAttribute(name: string): void {
    this.attributes.delete(name);
  }

  focus(): void {}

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
    createElement: (tag: string) => {
      const element = new FakeElement("");
      element.tagName = tag.toLowerCase();
      return element;
    },
  };
  return elements;
}

function status(
  configured: boolean,
  provider: SyncStatus["provider"] = configured ? "folder" : null,
  mfaDeviceToken = provider === "relay",
): SyncStatus {
  const target =
    provider === "relay" ? "https://sync.sungrazer.dev" : "/home/me/Sync";
  return {
    configured,
    provider,
    target: configured ? target : "",
    username: null,
    deviceName: configured ? "Laptop" : "",
    includeCredentials: false,
    includeAgent: false,
    mfaDeviceToken,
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
    syncMfa: async () => ({ enrollmentId: "enrollment-default" }),
    syncDevices: async (request): Promise<SyncDevicesResponse> => {
      switch (request.action) {
        case "list": return { devices: [] };
        case "activity": return { events: [] };
        case "revoke":
        case "logout":
        case "disable": return { ok: true };
        case "revokeOthers": return { revoked: 0 };
        case "regenerate": return { recoveryCodes: ["NEW-0001", "NEW-0002"] };
      }
    },
    renderMfaQr: async (uri) => `<svg data-uri="${uri}"></svg>`,
    ...overrides,
  };
}

function fillCreateForm(elements: Map<string, FakeElement>): void {
  elements.get("sync-folder")!.value = "/home/me/Sync";
  elements.get("sync-passphrase")!.value = "correct horse battery";
  elements.get("sync-passphrase-confirm")!.value = "correct horse battery";
}

function deferred<T>() {
  let resolve!: (value: T) => void;
  let reject!: (reason: unknown) => void;
  const promise = new Promise<T>((res, rej) => {
    resolve = res;
    reject = rej;
  });
  return { promise, resolve, reject };
}

async function trackSensitiveWrites(run: (writes: string[]) => Promise<void>): Promise<string[]> {
  const writes: string[] = [];
  const originalLocalStorage = (globalThis as unknown as { localStorage?: unknown }).localStorage;
  const navigatorDescriptor = Object.getOwnPropertyDescriptor(globalThis, "navigator");
  (globalThis as unknown as { localStorage: unknown }).localStorage = {
    setItem: (key: string) => { writes.push(key); },
  };
  Object.defineProperty(globalThis, "navigator", {
    configurable: true,
    value: {
      clipboard: { writeText: (text: string) => { writes.push(text); return Promise.resolve(); } },
    },
  });
  try {
    await run(writes);
    return writes;
  } finally {
    (globalThis as unknown as { localStorage?: unknown }).localStorage = originalLocalStorage;
    if (navigatorDescriptor) Object.defineProperty(globalThis, "navigator", navigatorDescriptor);
    else delete (globalThis as unknown as { navigator?: unknown }).navigator;
  }
}

function descendantText(element: FakeElement): string {
  return [element.textContent, ...element.children.flatMap((child) => [descendantText(child)])].join(" ");
}

function descendantButtons(element: FakeElement): FakeElement[] {
  return [
    ...(element.tagName === "button" ? [element] : []),
    ...element.children.flatMap((child) => descendantButtons(child)),
  ];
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

  function relayDeps(
    elements: Map<string, FakeElement>,
    requests: SyncMfaRequest[],
    options: { configured?: boolean; confirmedStatus?: boolean } = {},
  ): SyncSettingsDeps {
    const configured = options.configured ?? false;
    const confirmedStatus = options.confirmedStatus ?? true;
    return testDeps({
      syncStatus: async () => status(configured, configured ? "relay" : null),
      syncSetup: async () => ({
        status: status(confirmedStatus),
        pulled: 0,
        pushed: 0,
        conflicts: 0,
        recoveryCode: null,
      }),
      syncMfa: async (request): Promise<SyncMfaResponse> => {
        requests.push(request);
        switch (request.action) {
          case "start":
            return { enrollmentId: "enrollment-demo-1" };
          case "email":
            return { secret: "JBSWY3DPEHPK3PXP" };
          case "confirm":
            return {
              recoveryCodes: [
                "DEMO-0001", "DEMO-0002", "DEMO-0003", "DEMO-0004", "DEMO-0005",
                "DEMO-0006", "DEMO-0007", "DEMO-0008", "DEMO-0009", "DEMO-0010",
              ],
            };
          case "login":
            return { challenge: "challenge-demo-1", expiresAt: 1_900_000_000 };
          case "verify":
            return { authorizationId: "authorization-demo-1" };
        }
      },
    });
  }

  async function chooseRelay(elements: Map<string, FakeElement>): Promise<void> {
    elements.get("sync-provider")!.value = "relay";
    await elements.get("sync-provider")!.dispatch("change");
  }

  function fillRelayCreate(elements: Map<string, FakeElement>): void {
    elements.get("sync-relay-key")!.value = "demo-account-key";
    elements.get("sync-device-name")!.value = "Demo Laptop";
    elements.get("sync-passphrase")!.value = "correct horse battery";
    elements.get("sync-passphrase-confirm")!.value = "correct horse battery";
  }

  async function enrollToQr(
    elements: Map<string, FakeElement>,
    requests: SyncMfaRequest[],
  ): Promise<void> {
    await elements.get("sync-mfa-setup")!.dispatch("click");
    expect(elements.get("sync-mfa-dialog")!.open).toBe(true);
    expect(elements.get("sync-mfa-email-step")!.hidden).toBe(false);
    elements.get("sync-mfa-email-token")!.value = "email-token-demo";
    await elements.get("sync-mfa-email-submit")!.dispatch("click");
    expect(elements.get("sync-mfa-qr-step")!.hidden).toBe(false);
    expect(requests.map((request) => request.action)).toEqual(["start", "email"]);
  }

  async function enrollToRecovery(
    elements: Map<string, FakeElement>,
    requests: SyncMfaRequest[],
  ): Promise<void> {
    await enrollToQr(elements, requests);
    elements.get("sync-mfa-enroll-code")!.value = "123456";
    await elements.get("sync-mfa-confirm")!.dispatch("click");
    expect(elements.get("sync-mfa-recovery-step")!.hidden).toBe(false);
    expect(requests.map((request) => request.action)).toEqual(["start", "email", "confirm"]);
  }

  it("enrolls an authenticator with exact payloads, a local QR, manual key and fresh-code sign-in", async () => {
    const elements = installSyncDom();
    const requests: SyncMfaRequest[] = [];
    bindSyncSettings(relayDeps(elements, requests));
    await chooseRelay(elements);
    fillRelayCreate(elements);
    await enrollToQr(elements, requests);

    expect(requests).toEqual([
      { action: "start", accountKey: "demo-account-key" },
      {
        action: "email",
        accountKey: "demo-account-key",
        enrollmentId: "enrollment-demo-1",
        token: "email-token-demo",
      },
    ]);
    expect(elements.get("sync-mfa-qr")!.innerHTML).toContain("data-uri=\"otpauth://totp/");
    expect(elements.get("sync-mfa-qr")!.innerHTML).toContain("JBSWY3DPEHPK3PXP");
    expect(elements.get("sync-mfa-manual-key")!.textContent).toBe("JBSWY3DPEHPK3PXP");

    elements.get("sync-mfa-enroll-code")!.value = "123456";
    await elements.get("sync-mfa-confirm")!.dispatch("click");
    expect(requests[2]).toEqual({
      action: "confirm",
      accountKey: "demo-account-key",
      enrollmentId: "enrollment-demo-1",
      code: "123456",
    });
    expect(elements.get("sync-mfa-recovery-step")!.hidden).toBe(false);
    const codes = elements.get("sync-mfa-recovery-codes")!.textContent;
    for (let index = 1; index <= 10; index += 1) {
      expect(codes).toContain(`DEMO-00${String(index).padStart(2, "0")}`);
    }
    const intro = elements.get("sync-mfa-recovery-intro")!.textContent;
    expect(intro).toContain("shown once");
    expect(intro).toContain("fresh");
    expect(elements.get("sync-mfa-recovery-done")!.disabled).toBe(true);
    await elements.get("sync-mfa-recovery-done")!.dispatch("click");
    expect(requests).toHaveLength(3);

    elements.get("sync-mfa-recovery-ack")!.checked = true;
    await elements.get("sync-mfa-recovery-ack")!.dispatch("change");
    expect(elements.get("sync-mfa-recovery-done")!.disabled).toBe(false);
    expect(elements.get("sync-mfa-recovery-done")!.textContent).toBe("Continue to sign in");
    await elements.get("sync-mfa-recovery-done")!.dispatch("click");
    expect(requests[3]).toEqual({ action: "login", accountKey: "demo-account-key" });
    expect(elements.get("sync-mfa-verify-step")!.hidden).toBe(false);
    expect(elements.get("sync-mfa-recovery-codes")!.textContent).toBe("");

    elements.get("sync-mfa-verify-code")!.value = "654321";
    await elements.get("sync-mfa-verify-submit")!.dispatch("click");
    expect(requests[4]).toEqual({
      action: "verify",
      challenge: "challenge-demo-1",
      code: "654321",
      kind: "totp",
      name: "Demo Laptop",
    });
    expect(elements.get("sync-mfa-dialog")!.open).toBe(false);
    expect(elements.get("sync-mfa-auth-note")!.hidden).toBe(false);
    expect(elements.get("sync-relay-key")!.value).toBe("");

    await submitForm(elements);
    expect(requests).toHaveLength(5);
  });

  it("keeps one-time MFA recovery codes on screen when Cancel or Escape is used", async () => {
    const elements = installSyncDom();
    const requests: SyncMfaRequest[] = [];
    bindSyncSettings(relayDeps(elements, requests));
    await chooseRelay(elements);
    fillRelayCreate(elements);
    await enrollToRecovery(elements, requests);

    expect(elements.get("sync-mfa-recovery-step")!.hidden).toBe(false);
    expect(elements.get("sync-mfa-cancel")!.hidden).toBe(true);
    await elements.get("sync-mfa-cancel")!.dispatch("click");
    expect(elements.get("sync-mfa-dialog")!.open).toBe(true);
    expect(elements.get("sync-mfa-recovery-codes")!.textContent).toContain("DEMO-0001");

    let prevented = false;
    await elements.get("sync-mfa-dialog")!.dispatch("cancel", {
      preventDefault() {
        prevented = true;
      },
    });
    expect(prevented).toBe(true);
    expect(elements.get("sync-mfa-dialog")!.open).toBe(true);
    expect(elements.get("sync-mfa-recovery-codes")!.textContent).toContain("DEMO-0001");

    elements.get("sync-mfa-recovery-ack")!.checked = true;
    await elements.get("sync-mfa-recovery-ack")!.dispatch("change");
    await elements.get("sync-mfa-recovery-done")!.dispatch("click");
    expect(requests.at(-1)).toEqual({ action: "login", accountKey: "demo-account-key" });
    expect(elements.get("sync-mfa-verify-step")!.hidden).toBe(false);
    expect(elements.get("sync-mfa-recovery-codes")!.textContent).toBe("");
  });

  it("submits sync setup with the MFA authorizationId and no account key", async () => {
    const elements = installSyncDom();
    const requests: SyncMfaRequest[] = [];
    let setupRequest: Record<string, unknown> | null = null;
    bindSyncSettings(testDeps({
      ...relayDeps(elements, requests),
      syncSetup: async (request) => {
        setupRequest = request as unknown as Record<string, unknown>;
        return {
          status: status(true, "relay"),
          pulled: 0,
          pushed: 0,
          conflicts: 0,
          recoveryCode: null,
        };
      },
    }));
    await chooseRelay(elements);
    fillRelayCreate(elements);
    await enrollToQr(elements, requests);
    elements.get("sync-mfa-enroll-code")!.value = "123456";
    await elements.get("sync-mfa-confirm")!.dispatch("click");
    elements.get("sync-mfa-recovery-ack")!.checked = true;
    await elements.get("sync-mfa-recovery-ack")!.dispatch("change");
    await elements.get("sync-mfa-recovery-done")!.dispatch("click");
    elements.get("sync-mfa-verify-code")!.value = "654321";
    await elements.get("sync-mfa-verify-submit")!.dispatch("click");

    await submitForm(elements);
    expect(setupRequest).toMatchObject({
      action: "create",
      provider: "relay",
      relayUrl: "https://sync.sungrazer.dev",
      secret: null,
      authorizationId: "authorization-demo-1",
    });
    expect(setupRequest!.secret).toBeNull();
    expect(elements.get("sync-mfa-auth-note")!.hidden).toBe(true);
    expect(elements.get("sync-setup-error")!.hidden).toBe(true);
  });

  it("signs in with MFA using a recovery code and sends only verify fields on verify", async () => {
    const elements = installSyncDom();
    const requests: SyncMfaRequest[] = [];
    bindSyncSettings(relayDeps(elements, requests));
    await chooseRelay(elements);
    fillRelayCreate(elements);

    await elements.get("sync-mfa-signin")!.dispatch("click");
    expect(requests).toEqual([{ action: "login", accountKey: "demo-account-key" }]);
    expect(elements.get("sync-mfa-verify-step")!.hidden).toBe(false);
    expect(elements.get("sync-mfa-dialog")!.open).toBe(true);

    elements.get("sync-mfa-use-recovery")!.checked = true;
    await elements.get("sync-mfa-use-recovery")!.dispatch("change");
    expect(elements.get("sync-mfa-verify-code-label")!.textContent).toBe("Recovery code");
    elements.get("sync-mfa-verify-code")!.value = "DEMO-1234-5678";
    await elements.get("sync-mfa-verify-submit")!.dispatch("click");
    expect(requests[1]).toEqual({
      action: "verify",
      challenge: "challenge-demo-1",
      code: "DEMO-1234-5678",
      kind: "recovery",
      name: "Demo Laptop",
    });
    expect(Object.keys(requests[1]).sort()).toEqual(["action", "challenge", "code", "kind", "name"]);
    expect(elements.get("sync-mfa-dialog")!.open).toBe(false);
    expect(elements.get("sync-mfa-auth-note")!.hidden).toBe(false);
  });

  it("cancels enrollment and sign-in, clears transient state and never auto-copies or persists codes", async () => {
    const elements = installSyncDom();
    const requests: SyncMfaRequest[] = [];
    const writes: string[] = [];
    const originalLocalStorage = (globalThis as unknown as { localStorage?: unknown }).localStorage;
    const navigatorDescriptor = Object.getOwnPropertyDescriptor(globalThis, "navigator");
    (globalThis as unknown as { localStorage: unknown }).localStorage = {
      setItem: (key: string) => { writes.push(key); },
    };
    Object.defineProperty(globalThis, "navigator", {
      configurable: true,
      value: {
        clipboard: { writeText: (text: string) => { writes.push(text); return Promise.resolve(); } },
      },
    });
    try {
      bindSyncSettings(relayDeps(elements, requests));
      await chooseRelay(elements);
      fillRelayCreate(elements);
      await enrollToQr(elements, requests);
      expect(elements.get("sync-mfa-manual-key")!.textContent).toBe("JBSWY3DPEHPK3PXP");
      await elements.get("sync-mfa-cancel")!.dispatch("click");
      expect(elements.get("sync-mfa-dialog")!.open).toBe(false);
      expect(elements.get("sync-mfa-qr")!.innerHTML).toBe("");
      expect(elements.get("sync-mfa-manual-key")!.textContent).toBe("");
      expect(elements.get("sync-mfa-email-token")!.value).toBe("");
      expect(elements.get("sync-mfa-enroll-code")!.value).toBe("");
      expect(elements.get("sync-mfa-account-key")!.value).toBe("");
      expect(elements.get("sync-mfa-recovery-codes")!.textContent).toBe("");

      elements.get("sync-mfa-email-token")!.value = "stale-token";
      await elements.get("sync-mfa-signin")!.dispatch("click");
      expect(requests.at(-1)).toEqual({ action: "login", accountKey: "demo-account-key" });
      await elements.get("sync-mfa-cancel")!.dispatch("click");
      expect(elements.get("sync-mfa-verify-code")!.value).toBe("");
      expect(elements.get("sync-mfa-use-recovery")!.checked).toBe(false);
      expect(elements.get("sync-mfa-auth-note")!.hidden).toBe(true);
      expect(writes).toEqual([]);
    } finally {
      (globalThis as unknown as { localStorage?: unknown }).localStorage = originalLocalStorage;
      if (navigatorDescriptor) Object.defineProperty(globalThis, "navigator", navigatorDescriptor);
      else delete (globalThis as unknown as { navigator?: unknown }).navigator;
    }
  });

  it("enrolls MFA on an already-connected relay account and explains reauthorization", async () => {
    const elements = installSyncDom();
    const requests: SyncMfaRequest[] = [];
    const deps = testDeps({
      ...relayDeps(elements, requests, { configured: true }),
      syncMfa: async (request): Promise<SyncMfaResponse> => {
        requests.push(request);
        switch (request.action) {
          case "start": return { enrollmentId: "enrollment-connected" };
          case "email": return { secret: "JBSWY3DPEHPK3PXP" };
          case "confirm": return { recoveryCodes: Array.from({ length: 10 }, (_, index) => `DEMO-${index + 1}`) };
          case "login": return { challenge: "challenge-connected", expiresAt: 1_900_000_000 };
          case "verify": return { authorizationId: "authorization-connected" };
        }
      },
    });
    const settings = bindSyncSettings(deps);
    await settings.refresh();
    expect(elements.get("sync-status-area")!.hidden).toBe(false);
    expect(elements.get("sync-setup-form")!.hidden).toBe(true);
    expect(elements.get("sync-mfa-status-setup")!.hidden).toBe(false);

    await elements.get("sync-mfa-status-setup")!.dispatch("click");
    expect(elements.get("sync-mfa-dialog")!.open).toBe(true);
    expect(elements.get("sync-mfa-account-step")!.hidden).toBe(false);
    expect(elements.get("sync-mfa-account-key")!.value).toBe("");
    await elements.get("sync-mfa-account-submit")!.dispatch("click");
    expect(requests).toEqual([]);
    expect(elements.get("sync-mfa-error")!.textContent).toContain("account key");

    elements.get("sync-mfa-account-key")!.value = "connected-account-key";
    await elements.get("sync-mfa-account-submit")!.dispatch("click");
    expect(requests[0]).toEqual({ action: "start", accountKey: "connected-account-key" });
    expect(elements.get("sync-mfa-email-step")!.hidden).toBe(false);
    elements.get("sync-mfa-email-token")!.value = "connected-email-token";
    await elements.get("sync-mfa-email-submit")!.dispatch("click");
    expect(requests[1]).toEqual({
      action: "email",
      accountKey: "connected-account-key",
      enrollmentId: "enrollment-connected",
      token: "connected-email-token",
    });
    elements.get("sync-mfa-enroll-code")!.value = "123456";
    await elements.get("sync-mfa-confirm")!.dispatch("click");
    expect(requests[2]).toEqual({
      action: "confirm",
      accountKey: "connected-account-key",
      enrollmentId: "enrollment-connected",
      code: "123456",
    });
    expect(elements.get("sync-mfa-recovery-done")!.textContent).toBe("Done");
    const intro = elements.get("sync-mfa-recovery-intro")!.textContent;
    expect(intro).toContain("disconnect");
    expect(intro).toContain("Sign in with MFA");
    elements.get("sync-mfa-recovery-ack")!.checked = true;
    await elements.get("sync-mfa-recovery-ack")!.dispatch("change");
    await elements.get("sync-mfa-recovery-done")!.dispatch("click");
    expect(requests).toHaveLength(3);
    expect(elements.get("sync-mfa-dialog")!.open).toBe(false);
    expect(elements.get("sync-status-area")!.hidden).toBe(false);
    expect(elements.get("sync-setup-form")!.hidden).toBe(true);
    expect(elements.get("sync-mfa-status-note")!.hidden).toBe(false);
    expect(elements.get("sync-mfa-status-note")!.textContent).toContain("Disconnect sync");
  });

  it("shows Set up MFA in the status area only for a connected hosted relay", async () => {
    const folderElements = installSyncDom();
    const folderDeps = testDeps({
      syncStatus: async () => status(true, "folder"),
    });
    const folderSettings = bindSyncSettings(folderDeps);
    await folderSettings.refresh();
    expect(folderElements.get("sync-mfa-status-setup")!.hidden).toBe(true);
  });

  it("rejects a login challenge whose expiresAt is not a positive integer JS date", async () => {
    for (const expiresAt of [0, -1, 1.5, 8_640_000_000_000_001, Number.NaN, Number.POSITIVE_INFINITY]) {
      const elements = installSyncDom();
      const requests: SyncMfaRequest[] = [];
      bindSyncSettings(testDeps({
        ...relayDeps(elements, requests),
        syncMfa: async (request): Promise<SyncMfaResponse> => {
          requests.push(request);
          return {
            challenge: "challenge-demo-1",
            expiresAt,
          } as unknown as SyncMfaResponse;
        },
      }));
      await chooseRelay(elements);
      fillRelayCreate(elements);
      await elements.get("sync-mfa-signin")!.dispatch("click");
      expect(elements.get("sync-mfa-error")!.hidden, String(expiresAt)).toBe(false);
      expect(elements.get("sync-mfa-error")!.textContent).toContain("unexpected response");
      expect(elements.get("sync-mfa-verify-step")!.hidden).toBe(true);
    }

    const elements = installSyncDom();
    const requests: SyncMfaRequest[] = [];
    bindSyncSettings(testDeps({
      ...relayDeps(elements, requests),
      syncMfa: async (request): Promise<SyncMfaResponse> => {
        requests.push(request);
        return {
          challenge: "challenge-demo-1",
          expiresAt: 8_640_000_000_000_000,
        } as unknown as SyncMfaResponse;
      },
    }));
    await chooseRelay(elements);
    fillRelayCreate(elements);
    await elements.get("sync-mfa-signin")!.dispatch("click");
    expect(elements.get("sync-mfa-error")!.hidden).toBe(true);
    expect(elements.get("sync-mfa-verify-step")!.hidden).toBe(false);
  });

  it("rejects a login challenge whose expiresAt is not a number", async () => {
    const elements = installSyncDom();
    const requests: SyncMfaRequest[] = [];
    bindSyncSettings(testDeps({
      ...relayDeps(elements, requests),
      syncMfa: async (request): Promise<SyncMfaResponse> => {
        requests.push(request);
        return {
          challenge: "challenge-demo-1",
          expiresAt: "1900000000",
        } as unknown as SyncMfaResponse;
      },
    }));
    await chooseRelay(elements);
    fillRelayCreate(elements);
    await elements.get("sync-mfa-signin")!.dispatch("click");
    expect(elements.get("sync-mfa-error")!.hidden).toBe(false);
    expect(elements.get("sync-mfa-error")!.textContent).toContain("unexpected response");
    expect(elements.get("sync-mfa-verify-step")!.hidden).toBe(true);
  });

  it("offers MFA only for the hosted relay and clears stale authorization when the URL changes", async () => {
    const elements = installSyncDom();
    const requests: SyncMfaRequest[] = [];
    bindSyncSettings(relayDeps(elements, requests));
    await chooseRelay(elements);
    expect(elements.get("sync-mfa-setup")!.hidden).toBe(false);
    expect(elements.get("sync-mfa-signin")!.hidden).toBe(false);

    fillRelayCreate(elements);
    await elements.get("sync-mfa-signin")!.dispatch("click");
    elements.get("sync-mfa-verify-code")!.value = "123456";
    await elements.get("sync-mfa-verify-submit")!.dispatch("click");
    expect(elements.get("sync-mfa-auth-note")!.hidden).toBe(false);

    elements.get("sync-relay-url")!.value = "https://sync.example";
    await elements.get("sync-relay-url")!.dispatch("input");
    expect(elements.get("sync-mfa-setup")!.hidden).toBe(true);
    expect(elements.get("sync-mfa-signin")!.hidden).toBe(true);
    expect(elements.get("sync-mfa-auth-note")!.hidden).toBe(true);

    const customElements = installSyncDom();
    const customSettings = bindSyncSettings(testDeps({
      syncStatus: async () => ({
        ...status(true, "relay"),
        target: "https://sync.example",
      }),
    }));
    await customSettings.refresh();
    expect(customElements.get("sync-mfa-status-setup")!.hidden).toBe(true);

    const hostedElements = installSyncDom();
    const hostedSettings = bindSyncSettings(testDeps({
      syncStatus: async () => status(true, "relay"),
    }));
    await hostedSettings.refresh();
    expect(hostedElements.get("sync-mfa-status-setup")!.hidden).toBe(false);
  });

  function hostedDeps(
    devicesRequests: SyncDevicesRequest[],
    overrides: Partial<SyncSettingsDeps> = {},
  ): SyncSettingsDeps {
    return testDeps({
      syncStatus: async () => status(true, "relay"),
      renderMfaQr: async (uri) => `<svg data-uri="${uri}"></svg>`,
      syncDevices: async (request): Promise<SyncDevicesResponse> => {
        devicesRequests.push(request);
        switch (request.action) {
          case "activity":
            return {
              events: [
                { type: "mfa_enabled", createdAt: 1_767_225_600_000 },
                { type: "device_authorized", createdAt: 1_767_216_960_000 },
                { type: "recovery_code_used", createdAt: 1_767_208_320_000 },
              ],
            };
          case "list":
            return {
              devices: [
                {
                  deviceId: "dev-current",
                  name: "Demo Laptop",
                  current: true,
                  createdAt: 1_767_225_600_000,
                  expiresAt: 1_798_761_600_000,
                },
                {
                  deviceId: "dev-other",
                  name: "Demo Desktop",
                  current: false,
                  createdAt: 1_767_312_000_000,
                  expiresAt: 1_798_848_000_000,
                },
              ],
            };
          case "revoke":
          case "logout":
          case "disable":
            return { ok: true };
          case "revokeOthers":
            return { revoked: 2 };
          case "regenerate":
            return {
              recoveryCodes: Array.from(
                { length: 10 },
                (_, index) => `NEW-${String(index + 1).padStart(4, "0")}`,
              ),
            };
        }
      },
      ...overrides,
    });
  }

  async function connectedHosted(
    devicesRequests: SyncDevicesRequest[],
    overrides: Partial<SyncSettingsDeps> = {},
  ): Promise<{ elements: Map<string, FakeElement>; handle: ReturnType<typeof bindSyncSettings> }> {
    const elements = installSyncDom();
    const handle = bindSyncSettings(hostedDeps(devicesRequests, overrides));
    await handle.refresh();
    return { elements, handle };
  }

  it("lists signed-in devices only for a connected hosted relay", async () => {
    const requests: SyncDevicesRequest[] = [];
    const { elements } = await connectedHosted(requests);
    expect(requests).toEqual([{ action: "list" }, { action: "activity" }]);
    expect(elements.get("sync-account-area")!.hidden).toBe(false);
    expect(elements.get("sync-mfa-regenerate")!.hidden).toBe(false);
    expect(elements.get("sync-mfa-disable")!.hidden).toBe(false);
    const rows = elements.get("sync-devices-list")!.children;
    expect(rows).toHaveLength(2);
    expect(descendantText(rows[0])).toContain("Demo Laptop");
    expect(descendantText(rows[0])).toContain("This device");
    expect(descendantButtons(rows[0])).toHaveLength(0);
    expect(descendantText(rows[0])).toContain("Authorized");
    expect(descendantText(rows[0])).toContain(formatSyncDeviceDate(1_767_225_600_000));
    expect(descendantText(rows[1])).toContain("Demo Desktop");
    expect(descendantText(rows[1])).not.toContain("This device");
    expect(descendantButtons(rows[1])).toHaveLength(1);
    expect(descendantButtons(rows[1])[0].textContent).toBe("Revoke");

    const folderElements = installSyncDom();
    const folderRequests: SyncDevicesRequest[] = [];
    const folder = bindSyncSettings(testDeps({
      syncStatus: async () => status(true, "folder"),
      syncDevices: async (request) => {
        folderRequests.push(request);
        return { devices: [] };
      },
    }));
    await folder.refresh();
    expect(folderRequests).toEqual([]);
    expect(folderElements.get("sync-account-area")!.hidden).toBe(true);
  });

  it("hides device management and does not send the account key for a legacy hosted connection", async () => {
    const requests: SyncDevicesRequest[] = [];
    const elements = installSyncDom();
    const handle = bindSyncSettings(testDeps({
      syncStatus: async () => status(true, "relay", false),
      syncDevices: async (request) => {
        requests.push(request);
        return { devices: [] };
      },
    }));
    await handle.refresh();
    expect(requests).toEqual([]);
    expect(elements.get("sync-account-area")!.hidden).toBe(true);
    expect(elements.get("sync-mfa-status-setup")!.hidden).toBe(false);
    expect(elements.get("sync-mfa-status-note")!.hidden).toBe(false);
    expect(elements.get("sync-mfa-status-note")!.textContent).toContain("account key");
    await elements.get("sync-logout-this-device")!.dispatch("click");
    expect(elements.get("sync-device-confirm-dialog")!.open).toBe(false);
    expect(requests).toEqual([]);
    elements.get("sync-devices-refresh")!.dispatch("click");
    expect(requests).toEqual([]);
  });

  it("confirms device revocation, refreshes status and list, and cancels without requesting", async () => {
    const requests: SyncDevicesRequest[] = [];
    let statusReads = 0;
    const { elements } = await connectedHosted(requests, {
      syncStatus: async () => {
        statusReads += 1;
        return status(true, "relay");
      },
    });
    const beforeStatusReads = statusReads;
    const otherRow = elements.get("sync-devices-list")!.children[1];
    await descendantButtons(otherRow)[0].dispatch("click");
    const dialog = elements.get("sync-device-confirm-dialog")!;
    expect(dialog.open).toBe(true);
    expect(elements.get("sync-device-confirm-title")!.textContent).toBe("Revoke device?");
    expect(elements.get("sync-device-confirm-message")!.textContent).toContain("Demo Desktop");
    expect(elements.get("sync-device-confirm-message")!.textContent).toContain("not deleted");
    expect(elements.get("sync-device-confirm-submit")!.textContent).toBe("Revoke device");

    await elements.get("sync-device-confirm-cancel")!.dispatch("click");
    expect(dialog.open).toBe(false);
    expect(requests).toEqual([{ action: "list" }, { action: "activity" }]);

    await descendantButtons(elements.get("sync-devices-list")!.children[1])[0].dispatch("click");
    await elements.get("sync-device-confirm-submit")!.dispatch("click");
    expect(requests).toEqual([
      { action: "list" },
      { action: "activity" },
      { action: "revoke", deviceId: "dev-other" },
      { action: "list" },
      { action: "activity" },
    ]);
    expect(dialog.open).toBe(false);
    expect(statusReads).toBe(beforeStatusReads + 1);
    expect(elements.get("sync-devices-status")!.hidden).toBe(false);
    expect(elements.get("sync-devices-status")!.textContent).toContain("Demo Desktop");
    expect(elements.get("sync-devices-status")!.textContent).toContain("revoked");
  });

  it("confirms signing out other devices and shows the revoked count", async () => {
    const requests: SyncDevicesRequest[] = [];
    const { elements } = await connectedHosted(requests);
    await elements.get("sync-revoke-others")!.dispatch("click");
    expect(elements.get("sync-device-confirm-title")!.textContent).toBe("Sign out other devices?");
    expect(elements.get("sync-device-confirm-message")!.textContent).toContain("every other device");
    expect(elements.get("sync-device-confirm-submit")!.textContent).toBe("Sign out other devices");
    await elements.get("sync-device-confirm-submit")!.dispatch("click");
    expect(requests).toEqual([
      { action: "list" },
      { action: "activity" },
      { action: "revokeOthers" },
      { action: "list" },
      { action: "activity" },
    ]);
    expect(elements.get("sync-devices-status")!.textContent).toBe("Signed out 2 other devices.");
  });

  it("signs out this device, disconnects local setup, explains reconnect and notifies sync applied", async () => {
    const requests: SyncDevicesRequest[] = [];
    let connected = true;
    let applied = 0;
    const { elements } = await connectedHosted(requests, {
      syncStatus: async () => status(connected, connected ? "relay" : null),
      syncDevices: async (request) => {
        requests.push(request);
        if (request.action === "list") {
          return {
            devices: [{ deviceId: "dev-current", name: "Demo Laptop", current: true, createdAt: 1, expiresAt: 2 }],
          };
        }
        if (request.action === "activity") return { events: [] };
        if (request.action === "logout") {
          connected = false;
          return { ok: true };
        }
        throw new Error(`unexpected ${request.action}`);
      },
      onSyncApplied: () => { applied += 1; },
    });
    await elements.get("sync-logout-this-device")!.dispatch("click");
    expect(elements.get("sync-device-confirm-title")!.textContent).toBe("Sign out this device?");
    const message = elements.get("sync-device-confirm-message")!.textContent;
    expect(message).toContain("revoked");
    expect(message).toContain("left alone");
    expect(message).toContain("sign in with MFA");
    expect(elements.get("sync-device-confirm-submit")!.textContent).toBe("Sign out and disconnect");
    await elements.get("sync-device-confirm-submit")!.dispatch("click");
    expect(requests).toEqual([
      { action: "list" },
      { action: "activity" },
      { action: "logout" },
    ]);
    expect(elements.get("sync-device-confirm-dialog")!.open).toBe(false);
    expect(elements.get("sync-status-area")!.hidden).toBe(true);
    expect(elements.get("sync-setup-form")!.hidden).toBe(false);
    expect(elements.get("sync-account-area")!.hidden).toBe(true);
    expect(elements.get("sync-account-note")!.hidden).toBe(false);
    expect(elements.get("sync-account-note")!.textContent).toContain("signed out and disconnected");
    expect(elements.get("sync-account-note")!.textContent).toContain("Set up sync again");
    expect(applied).toBe(1);
  });

  it("ignores a cancelled device confirmation's late response and stale device lists", async () => {
    const requests: SyncDevicesRequest[] = [];
    const revoke = deferred<SyncDevicesResponse>();
    const firstList = deferred<SyncDevicesResponse>();
    let listCalls = 0;
    let statusCalls = 0;
    const elements = installSyncDom();
    const handle = bindSyncSettings(testDeps({
      syncStatus: async () => {
        statusCalls += 1;
        return statusCalls === 1 ? status(true, "relay") : status(true, "folder");
      },
      syncDevices: async (request) => {
        requests.push(request);
        if (request.action === "list") {
          listCalls += 1;
          if (listCalls === 1) return firstList.promise;
          return { devices: [] };
        }
        if (request.action === "activity") return { events: [] };
        if (request.action === "revoke") return revoke.promise;
        return { ok: true };
      },
    }));
    const firstRefresh = handle.refresh();
    await Promise.resolve();
    await Promise.resolve();
    const secondRefresh = handle.refresh();
    await secondRefresh;
    expect(elements.get("sync-account-area")!.hidden).toBe(true);
    firstList.resolve({
      devices: [{ deviceId: "stale", name: "Stale Laptop", current: false, createdAt: 1, expiresAt: 2 }],
    });
    await firstRefresh;
    expect(elements.get("sync-devices-list")!.children).toHaveLength(0);
    expect(elements.get("sync-devices-error")!.hidden).toBe(true);

    const requestsTwo: SyncDevicesRequest[] = [];
    const { elements: connected } = await connectedHosted(requestsTwo, {
      syncDevices: async (request) => {
        requestsTwo.push(request);
        if (request.action === "list") {
          return { devices: [{ deviceId: "dev-other", name: "Other", current: false, createdAt: 1, expiresAt: 2 }] };
        }
        if (request.action === "activity") return { events: [] };
        if (request.action === "revoke") return revoke.promise;
        return { ok: true };
      },
    });
    const row = connected.get("sync-devices-list")!.children[0];
    await descendantButtons(row)[0].dispatch("click");
    const pending = connected.get("sync-device-confirm-submit")!.dispatch("click");
    connected.get("sync-device-confirm-dialog")!.dispatch("cancel", { preventDefault() {} });
    revoke.resolve({ ok: true });
    await pending;
    expect(connected.get("sync-device-confirm-dialog")!.open).toBe(false);
    expect(connected.get("sync-devices-status")!.hidden).toBe(true);
    expect(connected.get("sync-device-confirm-error")!.hidden).toBe(true);
  });

  it("reports malformed device list and mutation responses as unexpected", async () => {
    const elements = installSyncDom();
    const handle = bindSyncSettings(testDeps({
      syncStatus: async () => status(true, "relay"),
      syncDevices: async (request) => {
        if (request.action === "list") {
          return { devices: [{ deviceId: "", name: "Bad", current: true, createdAt: 1, expiresAt: 2 }] } as unknown as SyncDevicesResponse;
        }
        if (request.action === "activity") return { events: [] };
        return { ok: false } as unknown as SyncDevicesResponse;
      },
    }));
    await handle.refresh();
    expect(elements.get("sync-devices-error")!.hidden).toBe(false);
    expect(elements.get("sync-devices-error")!.textContent).toContain("unexpected response");

    for (const bad of [
      { createdAt: 0, expiresAt: 2 },
      { createdAt: 1, expiresAt: 0 },
      { createdAt: -1, expiresAt: 2 },
      { createdAt: 1.5, expiresAt: 2 },
      { createdAt: 1, expiresAt: 8_640_000_000_000_001 },
      { createdAt: 8_640_000_000_000_001, expiresAt: 2 },
      { createdAt: Number.NaN, expiresAt: 2 },
      { createdAt: 1, expiresAt: Number.POSITIVE_INFINITY },
      { createdAt: "1", expiresAt: 2 },
    ]) {
      const badElements = installSyncDom();
      const badHandle = bindSyncSettings(testDeps({
        syncStatus: async () => status(true, "relay"),
        syncDevices: async (request) => {
          if (request.action === "list") {
            return {
              devices: [{ deviceId: "dev-1", name: "Laptop", current: true, ...bad }],
            } as unknown as SyncDevicesResponse;
          }
          if (request.action === "activity") return { events: [] };
          return { ok: true };
        },
      }));
      await badHandle.refresh();
      expect(badElements.get("sync-devices-error")!.hidden, JSON.stringify(bad)).toBe(false);
      expect(badElements.get("sync-devices-error")!.textContent).toContain("unexpected response");
      expect(badElements.get("sync-devices-list")!.children).toHaveLength(0);
    }

    const boundaryElements = installSyncDom();
    const boundaryHandle = bindSyncSettings(testDeps({
      syncStatus: async () => status(true, "relay"),
      syncDevices: async (request) => {
        if (request.action === "list") {
          return {
            devices: [{
              deviceId: "dev-1",
              name: "Laptop",
              current: true,
              createdAt: 8_640_000_000_000_000,
              expiresAt: 1,
            }],
          };
        }
        if (request.action === "activity") return { events: [] };
        return { ok: true };
      },
    }));
    await boundaryHandle.refresh();
    expect(boundaryElements.get("sync-devices-error")!.hidden).toBe(true);
    expect(boundaryElements.get("sync-devices-list")!.children).toHaveLength(1);

    const secondRequests: SyncDevicesRequest[] = [];
    const second = installSyncDom();
    const secondHandle = bindSyncSettings(testDeps({
      syncStatus: async () => status(true, "relay"),
      syncDevices: async (request) => {
        secondRequests.push(request);
        if (request.action === "list") return { devices: [] };
        if (request.action === "activity") return { events: [] };
        return { ok: false } as unknown as SyncDevicesResponse;
      },
    }));
    await secondHandle.refresh();
    await second.get("sync-revoke-others")!.dispatch("click");
    await second.get("sync-device-confirm-submit")!.dispatch("click");
    expect(second.get("sync-device-confirm-dialog")!.open).toBe(true);
    expect(second.get("sync-device-confirm-error")!.hidden).toBe(false);
    expect(second.get("sync-device-confirm-error")!.textContent).toContain("unexpected response");
  });

  it("lists recent security activity newest first only for a connected hosted MFA device", async () => {
    const requests: SyncDevicesRequest[] = [];
    const { elements } = await connectedHosted(requests);
    expect(requests).toEqual([{ action: "list" }, { action: "activity" }]);
    expect(elements.get("sync-account-area")!.hidden).toBe(false);
    const rows = elements.get("sync-activity-list")!.children;
    expect(rows).toHaveLength(3);
    expect(descendantText(rows[0])).toContain(syncActivityLabel("mfa_enabled"));
    expect(descendantText(rows[0])).toContain(formatSyncActivityDate(1_767_225_600_000));
    expect(descendantText(rows[1])).toContain(syncActivityLabel("device_authorized"));
    expect(descendantText(rows[1])).toContain(formatSyncActivityDate(1_767_216_960_000));
    expect(descendantText(rows[2])).toContain(syncActivityLabel("recovery_code_used"));
    for (const row of rows) expect(descendantButtons(row)).toHaveLength(0);
    expect(elements.get("sync-activity-empty")!.hidden).toBe(true);
    expect(elements.get("sync-activity-error")!.hidden).toBe(true);
    expect(elements.get("sync-activity-status")!.hidden).toBe(true);
    expect(elements.get("sync-activity-refresh")!.disabled).toBe(false);

    const folderRequests: SyncDevicesRequest[] = [];
    const folderElements = installSyncDom();
    const folder = bindSyncSettings(testDeps({
      syncStatus: async () => status(true, "folder"),
      syncDevices: async (request) => {
        folderRequests.push(request);
        return request.action === "activity" ? { events: [] } : { devices: [] };
      },
    }));
    await folder.refresh();
    expect(folderRequests).toEqual([]);
    expect(folderElements.get("sync-account-area")!.hidden).toBe(true);

    const legacyRequests: SyncDevicesRequest[] = [];
    const legacyElements = installSyncDom();
    const legacy = bindSyncSettings(testDeps({
      syncStatus: async () => status(true, "relay", false),
      syncDevices: async (request) => {
        legacyRequests.push(request);
        return request.action === "activity" ? { events: [] } : { devices: [] };
      },
    }));
    await legacy.refresh();
    expect(legacyRequests).toEqual([]);
    expect(legacyElements.get("sync-account-area")!.hidden).toBe(true);
  });

  it("shows activity loading, empty, error and refresh states without polling", async () => {
    const elements = installSyncDom();
    const pending = deferred<SyncDevicesResponse>();
    let activityCalls = 0;
    let failActivity = false;
    let events: Array<{ type: SyncActivityEventType; createdAt: number }> = [];
    const handle = bindSyncSettings(testDeps({
      syncStatus: async () => status(true, "relay"),
      syncDevices: async (request): Promise<SyncDevicesResponse> => {
        if (request.action === "list") return { devices: [] };
        if (request.action === "activity") {
          activityCalls += 1;
          if (activityCalls === 1) return pending.promise;
          if (failActivity) throw new Error("Activity is unavailable right now.");
          return { events };
        }
        return { ok: true };
      },
    }));
    const firstRefresh = handle.refresh();
    for (let i = 0; i < 5; i += 1) await Promise.resolve();
    const loading = elements.get("sync-activity-status")!;
    const error = elements.get("sync-activity-error")!;
    const empty = elements.get("sync-activity-empty")!;
    const list = elements.get("sync-activity-list")!;
    const refresh = elements.get("sync-activity-refresh")!;
    expect(activityCalls).toBe(1);
    expect(loading.hidden).toBe(false);
    expect(loading.textContent).toContain("Loading");
    expect(refresh.disabled).toBe(true);
    expect(empty.hidden).toBe(true);
    await refresh.dispatch("click");
    expect(activityCalls).toBe(1);

    pending.resolve({ events: [] });
    await firstRefresh;
    expect(loading.hidden).toBe(true);
    expect(empty.hidden).toBe(false);
    expect(error.hidden).toBe(true);
    expect(refresh.disabled).toBe(false);
    expect(list.children).toHaveLength(0);

    failActivity = true;
    await refresh.dispatch("click");
    expect(activityCalls).toBe(2);
    expect(error.hidden).toBe(false);
    expect(error.textContent).toBe("Activity is unavailable right now.");
    expect(empty.hidden).toBe(true);
    expect(refresh.disabled).toBe(false);

    failActivity = false;
    events = [{ type: "billing_accessed", createdAt: 1_767_225_600_000 }];
    await refresh.dispatch("click");
    expect(activityCalls).toBe(3);
    expect(error.hidden).toBe(true);
    expect(empty.hidden).toBe(true);
    expect(loading.hidden).toBe(true);
    expect(list.children).toHaveLength(1);
    expect(descendantText(list.children[0])).toContain(syncActivityLabel("billing_accessed"));

    await Promise.resolve();
    expect(activityCalls).toBe(3);
  });

  it("clears activity on disconnect and ignores late responses", async () => {
    const elements = installSyncDom();
    const pending = deferred<SyncDevicesResponse>();
    let connected = true;
    let activityCalls = 0;
    const handle = bindSyncSettings(testDeps({
      syncStatus: async () => status(connected, connected ? "relay" : null),
      syncDevices: async (request): Promise<SyncDevicesResponse> => {
        if (request.action === "list") return { devices: [] };
        if (request.action === "activity") {
          activityCalls += 1;
          return pending.promise;
        }
        return { ok: true };
      },
    }));
    const firstRefresh = handle.refresh();
    for (let i = 0; i < 5; i += 1) await Promise.resolve();
    expect(activityCalls).toBe(1);
    connected = false;
    await handle.refresh();
    expect(elements.get("sync-account-area")!.hidden).toBe(true);
    pending.resolve({
      events: [{ type: "mfa_disabled", createdAt: 1_767_225_600_000 }],
    });
    await firstRefresh;
    expect(elements.get("sync-activity-list")!.children).toHaveLength(0);
    expect(elements.get("sync-activity-empty")!.hidden).toBe(true);
    expect(elements.get("sync-activity-error")!.hidden).toBe(true);
    expect(elements.get("sync-activity-status")!.hidden).toBe(true);
    expect(elements.get("sync-activity-refresh")!.disabled).toBe(false);
    expect(activityCalls).toBe(1);
  });

  it("rejects unknown activity event types and never renders extra fields", async () => {
    const elements = installSyncDom();
    let response: SyncDevicesResponse = {
      events: [{ type: "free_text", createdAt: 1_767_225_600_000 }],
    } as unknown as SyncDevicesResponse;
    const handle = bindSyncSettings(testDeps({
      syncStatus: async () => status(true, "relay"),
      syncDevices: async (request) => {
        if (request.action === "list") return { devices: [] };
        if (request.action === "activity") return response;
        return { ok: true };
      },
    }));
    await handle.refresh();
    expect(elements.get("sync-activity-error")!.hidden).toBe(false);
    expect(elements.get("sync-activity-error")!.textContent).toContain("unexpected response");
    expect(elements.get("sync-activity-list")!.children).toHaveLength(0);

    response = {
      events: [{
        type: "billing_accessed",
        createdAt: 1_767_225_600_000,
        detail: "demo@example.invalid",
        email: "demo@example.invalid",
      }],
    } as unknown as SyncDevicesResponse;
    await elements.get("sync-activity-refresh")!.dispatch("click");
    expect(elements.get("sync-activity-error")!.hidden).toBe(true);
    const text = descendantText(elements.get("sync-activity-list")!.children[0]);
    expect(text).toContain(syncActivityLabel("billing_accessed"));
    expect(text).not.toContain("example.invalid");

    for (const bad of [
      { events: [{ type: "mfa_enabled", createdAt: -1 }] },
      { events: [{ type: "mfa_enabled", createdAt: 0 }] },
      { events: [{ type: "mfa_enabled", createdAt: 1.5 }] },
      { events: [{ type: "mfa_enabled", createdAt: 8_640_000_000_000_001 }] },
      { events: [{ type: "mfa_enabled", createdAt: Number.NaN }] },
      { events: [{ type: "mfa_enabled", createdAt: Number.POSITIVE_INFINITY }] },
      { events: [{ type: "mfa_enabled", createdAt: "yesterday" }] },
      { events: "none" },
      { events: [null] },
    ]) {
      response = bad as unknown as SyncDevicesResponse;
      await elements.get("sync-activity-refresh")!.dispatch("click");
      expect(elements.get("sync-activity-error")!.hidden).toBe(false);
      expect(elements.get("sync-activity-error")!.textContent).toContain("unexpected response");
      expect(elements.get("sync-activity-list")!.children).toHaveLength(0);
    }
  });

  it("regenerates MFA recovery codes once with confirmation, fresh factor, ack and no clipboard or storage writes", async () => {
    const requests: SyncDevicesRequest[] = [];
    await trackSensitiveWrites(async (writes) => {
      const { elements } = await connectedHosted(requests);
      requests.length = 0;
      await elements.get("sync-mfa-regenerate")!.dispatch("click");
      const dialog = elements.get("sync-mfa-manage-dialog")!;
      expect(dialog.open).toBe(true);
      expect(elements.get("sync-mfa-manage-title")!.textContent).toBe("Regenerate MFA recovery codes");
      const intro = elements.get("sync-mfa-manage-intro")!.textContent;
      expect(intro).toContain("invalidates");
      expect(intro).toContain("shown once");
      expect(elements.get("sync-mfa-manage-submit")!.textContent).toBe("Regenerate recovery codes");

      await elements.get("sync-mfa-manage-submit")!.dispatch("click");
      expect(elements.get("sync-mfa-manage-error")!.textContent).toBe("Enter the account key.");
      elements.get("sync-mfa-manage-account-key")!.value = "demo-account-key";
      elements.get("sync-mfa-manage-code")!.value = "12";
      await elements.get("sync-mfa-manage-submit")!.dispatch("click");
      expect(elements.get("sync-mfa-manage-error")!.textContent).toContain("6-digit");
      expect(requests).toEqual([]);

      elements.get("sync-mfa-manage-code")!.value = "123456";
      await elements.get("sync-mfa-manage-submit")!.dispatch("click");
      expect(requests).toEqual([{
        action: "regenerate",
        accountKey: "demo-account-key",
        code: "123456",
        kind: "totp",
      }]);
      expect(elements.get("sync-mfa-manage-confirm-step")!.hidden).toBe(true);
      expect(elements.get("sync-mfa-manage-codes-step")!.hidden).toBe(false);
      expect(elements.get("sync-mfa-manage-title")!.textContent).toBe("Save your new recovery codes");
      const codes = elements.get("sync-mfa-manage-recovery-codes")!.textContent;
      expect(codes).toContain("NEW-0001");
      expect(codes).toContain("NEW-0010");
      expect(elements.get("sync-mfa-manage-codes-intro")!.textContent).toContain("earlier");
      expect(elements.get("sync-mfa-manage-account-key")!.value).toBe("");
      expect(elements.get("sync-mfa-manage-code")!.value).toBe("");
      expect(elements.get("sync-mfa-manage-use-recovery")!.checked).toBe(false);
      expect(elements.get("sync-mfa-manage-cancel")!.hidden).toBe(true);
      expect(elements.get("sync-mfa-manage-done")!.disabled).toBe(true);

      await elements.get("sync-mfa-manage-done")!.dispatch("click");
      expect(dialog.open).toBe(true);
      let prevented = false;
      await dialog.dispatch("cancel", { preventDefault() { prevented = true; } });
      expect(prevented).toBe(true);
      expect(dialog.open).toBe(true);
      expect(elements.get("sync-mfa-manage-recovery-codes")!.textContent).toContain("NEW-0001");

      elements.get("sync-mfa-manage-codes-ack")!.checked = true;
      await elements.get("sync-mfa-manage-codes-ack")!.dispatch("change");
      expect(elements.get("sync-mfa-manage-done")!.disabled).toBe(false);
      await elements.get("sync-mfa-manage-done")!.dispatch("click");
      expect(dialog.open).toBe(false);
      expect(elements.get("sync-mfa-manage-recovery-codes")!.textContent).toBe("");
      expect(elements.get("sync-mfa-manage-codes-step")!.hidden).toBe(true);
      expect(elements.get("sync-mfa-manage-confirm-step")!.hidden).toBe(false);
      expect(elements.get("sync-account-note")!.hidden).toBe(false);
      expect(elements.get("sync-account-note")!.textContent).toContain("regenerated");
      expect(elements.get("sync-account-note")!.textContent).toContain("no longer work");
      expect(writes).toEqual([]);
    });
  });

  it("sends an MFA recovery code as kind recovery when regenerating and cancels cleanly", async () => {
    const requests: SyncDevicesRequest[] = [];
    const { elements } = await connectedHosted(requests);
    requests.length = 0;
    await elements.get("sync-mfa-regenerate")!.dispatch("click");
    elements.get("sync-mfa-manage-account-key")!.value = " account-key ";
    elements.get("sync-mfa-manage-use-recovery")!.checked = true;
    await elements.get("sync-mfa-manage-use-recovery")!.dispatch("change");
    expect(elements.get("sync-mfa-manage-code-label")!.textContent).toBe("MFA recovery code");
    elements.get("sync-mfa-manage-code")!.value = " DEMO-RECOVERY ";
    await elements.get("sync-mfa-manage-submit")!.dispatch("click");
    expect(requests).toEqual([{
      action: "regenerate",
      accountKey: "account-key",
      code: "DEMO-RECOVERY",
      kind: "recovery",
    }]);
    await elements.get("sync-mfa-manage-done")!.dispatch("click");
    elements.get("sync-mfa-manage-account-key")!.value = "leftover-key";
    elements.get("sync-mfa-manage-code")!.value = "654321";
    await elements.get("sync-mfa-manage-cancel")!.dispatch("click");
    expect(elements.get("sync-mfa-manage-dialog")!.open).toBe(false);
    expect(elements.get("sync-mfa-manage-account-key")!.value).toBe("");
    expect(elements.get("sync-mfa-manage-code")!.value).toBe("");
    expect(elements.get("sync-mfa-manage-recovery-codes")!.textContent).toBe("");
    expect(requests).toHaveLength(1);
  });

  it("turns off MFA with fresh factor, disconnects local setup, explains reconnect with account key and notifies sync applied", async () => {
    const requests: SyncDevicesRequest[] = [];
    let connected = true;
    let applied = 0;
    await trackSensitiveWrites(async (writes) => {
      const { elements } = await connectedHosted(requests, {
        syncStatus: async () => status(connected, connected ? "relay" : null),
        syncDevices: async (request) => {
          requests.push(request);
          if (request.action === "list") {
            return { devices: [{ deviceId: "dev-current", name: "Demo Laptop", current: true, createdAt: 1, expiresAt: 2 }] };
          }
          if (request.action === "disable") {
            connected = false;
            return { ok: true };
          }
          throw new Error(`unexpected ${request.action}`);
        },
        onSyncApplied: () => { applied += 1; },
      });
      requests.length = 0;
      await elements.get("sync-mfa-disable")!.dispatch("click");
      const dialog = elements.get("sync-mfa-manage-dialog")!;
      expect(dialog.open).toBe(true);
      expect(elements.get("sync-mfa-manage-title")!.textContent).toBe("Turn off MFA");
      const intro = elements.get("sync-mfa-manage-intro")!.textContent;
      expect(intro).toContain("every device");
      expect(intro).toContain("disconnects from sync");
      expect(intro).toContain("not deleted");
      expect(elements.get("sync-mfa-manage-submit")!.textContent).toBe("Turn off MFA");

      elements.get("sync-mfa-manage-account-key")!.value = "demo-account-key";
      elements.get("sync-mfa-manage-code")!.value = "123456";
      await elements.get("sync-mfa-manage-submit")!.dispatch("click");
      expect(requests).toEqual([{
        action: "disable",
        accountKey: "demo-account-key",
        code: "123456",
        kind: "totp",
      }]);
      expect(dialog.open).toBe(false);
      expect(elements.get("sync-status-area")!.hidden).toBe(true);
      expect(elements.get("sync-setup-form")!.hidden).toBe(false);
      expect(elements.get("sync-account-area")!.hidden).toBe(true);
      expect(elements.get("sync-account-note")!.hidden).toBe(false);
      const note = elements.get("sync-account-note")!.textContent;
      expect(note).toContain("MFA is off");
      expect(note).toContain("signed out");
      expect(note).toContain("disconnected from sync");
      expect(note).toContain("account key");
      expect(elements.get("sync-mfa-manage-account-key")!.value).toBe("");
      expect(elements.get("sync-mfa-manage-code")!.value).toBe("");
      expect(elements.get("sync-mfa-manage-recovery-codes")!.textContent).toBe("");
      expect(applied).toBe(1);
      expect(writes).toEqual([]);
    });
  });

  it("shows MFA disable errors in the dialog and keeps the connection state", async () => {
    const requests: SyncDevicesRequest[] = [];
    let applied = 0;
    const { elements } = await connectedHosted(requests, {
      syncDevices: async (request) => {
        requests.push(request);
        if (request.action === "list") return { devices: [] };
        if (request.action === "disable") throw new Error("That code is not valid.");
        return { ok: true };
      },
      onSyncApplied: () => { applied += 1; },
    });
    requests.length = 0;
    await elements.get("sync-mfa-disable")!.dispatch("click");
    elements.get("sync-mfa-manage-account-key")!.value = "demo-account-key";
    elements.get("sync-mfa-manage-code")!.value = "000000";
    await elements.get("sync-mfa-manage-submit")!.dispatch("click");
    const dialog = elements.get("sync-mfa-manage-dialog")!;
    expect(dialog.open).toBe(true);
    expect(elements.get("sync-mfa-manage-error")!.hidden).toBe(false);
    expect(elements.get("sync-mfa-manage-error")!.textContent).toBe("That code is not valid.");
    expect(elements.get("sync-mfa-manage-submit")!.disabled).toBe(false);
    expect(elements.get("sync-status-area")!.hidden).toBe(false);
    expect(elements.get("sync-account-area")!.hidden).toBe(false);
    expect(elements.get("sync-account-note")!.hidden).toBe(true);
    expect(applied).toBe(0);
  });

  it("ignores late regenerated codes after cancellation and reflects a late disable success", async () => {
    const requests: SyncDevicesRequest[] = [];
    const regenerate = deferred<SyncDevicesResponse>();
    const disable = deferred<SyncDevicesResponse>();
    let connected = true;
    await trackSensitiveWrites(async (writes) => {
      const { elements } = await connectedHosted(requests, {
        syncStatus: async () => status(connected, connected ? "relay" : null),
        syncDevices: async (request) => {
          requests.push(request);
          if (request.action === "list") {
            return { devices: [{ deviceId: "dev-current", name: "Demo Laptop", current: true, createdAt: 1, expiresAt: 2 }] };
          }
          if (request.action === "regenerate") return regenerate.promise;
          if (request.action === "disable") {
            connected = false;
            return disable.promise;
          }
          return { ok: true };
        },
      });
      await elements.get("sync-mfa-regenerate")!.dispatch("click");
      elements.get("sync-mfa-manage-account-key")!.value = "demo-account-key";
      elements.get("sync-mfa-manage-code")!.value = "123456";
      const pendingRegenerate = elements.get("sync-mfa-manage-submit")!.dispatch("click");
      await Promise.resolve();
      await elements.get("sync-mfa-manage-cancel")!.dispatch("click");
      expect(elements.get("sync-mfa-manage-dialog")!.open).toBe(false);
      regenerate.resolve({ recoveryCodes: ["LATE-0001", "LATE-0002"] });
      await pendingRegenerate;
      expect(elements.get("sync-mfa-manage-dialog")!.open).toBe(false);
      expect(elements.get("sync-mfa-manage-recovery-codes")!.textContent).toBe("");
      expect(elements.get("sync-account-note")!.hidden).toBe(true);

      await elements.get("sync-mfa-disable")!.dispatch("click");
      elements.get("sync-mfa-manage-account-key")!.value = "demo-account-key";
      elements.get("sync-mfa-manage-code")!.value = "654321";
      const pendingDisable = elements.get("sync-mfa-manage-submit")!.dispatch("click");
      await Promise.resolve();
      await elements.get("sync-mfa-manage-cancel")!.dispatch("click");
      expect(elements.get("sync-mfa-manage-dialog")!.open).toBe(false);
      disable.resolve({ ok: true });
      await pendingDisable;
      expect(elements.get("sync-status-area")!.hidden).toBe(true);
      expect(elements.get("sync-setup-form")!.hidden).toBe(false);
      expect(elements.get("sync-account-note")!.hidden).toBe(false);
      expect(elements.get("sync-account-note")!.textContent).toContain("MFA is off");
      expect(writes).toEqual([]);
    });
  });
});
