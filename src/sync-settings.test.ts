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
import type { SyncMfaRequest, SyncMfaResponse, SyncStatus } from "./desktop";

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
];

class FakeElement {
  hidden = false;
  textContent = "";
  value = "";
  checked = false;
  open = false;
  disabled = false;
  innerHTML = "";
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

function status(configured: boolean, provider: SyncStatus["provider"] = configured ? "folder" : null): SyncStatus {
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
    renderMfaQr: async (uri) => `<svg data-uri="${uri}"></svg>`,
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
});
