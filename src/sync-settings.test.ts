import { describe, expect, it } from "vitest";
import {
  assembleSyncSetup,
  syncProviderFieldIds,
  syncProviderLabel,
  syncProviderTag,
  syncRunSummary,
  syncStatusSummary,
  validatePassphrase,
  validateSyncForm,
  type SyncFormValues,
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

  it("joins with the join passphrase and ignores create-only options", () => {
    const request = assembleSyncSetup({
      ...base,
      action: "join",
      passphrase: "create passphrase ignored",
      passphraseConfirm: "different ignored too",
      joinPassphrase: "shared passphrase",
      useRecoveryCode: true,
      includeCredentials: true,
    });
    expect(request).toMatchObject({
      action: "join",
      passphrase: "shared passphrase",
      useRecoveryCode: true,
      includeCredentials: false,
    });
  });

  it("formats status and run summaries", () => {
    const unconfigured: SyncStatus = {
      configured: false,
      provider: null,
      target: "",
      username: null,
      deviceName: "",
      includeCredentials: false,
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
      lastSyncAt: "2026-01-02T03:04:05Z",
      lastResult: "Synced: 2 pulled, 1 pushed",
    };
    const lines = syncStatusSummary(configured);
    expect(lines[0]).toContain("Sungrazer Sync");
    expect(lines).toContain("https://sync.sungrazer.dev");
    expect(lines).toContain("Device: Laptop");
    expect(lines).toContain("Saved logins sync: yes");
    expect(lines.at(-1)).toContain("Last sync: 2026-01-02T03:04:05Z");
    expect(lines.at(-1)).toContain("Synced: 2 pulled, 1 pushed");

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
