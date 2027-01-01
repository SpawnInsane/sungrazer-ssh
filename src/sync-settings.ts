
import type {
  SyncActivityEvent,
  SyncActivityEventType,
  SyncDevice,
  SyncDevicesRequest,
  SyncDevicesResponse,
  SyncMfaRequest,
  SyncMfaResponse,
  SyncProvider,
  SyncSetup,
  SyncSetupResult,
  SyncStatus,
  SyncRunResult,
} from "./desktop";
import { mfaOtpauthUri, renderMfaQrSvg } from "./sync-mfa";

export interface SyncFormValues {
  provider: SyncProvider;
  action: "create" | "join";
  folder: string;
  webdavUrl: string;
  username: string;
  secret: string;
  relayUrl: string;
  relayKey: string;
  passphrase: string;
  passphraseConfirm: string;
  joinPassphrase: string;
  deviceName: string;
  includeCredentials: boolean;
  includeAgent: boolean;
  useRecoveryCode: boolean;
  authorizationId: string;
}

export const MIN_PASSPHRASE_LENGTH = 10;
export const DEFAULT_SYNC_RELAY_URL = "https://sync.sungrazer.dev";

export function isHostedRelayUrl(value: string): boolean {
  return value.trim().replace(/\/+$/, "") === DEFAULT_SYNC_RELAY_URL;
}

export function syncProviderLabel(provider: SyncProvider): string {
  switch (provider) {
    case "folder": return "Sync file in a cloud folder";
    case "webdav": return "WebDAV server";
    case "relay": return "Sungrazer Sync subscription";
  }
  return "Sync file in a cloud folder";
}

export function syncProviderTag(provider: SyncProvider): string {
  switch (provider) {
    case "folder": return "[free]";
    case "webdav": return "[free]";
    case "relay": return "$5/month [paid]";
  }
  return "[free]";
}

export function syncProviderFieldIds(provider: SyncProvider): string[] {
  switch (provider) {
    case "folder": return ["sync-field-folder"];
    case "webdav": return ["sync-field-webdav-url", "sync-field-webdav-username", "sync-field-webdav-secret"];
    case "relay": return ["sync-field-relay-url", "sync-field-relay-key"];
  }
  return ["sync-field-folder"];
}

export function validatePassphrase(value: string): string | null {
  if (!value) return "Enter the sync passphrase.";
  if (value.length < MIN_PASSPHRASE_LENGTH) return `Use at least ${MIN_PASSPHRASE_LENGTH} characters.`;
  return null;
}

export function validateSyncForm(values: SyncFormValues): string | null {
  // Provider-specific required fields
  if (values.provider === "folder" && !values.folder.trim()) {
    return "Choose the folder to sync.";
  }
  if (values.provider === "webdav") {
    if (!values.webdavUrl.trim()) return "Enter the WebDAV folder URL.";
    if (!values.username.trim()) return "Enter the WebDAV username.";
    if (!values.secret) return "Enter the WebDAV password.";
  }
  if (values.provider === "relay") {
    const relayUrl = values.relayUrl.trim();
    if (!relayUrl) return "Enter the relay server URL.";
    const hostedAuthorization =
      isHostedRelayUrl(relayUrl) && values.authorizationId.trim();
    if (!values.relayKey.trim() && !hostedAuthorization) {
      return "Enter the Sungrazer Sync account key.";
    }
  }
  if (values.action !== "create" && values.action !== "join") {
    return "Choose whether to create or join the sync.";
  }
  if (values.action === "create") {
    const passErr = validatePassphrase(values.passphrase);
    if (passErr) return passErr;
    if (values.passphrase !== values.passphraseConfirm) {
      return "Passphrases do not match.";
    }
  } else if (!values.joinPassphrase.trim()) {
    return values.useRecoveryCode
      ? "Enter the recovery code."
      : "Enter the sync passphrase.";
  }
  return null;
}

export function assembleSyncSetup(values: SyncFormValues): SyncSetup {
  const join = values.action === "join";
  const authorizationId =
    values.provider === "relay" && isHostedRelayUrl(values.relayUrl)
      ? values.authorizationId.trim() || null
      : null;
  const request: SyncSetup = {
    action: values.action,
    provider: values.provider,
    folder: values.provider === "folder" ? values.folder.trim() || null : null,
    webdavUrl: values.provider === "webdav" ? values.webdavUrl.trim() || null : null,
    username: values.provider === "webdav" ? values.username.trim() || null : null,
    secret:
      values.provider === "webdav"
        ? values.secret || null
        : values.provider === "relay"
          ? authorizationId
            ? null
            : values.relayKey.trim() || null
          : null,
    relayUrl: values.provider === "relay" ? values.relayUrl.trim() || null : null,
    passphrase: join ? values.joinPassphrase : values.passphrase,
    useRecoveryCode: join ? values.useRecoveryCode : false,
    includeCredentials: values.includeCredentials,
    includeAgent: values.includeAgent,
    deviceName: values.deviceName.trim() || null,
  };
  if (authorizationId) request.authorizationId = authorizationId;
  return request;
}

export function syncStatusSummary(status: SyncStatus): string[] {
  if (!status.configured) {
    return ["Sync is not configured yet."];
  }
  const lines: string[] = [];
  lines.push(status.provider ? syncProviderLabel(status.provider) : "Sync");
  lines.push(status.target || "No target");
  if (status.deviceName) lines.push(`Device: ${status.deviceName}`);
  if (status.username) lines.push(`Username: ${status.username}`);
  lines.push(`Saved logins sync: ${status.includeCredentials ? "yes" : "no"}`);
  lines.push(`AI agent sync: ${status.includeAgent ? "yes" : "no"}`);
  lines.push("Workspace settings and data: synced");
  if (status.lastSyncAt) lines.push(`Last sync: ${status.lastSyncAt}${status.lastResult ? ` · ${status.lastResult}` : ""}`);
  else if (status.lastResult) lines.push(`Last result: ${status.lastResult}`);
  return lines;
}

export function syncRunSummary(result: SyncRunResult): string {
  return `Pulled ${result.pulled} · Pushed ${result.pushed} · Conflicts ${result.conflicts}`;
}

const MAX_SYNC_TIMESTAMP = 8_640_000_000_000_000;

export function isValidSyncTimestamp(value: unknown): value is number {
  return (
    typeof value === "number" &&
    Number.isInteger(value) &&
    value > 0 &&
    value <= MAX_SYNC_TIMESTAMP
  );
}

export function formatSyncDeviceDate(ms: number): string {
  if (!isValidSyncTimestamp(ms)) return "unknown";
  return new Intl.DateTimeFormat(undefined, {
    dateStyle: "medium",
    timeStyle: "short",
  }).format(new Date(ms));
}

export function formatSyncActivityDate(ms: number): string {
  return formatSyncDeviceDate(ms);
}

const SYNC_ACTIVITY_EVENT_TYPES: readonly SyncActivityEventType[] = [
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

const SYNC_ACTIVITY_LABELS: Record<SyncActivityEventType, string> = {
  mfa_enabled: "MFA turned on",
  device_authorized: "New device authorized",
  device_revoked: "Device access revoked",
  other_devices_revoked: "Other devices signed out",
  device_signed_out: "Device signed out",
  recovery_codes_regenerated: "MFA recovery codes regenerated",
  recovery_code_used: "MFA recovery code used",
  mfa_disabled: "MFA turned off",
  account_key_reset: "Account key reset",
  billing_accessed: "Billing portal opened",
};

export function syncActivityLabel(type: SyncActivityEventType): string {
  return SYNC_ACTIVITY_LABELS[type] ?? "Security activity";
}

export interface SyncSettingsDeps {
  syncStatus: () => Promise<SyncStatus>;
  syncSetup: (request: SyncSetup) => Promise<SyncSetupResult>;
  syncMfa: (request: SyncMfaRequest) => Promise<SyncMfaResponse>;
  syncDevices: (request: SyncDevicesRequest) => Promise<SyncDevicesResponse>;
  renderMfaQr?: (uri: string) => Promise<string>;
  syncNow: () => Promise<SyncRunResult>;
  syncDisconnect: () => Promise<SyncStatus>;
  pickSyncFolder?: () => Promise<string | null>;
  onSyncApplied?: () => void;
}

export function bindSyncSettings(deps: SyncSettingsDeps) {
  const get = <T extends HTMLElement = HTMLElement>(id: string): T => {
    const element = document.getElementById(id);
    if (!element) {
      throw new Error(`Sync settings are missing the #${id} element.`);
    }
    return element as T;
  };

  const statusArea = get("sync-status-area");
  const summary = get("sync-status-summary");
  const setupForm = get<HTMLFormElement>("sync-setup-form");
  const error = get("sync-setup-error");
  const provider = get<HTMLSelectElement>("sync-provider");
  const actionCreate = get<HTMLInputElement>("sync-action-create");
  const actionJoin = get<HTMLInputElement>("sync-action-join");
  const folderInput = get<HTMLInputElement>("sync-folder");
  const webdavUrlInput = get<HTMLInputElement>("sync-webdav-url");
  const webdavUsernameInput = get<HTMLInputElement>("sync-webdav-username");
  const webdavSecretInput = get<HTMLInputElement>("sync-webdav-secret");
  const relayUrlInput = get<HTMLInputElement>("sync-relay-url");
  const relayKeyInput = get<HTMLInputElement>("sync-relay-key");
  const deviceNameInput = get<HTMLInputElement>("sync-device-name");
  const passphraseInput = get<HTMLInputElement>("sync-passphrase");
  const confirmPassphraseInput = get<HTMLInputElement>("sync-passphrase-confirm");
  const joinPassphraseInput = get<HTMLInputElement>("sync-join-passphrase");
  const joinPassphraseLabel = get("sync-join-passphrase-label");
  const useRecoveryCheckbox = get<HTMLInputElement>("sync-use-recovery-code");
  const includeCredentials = get<HTMLInputElement>("sync-include-credentials");
  const includeAgent = get<HTMLInputElement>("sync-include-agent");
  const browseFolderButton = get<HTMLButtonElement>("sync-browse-folder");
  const nowButton = get<HTMLButtonElement>("sync-now");
  const disconnectButton = get<HTMLButtonElement>("sync-disconnect");
  const disconnectDialog = get<HTMLDialogElement>("sync-disconnect-dialog");
  const disconnectConfirm = get<HTMLButtonElement>("sync-disconnect-confirm");
  const disconnectCancel = get<HTMLButtonElement>("sync-disconnect-cancel");
  const recoveryDialog = get<HTMLDialogElement>("sync-recovery-code-dialog");
  const recoveryCodeInput = get<HTMLInputElement>("sync-recovery-code-value");
  const recoveryWarning = document.getElementById(
    "sync-recovery-code-warning",
  ) as HTMLElement | null;
  const copyRecoveryButton = get<HTMLButtonElement>("sync-copy-recovery-code");
  const recoveryDoneButton = get<HTMLButtonElement>("sync-recovery-code-done");
  const mfaSetupButton = get<HTMLButtonElement>("sync-mfa-setup");
  const mfaSignInButton = get<HTMLButtonElement>("sync-mfa-signin");
  const mfaStatusSetupButton = get<HTMLButtonElement>("sync-mfa-status-setup");
  const mfaStatusNote = get<HTMLElement>("sync-mfa-status-note");
  const mfaAuthNote = get<HTMLElement>("sync-mfa-auth-note");
  const mfaDialog = get<HTMLDialogElement>("sync-mfa-dialog");
  const mfaTitle = get<HTMLElement>("sync-mfa-title");
  const mfaError = get<HTMLElement>("sync-mfa-error");
  const mfaAccountStep = get<HTMLElement>("sync-mfa-account-step");
  const mfaAccountKeyInput = get<HTMLInputElement>("sync-mfa-account-key");
  const mfaAccountSubmit = get<HTMLButtonElement>("sync-mfa-account-submit");
  const mfaEmailStep = get<HTMLElement>("sync-mfa-email-step");
  const mfaEmailTokenInput = get<HTMLInputElement>("sync-mfa-email-token");
  const mfaEmailSubmit = get<HTMLButtonElement>("sync-mfa-email-submit");
  const mfaQrStep = get<HTMLElement>("sync-mfa-qr-step");
  const mfaQrContainer = get<HTMLElement>("sync-mfa-qr");
  const mfaManualKey = get<HTMLElement>("sync-mfa-manual-key");
  const mfaEnrollCodeInput = get<HTMLInputElement>("sync-mfa-enroll-code");
  const mfaConfirmButton = get<HTMLButtonElement>("sync-mfa-confirm");
  const mfaVerifyStep = get<HTMLElement>("sync-mfa-verify-step");
  const mfaVerifyCodeLabel = get<HTMLElement>("sync-mfa-verify-code-label");
  const mfaVerifyCodeInput = get<HTMLInputElement>("sync-mfa-verify-code");
  const mfaUseRecoveryCheckbox = get<HTMLInputElement>("sync-mfa-use-recovery");
  const mfaVerifySubmit = get<HTMLButtonElement>("sync-mfa-verify-submit");
  const mfaRecoveryStep = get<HTMLElement>("sync-mfa-recovery-step");
  const mfaRecoveryIntro = get<HTMLElement>("sync-mfa-recovery-intro");
  const mfaRecoveryCodes = get<HTMLElement>("sync-mfa-recovery-codes");
  const mfaRecoveryAck = get<HTMLInputElement>("sync-mfa-recovery-ack");
  const mfaRecoveryDone = get<HTMLButtonElement>("sync-mfa-recovery-done");
  const mfaCancelButton = get<HTMLButtonElement>("sync-mfa-cancel");
  const accountNote = get<HTMLElement>("sync-account-note");
  const accountArea = get<HTMLElement>("sync-account-area");
  const devicesRefresh = get<HTMLButtonElement>("sync-devices-refresh");
  const devicesStatus = get<HTMLElement>("sync-devices-status");
  const devicesError = get<HTMLElement>("sync-devices-error");
  const devicesList = get<HTMLElement>("sync-devices-list");
  const devicesEmpty = get<HTMLElement>("sync-devices-empty");
  const activityRefresh = get<HTMLButtonElement>("sync-activity-refresh");
  const activityStatus = get<HTMLElement>("sync-activity-status");
  const activityError = get<HTMLElement>("sync-activity-error");
  const activityList = get<HTMLElement>("sync-activity-list");
  const activityEmpty = get<HTMLElement>("sync-activity-empty");
  const revokeOthersButton = get<HTMLButtonElement>("sync-revoke-others");
  const logoutButton = get<HTMLButtonElement>("sync-logout-this-device");
  const deviceConfirmDialog = get<HTMLDialogElement>("sync-device-confirm-dialog");
  const deviceConfirmTitle = get<HTMLElement>("sync-device-confirm-title");
  const deviceConfirmMessage = get<HTMLElement>("sync-device-confirm-message");
  const deviceConfirmError = get<HTMLElement>("sync-device-confirm-error");
  const deviceConfirmCancel = get<HTMLButtonElement>("sync-device-confirm-cancel");
  const deviceConfirmSubmit = get<HTMLButtonElement>("sync-device-confirm-submit");
  const mfaRegenerateButton = get<HTMLButtonElement>("sync-mfa-regenerate");
  const mfaDisableButton = get<HTMLButtonElement>("sync-mfa-disable");
  const mfaManageDialog = get<HTMLDialogElement>("sync-mfa-manage-dialog");
  const mfaManageTitle = get<HTMLElement>("sync-mfa-manage-title");
  const mfaManageError = get<HTMLElement>("sync-mfa-manage-error");
  const mfaManageConfirmStep = get<HTMLElement>("sync-mfa-manage-confirm-step");
  const mfaManageIntro = get<HTMLElement>("sync-mfa-manage-intro");
  const mfaManageAccountKey = get<HTMLInputElement>("sync-mfa-manage-account-key");
  const mfaManageCodeLabel = get<HTMLElement>("sync-mfa-manage-code-label");
  const mfaManageCode = get<HTMLInputElement>("sync-mfa-manage-code");
  const mfaManageUseRecovery = get<HTMLInputElement>("sync-mfa-manage-use-recovery");
  const mfaManageSubmit = get<HTMLButtonElement>("sync-mfa-manage-submit");
  const mfaManageCodesStep = get<HTMLElement>("sync-mfa-manage-codes-step");
  const mfaManageCodesIntro = get<HTMLElement>("sync-mfa-manage-codes-intro");
  const mfaManageRecoveryCodes = get<HTMLElement>("sync-mfa-manage-recovery-codes");
  const mfaManageCodesAck = get<HTMLInputElement>("sync-mfa-manage-codes-ack");
  const mfaManageDone = get<HTMLButtonElement>("sync-mfa-manage-done");
  const mfaManageCancel = get<HTMLButtonElement>("sync-mfa-manage-cancel");

  const providerFields = [
    "sync-field-folder",
    "sync-field-webdav-url",
    "sync-field-webdav-username",
    "sync-field-webdav-secret",
    "sync-field-relay-url",
    "sync-field-relay-key",
  ];

  function showError(message: string | null): void {
    if (message) {
      error.textContent = message;
      error.hidden = false;
    } else {
      error.textContent = "";
      error.hidden = true;
    }
  }

  function errorMessage(reason: unknown): string {
    return reason instanceof Error ? reason.message : String(reason);
  }

  function updateProviderFields(): void {
    const visible = new Set(syncProviderFieldIds(provider.value as SyncProvider));
    for (const id of providerFields) get(id).hidden = !visible.has(id);
  }

  type MfaMode = "setup" | "signin";
  type MfaStep = "account" | "email" | "qr" | "verify" | "recovery";
  let mfaMode: MfaMode = "setup";
  let mfaConnected = false;
  let mfaAccountKey = "";
  let mfaEnrollmentId = "";
  let mfaChallenge = "";
  let mfaGeneration = 0;
  let mfaBusy = false;
  let authorizationId = "";
  let connectedHostedRelay = false;
  let connectedMfaDevice = false;
  const LEGACY_ACCOUNT_NOTE =
    "This computer is signed in with its Sungrazer Sync account key. To manage signed-in devices and MFA, set up MFA, sign in with MFA, and connect this computer with that sign-in.";

  let deviceListGeneration = 0;
  let deviceListBusy = false;
  let deviceNotice: string | null = null;
  let activityGeneration = 0;
  let activityBusy = false;
  type DeviceConfirmAction = "revoke" | "revokeOthers" | "logout";
  let deviceConfirmAction: DeviceConfirmAction | null = null;
  let deviceConfirmDevice: SyncDevice | null = null;
  let deviceActionGeneration = 0;
  let deviceActionBusy = false;

  type MfaManageMode = "regenerate" | "disable";
  let mfaManageMode: MfaManageMode = "regenerate";
  let mfaManageGeneration = 0;
  let mfaManageBusy = false;

  function showAccountNote(message: string | null): void {
    if (message) {
      accountNote.textContent = message;
      accountNote.hidden = false;
    } else {
      accountNote.textContent = "";
      accountNote.hidden = true;
    }
  }

  function setDevicesError(message: string | null): void {
    if (message) {
      devicesError.textContent = message;
      devicesError.hidden = false;
    } else {
      devicesError.textContent = "";
      devicesError.hidden = true;
    }
  }

  function renderDeviceNotice(): void {
    if (deviceNotice) {
      devicesStatus.textContent = deviceNotice;
      devicesStatus.hidden = false;
    } else {
      devicesStatus.textContent = "";
      devicesStatus.hidden = true;
    }
  }

  function unexpectedResponse(): Error {
    return new Error("The sync server returned an unexpected response.");
  }

  function parseDeviceList(result: SyncDevicesResponse): SyncDevice[] {
    if (!("devices" in result) || !Array.isArray(result.devices)) throw unexpectedResponse();
    const devices = result.devices;
    if (
      !devices.every(
        (device) =>
          typeof device?.deviceId === "string" &&
          device.deviceId.length > 0 &&
          typeof device.name === "string" &&
          typeof device.current === "boolean" &&
          isValidSyncTimestamp(device.createdAt) &&
          isValidSyncTimestamp(device.expiresAt),
      )
    ) {
      throw unexpectedResponse();
    }
    return devices;
  }

  function isOkResult(result: SyncDevicesResponse): boolean {
    return "ok" in result && result.ok === true;
  }

  function expectOk(result: SyncDevicesResponse): void {
    if (!isOkResult(result)) throw unexpectedResponse();
  }

  function expectRecoveryCodes(result: SyncDevicesResponse): string[] {
    if (
      !("recoveryCodes" in result) ||
      !Array.isArray(result.recoveryCodes) ||
      result.recoveryCodes.length === 0 ||
      !result.recoveryCodes.every((code) => typeof code === "string" && code.trim().length > 0)
    ) {
      throw unexpectedResponse();
    }
    return result.recoveryCodes;
  }

  function expectRevokedCount(result: SyncDevicesResponse): number {
    if (
      !("revoked" in result) ||
      typeof result.revoked !== "number" ||
      !Number.isInteger(result.revoked) ||
      result.revoked < 0
    ) {
      throw unexpectedResponse();
    }
    return result.revoked;
  }

  function setDeviceControlsBusy(busy: boolean): void {
    deviceListBusy = busy;
    devicesRefresh.disabled = busy;
  }

  function renderDevices(devices: SyncDevice[]): void {
    devicesEmpty.hidden = devices.length > 0;
    devicesList.replaceChildren();
    for (const device of devices) {
      const item = document.createElement("li");
      item.className = "sync-device";
      const info = document.createElement("div");
      info.className = "sync-device-info";
      const titleRow = document.createElement("div");
      titleRow.className = "sync-device-title";
      const name = document.createElement("span");
      name.className = "sync-device-name";
      name.textContent = device.name.trim() || "Sync device";
      titleRow.append(name);
      if (device.current) {
        const current = document.createElement("span");
        current.className = "sync-device-current";
        current.textContent = "This device";
        titleRow.append(current);
      }
      info.append(titleRow);
      const meta = document.createElement("span");
      meta.className = "sync-device-meta";
      meta.textContent = `Authorized ${formatSyncDeviceDate(device.createdAt)} · Access expires ${formatSyncDeviceDate(device.expiresAt)}`;
      info.append(meta);
      item.append(info);
      if (!device.current) {
        const revoke = document.createElement("button");
        revoke.type = "button";
        revoke.className = "button small secondary";
        revoke.textContent = "Revoke";
        revoke.dataset.deviceId = device.deviceId;
        revoke.setAttribute("aria-label", `Revoke ${device.name.trim() || "device"}`);
        revoke.addEventListener("click", () => openDeviceConfirm("revoke", device));
        item.append(revoke);
      }
      devicesList.append(item);
    }
    renderDeviceNotice();
  }

  async function loadDevices(): Promise<void> {
    if (!connectedMfaDevice) return;
    const generation = ++deviceListGeneration;
    setDeviceControlsBusy(true);
    try {
      const result = await deps.syncDevices({ action: "list" });
      if (generation !== deviceListGeneration) return;
      const devices = parseDeviceList(result);
      setDevicesError(null);
      renderDevices(devices);
    } catch (reason) {
      if (generation !== deviceListGeneration) return;
      setDevicesError(errorMessage(reason));
    } finally {
      if (generation === deviceListGeneration) setDeviceControlsBusy(false);
    }
  }

  function clearDeviceArea(): void {
    deviceListGeneration += 1;
    deviceNotice = null;
    setDevicesError(null);
    setDeviceControlsBusy(false);
    devicesList.replaceChildren();
    devicesEmpty.hidden = true;
    renderDeviceNotice();
  }

  function parseActivityList(result: SyncDevicesResponse): SyncActivityEvent[] {
    if (!("events" in result) || !Array.isArray(result.events)) throw unexpectedResponse();
    const events = result.events;
    if (
      !events.every(
        (event) =>
          typeof event === "object" &&
          event !== null &&
          typeof event.type === "string" &&
          (SYNC_ACTIVITY_EVENT_TYPES as readonly string[]).includes(event.type) &&
          isValidSyncTimestamp(event.createdAt),
      )
    ) {
      throw unexpectedResponse();
    }
    // Only the whitelisted type and timestamp cross into the view.
    return events.map((event) => ({
      type: event.type as SyncActivityEventType,
      createdAt: event.createdAt as number,
    }));
  }

  function setActivityError(message: string | null): void {
    if (message) {
      activityError.textContent = message;
      activityError.hidden = false;
    } else {
      activityError.textContent = "";
      activityError.hidden = true;
    }
  }

  function setActivityLoading(loading: boolean): void {
    if (loading) {
      activityStatus.textContent = "Loading recent security activity…";
      activityStatus.hidden = false;
    } else {
      activityStatus.textContent = "";
      activityStatus.hidden = true;
    }
  }

  function renderActivity(events: SyncActivityEvent[]): void {
    activityEmpty.hidden = events.length > 0;
    activityList.replaceChildren();
    for (const event of events) {
      const item = document.createElement("li");
      item.className = "sync-activity";
      const label = document.createElement("span");
      label.className = "sync-activity-label";
      label.textContent = syncActivityLabel(event.type);
      const time = document.createElement("time");
      time.className = "sync-activity-time";
      time.setAttribute("datetime", new Date(event.createdAt).toISOString());
      time.textContent = formatSyncActivityDate(event.createdAt);
      item.append(label, time);
      activityList.append(item);
    }
  }

  async function loadActivity(): Promise<void> {
    if (!connectedMfaDevice) return;
    const generation = ++activityGeneration;
    activityBusy = true;
    activityRefresh.disabled = true;
    setActivityError(null);
    setActivityLoading(true);
    activityList.replaceChildren();
    activityEmpty.hidden = true;
    try {
      const result = await deps.syncDevices({ action: "activity" });
      if (generation !== activityGeneration) return;
      renderActivity(parseActivityList(result));
    } catch (reason) {
      if (generation !== activityGeneration) return;
      activityList.replaceChildren();
      activityEmpty.hidden = true;
      setActivityError(errorMessage(reason));
    } finally {
      if (generation === activityGeneration) {
        setActivityLoading(false);
        activityBusy = false;
        activityRefresh.disabled = false;
      }
    }
  }

  function clearActivity(): void {
    activityGeneration += 1;
    activityBusy = false;
    activityRefresh.disabled = false;
    activityList.replaceChildren();
    activityEmpty.hidden = true;
    setActivityError(null);
    setActivityLoading(false);
  }

  function resetDeviceConfirm(): void {
    deviceConfirmAction = null;
    deviceConfirmDevice = null;
    deviceActionGeneration += 1;
    deviceActionBusy = false;
    deviceConfirmError.textContent = "";
    deviceConfirmError.hidden = true;
    deviceConfirmSubmit.disabled = false;
    deviceConfirmCancel.disabled = false;
  }

  function closeDeviceConfirm(): void {
    resetDeviceConfirm();
    if (deviceConfirmDialog.open) deviceConfirmDialog.close();
  }

  function openDeviceConfirm(action: DeviceConfirmAction, device: SyncDevice | null = null): void {
    if (!connectedMfaDevice) return;
    resetDeviceConfirm();
    deviceConfirmAction = action;
    deviceConfirmDevice = device;
    deviceNotice = null;
    renderDeviceNotice();
    setDevicesError(null);
    showAccountNote(null);
    let title = "Revoke device?";
    let message = "";
    let submitLabel = "Revoke device";
    if (action === "revoke" && device) {
      const name = device.name.trim() || "Sync device";
      message = `Revoke access for “${name}”? That computer will need to sign in with MFA again before it can sync. Your synced data and the encrypted file at the sync location are not deleted.`;
    } else if (action === "revokeOthers") {
      title = "Sign out other devices?";
      message = "Sign out every other device on this account? Only this computer stays signed in. Other computers will need to sign in with MFA again before they can sync; no synced data is deleted.";
      submitLabel = "Sign out other devices";
    } else if (action === "logout") {
      title = "Sign out this device?";
      message = "Sign out this computer and disconnect sync? Its device authorization is revoked, sync stops on this computer, and its sync key is removed. Devices, saved logins, AI agent settings, and workspace settings stay on this computer, and the encrypted file at the sync location is left alone. To sync here again, set up sync and sign in with MFA.";
      submitLabel = "Sign out and disconnect";
    } else {
      return;
    }
    deviceConfirmTitle.textContent = title;
    deviceConfirmMessage.textContent = message;
    deviceConfirmSubmit.textContent = submitLabel;
    if (!deviceConfirmDialog.open) deviceConfirmDialog.showModal();
  }

  function showMfaManageError(message: string | null): void {
    if (message) {
      mfaManageError.textContent = message;
      mfaManageError.hidden = false;
    } else {
      mfaManageError.textContent = "";
      mfaManageError.hidden = true;
    }
  }

  function updateMfaManageCodeLabel(): void {
    const recovery = mfaManageUseRecovery.checked;
    mfaManageCodeLabel.textContent = recovery ? "MFA recovery code" : "Authentication code";
    mfaManageCode.placeholder = recovery ? "Recovery code" : "6-digit code";
  }

  function resetMfaManageTransient(): void {
    mfaManageGeneration += 1;
    mfaManageBusy = false;
    mfaManageAccountKey.value = "";
    mfaManageCode.value = "";
    mfaManageUseRecovery.checked = false;
    updateMfaManageCodeLabel();
    mfaManageRecoveryCodes.textContent = "";
    mfaManageCodesIntro.textContent = "";
    mfaManageCodesAck.checked = false;
    mfaManageDone.disabled = true;
    mfaManageConfirmStep.hidden = false;
    mfaManageCodesStep.hidden = true;
    mfaManageCancel.hidden = false;
    mfaManageSubmit.disabled = false;
    showMfaManageError(null);
  }

  function closeMfaManage(): void {
    resetMfaManageTransient();
    if (mfaManageDialog.open) mfaManageDialog.close();
  }

  function openMfaManage(mode: MfaManageMode): void {
    if (!connectedMfaDevice) return;
    resetMfaManageTransient();
    mfaManageMode = mode;
    showAccountNote(null);
    if (mode === "regenerate") {
      mfaManageTitle.textContent = "Regenerate MFA recovery codes";
      mfaManageIntro.textContent = "Enter your account key and a fresh authenticator code (or an MFA recovery code). Regenerating immediately invalidates every earlier MFA recovery code. The ten new codes are shown once and are not stored by this app or the server.";
      mfaManageSubmit.textContent = "Regenerate recovery codes";
      mfaManageSubmit.className = "button primary";
    } else {
      mfaManageTitle.textContent = "Turn off MFA";
      mfaManageIntro.textContent = "Enter your account key and a fresh authenticator code (or an MFA recovery code). Turning off MFA immediately invalidates your authenticator, every MFA recovery code, all pending enrollments, and signs out every device including this computer. This computer also disconnects from sync. Your synced data and the encrypted file at the sync location are not deleted. To sync here again, set up sync with your account key.";
      mfaManageSubmit.textContent = "Turn off MFA";
      mfaManageSubmit.className = "button danger";
    }
    if (!mfaManageDialog.open) mfaManageDialog.showModal();
    mfaManageAccountKey.focus?.();
  }

  function showAccountMessage(message: string): void {
    showAccountNote(message);
  }

  function showMfaManageCodes(codes: string[]): void {
    mfaManageTitle.textContent = "Save your new recovery codes";
    mfaManageCodesIntro.textContent = "These are your new MFA recovery codes. Every earlier MFA recovery code no longer works.";
    mfaManageRecoveryCodes.textContent = codes.join("\n");
    mfaManageCodesAck.checked = false;
    mfaManageDone.disabled = true;
    mfaManageConfirmStep.hidden = true;
    mfaManageCodesStep.hidden = false;
    mfaManageCancel.hidden = true;
    mfaManageAccountKey.value = "";
    mfaManageCode.value = "";
    mfaManageUseRecovery.checked = false;
    updateMfaManageCodeLabel();
  }

  function showMfaError(message: string | null): void {
    if (message) {
      mfaError.textContent = message;
      mfaError.hidden = false;
    } else {
      mfaError.textContent = "";
      mfaError.hidden = true;
    }
  }

  function showMfaStep(step: MfaStep): void {
    const steps: Array<[MfaStep, HTMLElement]> = [
      ["account", mfaAccountStep],
      ["email", mfaEmailStep],
      ["qr", mfaQrStep],
      ["verify", mfaVerifyStep],
      ["recovery", mfaRecoveryStep],
    ];
    for (const [name, element] of steps) element.hidden = name !== step;
  }

  function updateVerifyCodeLabel(): void {
    const recovery = mfaUseRecoveryCheckbox.checked;
    mfaVerifyCodeLabel.textContent = recovery ? "Recovery code" : "Authentication code";
    mfaVerifyCodeInput.placeholder = recovery ? "Recovery code" : "6-digit code";
  }

  function clearAuthorization(): void {
    authorizationId = "";
    mfaAuthNote.textContent = "";
    mfaAuthNote.hidden = true;
  }

  function updateMfaAvailability(): void {
    const hosted = isHostedRelayUrl(relayUrlInput.value);
    mfaSetupButton.hidden = !hosted;
    mfaSignInButton.hidden = !hosted;
    if (!hosted) clearAuthorization();
  }

  function resetMfaTransient(): void {
    mfaGeneration += 1;
    mfaBusy = false;
    mfaAccountKey = "";
    mfaEnrollmentId = "";
    mfaChallenge = "";
    mfaConnected = false;
    mfaAccountKeyInput.value = "";
    mfaEmailTokenInput.value = "";
    mfaEnrollCodeInput.value = "";
    mfaVerifyCodeInput.value = "";
    mfaUseRecoveryCheckbox.checked = false;
    updateVerifyCodeLabel();
    mfaQrContainer.innerHTML = "";
    mfaManualKey.textContent = "";
    mfaRecoveryIntro.textContent = "";
    mfaRecoveryCodes.textContent = "";
    mfaRecoveryAck.checked = false;
    mfaRecoveryDone.disabled = true;
    mfaCancelButton.hidden = false;
    mfaAccountStep.hidden = true;
    mfaEmailStep.hidden = true;
    mfaQrStep.hidden = true;
    mfaVerifyStep.hidden = true;
    mfaRecoveryStep.hidden = true;
    showMfaError(null);
  }

  function closeMfaDialog(): void {
    resetMfaTransient();
    if (mfaDialog.open) mfaDialog.close();
  }

  function cancelMfaFlow(): void {
    closeMfaDialog();
    clearAuthorization();
  }

  async function mfaRequest(work: (generation: number) => Promise<void>): Promise<void> {
    if (mfaBusy) return;
    const generation = mfaGeneration;
    mfaBusy = true;
    try {
      await work(generation);
    } catch (reason) {
      if (generation === mfaGeneration) showMfaError(errorMessage(reason));
    } finally {
      if (generation === mfaGeneration) mfaBusy = false;
    }
  }

  async function startEnrollmentWithKey(key: string): Promise<void> {
    await mfaRequest(async (generation) => {
      const result = await deps.syncMfa({ action: "start", accountKey: key });
      if (generation !== mfaGeneration) return;
      if (!("enrollmentId" in result) || typeof result.enrollmentId !== "string" || !result.enrollmentId) {
        throw new Error("The MFA server returned an unexpected response.");
      }
      mfaAccountKey = key;
      mfaEnrollmentId = result.enrollmentId;
      mfaAccountKeyInput.value = "";
      mfaTitle.textContent = "Set up MFA";
      showMfaStep("email");
    });
  }

  async function startLoginWithKey(key: string): Promise<void> {
    await mfaRequest(async (generation) => {
      const result = await deps.syncMfa({ action: "login", accountKey: key });
      if (generation !== mfaGeneration) return;
      const challenge = loginChallenge(result);
      mfaAccountKey = "";
      mfaChallenge = challenge;
      mfaAccountKeyInput.value = "";
      mfaTitle.textContent = "Sign in with MFA";
      showMfaStep("verify");
    });
  }

  async function beginMfa(mode: MfaMode, key: string, connected: boolean): Promise<void> {
    mfaMode = mode;
    resetMfaTransient();
    mfaConnected = connected;
    mfaAccountKeyInput.value = key;
    mfaTitle.textContent = mode === "setup" ? "Set up MFA" : "Sign in with MFA";
    mfaAccountSubmit.textContent = mode === "setup" ? "Send email code" : "Continue";
    mfaRecoveryDone.textContent = "Continue to sign in";
    if (!mfaDialog.open) mfaDialog.showModal();
    showMfaStep("account");
    if (!key) return;
    if (mode === "setup") await startEnrollmentWithKey(key);
    else await startLoginWithKey(key);
  }

  function updateModeFields(): void {
    const create = actionCreate.checked;
    for (const id of ["sync-field-passphrase", "sync-field-passphrase-confirm", "sync-create-only"]) {
      get(id).hidden = !create;
    }
    for (const id of ["sync-field-join-passphrase", "sync-join-only-note"]) {
      get(id).hidden = create;
    }
    // Saved-login and AI agent sharing belong to the sync itself, so the
    // checkboxes are shown in both modes: on join the operator must confirm the
    // existing setting.
    get("sync-field-include-credentials").hidden = false;
    get("sync-field-include-agent").hidden = false;
    joinPassphraseLabel.textContent = useRecoveryCheckbox.checked ? "Recovery code" : "Sync passphrase";
  }

  function formValues(): SyncFormValues {
    return {
      provider: provider.value as SyncProvider,
      action: actionCreate.checked ? "create" : "join",
      folder: folderInput.value,
      webdavUrl: webdavUrlInput.value,
      username: webdavUsernameInput.value,
      secret: webdavSecretInput.value,
      relayUrl: relayUrlInput.value,
      relayKey: relayKeyInput.value,
      passphrase: passphraseInput.value,
      passphraseConfirm: confirmPassphraseInput.value,
      joinPassphrase: joinPassphraseInput.value,
      deviceName: deviceNameInput.value,
      includeCredentials: includeCredentials.checked,
      includeAgent: includeAgent.checked,
      useRecoveryCode: useRecoveryCheckbox.checked,
      authorizationId,
    };
  }

  function renderStatus(status: SyncStatus): void {
    statusArea.hidden = !status.configured;
    setupForm.hidden = status.configured;
    if (status.configured) {
      summary.textContent = syncStatusSummary(status).join("\n");
      connectedHostedRelay =
        status.provider === "relay" && isHostedRelayUrl(status.target);
      connectedMfaDevice = connectedHostedRelay && status.mfaDeviceToken === true;
      mfaStatusSetupButton.hidden = !connectedHostedRelay;
      accountArea.hidden = !connectedMfaDevice;
      if (!connectedHostedRelay) {
        mfaStatusNote.textContent = "";
        mfaStatusNote.hidden = true;
        clearDeviceArea();
        clearActivity();
        closeDeviceConfirm();
        closeMfaManage();
      } else if (!connectedMfaDevice) {
        clearDeviceArea();
        clearActivity();
        closeDeviceConfirm();
        closeMfaManage();
        if (mfaStatusNote.hidden || !mfaStatusNote.textContent) {
          mfaStatusNote.textContent = LEGACY_ACCOUNT_NOTE;
          mfaStatusNote.hidden = false;
        }
      } else if (mfaStatusNote.textContent === LEGACY_ACCOUNT_NOTE) {
        mfaStatusNote.textContent = "";
        mfaStatusNote.hidden = true;
      }
    } else {
      connectedHostedRelay = false;
      connectedMfaDevice = false;
      mfaStatusSetupButton.hidden = true;
      mfaStatusNote.textContent = "";
      mfaStatusNote.hidden = true;
      accountArea.hidden = true;
      clearDeviceArea();
      clearActivity();
      closeDeviceConfirm();
      closeMfaManage();
    }
  }

  function loginChallenge(result: SyncMfaResponse): string {
    if (
      !("challenge" in result) ||
      typeof result.challenge !== "string" ||
      !result.challenge ||
      !("expiresAt" in result) ||
      !isValidSyncTimestamp(result.expiresAt)
    ) {
      throw new Error("The MFA server returned an unexpected response.");
    }
    return result.challenge;
  }

  let lastRefreshError: string | null = null;

  async function refresh(): Promise<SyncStatus | null> {
    try {
      const status = await deps.syncStatus();
      lastRefreshError = null;
      showError(null);
      renderStatus(status);
      if (connectedMfaDevice) {
        await Promise.all([loadDevices(), loadActivity()]);
      }
      return status;
    } catch (reason) {
      lastRefreshError = errorMessage(reason);
      showError(lastRefreshError);
      return null;
    }
  }

  function clearRecoveryWarning(): void {
    if (!recoveryWarning) return;
    recoveryWarning.textContent = "";
    recoveryWarning.hidden = true;
  }

  function showRecoveryWarning(message: string): void {
    if (!recoveryWarning) return;
    recoveryWarning.textContent = message;
    recoveryWarning.hidden = false;
  }

  function showRecoveryCode(code: string, warning: string | null = null): void {
    recoveryCodeInput.value = code;
    if (warning) {
      showRecoveryWarning(warning);
    } else {
      clearRecoveryWarning();
    }
    if (!recoveryDialog.open) recoveryDialog.showModal();
  }

  provider.addEventListener("change", () => {
    updateProviderFields();
    if (provider.value !== "relay") clearAuthorization();
  });
  relayUrlInput.addEventListener("input", updateMfaAvailability);
  relayKeyInput.addEventListener("input", () => {
    if (authorizationId) clearAuthorization();
  });
  actionCreate.addEventListener("change", updateModeFields);
  actionJoin.addEventListener("change", updateModeFields);
  useRecoveryCheckbox.addEventListener("change", updateModeFields);
  mfaUseRecoveryCheckbox.addEventListener("change", updateVerifyCodeLabel);
  mfaRecoveryAck.addEventListener("change", () => {
    mfaRecoveryDone.disabled = !mfaRecoveryAck.checked;
  });

  if (deps.pickSyncFolder) {
    const pick = deps.pickSyncFolder;
    browseFolderButton.addEventListener("click", async () => {
      try {
        const folder = await pick();
        if (folder) folderInput.value = folder;
      } catch (reason) {
        showError(errorMessage(reason));
      }
    });
  }

  if (!relayUrlInput.value) relayUrlInput.value = DEFAULT_SYNC_RELAY_URL;
  updateProviderFields();
  updateMfaAvailability();
  updateModeFields();
  updateVerifyCodeLabel();

  mfaSetupButton.addEventListener("click", async () => {
    if (!isHostedRelayUrl(relayUrlInput.value)) return;
    await beginMfa("setup", relayKeyInput.value.trim(), false);
  });
  mfaSignInButton.addEventListener("click", async () => {
    if (!isHostedRelayUrl(relayUrlInput.value)) return;
    await beginMfa("signin", relayKeyInput.value.trim(), false);
  });
  mfaStatusSetupButton.addEventListener("click", async () => {
    if (!connectedHostedRelay) return;
    await beginMfa("setup", "", true);
  });

  mfaAccountSubmit.addEventListener("click", async () => {
    const key = mfaAccountKeyInput.value.trim();
    if (!key) {
      showMfaError("Enter the account key.");
      return;
    }
    showMfaError(null);
    if (mfaMode === "setup") await startEnrollmentWithKey(key);
    else await startLoginWithKey(key);
  });

  mfaEmailSubmit.addEventListener("click", async () => {
    const token = mfaEmailTokenInput.value.trim();
    if (!token) {
      showMfaError("Enter the confirmation code from the email.");
      return;
    }
    if (!mfaAccountKey || !mfaEnrollmentId) {
      showMfaError("Start MFA setup again.");
      return;
    }
    showMfaError(null);
    await mfaRequest(async (generation) => {
      const result = await deps.syncMfa({
        action: "email",
        accountKey: mfaAccountKey,
        enrollmentId: mfaEnrollmentId,
        token,
      });
      if (generation !== mfaGeneration) return;
      if (!("secret" in result) || typeof result.secret !== "string" || !result.secret.trim()) {
        throw new Error("The MFA server returned an unexpected response.");
      }
      const secret = result.secret.trim();
      const uri = mfaOtpauthUri(secret);
      const svg = await (deps.renderMfaQr ?? renderMfaQrSvg)(uri);
      if (generation !== mfaGeneration) return;
      mfaEmailTokenInput.value = "";
      mfaManualKey.textContent = secret;
      mfaQrContainer.innerHTML = svg;
      mfaEnrollCodeInput.value = "";
      mfaTitle.textContent = "Set up MFA";
      showMfaStep("qr");
    });
  });

  mfaConfirmButton.addEventListener("click", async () => {
    const code = mfaEnrollCodeInput.value.trim();
    if (!/^[0-9]{6}$/.test(code)) {
      showMfaError("Enter the 6-digit code from your authenticator app.");
      return;
    }
    if (!mfaAccountKey || !mfaEnrollmentId) {
      showMfaError("Start MFA setup again.");
      return;
    }
    showMfaError(null);
    await mfaRequest(async (generation) => {
      const result = await deps.syncMfa({
        action: "confirm",
        accountKey: mfaAccountKey,
        enrollmentId: mfaEnrollmentId,
        code,
      });
      if (generation !== mfaGeneration) return;
      if (!("recoveryCodes" in result) || !Array.isArray(result.recoveryCodes) || result.recoveryCodes.length === 0) {
        throw new Error("The MFA server returned an unexpected response.");
      }
      mfaEnrollmentId = "";
      mfaEnrollCodeInput.value = "";
      mfaManualKey.textContent = "";
      mfaQrContainer.innerHTML = "";
      mfaRecoveryCodes.textContent = result.recoveryCodes.join("\n");
      mfaRecoveryIntro.textContent = mfaConnected
        ? "Two-factor authentication is on. Save these 10 recovery codes now — they are shown once and not stored. Each code works once if you lose your authenticator app. This computer's existing sync used the account key, which the sync server no longer accepts while MFA is active: disconnect sync, then set up sync again and choose Sign in with MFA. Your next sign-in needs a fresh authenticator code."
        : "Two-factor authentication is on. Save these 10 recovery codes now — they are shown once and not stored. Each code works once if you lose your authenticator app. Your next sign-in needs a fresh authenticator code from your authenticator app; the code you just entered cannot be reused.";
      mfaRecoveryAck.checked = false;
      mfaRecoveryDone.disabled = true;
      mfaRecoveryDone.textContent = mfaConnected ? "Done" : "Continue to sign in";
      mfaCancelButton.hidden = true;
      mfaTitle.textContent = "Save your recovery codes";
      showMfaStep("recovery");
    });
  });

  mfaRecoveryDone.addEventListener("click", async () => {
    if (!mfaRecoveryAck.checked || mfaBusy) return;
    if (mfaConnected) {
      mfaStatusNote.textContent = "MFA is on. This computer was already connected with the account key, which the sync server no longer accepts while MFA is active. Disconnect sync, then set up sync again and choose Sign in with MFA to authorize this computer.";
      mfaStatusNote.hidden = false;
      closeMfaDialog();
      return;
    }
    const key = mfaAccountKey;
    if (!key) {
      showMfaError("Start MFA setup again.");
      return;
    }
    showMfaError(null);
    await mfaRequest(async (generation) => {
      const result = await deps.syncMfa({ action: "login", accountKey: key });
      if (generation !== mfaGeneration) return;
      mfaChallenge = loginChallenge(result);
      mfaAccountKey = "";
      mfaRecoveryCodes.textContent = "";
      mfaRecoveryAck.checked = false;
      mfaRecoveryDone.disabled = true;
      mfaTitle.textContent = "Sign in with MFA";
      showMfaStep("verify");
    });
  });

  mfaVerifySubmit.addEventListener("click", async () => {
    const code = mfaVerifyCodeInput.value.trim();
    const kind = mfaUseRecoveryCheckbox.checked ? "recovery" : "totp";
    if (!code) {
      showMfaError(kind === "recovery" ? "Enter a recovery code." : "Enter the authentication code.");
      return;
    }
    if (kind === "totp" && !/^[0-9]{6}$/.test(code)) {
      showMfaError("Enter the 6-digit code from your authenticator app.");
      return;
    }
    if (!mfaChallenge) {
      showMfaError("Start sign-in again.");
      return;
    }
    showMfaError(null);
    await mfaRequest(async (generation) => {
      const name = deviceNameInput.value.trim() || "This device";
      const result = await deps.syncMfa({
        action: "verify",
        challenge: mfaChallenge,
        code,
        kind,
        name,
      });
      if (generation !== mfaGeneration) return;
      if (!("authorizationId" in result) || typeof result.authorizationId !== "string" || !result.authorizationId) {
        throw new Error("The MFA server returned an unexpected response.");
      }
      authorizationId = result.authorizationId;
      mfaAuthNote.textContent = "Signed in with MFA for this session. Set up sync will use this authorization instead of the account key.";
      mfaAuthNote.hidden = false;
      relayKeyInput.value = "";
      mfaChallenge = "";
      mfaVerifyCodeInput.value = "";
      mfaUseRecoveryCheckbox.checked = false;
      updateVerifyCodeLabel();
      closeMfaDialog();
    });
  });

  mfaCancelButton.addEventListener("click", () => {
    if (!mfaRecoveryStep.hidden) return;
    cancelMfaFlow();
  });
  mfaDialog.addEventListener("cancel", (event) => {
    event.preventDefault();
    // When one-time recovery codes are on screen, do not discard them on Escape.
    if (!mfaRecoveryStep.hidden) return;
    cancelMfaFlow();
  });

  devicesRefresh.addEventListener("click", async () => {
    if (deviceListBusy) return;
    deviceNotice = null;
    showAccountNote(null);
    renderDeviceNotice();
    await loadDevices();
  });
  activityRefresh.addEventListener("click", async () => {
    if (activityBusy || !connectedMfaDevice) return;
    await loadActivity();
  });
  revokeOthersButton.addEventListener("click", () => {
    openDeviceConfirm("revokeOthers");
  });
  logoutButton.addEventListener("click", () => {
    openDeviceConfirm("logout");
  });
  deviceConfirmCancel.addEventListener("click", () => {
    closeDeviceConfirm();
  });
  deviceConfirmDialog.addEventListener("cancel", (event) => {
    event.preventDefault();
    closeDeviceConfirm();
  });

  deviceConfirmSubmit.addEventListener("click", async () => {
    if (!connectedMfaDevice || !deviceConfirmAction || deviceActionBusy) return;
    const action = deviceConfirmAction;
    const device = deviceConfirmDevice;
    if (action === "revoke" && !device) return;
    const request: SyncDevicesRequest = action === "revoke"
      ? { action: "revoke", deviceId: device!.deviceId }
      : { action };
    const generation = deviceActionGeneration;
    deviceActionBusy = true;
    deviceConfirmSubmit.disabled = true;
    deviceConfirmCancel.disabled = true;
    deviceConfirmError.textContent = "";
    deviceConfirmError.hidden = true;
    try {
      const result = await deps.syncDevices(request);
      if (generation !== deviceActionGeneration) {
        // The confirmation was cancelled or superseded while the request was
        // in flight. Converge on server state without surfacing stale UI.
        await refresh();
        if (action === "logout") deps.onSyncApplied?.();
        return;
      }
      let message: string;
      if (action === "revokeOthers") {
        const revoked = expectRevokedCount(result);
        message = revoked === 0
          ? "No other devices were signed in."
          : `Signed out ${revoked} other ${revoked === 1 ? "device" : "devices"}.`;
      } else {
        expectOk(result);
        message = action === "revoke"
          ? `Access for “${device!.name.trim() || "Sync device"}” was revoked.`
          : "This device was signed out and disconnected from sync. Set up sync again to reconnect.";
      }
      deviceConfirmDialog.close();
      resetDeviceConfirm();
      if (action === "logout") {
        clearAuthorization();
        showAccountMessage(message);
      } else {
        deviceNotice = message;
      }
      await refresh();
      if (action === "logout") deps.onSyncApplied?.();
    } catch (reason) {
      if (generation !== deviceActionGeneration) return;
      deviceActionBusy = false;
      deviceConfirmSubmit.disabled = false;
      deviceConfirmCancel.disabled = false;
      deviceConfirmError.textContent = errorMessage(reason);
      deviceConfirmError.hidden = false;
    }
  });

  mfaRegenerateButton.addEventListener("click", () => {
    openMfaManage("regenerate");
  });
  mfaDisableButton.addEventListener("click", () => {
    openMfaManage("disable");
  });
  mfaManageUseRecovery.addEventListener("change", updateMfaManageCodeLabel);
  mfaManageCodesAck.addEventListener("change", () => {
    mfaManageDone.disabled = !mfaManageCodesAck.checked;
  });
  mfaManageCancel.addEventListener("click", () => {
    closeMfaManage();
  });
  mfaManageDialog.addEventListener("cancel", (event) => {
    event.preventDefault();
    // When replacement codes are on screen, do not discard them on Escape.
    if (!mfaManageCodesStep.hidden) return;
    closeMfaManage();
  });
  mfaManageDone.addEventListener("click", () => {
    if (mfaManageCodesStep.hidden || !mfaManageCodesAck.checked) return;
    closeMfaManage();
    showAccountMessage("MFA recovery codes regenerated. Earlier MFA recovery codes no longer work.");
  });
  mfaManageSubmit.addEventListener("click", async () => {
    if (!connectedMfaDevice || mfaManageBusy || !mfaManageCodesStep.hidden) return;
    const key = mfaManageAccountKey.value.trim();
    if (!key) {
      showMfaManageError("Enter the account key.");
      return;
    }
    const kind = mfaManageUseRecovery.checked ? "recovery" : "totp";
    const code = mfaManageCode.value.trim();
    if (!code) {
      showMfaManageError(kind === "recovery" ? "Enter an MFA recovery code." : "Enter the authentication code.");
      return;
    }
    if (kind === "totp" && !/^[0-9]{6}$/.test(code)) {
      showMfaManageError("Enter the 6-digit code from your authenticator app.");
      return;
    }
    showMfaManageError(null);
    const mode = mfaManageMode;
    const generation = mfaManageGeneration;
    mfaManageBusy = true;
    mfaManageSubmit.disabled = true;
    try {
      const result = await deps.syncDevices({ action: mode, accountKey: key, code, kind });
      if (generation !== mfaManageGeneration) {
        // Cancelled or superseded while in flight. Never show late recovery
        // codes, but reflect a completed disable because the device was
        // disconnected locally by the backend.
        if (mode === "disable" && isOkResult(result)) {
          clearAuthorization();
          showAccountMessage("MFA is off and every device was signed out. This computer has been disconnected from sync. To sync here again, set up sync with your account key.");
          await refresh();
          deps.onSyncApplied?.();
        }
        return;
      }
      mfaManageBusy = false;
      mfaManageSubmit.disabled = false;
      if (mode === "regenerate") {
        const codes = expectRecoveryCodes(result);
        showMfaManageCodes(codes);
      } else {
        expectOk(result);
        clearAuthorization();
        closeMfaManage();
        showAccountMessage("MFA is off and every device was signed out. This computer has been disconnected from sync. To sync here again, set up sync with your account key.");
        await refresh();
        deps.onSyncApplied?.();
      }
    } catch (reason) {
      if (generation !== mfaManageGeneration) return;
      mfaManageBusy = false;
      mfaManageSubmit.disabled = false;
      showMfaManageError(errorMessage(reason));
    }
  });

  setupForm.addEventListener("submit", async (event) => {
    event.preventDefault();
    showError(null);
    const values = formValues();
    const problem = validateSyncForm(values);
    if (problem) {
      showError(problem);
      return;
    }
    try {
      let result: SyncSetupResult;
      try {
        result = await deps.syncSetup(assembleSyncSetup(values));
      } finally {
        clearAuthorization();
      }
      const status = await refresh();
      if (values.action === "create" && result.recoveryCode) {
        if (status?.configured) {
          showRecoveryCode(result.recoveryCode);
        } else if (status) {
          showRecoveryCode(
            result.recoveryCode,
            "Setup succeeded, but sync status still reports not configured. Save this one-time recovery code now — it will not be shown again.",
          );
        } else {
          const detail = lastRefreshError ? `: ${lastRefreshError}` : "";
          showRecoveryCode(
            result.recoveryCode,
            `Setup succeeded, but sync status could not be refreshed${detail}. Save this one-time recovery code now — it will not be shown again.`,
          );
        }
      }
      deps.onSyncApplied?.();
    } catch (reason) {
      showError(errorMessage(reason));
    }
  });

  nowButton.addEventListener("click", async () => {
    try {
      const result = await deps.syncNow();
      const status = await refresh();
      if (status?.configured) {
        summary.textContent = `${summary.textContent}\n${syncRunSummary(result)}`;
      }
      deps.onSyncApplied?.();
    } catch (reason) {
      showError(errorMessage(reason));
    }
  });

  disconnectButton.addEventListener("click", () => {
    if (!disconnectDialog.open) disconnectDialog.showModal();
  });
  disconnectCancel.addEventListener("click", () => {
    if (disconnectDialog.open) disconnectDialog.close();
  });
  disconnectConfirm.addEventListener("click", async () => {
    if (disconnectDialog.open) disconnectDialog.close();
    try {
      await deps.syncDisconnect();
      clearAuthorization();
      await refresh();
      deps.onSyncApplied?.();
    } catch (reason) {
      showError(errorMessage(reason));
    }
  });

  copyRecoveryButton.addEventListener("click", async () => {
    try {
      if (navigator.clipboard && navigator.clipboard.writeText) {
        await navigator.clipboard.writeText(recoveryCodeInput.value);
        copyRecoveryButton.textContent = "Copied";
      }
    } catch {
      // Clipboard access is optional; the code is still visible to copy by hand.
    }
  });
  recoveryDoneButton.addEventListener("click", () => {
    if (recoveryDialog.open) recoveryDialog.close();
  });

  return { refresh };
}
