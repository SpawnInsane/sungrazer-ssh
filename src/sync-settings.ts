
import type {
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

export interface SyncSettingsDeps {
  syncStatus: () => Promise<SyncStatus>;
  syncSetup: (request: SyncSetup) => Promise<SyncSetupResult>;
  syncMfa: (request: SyncMfaRequest) => Promise<SyncMfaResponse>;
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
      mfaStatusSetupButton.hidden = !connectedHostedRelay;
      if (!connectedHostedRelay) {
        mfaStatusNote.textContent = "";
        mfaStatusNote.hidden = true;
      }
    } else {
      connectedHostedRelay = false;
      mfaStatusSetupButton.hidden = true;
      mfaStatusNote.textContent = "";
      mfaStatusNote.hidden = true;
    }
  }

  function loginChallenge(result: SyncMfaResponse): string {
    if (
      !("challenge" in result) ||
      typeof result.challenge !== "string" ||
      !result.challenge ||
      !("expiresAt" in result) ||
      typeof result.expiresAt !== "number" ||
      !Number.isFinite(result.expiresAt) ||
      result.expiresAt <= 0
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
    cancelMfaFlow();
  });
  mfaDialog.addEventListener("cancel", (event) => {
    event.preventDefault();
    cancelMfaFlow();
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
