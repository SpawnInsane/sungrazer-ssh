
import type { SyncProvider, SyncStatus, SyncSetup, SyncRunResult, SyncSetupResult } from "./desktop";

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
}

export const MIN_PASSPHRASE_LENGTH = 10;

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
    if (!values.relayUrl.trim()) return "Enter the relay server URL.";
    if (!values.relayKey.trim()) return "Enter the Sungrazer Sync account key.";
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
  return {
    action: values.action,
    provider: values.provider,
    folder: values.provider === "folder" ? values.folder.trim() || null : null,
    webdavUrl: values.provider === "webdav" ? values.webdavUrl.trim() || null : null,
    username: values.provider === "webdav" ? values.username.trim() || null : null,
    secret:
      values.provider === "webdav"
        ? values.secret || null
        : values.provider === "relay"
          ? values.relayKey.trim() || null
          : null,
    relayUrl: values.provider === "relay" ? values.relayUrl.trim() || null : null,
    passphrase: join ? values.joinPassphrase : values.passphrase,
    useRecoveryCode: join ? values.useRecoveryCode : false,
    includeCredentials: values.includeCredentials,
    includeAgent: values.includeAgent,
    deviceName: values.deviceName.trim() || null,
  };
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
    };
  }

  function renderStatus(status: SyncStatus): void {
    statusArea.hidden = !status.configured;
    setupForm.hidden = status.configured;
    if (status.configured) {
      summary.textContent = syncStatusSummary(status).join("\n");
    }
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

  provider.addEventListener("change", updateProviderFields);
  actionCreate.addEventListener("change", updateModeFields);
  actionJoin.addEventListener("change", updateModeFields);
  useRecoveryCheckbox.addEventListener("change", updateModeFields);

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

  if (!relayUrlInput.value) relayUrlInput.value = "https://sync.sungrazer.dev";
  updateProviderFields();
  updateModeFields();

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
      const result = await deps.syncSetup(assembleSyncSetup(values));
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
