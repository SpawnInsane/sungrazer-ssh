import * as desktop from "./desktop";
import type { DeviceBackupExport, Profile } from "./desktop";
import type { ExportedAppearance } from "./appearance-export";
import { buildDeviceBackup } from "./workspace";

/** Minimum passphrase length when saved logins are included in an export. */
export const exportPassphraseMinLength = 8;

/** Returns an error message for an unusable export passphrase, or "". */
export function validateExportPassphrase(passphrase: string, confirmation: string): string {
  if (!passphrase) return "Enter a passphrase to protect the saved logins.";
  if ([...passphrase].length < exportPassphraseMinLength) {
    return `Use a passphrase of at least ${exportPassphraseMinLength} characters.`;
  }
  if (passphrase !== confirmation) return "The passphrases do not match.";
  return "";
}

export function exportSummary(count: number): string {
  return `Export ${count} ${count === 1 ? "device" : "devices"} to a JSON backup.`;
}

export function exportResultMessage(result: DeviceBackupExport): string {
  const devices = `${result.devices} ${result.devices === 1 ? "device" : "devices"}`;
  if (!result.credentials) return `Exported ${devices}.`;
  return `Exported ${devices} and ${result.credentials} saved ${result.credentials === 1 ? "login" : "logins"}.`;
}

interface DeviceExportActions {
  /** Show a one-line result in the workspace status area. */
  message(text: string): void;
  /** Appearance settings to carry in the backup; absent means leave them out. */
  appearance?(): ExportedAppearance | null;
}

interface PendingExport {
  targets: Profile[];
  redact: boolean;
  resolve(exported: boolean): void;
}

/** Wire the shared "Export devices" dialog used by every export entry point. */
export function bindDeviceExport(actions: DeviceExportActions) {
  const get = <T extends HTMLElement = HTMLElement>(id: string) => document.getElementById(id) as T;
  const dialog = get<HTMLDialogElement>("device-export-dialog");
  const form = get<HTMLFormElement>("device-export-form");
  const summary = get("device-export-summary");
  const includeCredentials = get<HTMLInputElement>("device-export-credentials");
  const passphraseFields = get("device-export-passphrase-fields");
  const passphrase = get<HTMLInputElement>("device-export-passphrase");
  const confirmation = get<HTMLInputElement>("device-export-passphrase-confirm");
  const error = get("device-export-error");
  const cancel = get<HTMLButtonElement>("cancel-device-export");
  const confirm = get<HTMLButtonElement>("confirm-device-export");
  let pending: PendingExport | null = null;
  let exporting = false;

  function setError(reason = "") {
    error.textContent = reason;
    error.hidden = !reason;
  }

  function clearSecrets() {
    passphrase.value = "";
    confirmation.value = "";
  }

  function reflectCredentials() {
    const include = includeCredentials.checked;
    passphraseFields.hidden = !include;
    passphrase.required = include;
    confirmation.required = include;
  }

  function finish(exported: boolean) {
    const resolver = pending?.resolve;
    pending = null;
    exporting = false;
    confirm.disabled = false;
    clearSecrets();
    if (dialog.open) dialog.close();
    resolver?.(exported);
  }

  includeCredentials.addEventListener("change", () => {
    reflectCredentials();
    setError();
    if (includeCredentials.checked) passphrase.focus();
    else clearSecrets();
  });
  cancel.addEventListener("click", () => {
    if (!exporting) finish(false);
  });
  dialog.addEventListener("cancel", (event) => {
    event.preventDefault();
    if (!exporting) finish(false);
  });
  dialog.addEventListener("close", () => {
    clearSecrets();
    exporting = false;
    confirm.disabled = false;
    const resolver = pending?.resolve;
    pending = null;
    resolver?.(false);
  });

  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    if (exporting || !pending) return;
    const include = includeCredentials.checked;
    const secret = include ? passphrase.value : "";
    if (include) {
      const problem = validateExportPassphrase(secret, confirmation.value);
      if (problem) {
        setError(problem);
        return;
      }
    }
    exporting = true;
    confirm.disabled = true;
    setError();
    const request = pending;
    try {
      const appearance = actions.appearance?.() ?? null;
      let result: DeviceBackupExport;
      if (desktop.isDesktop()) {
        result = await desktop.exportDeviceBackup({
          ids: request.targets.map(({ id }) => id),
          redact: request.redact,
          includeCredentials: include,
          passphrase: secret,
          appearance,
        });
      } else {
        if (include) throw new Error("Open the desktop app to export saved logins.");
        const saved = await desktop.saveText("profiles", buildDeviceBackup(request.targets, request.redact, appearance ?? undefined));
        result = { saved, devices: request.targets.length, credentials: 0 };
      }
      if (result.saved) {
        actions.message(exportResultMessage(result));
        finish(true);
      } else {
        exporting = false;
        confirm.disabled = false;
      }
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : String(reason));
      exporting = false;
      confirm.disabled = false;
    }
  });

  return {
    /** Open the export dialog for these devices; resolves true when written. */
    open(targets: Profile[], redact = false): Promise<boolean> {
      if (!targets.length) return Promise.resolve(false);
      if (pending) finish(false);
      form.reset();
      reflectCredentials();
      setError();
      summary.textContent = exportSummary(targets.length);
      return new Promise((resolve) => {
        pending = { targets, redact, resolve };
        dialog.showModal();
        includeCredentials.focus();
      });
    },
  };
}
