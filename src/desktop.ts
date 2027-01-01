import { Channel, invoke, isTauri } from "@tauri-apps/api/core";
import type { ExportedAppearance } from "./appearance-export";
import type { UpdateInfo } from "./updates";

export { isTauri as isDesktop };

export function checkForUpdate(current: string, includePrereleases: boolean): Promise<UpdateInfo | null> {
  if (!isTauri()) throw new Error("Open the desktop app to check for updates.");
  return invoke("check_for_update", { current, includePrereleases });
}

export function openReleasePage(url: string): Promise<void> {
  if (!isTauri()) throw new Error("Open the desktop app to open a release page.");
  return invoke("open_release_page", { url });
}

export function openIssuePage(url: string): Promise<void> {
  if (!isTauri()) throw new Error("Open the desktop app to open an issue form.");
  return invoke("open_issue_page", { url });
}

export interface UpdateProgress {
  event: "started" | "downloading" | "installing";
  version?: string;
  chunk?: number;
  total?: number | null;
}

export function installUpdate(includePrereleases: boolean, onProgress: (progress: UpdateProgress) => void): Promise<string> {
  if (!isTauri()) throw new Error("Open the desktop app to install updates.");
  const progress = new Channel<UpdateProgress>();
  progress.onmessage = onProgress;
  return invoke("install_update", { includePrereleases, progress });
}

export function restartApp(): Promise<void> {
  if (!isTauri()) throw new Error("Open the desktop app to restart.");
  return invoke("restart_app");
}

/** Match the native window theme and background to the resolved app appearance. */
export function setWindowAppearance(theme: "dark" | "light", background: string, translucent = false): Promise<void> {
  if (!isTauri()) return Promise.resolve();
  return invoke("set_window_appearance", { theme, background, translucent });
}

export interface ExpectSend {
  expect: string;
  send: string;
  timeoutMs?: number | null;
}

export interface LogonActions {
  initialCommand: string;
  sendInitialCarriageReturn: boolean;
  expectSend: ExpectSend[];
  /** Automation runs only when enabled; imported devices start disabled. */
  enabled?: boolean;
}

export type LogMode = "raw" | "screen";

export interface LogSettings {
  mode: LogMode;
  filename: string;
  startOnConnect: boolean;
  timestamp: boolean;
  midnightRollover: boolean;
  uniqueName: boolean;
  append: boolean;
}

export const defaultLogSettings = (): LogSettings => ({
  mode: "raw",
  filename: "",
  startOnConnect: false,
  timestamp: false,
  midnightRollover: false,
  uniqueName: true,
  append: false,
});

export interface Endpoint {
  host: string;
  username: string;
  port: number | null;
  options?: SshOptions;
  terminal?: DeviceTerminalPreferences;
  logon?: LogonActions;
  logging?: LogSettings;
  credentialId?: string | null;
}

export interface KnownHost {
  line: number;
  hosts: string;
  keyType: string;
  fingerprint: string | null;
  hashed: boolean;
}

export interface Credential {
  id: string;
  name: string;
  username: string;
  /** Logins carried by a settings import belong to their devices only. */
  scope: "shared" | "session";
}

export function listCredentials(): Promise<Credential[]> {
  return isTauri() ? invoke("list_credentials") : Promise.resolve([]);
}

export function saveCredential(id: string | null, fields: {
  name: string; username: string; password: string | null;
}): Promise<Credential[]> {
  return invoke("save_credential", { id, fields });
}

export function deleteCredential(id: string): Promise<Credential[]> {
  return invoke("delete_credential", { id });
}

/** A login a settings export carried, still encrypted. */
export interface ExportedLogin {
  name: string;
  username: string;
  secret: string;
  /** True when the export's shared Credentials store defines this login. */
  shared: boolean;
  /** Export-internal reference that identifies this login. */
  key: string;
  /** Fingerprint of the export file, so re-importing it stays idempotent. */
  source?: string;
}

export interface LoginImport {
  /** One entry per submitted login: the vault id, or null when it was not stored. */
  ids: (string | null)[];
  imported: number;
  /** Logins whose password needs the export's configuration passphrase. */
  locked: number;
  /** Logins whose username or password was unusable. */
  skipped: number;
}

export function importSettingsLogins(passphrase: string, logins: ExportedLogin[]): Promise<LoginImport> {
  if (isTauri()) return invoke("import_settings_logins", { passphrase, logins });
  // The browser preview has no credential store, so it imports the devices and
  // leaves every login out without asking for a passphrase it cannot use.
  return Promise.resolve({ ids: logins.map(() => null), imported: 0, locked: 0, skipped: 0 });
}

/** The encrypted saved-login block a version-2 device backup carries. */
export interface EncryptedBackupCredentials {
  format: string;
  version: number;
  kdf: string;
  rounds: number;
  salt: string;
  iv: string;
  cipher: string;
  mac: string;
  data: string;
  tag: string;
  exportId: string;
  /** Number of saved logins in the encrypted payload. */
  count: number;
}

/** The encrypted AI agent block a version-3 device backup carries. */
export interface EncryptedBackupAgent {
  format: string;
  version: number;
  kdf: string;
  rounds: number;
  salt: string;
  iv: string;
  cipher: string;
  mac: string;
  data: string;
  tag: string;
  exportId: string;
  /** Number of agent records in the encrypted payload. */
  count: number;
}

export interface DeviceExportRequest {
  /** Device ids to export, or null for the whole library. */
  ids: string[] | null;
  redact: boolean;
  includeCredentials: boolean;
  includeAgent: boolean;
  passphrase: string;
  /** Appearance settings carried in the backup, or null. */
  appearance?: ExportedAppearance | null;
}

export interface DeviceBackupExport {
  saved: boolean;
  devices: number;
  credentials: number;
  agent: boolean;
}

export function exportDeviceBackup(request: DeviceExportRequest): Promise<DeviceBackupExport> {
  if (!isTauri()) throw new Error("Open the desktop app to export devices.");
  return invoke("export_device_backup", {
    ids: request.ids,
    redact: request.redact,
    includeCredentials: request.includeCredentials,
    includeAgent: request.includeAgent,
    passphrase: request.passphrase,
    appearance: request.appearance ?? null,
  });
}

export interface BackupCredentialImport {
  /** Export-local credential key to the vault id it was stored as. */
  ids: Record<string, string>;
  imported: number;
  skipped: number;
}

/** The passphrase did not open a backup's encrypted saved logins. */
export class BackupPassphraseError extends Error {
  constructor() {
    super("That passphrase did not unlock the saved logins.");
    this.name = "BackupPassphraseError";
  }
}

export async function importBackupCredentials(
  passphrase: string,
  credentials: EncryptedBackupCredentials,
): Promise<BackupCredentialImport> {
  if (!isTauri()) throw new Error("Open the desktop app to import saved logins.");
  try {
    return await invoke("import_backup_credentials", { passphrase, credentials });
  } catch (error) {
    if (error === "wrong-passphrase") throw new BackupPassphraseError();
    throw error;
  }
}

/** What a backup's encrypted AI agent block holds, before restoring it. */
export interface BackupAgentPreview {
  profiles: number;
  instructions: boolean;
  keys: number;
}

export async function previewBackupAgent(
  passphrase: string,
  agent: EncryptedBackupAgent,
): Promise<BackupAgentPreview> {
  if (!isTauri()) throw new Error("Open the desktop app to restore AI agent settings.");
  try {
    return await invoke("preview_backup_agent", { passphrase, agent });
  } catch (error) {
    if (error === "wrong-passphrase") throw new BackupPassphraseError();
    throw error;
  }
}

export async function importBackupAgent(
  passphrase: string,
  agent: EncryptedBackupAgent,
): Promise<BackupAgentPreview> {
  if (!isTauri()) throw new Error("Open the desktop app to restore AI agent settings.");
  try {
    return await invoke("import_backup_agent", { passphrase, agent });
  } catch (error) {
    if (error === "wrong-passphrase") throw new BackupPassphraseError();
    throw error;
  }
}

export type TerminalTheme = "dark" | "light" | "solarized" | "system";
export type TerminalCursor = "bar" | "block" | "underline";
export type TerminalCursorInactive = "outline" | "block" | "bar" | "underline" | "none";
export type TerminalType = "xterm-256color" | "xterm" | "vt100" | "vt102" | "vt220" | "vt320" | "ansi" | "scoansi" | "linux" | "dumb";

export interface DeviceTerminalPreferences {
  /** A bundled scheme id, `system`, or a custom scheme id; unknown ids fall back to dark. */
  theme?: string | null;
  fontSize?: number | null;
  scrollback?: number | null;
  columns?: number | null;
  rows?: number | null;
  cursor?: TerminalCursor | null;
  term?: TerminalType | null;
  fontFamily?: string | null;
  fontWeight?: number | null;
  fontWeightBold?: number | null;
  lineHeight?: number | null;
  letterSpacing?: number | null;
  padding?: number | null;
  cursorBlink?: boolean | null;
  cursorWidth?: number | null;
  cursorInactive?: TerminalCursorInactive | null;
  minimumContrastRatio?: number | null;
}

/** How a device chooses its key exchange methods. */
export type KeyExchangePolicy = "default" | "post-quantum" | "post-quantum-only";

export interface SshOptions {
  identityFile: string;
  certificateFile: string;
  jumpHost: string;
  keyExchange?: KeyExchangePolicy;
  /** How a device chooses its host signature (server authentication) algorithms. */
  hostKeyPolicy?: KeyExchangePolicy;
  keepAlive: number | null;
  socksPort: number | null;
  compression: boolean;
  forwardAgent: boolean;
  forwardX11: boolean;
  tcpForward?: TcpForward | null;
  forwards?: TcpForward[];
}

export interface TcpForward {
  direction: "local" | "remote";
  listenPort: number;
  targetHost: string;
  targetPort: number;
}

export interface ProfileFields extends Endpoint {
  description?: string;
  name: string;
  group: string;
  protocol?: SessionKind;
}

export interface Profile extends ProfileFields {
  id: string;
}

export interface ProfileEdit {
  description?: string;
  group?: string;
  username?: string;
  port?: { mode: "default" } | { mode: "explicit"; value: number };
}

export type SessionKind = "ssh" | "sftp" | "local" | "serial" | "telnet" | "raw";
export interface SerialOptions {
  port: string;
  baud: number;
  dataBits: number;
  stopBits: number;
  parity: string;
  flow: string;
}
export type SessionEvent = { type: "output"; data: string }
  | {
    type: "cipher";
    cipher: SessionCipher;
    /** Sanitized remote SSH software banner, when the server sent one. */
    software?: string;
  }
  | { type: "exit"; status: string }
  | { type: "logError"; message: string };

/**
 * The algorithms one SSH connection negotiated, as OpenSSH logged them.
 * Names are in their wire form, for example `[EMAIL]`.
 */
export interface SessionCipher {
  clientToServer: string;
  serverToClient: string;
  clientMac: string;
  serverMac: string;
  kex: string;
  hostKey: string;
  /** A legacy cipher or MAC is in use. */
  weak: boolean;
  /** The key exchange is a post-quantum hybrid. */
  postQuantum: boolean;
  /** The server's host key signs with ML-DSA. */
  postQuantumHostKey: boolean;
}

/** What the OpenSSH client on this machine offers for key exchange. */
export interface SshCapabilities {
  version: string;
  kex: string[];
  hostKeyAlgorithms: string[];
  postQuantumKex: string[];
  postQuantumHostKeys: string[];
}

interface TerminalSize {
  cols: number;
  rows: number;
}

const previewKey = "sungrazer-ssh-browser-preview-profiles";

export async function listProfiles(): Promise<Profile[]> {
  if (isTauri()) return invoke("list_profiles");
  return JSON.parse(localStorage.getItem(previewKey) ?? "[]") as Profile[];
}

export async function saveProfile(id: string | null, fields: ProfileFields): Promise<Profile[]> {
  if (isTauri()) return invoke("save_profile", { id, fields });
  const profiles = await listProfiles();
  const device = { ...fields, id: id ?? crypto.randomUUID() };
  const next = id ? profiles.map((profile) => profile.id === id ? device : profile) : [...profiles, device];
  localStorage.setItem(previewKey, JSON.stringify(next));
  return next;
}

export async function deleteProfile(id: string): Promise<Profile[]> {
  if (isTauri()) return invoke("delete_profile", { id });
  const next = (await listProfiles()).filter((profile) => profile.id !== id);
  localStorage.setItem(previewKey, JSON.stringify(next));
  return next;
}

export async function updateProfiles(ids: string[], edit: ProfileEdit): Promise<Profile[]> {
  if (isTauri()) return invoke("update_profiles", { ids, edit });
  const selected = new Set(ids);
  const profiles = await listProfiles();
  if (profiles.filter((profile) => selected.has(profile.id)).length !== selected.size) {
    throw new Error("One or more selected devices no longer exist.");
  }
  const next = profiles.map((profile) => selected.has(profile.id) ? {
    ...profile,
    description: edit.description?.trim() ?? profile.description,
    group: edit.group?.trim() ?? profile.group,
    username: edit.username?.trim() ?? profile.username,
    port: edit.port ? edit.port.mode === "explicit" ? edit.port.value : null : profile.port,
  } : profile);
  localStorage.setItem(previewKey, JSON.stringify(next));
  return next;
}

const normalizedFolder = (value: string) => value.split("/").map((part) => part.trim()).filter(Boolean).join("/");

export async function moveProfileEntries(folders: string[], ids: string[], destination: string): Promise<Profile[]> {
  if (isTauri()) return invoke("move_profile_entries", { folders, ids, destination });
  const selected = new Set(ids);
  const profiles = await listProfiles();
  if (profiles.filter(({ id }) => selected.has(id)).length !== selected.size) {
    throw new Error("A selected session no longer exists.");
  }
  const moves = folders.map((from) => {
    const name = from.split("/").at(-1);
    return { from, to: destination ? `${destination}/${name}` : name };
  });
  const next = profiles.map((profile) => {
    const group = normalizedFolder(profile.group);
    const folder = moves.find(({ from }) => group === from || group.startsWith(`${from}/`));
    if (folder) return { ...profile, group: folder.to + group.slice(folder.from.length) };
    return selected.has(profile.id) ? { ...profile, group: destination } : profile;
  });
  localStorage.setItem(previewKey, JSON.stringify(next));
  return next;
}

export async function deleteProfileFolders(paths: string[], expectedIds: string[]): Promise<Profile[]> {
  if (isTauri()) return invoke("delete_profile_folders", { paths, expectedIds });
  const folders = [...new Set(paths.map(normalizedFolder).filter(Boolean))];
  if (!folders.length) throw new Error("Choose a folder to delete.");
  const profiles = await listProfiles();
  const matching = profiles.filter(({ group }) => {
    const current = normalizedFolder(group);
    return folders.some((folder) => current === folder || current.startsWith(`${folder}/`));
  });
  const ids = new Set(expectedIds);
  if (matching.length !== ids.size || matching.some(({ id }) => !ids.has(id))) {
    throw new Error("Folder contents changed. Review the folder and try again.");
  }
  const next = profiles.filter(({ id }) => !ids.has(id));
  localStorage.setItem(previewKey, JSON.stringify(next));
  return next;
}

export async function renameProfileFolder(from: string, to: string): Promise<Profile[]> {
  if (isTauri()) return invoke("rename_profile_folder", { from, to });
  const profiles = await listProfiles();
  const next = profiles.map((profile) => {
    const path = normalizedFolder(profile.group);
    if (path === to || path.startsWith(`${to}/`)) throw new Error("A folder already exists at the destination.");
    if (path !== from && !path.startsWith(`${from}/`)) return profile;
    const group = to + path.slice(from.length);
    if ([...group].length > 60) throw new Error("Folder paths must be at most 60 characters.");
    return { ...profile, group };
  });
  localStorage.setItem(previewKey, JSON.stringify(next));
  return next;
}

export async function sshCapabilities(): Promise<SshCapabilities | null> {
  if (!isTauri()) return null;
  return invoke("ssh_capabilities");
}

/** The host's Windows build number, or null on other platforms. */
export function windowsBuildNumber(): Promise<number | null> {
  if (!isTauri()) return Promise.resolve(null);
  return invoke("windows_build_number");
}

export async function validateEndpoint(endpoint: Endpoint): Promise<Endpoint> {
  if (isTauri()) return invoke("validate_endpoint", { endpoint });
  if (endpoint.username.startsWith("-") || !/^[a-z0-9_.@-]*$/i.test(endpoint.username)) {
    throw new Error("Enter a valid SSH username.");
  }
  return endpoint;
}

export async function startSession(
  endpoint: Endpoint | null,
  kind: SessionKind,
  serial: SerialOptions | null,
  useVault: boolean,
  profileId: string | null,
  loginMemory: string | null,
  size: TerminalSize,
  onEvent: (event: SessionEvent) => void,
  agentRequest: string | null = null,
): Promise<string> {
  if (!isTauri()) throw new Error("Open the desktop app to start a terminal session.");
  const output = new Channel<SessionEvent>(onEvent);
  if (kind === "serial") return invoke("start_serial_session", { options: serial, output });
  if (kind === "telnet" || kind === "raw") {
    return invoke("start_network_session", { options: { endpoint, kind }, ...size, output });
  }
  return invoke("start_session", { endpoint, kind, useVault, profileId, loginMemory, ...size, output, agentRequest });
}

export function listSerialPorts(): Promise<string[]> {
  return isTauri() ? invoke("list_serial_ports") : Promise.resolve([]);
}

export function writeSession(id: string, bytes: Uint8Array): Promise<void> {
  return invoke("write_session", { id, bytes: Array.from(bytes) });
}

/**
 * Read the system clipboard from the backend. The Windows webview can paste
 * from its accelerator table without exposing the text to the page, so a paste
 * it delivers still has to be readable for the multiline confirmation.
 */
export function readClipboard(): Promise<string> {
  if (!isTauri()) return Promise.reject(new Error("Open the desktop app to read the clipboard."));
  return invoke<string>("read_clipboard_text");
}

export function resizeSession(id: string, size: TerminalSize): Promise<void> {
  return invoke("resize_session", { id, ...size });
}

export function closeSession(id: string): Promise<void> {
  return invoke("close_session", { id });
}

/** Report that a visible connection request ended before startSession could run. */
export function agentOpenFailed(requestId: string): Promise<void> {
  if (!isTauri()) return Promise.resolve();
  return invoke("agent_connection_failed", { requestId });
}

export function setLogging(id: string, enabled: boolean, settings?: LogSettings): Promise<string | null> {
  return invoke("set_session_logging", { id, enabled, settings: settings ?? null });
}

export interface DiagnosticLogInfo {
  path: string;
  directory: string;
  exists: boolean;
  size: number;
  debug: boolean;
}

/** Where the application writes its diagnostic log. */
export function diagnosticLog(): Promise<DiagnosticLogInfo> {
  if (isTauri()) return invoke("diagnostic_log");
  return Promise.resolve({ path: "", directory: "", exists: false, size: 0, debug: false });
}

/** Show the diagnostic log in the system file manager. */
export function revealDiagnosticLog(): Promise<void> {
  if (!isTauri()) throw new Error("Open the desktop app to see the diagnostic log.");
  return invoke("reveal_diagnostic_log");
}

/** Turn DEBUG-level diagnostic records on or off. */
export function setDebugLogging(enabled: boolean): Promise<DiagnosticLogInfo> {
  if (!isTauri()) throw new Error("Open the desktop app to change debug logging.");
  return invoke("set_debug_logging", { enabled });
}

/** Record a front-end failure in the application log. */
export async function logUiError(context: string, message: string): Promise<void> {
  if (!isTauri()) return;
  try {
    await invoke("log_ui_error", { context, message });
  } catch {
    // Logging must never break the error path it was called from.
  }
}

/** Record a front-end debug detail in the application log. */
export async function logUiDebug(context: string, message: string): Promise<void> {
  if (!isTauri()) return;
  try {
    await invoke("log_ui_debug", { context, message });
  } catch {
    // Debug logging must never break the path it was called from.
  }
}

export function listKnownHosts(): Promise<KnownHost[]> {
  return isTauri() ? invoke("list_known_hosts") : Promise.resolve([]);
}

export function removeKnownHost(line: number): Promise<KnownHost[]> {
  if (!isTauri()) throw new Error("Open the desktop app to edit known hosts.");
  return invoke("remove_known_host", { line });
}

export async function printTranscript(text: string): Promise<boolean> {
  if (isTauri()) return invoke("open_printable", { text });
  const view = window.open("", "_blank", "width=900,height=700");
  if (!view) throw new Error("Allow pop-ups to print this transcript.");
  view.document.title = "Sungrazer SSH transcript";
  const pre = view.document.createElement("pre");
  pre.textContent = text;
  pre.style.cssText = "font: 12px/1.45 monospace; white-space: pre-wrap; padding: 16px;";
  view.document.body.append(pre);
  view.print();
  return true;
}

export async function importProfiles(entries: ProfileFields[]): Promise<Profile[]> {
  if (isTauri()) return invoke("import_profiles", { entries });
  const profiles = await listProfiles();
  for (const entry of entries) {
    if (!profiles.some(({ id: _, ...fields }) => JSON.stringify(fields) === JSON.stringify(entry))) {
      profiles.push({ ...entry, id: crypto.randomUUID() });
    }
  }
  localStorage.setItem(previewKey, JSON.stringify(profiles));
  return profiles;
}

const exportNames = {
  profiles: "sungrazer-ssh-devices.json",
  commands: "sungrazer-ssh-commands.json",
  transcript: "sungrazer-ssh-transcript.txt",
  notes: "sungrazer-ssh-notes.txt",
};

export async function saveText(kind: keyof typeof exportNames, text: string): Promise<boolean> {
  if (isTauri()) return invoke("save_text", { kind, text });
  const url = URL.createObjectURL(new Blob([text], { type: "text/plain" }));
  const download = document.createElement("a");
  download.href = url;
  download.download = exportNames[kind];
  download.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
  return true;
}

export type SyncProvider = 'folder' | 'webdav' | 'relay';

export interface SyncStatus {
  configured: boolean;
  provider: SyncProvider | null;
  target: string;
  username: string | null;
  deviceName: string;
  includeCredentials: boolean;
  includeAgent: boolean;
  /** True only when this computer is authorized with an MFA device token. */
  mfaDeviceToken: boolean;
  lastSyncAt: string | null;
  lastResult: string | null;
}

export interface SyncSetup {
  action: 'create' | 'join';
  provider: SyncProvider;
  folder?: string | null;
  webdavUrl?: string | null;
  username?: string | null;
  secret?: string | null;
  authorizationId?: string;
  relayUrl?: string | null;
  passphrase: string;
  useRecoveryCode: boolean;
  includeCredentials: boolean;
  includeAgent: boolean;
  deviceName?: string | null;
}

export type SyncMfaAction = 'start' | 'email' | 'confirm' | 'login' | 'verify';

export interface SyncMfaRequest {
  action: SyncMfaAction;
  accountKey?: string;
  enrollmentId?: string;
  token?: string;
  code?: string;
  challenge?: string;
  kind?: 'totp' | 'recovery';
  name?: string;
}

export interface SyncMfaStartResult {
  enrollmentId: string;
}

export interface SyncMfaEmailResult {
  secret: string;
}

export interface SyncMfaConfirmResult {
  recoveryCodes: string[];
}

export interface SyncMfaLoginResult {
  challenge: string;
  expiresAt: number;
}

export interface SyncMfaVerifyResult {
  authorizationId: string;
}

export type SyncMfaResponse =
  | SyncMfaStartResult
  | SyncMfaEmailResult
  | SyncMfaConfirmResult
  | SyncMfaLoginResult
  | SyncMfaVerifyResult;

export type SyncDevicesAction =
  | 'list'
  | 'activity'
  | 'revoke'
  | 'revokeOthers'
  | 'logout'
  | 'regenerate'
  | 'disable';

export interface SyncDevicesRequest {
  action: SyncDevicesAction;
  deviceId?: string;
  accountKey?: string;
  code?: string;
  kind?: 'totp' | 'recovery';
}

export interface SyncDevice {
  deviceId: string;
  name: string;
  current: boolean;
  /** Epoch milliseconds when the device was authorized. */
  createdAt: number;
  /** Epoch milliseconds when the device authorization expires. */
  expiresAt: number;
}

export type SyncActivityEventType =
  | 'mfa_enabled'
  | 'device_authorized'
  | 'device_revoked'
  | 'other_devices_revoked'
  | 'device_signed_out'
  | 'recovery_codes_regenerated'
  | 'recovery_code_used'
  | 'mfa_disabled'
  | 'account_key_reset'
  | 'billing_accessed';

export interface SyncActivityEvent {
  type: SyncActivityEventType;
  /** Epoch milliseconds when the event happened. */
  createdAt: number;
}

export interface SyncActivityResult {
  events: SyncActivityEvent[];
}

export interface SyncDeviceListResult {
  devices: SyncDevice[];
}

export interface SyncDeviceMutationResult {
  ok: true;
}

export interface SyncDeviceRevokeOthersResult {
  revoked: number;
}

export interface SyncRecoveryCodesResult {
  recoveryCodes: string[];
}

export type SyncDevicesResponse =
  | SyncDeviceListResult
  | SyncActivityResult
  | SyncDeviceMutationResult
  | SyncDeviceRevokeOthersResult
  | SyncRecoveryCodesResult;

export interface SyncRunResult {
  status: SyncStatus;
  pulled: number;
  pushed: number;
  conflicts: number;
}

export interface SyncSetupResult extends SyncRunResult {
  recoveryCode: string | null;
}

export function syncStatus(): Promise<SyncStatus> {
  if (!isTauri()) throw new Error("Open the desktop app to query sync status.");
  return invoke("sync_status");
}

export function syncSetup(request: SyncSetup): Promise<SyncSetupResult> {
  if (!isTauri()) throw new Error("Open the desktop app to set up sync.");
  return invoke("sync_setup", { request });
}

export function syncMfa(request: SyncMfaRequest): Promise<SyncMfaResponse> {
  if (!isTauri()) throw new Error("Open the desktop app to set up multi-factor authentication.");
  return invoke("sync_mfa", { request });
}

export function syncDevices(request: SyncDevicesRequest): Promise<SyncDevicesResponse> {
  if (!isTauri()) throw new Error("Open the desktop app to manage sync devices and MFA.");
  return invoke("sync_devices", { request });
}

export function syncNow(): Promise<SyncRunResult> {
  if (!isTauri()) throw new Error("Open the desktop app to run sync.");
  return invoke("sync_now");
}

export function syncDisconnect(): Promise<SyncStatus> {
  if (!isTauri()) throw new Error("Open the desktop app to disconnect from sync.");
  return invoke("sync_disconnect");
}

export function pickSyncFolder(): Promise<string | null> {
  if (!isTauri()) throw new Error("Open the desktop app to choose a sync folder.");
  return invoke<string | null>("sync_pick_folder");
}

export type AgentProviderProtocol = 'chat-completions' | 'messages' | 'custom-endpoint';

export interface AgentProvider {
  id: string;
  label: string;
  protocol: AgentProviderProtocol;
  baseUrl: string;
  model: string;
  sessionHeader: string | null;
  hasKey: boolean;
}

export interface AgentProviderInput {
  id: string | null;
  label: string;
  protocol: AgentProviderProtocol;
  baseUrl: string;
  model: string;
  sessionHeader: string | null;
}

/** Unsaved provider values for listing models without saving. */
export interface AgentProviderModelsDraft {
  id: string | null;
  protocol: AgentProviderProtocol;
  baseUrl: string;
  sessionHeader: string | null;
  apiKey: string | null;
}

/** Unsaved provider values for testing the connection without saving. */
export interface AgentProviderTestDraft extends AgentProviderModelsDraft {
  model: string;
}

export interface AgentPolicySummary {
  autonomy: string;
  tools: string[];
  allow: string[];
  ask: string[];
  deny: string[];
}

export interface AgentProviderDefaults {
  chatCompletions: string;
  messages: string;
  openRouter: string;
  openCodeGo: string;
}

export interface AgentStatus {
  providers: AgentProvider[];
  active: string | null;
  instructionsPath: string;
  instructionsExists: boolean;
  policy: AgentPolicySummary | null;
  policyError: string | null;
  providerDefaults: AgentProviderDefaults;
  /** A synced policy waiting for operator review, or null. */
  pendingPolicy?: string | null;
  /** One line per change in the pending policy. */
  pendingPolicyChanges?: string[];
}

/** Local agent activity totals for one scope. Costs marked estimated are local estimates. */
export interface AgentUsageTotals {
  requests: number;
  tools: number;
  inputTokens: number | null;
  outputTokens: number | null;
  cachedTokens: number | null;
  costUsd: number | null;
  estimated: boolean;
}

/** A provider-reported usage window (rate limit or subscription) with remaining capacity and absolute reset time. */
export interface AgentUsageWindow {
  label: string;
  remainingPercent: number;
  resetMs: number | null;
}

/**
 * Active provider usage snapshot. Every provider-reported limit or balance is
 * nullable: null means the provider did not report it, never zero.
 */
export interface AgentUsage {
  profileId: string;
  provider: string;
  model: string;
  updatedAtMs: number | null;
  remainingUsd: number | null;
  limitUsd: number | null;
  requestsRemaining: number | null;
  requestsLimit: number | null;
  tokensRemaining: number | null;
  tokensLimit: number | null;
  requestsResetMs: number | null;
  tokensResetMs: number | null;
  turn: AgentUsageTotals;
  conversation: AgentUsageTotals;
  session: AgentUsageTotals;
  day: AgentUsageTotals;
  month: AgentUsageTotals;
  windows: AgentUsageWindow[];
}

export interface AgentInstructions {
  path: string;
  exists: boolean;
  text: string;
}

/** Per-action permission in an agent policy. */
export type AgentPolicyPermission = "allow" | "ask" | "deny";
/** Global ceiling for unattended actions. */
export type AgentPolicyAutonomy = "read-only" | "confirm" | "auto";

/** Structured version 2 policy as reported by the backend parser. */
export interface AgentPolicyReport {
  version: number;
  autonomy: AgentPolicyAutonomy;
  tools: {
    readTerminal: AgentPolicyPermission;
    deviceIdentity: AgentPolicyPermission;
    runCommand: AgentPolicyPermission;
  };
  capabilities: {
    diagnostics: AgentPolicyPermission;
    configurationRead: AgentPolicyPermission;
    configurationWrite: AgentPolicyPermission;
    filesystemRead: AgentPolicyPermission;
    filesystemWrite: AgentPolicyPermission;
    serviceControl: AgentPolicyPermission;
    destructive: AgentPolicyPermission;
  };
  commands: {
    default: AgentPolicyPermission;
    allow: string[];
    ask: string[];
    deny: string[];
  };
  sessions: {
    requireAttachment: boolean;
    allowBroadcast: boolean;
    maxTargets: number;
  };
  approvals: {
    defaultScope: "once" | "session";
    timeoutSeconds: number;
    maxLifetimeMinutes: number;
    shareBetweenAgents: boolean;
  };
  limits: {
    commandsPerTurn: number;
    commandsPerMinute: number;
    maxOutputBytes: number;
  };
  privacy: {
    redactSecrets: boolean;
    sensitiveOutput: "allow" | "ask" | "redact";
    anonymize: boolean;
  };
  mcp: {
    enabled: boolean;
    sharedSessionsOnly: boolean;
  };
  connections?: AgentPolicyConnections | null;
  audit: {
    enabled: boolean;
    recordOutput: boolean;
  };
  usage: {
    tracking: boolean;
    limits: {
      maxCostPerTurn: number | null;
      maxCostPerConversation: number | null;
      maxCostPerDay: number | null;
      maxCostPerMonth: number | null;
      maxTokensPerTurn: number | null;
      maxRequestsPerTurn: number | null;
    };
    warnings: {
      remainingPercent: number | null;
      remainingCredit: number | null;
    };
    onBudgetExceeded: "stop";
    onUsageUnavailable: "ask" | "stop";
  };
}

/** Optional `connections` policy section; `null` means every action is denied. */
export interface AgentPolicyConnections {
  listDevices: AgentPolicyPermission;
  openSession: AgentPolicyPermission;
  closeSession: AgentPolicyPermission;
  reconnectSession: AgentPolicyPermission;
  maxConcurrentSessions: number;
  agentOwnedOnly: boolean;
}

/** A shipped policy preset with its full `agent.md` markdown. */
export interface AgentPolicyPreset {
  id: string;
  label: string;
  summary: string;
  markdown: string;
}

/** Parse result for the visual editor; `body` is the Markdown after the closing `---`. */
export interface AgentPolicyInspect {
  ok: boolean;
  error: string | null;
  report: AgentPolicyReport | null;
  body: string;
}

/** Preview of a version 1 to version 2 conversion. Never applied automatically. */
export interface AgentPolicyMigrationPreview {
  applicable: boolean;
  fromVersion: number;
  toVersion: number;
  markdown: string | null;
  changes: string[];
  error: string | null;
}

/** Which entry point a simulated call comes from. */
export type AgentPolicySimulatorChannel = "agent" | "mcp";
/** Which tool gate a simulated call passes through. */
export type AgentPolicySimulatorTool = "read_terminal" | "device_identity" | "run_command";

/** Draft policy and call to evaluate in the command simulator. Nothing is executed. */
export interface AgentPolicySimulateRequest {
  text: string;
  target: AgentPolicySimulatorChannel;
  command: string | null;
  platform: AgentPlatform | null;
  tool: AgentPolicySimulatorTool | null;
  sharedSession: boolean;
  /** Optional real saved device whose inherited folder and device restrictions apply. */
  device?: string | null;
  /** Evaluate only the saved device's local restrictions and ignore the draft policy. */
  standalone?: boolean;
}

export interface AgentPolicyDecisionReason {
  code: string;
  detail: string;
}

/** Explainable evaluator decision for one check. */
export interface AgentPolicyDecision {
  verdict: AgentPolicyPermission;
  reasons: AgentPolicyDecisionReason[];
  capabilities: string[];
  classification: "known" | "unknown_platform" | "unknown_command";
  platform: AgentPlatform | null;
  tool: string | null;
  command: string | null;
}

/** Saved device and inherited folder restrictions applied to a simulation. */
export interface AgentPolicySimulatedScope {
  device: string;
  folder: string | null;
  /** Local policy keys applied, outermost folder first. */
  keys: string[];
  /** True when only the saved local restrictions were evaluated. */
  standalone: boolean;
  /** A broken local policy or store error; the checks fail closed when present. */
  error: string | null;
}

export interface AgentPolicySimulateResponse {
  ok: boolean;
  policyError: string | null;
  version: number | null;
  channel: AgentPolicySimulatorChannel;
  platform: AgentPlatform | null;
  command: AgentPolicyDecision | null;
  tool: AgentPolicyDecision | null;
  session: AgentPolicyDecision | null;
  mcp: AgentPolicyDecision | null;
  /** Present when a real saved device was included in the simulation. */
  scope?: AgentPolicySimulatedScope | null;
  effective: AgentPolicyPermission | null;
}

export interface AgentTestResult {
  latencyMs: number;
}

export function agentStatus(): Promise<AgentStatus> {
  if (!isTauri()) throw new Error("Open the desktop app to configure the AI agent.");
  return invoke("agent_status");
}

/**
 * Read the active provider's usage snapshot. Pass refresh=true for the manual
 * Refresh action; otherwise the backend may use its cached provider report.
 */
export function agentUsage(sessionId: string | null, refresh: boolean): Promise<AgentUsage | null> {
  if (!isTauri()) throw new Error("Open the desktop app to view AI agent usage.");
  return invoke<AgentUsage | null>("agent_usage", { sessionId, refresh });
}

export function saveAgentProvider(profile: AgentProviderInput, key: string | null): Promise<AgentStatus> {
  if (!isTauri()) throw new Error("Open the desktop app to save an AI agent provider.");
  return invoke("agent_save_provider", { profile, key });
}

export function deleteAgentProvider(id: string): Promise<AgentStatus> {
  if (!isTauri()) throw new Error("Open the desktop app to remove an AI agent provider.");
  return invoke("agent_delete_provider", { id });
}

export function setActiveAgentProvider(id: string): Promise<AgentStatus> {
  if (!isTauri()) throw new Error("Open the desktop app to choose the active AI agent provider.");
  return invoke("agent_set_active_provider", { id });
}

export function clearAgentKey(id: string): Promise<AgentStatus> {
  if (!isTauri()) throw new Error("Open the desktop app to clear an AI agent API key.");
  return invoke("agent_clear_key", { id });
}

export function testAgentProvider(id: string): Promise<AgentTestResult> {
  if (!isTauri()) throw new Error("Open the desktop app to test an AI agent provider.");
  return invoke("agent_test_provider", { id });
}

export function fetchAgentModels(id: string): Promise<string[]> {
  if (!isTauri()) throw new Error("Open the desktop app to fetch AI agent models.");
  return invoke("agent_fetch_models", { id });
}

export function testAgentProviderDraft(draft: AgentProviderTestDraft): Promise<AgentTestResult> {
  if (!isTauri()) throw new Error("Open the desktop app to test an AI agent provider.");
  return invoke("agent_test_provider_draft", {
    id: draft.id,
    protocol: draft.protocol,
    baseUrl: draft.baseUrl,
    model: draft.model,
    sessionHeader: draft.sessionHeader,
    apiKey: draft.apiKey,
  });
}

export function fetchAgentModelsDraft(draft: AgentProviderModelsDraft): Promise<string[]> {
  if (!isTauri()) throw new Error("Open the desktop app to fetch AI agent models.");
  return invoke("agent_fetch_models_draft", {
    id: draft.id,
    protocol: draft.protocol,
    baseUrl: draft.baseUrl,
    sessionHeader: draft.sessionHeader,
    apiKey: draft.apiKey,
  });
}

export function openExternalUrl(url: string): Promise<void> {
  if (!isTauri()) throw new Error("Open the desktop app to open links.");
  return invoke("open_external_url", { url }).then(() => undefined);
}

export function readAgentInstructions(): Promise<AgentInstructions> {
  if (!isTauri()) throw new Error("Open the desktop app to read the agent instructions.");
  return invoke("agent_read_instructions");
}

export function writeAgentInstructions(text: string): Promise<AgentStatus> {
  if (!isTauri()) throw new Error("Open the desktop app to save the agent instructions.");
  return invoke("agent_write_instructions", { text });
}

/** Shipped visual-editor presets with their full agent.md markdown. */
export function agentPolicyPresets(): Promise<AgentPolicyPreset[]> {
  if (!isTauri()) throw new Error("Open the desktop app to edit the agent policy.");
  return invoke<AgentPolicyPreset[]>("agent_policy_presets");
}

/** Parse a draft or saved policy with the real backend parser. Writes nothing. */
export function inspectAgentPolicy(text: string): Promise<AgentPolicyInspect> {
  if (!isTauri()) throw new Error("Open the desktop app to edit the agent policy.");
  return invoke<AgentPolicyInspect>("agent_policy_inspect", { text });
}

/** Evaluate a draft policy for one call with the real backend evaluator. Executes nothing. */
export function simulateAgentPolicy(request: AgentPolicySimulateRequest): Promise<AgentPolicySimulateResponse> {
  if (!isTauri()) throw new Error("Open the desktop app to use the policy simulator.");
  return invoke<AgentPolicySimulateResponse>("agent_policy_simulate", { request });
}

/** Preview converting a version 1 policy to version 2. Writes nothing. */
export function previewAgentPolicyMigration(text: string): Promise<AgentPolicyMigrationPreview> {
  if (!isTauri()) throw new Error("Open the desktop app to migrate the agent policy.");
  return invoke<AgentPolicyMigrationPreview>("agent_policy_migration_preview", { text });
}

export function createAgentInstructionsTemplate(): Promise<AgentStatus> {
  if (!isTauri()) throw new Error("Open the desktop app to create the agent instructions template.");
  return invoke("agent_create_instructions_template");
}

export function openAgentInstructions(): Promise<null> {
  if (!isTauri()) throw new Error("Open the desktop app to open the agent instructions file.");
  return invoke("agent_open_instructions");
}

export function agentConfirmPendingPolicy(): Promise<AgentStatus> {
  if (!isTauri()) throw new Error("Open the desktop app to confirm the AI agent policy.");
  return invoke("agent_confirm_pending_policy");
}

export function agentDiscardPendingPolicy(): Promise<AgentStatus> {
  if (!isTauri()) throw new Error("Open the desktop app to discard the AI agent policy.");
  return invoke("agent_discard_pending_policy");
}

export type ApprovalDecision =
  | "once"
  | "task"
  | "conversation"
  | "15min"
  | "session"
  | "deny"
  | "runOnce"
  | "allowForRun";

export type AgentEvent =
  | { type: "text"; text: string }
  | { type: "toolStart"; id: string; tool: string; summary: string }
  | {
      type: "approvalRequest";
      id: string;
      callId: string;
      command: string;
      sessionId: string;
      sessionName: string;
      source?: "agent" | "mcp";
      category?: string;
      rule?: string | null;
      reason?: string;
      expiresAtMs?: number;
      choices?: ApprovalDecision[];
    }
  | { type: "toolEnd"; id: string; status: string; output: string | null }
  | { type: "turnComplete"; cancelled: boolean }
  | { type: "error"; message: string };

export interface AgentThreadSession {
  id: string;
  name: string;
}

export interface AgentThreadView {
  threadId: string;
  sessions: AgentThreadSession[];
}

export function agentChat(
  threadId: string,
  message: string,
  onEvent: (event: AgentEvent) => void,
): Promise<void> {
  if (!isTauri()) return Promise.reject(new Error("Open the desktop app to use the AI agent."));
  const channel = new Channel<AgentEvent>(onEvent);
  return invoke<null>("agent_chat", { threadId, message, channel }).then(() => undefined);
}

export function cancelAgentChat(threadId: string): Promise<void> {
  if (!isTauri()) return Promise.reject(new Error("Open the desktop app to use the AI agent."));
  return invoke<null>("agent_cancel", { threadId }).then(() => undefined);
}

export function newAgentConversation(threadId: string): Promise<void> {
  if (!isTauri()) return Promise.reject(new Error("Open the desktop app to use the AI agent."));
  return invoke<null>("agent_new_conversation", { threadId }).then(() => undefined);
}

export function attachAgentSessions(sessions: AgentThreadSession[]): Promise<AgentThreadView> {
  if (!isTauri()) return Promise.reject(new Error("Open the desktop app to use the AI agent."));
  return invoke<AgentThreadView>("agent_attach_sessions", { sessions });
}

export function agentThreadForSession(sessionId: string): Promise<AgentThreadView | null> {
  if (!isTauri()) return Promise.resolve(null);
  return invoke<AgentThreadView | null>("agent_thread_for_session", { sessionId });
}

export function agentSessionEnded(sessionId: string): Promise<void> {
  if (!isTauri()) return Promise.resolve();
  return invoke<null>("agent_session_ended", { sessionId }).then(() => undefined);
}

export type AgentPlatform = "show-cli" | "display-cli" | "shell";
export type AgentIdentityMethod = "banner" | "prompt" | "probe" | "override";
export type AgentIdentityConfidence = "low" | "medium" | "high";

export interface AgentDeviceIdentity {
  platform: AgentPlatform | null;
  version: string | null;
  confidence: AgentIdentityConfidence | null;
  method: AgentIdentityMethod | null;
}

function unknownAgentDeviceIdentity(): AgentDeviceIdentity {
  return { platform: null, version: null, confidence: null, method: null };
}

export function agentDeviceIdentity(sessionId: string): Promise<AgentDeviceIdentity> {
  if (!isTauri()) return Promise.resolve(unknownAgentDeviceIdentity());
  return invoke<AgentDeviceIdentity>("agent_device_identity", { sessionId });
}

export function setAgentPlatformOverride(
  sessionId: string,
  platform: string | null,
): Promise<AgentDeviceIdentity> {
  if (!isTauri()) return Promise.resolve(unknownAgentDeviceIdentity());
  return invoke<AgentDeviceIdentity>("agent_set_platform_override", { sessionId, platform });
}

export function approveAgentRequest(
  requestId: string,
  decision: ApprovalDecision,
): Promise<void> {
  if (!isTauri()) return Promise.reject(new Error("Open the desktop app to use the AI agent."));
  return invoke<null>("agent_approve", { requestId, decision }).then(() => undefined);
}

export interface McpStatus {
  enabled: boolean;
  running: boolean;
  port: number;
  url: string | null;
  error: string | null;
}

export interface AgentConnectRequest {
  requestId: string;
  device: string;
  owner: string;
  name: string;
  folder: string;
  replacing: string | null;
}

export interface McpPendingApproval {
  id: string;
  session: string;
  sessionName: string;
  command: string;
  source?: "agent" | "mcp";
  category?: string;
  rule?: string | null;
  reason?: string;
  expiresAtMs?: number;
  choices?: ApprovalDecision[];
  clientId?: string;
  clientName?: string;
}

export interface McpClientPermissions {
  listSessions: boolean;
  readTerminal: boolean;
  deviceIdentity: boolean;
  runCommand: boolean;
  listDevices: boolean;
  openSession: boolean;
  closeSession: boolean;
  reconnectSession: boolean;
}

export interface McpClientView {
  id: string;
  name: string;
  permissions: McpClientPermissions;
  legacy: boolean;
}

export interface McpClientsStatus {
  legacyTokenPresent: boolean;
  clients: McpClientView[];
}

export interface McpClientCreated {
  client: McpClientView;
  token: string;
}

export interface ScopeAssignmentView {
  key: string;
  kind: "device" | "folder";
  policy: string;
  report: unknown | null;
  error: string | null;
}

export interface ScopeDeviceView {
  id: string;
  name: string;
  folder: string;
}

export interface ScopeStatusView {
  global: unknown | null;
  globalError: string | null;
  assignments: ScopeAssignmentView[];
  devices: ScopeDeviceView[];
  folders: string[];
}

export interface SessionShareView {
  id: string;
  name: string;
  builtin: boolean;
  mcp: boolean;
}

/** One local, metadata-only audit record from the AI access history list. */
export interface AgentAuditEntryView {
  timeMs: number;
  target: "agent" | "mcp";
  tool: string;
  outcome: "auto" | "approved" | "denied";
  source: string;
  category: string;
  ruleCodes: string[];
  session: string | null;
  client: string | null;
}

export function mcpClientsStatus(): Promise<McpClientsStatus> {
  return isTauri()
    ? invoke<McpClientsStatus>("mcp_clients_status")
    : Promise.resolve({ legacyTokenPresent: false, clients: [] });
}

export function createMcpClient(name: string, permissions: McpClientPermissions): Promise<McpClientCreated> {
  if (!isTauri()) return Promise.reject(new Error("Open the desktop app to manage MCP clients."));
  return invoke<McpClientCreated>("mcp_client_create", { name, permissions });
}

export function updateMcpClientPermissions(id: string, permissions: McpClientPermissions): Promise<McpClientsStatus> {
  if (!isTauri()) return Promise.reject(new Error("Open the desktop app to manage MCP clients."));
  return invoke<McpClientsStatus>("mcp_client_update_permissions", { id, permissions });
}

export function regenerateMcpClientToken(id: string): Promise<McpClientCreated> {
  if (!isTauri()) return Promise.reject(new Error("Open the desktop app to manage MCP clients."));
  return invoke<McpClientCreated>("mcp_client_regenerate_token", { id });
}

export function revokeMcpClient(id: string): Promise<McpClientsStatus> {
  if (!isTauri()) return Promise.reject(new Error("Open the desktop app to manage MCP clients."));
  return invoke<McpClientsStatus>("mcp_client_revoke", { id });
}

function emptyScopeStatus(): ScopeStatusView {
  return { global: null, globalError: null, assignments: [], devices: [], folders: [] };
}

export function agentScopeStatus(): Promise<ScopeStatusView> {
  return isTauri() ? invoke<ScopeStatusView>("scope_status") : Promise.resolve(emptyScopeStatus());
}

export function saveAgentScopeAssignment(key: string, policy: string): Promise<ScopeStatusView> {
  if (!isTauri()) return Promise.reject(new Error("Open the desktop app to edit device and folder policies."));
  return invoke<ScopeStatusView>("scope_save_assignment", { key, policy });
}

export function deleteAgentScopeAssignment(key: string): Promise<ScopeStatusView> {
  if (!isTauri()) return Promise.reject(new Error("Open the desktop app to edit device and folder policies."));
  return invoke<ScopeStatusView>("scope_delete_assignment", { key });
}

export function agentAuditHistory(): Promise<AgentAuditEntryView[]> {
  return isTauri() ? invoke<AgentAuditEntryView[]>("agent_audit_history") : Promise.resolve([]);
}

export function clearAgentAuditHistory(): Promise<AgentAuditEntryView[]> {
  if (!isTauri()) return Promise.resolve([]);
  return invoke<AgentAuditEntryView[]>("agent_audit_clear");
}

export function agentSessionShares(): Promise<SessionShareView[]> {
  return isTauri() ? invoke<SessionShareView[]>("scope_session_shares") : Promise.resolve([]);
}

export function setAgentSessionShare(
  session: string,
  builtin: boolean,
  mcp: boolean,
): Promise<SessionShareView> {
  if (!isTauri()) return Promise.reject(new Error("Open the desktop app to share a session with AI."));
  return invoke<SessionShareView>("scope_set_session_share", { session, builtin, mcp });
}

export type McpConfigKind = "http" | "stdio";

function mcpFallbackStatus(): McpStatus {
  return { enabled: false, running: false, port: 47125, url: null, error: null };
}

export function mcpStatus(): Promise<McpStatus> {
  return isTauri() ? invoke("mcp_status") : Promise.resolve(mcpFallbackStatus());
}

export function mcpUpdateConfig(enabled: boolean, port: number): Promise<McpStatus> {
  return isTauri() ? invoke("mcp_update_config", { enabled, port }) : Promise.resolve(mcpFallbackStatus());
}

export function mcpCopyConfig(kind: McpConfigKind): Promise<void> {
  if (!isTauri()) return Promise.resolve();
  return invoke<null>("mcp_copy_config", { kind }).then(() => undefined);
}

export function mcpRegenerateToken(): Promise<McpStatus> {
  return isTauri() ? invoke("mcp_regenerate_token") : Promise.resolve(mcpFallbackStatus());
}

export function mcpPendingApprovals(): Promise<McpPendingApproval[]> {
  return isTauri() ? invoke("mcp_pending_approvals") : Promise.resolve([]);
}

export function mcpApprove(requestId: string, decision: ApprovalDecision): Promise<void> {
  if (!isTauri()) return Promise.resolve();
  return invoke<null>("mcp_approve", { requestId, decision }).then(() => undefined);
}

/** Which fields of a saved login a Credentials function sends. */
export type SavedCredentialFields = "username" | "password" | "username-and-password";

/** Send saved-login fields to an active session without exposing them to the page. */
export function sendSavedCredential(sessionId: string, credentialId: string, fields: SavedCredentialFields): Promise<void> {
  if (!isTauri()) return Promise.reject(new Error("Open the desktop app to send saved credentials."));
  return invoke("send_saved_credential", { id: sessionId, credentialId, fields });
}

/** Launch a local script or application directly, outside a shell. */
export function launchLocal(path: string, args: string[] = []): Promise<void> {
  if (!isTauri()) return Promise.reject(new Error("Open the desktop app to launch local applications."));
  return invoke("launch_local", { path, args });
}

export interface SftpConnection {
  id: string;
  home: string;
}

export interface SftpAuthPrompt {
  id: string;
  host: string;
  prompt: string;
  /** True for a hidden password-style response; false for a visible prompt such as an OTP. */
  secret: boolean;
}

export interface SessionAuthPrompt {
  id: string;
  host: string;
  username: string;
  prompt: string;
  secret: boolean;
  rememberable: boolean;
  savable: boolean;
  profileId: string | null;
}

export interface SavedSessionLogin {
  credentialId: string;
  name: string;
  profiles: Profile[];
}

export function answerSessionPrompt(promptId: string, answer: string | null, remember: boolean): Promise<void> {
  if (!isTauri()) return Promise.resolve();
  return invoke("answer_session_prompt", { promptId, answer, remember });
}

export function forgetLoginMemory(memoryId: string): Promise<void> {
  if (!isTauri()) return Promise.resolve();
  return invoke("forget_login_memory", { memoryId });
}

export async function saveSessionLogin(fields: {
  profileId: string | null;
  name: string;
  username: string;
  password: string;
}): Promise<SavedSessionLogin> {
  if (!isTauri()) throw new Error("Open the desktop app to save a login.");
  return invoke("save_session_login", fields);
}

export type SftpEntryKind = "file" | "directory" | "symlink" | "other";

export interface SftpEntry {
  name: string;
  kind: SftpEntryKind;
  size: number;
  modified: number | null;
  permissions: number | null;
}

export interface SftpListing {
  path: string;
  entries: SftpEntry[];
}

export interface SftpSearchHit {
  path: string;
  name: string;
  kind: string;
  size: number;
  modified: number | null;
  permissions: number | null;
}

export interface SftpSearchResult {
  items: SftpSearchHit[];
  truncated: boolean;
  cancelled: boolean;
}

export interface SftpTransferOptions {
  jobId: string;
  resume: boolean;
  overwrite: boolean;
  /** Parallel download connections (Settings → File transfer, 1–8). */
  workers?: number;
}

export interface SftpTransferProgress {
  event: "progress" | "done";
  transferred: number;
  total: number;
}

export interface SftpTransferResult {
  status: "done" | "cancelled" | "exists";
  path: string;
  size: number;
  sha256: string;
  resumedFrom: number;
  transferred: number;
  total: number;
}

export function sftpConnect(
  endpoint: Endpoint | null,
  useVault: boolean,
  profileId: string | null,
): Promise<SftpConnection> {
  if (!isTauri()) throw new Error("Open the desktop app to use file transfer.");
  return invoke("sftp_connect", { endpoint, useVault, profileId });
}

export function sftpAnswerPrompt(promptId: string, answer: string | null): Promise<void> {
  if (!isTauri()) throw new Error("Open the desktop app to answer authentication prompts.");
  return invoke("sftp_answer_prompt", { promptId, answer });
}

export function sftpList(connectionId: string, path: string): Promise<SftpListing> {
  if (!isTauri()) throw new Error("Open the desktop app to browse remote files.");
  return invoke("sftp_list", { connectionId, path });
}

export function sftpSearch(
  connectionId: string,
  path: string,
  query: string,
  searchId: string,
): Promise<SftpSearchResult> {
  if (!isTauri()) throw new Error("Open the desktop app to search remote files.");
  return invoke("sftp_search", { connectionId, path, query, searchId });
}

export function sftpCancelSearch(searchId: string): Promise<void> {
  if (!isTauri()) throw new Error("Open the desktop app to search remote files.");
  return invoke("sftp_cancel_search", { searchId });
}

export function sftpMkdir(connectionId: string, path: string): Promise<void> {
  if (!isTauri()) throw new Error("Open the desktop app to create remote folders.");
  return invoke("sftp_mkdir", { connectionId, path });
}

export function sftpRename(connectionId: string, from: string, to: string): Promise<void> {
  if (!isTauri()) throw new Error("Open the desktop app to rename remote files.");
  return invoke("sftp_rename", { connectionId, from, to });
}

export function sftpRemove(connectionId: string, path: string): Promise<void> {
  if (!isTauri()) throw new Error("Open the desktop app to delete remote files.");
  return invoke("sftp_remove", { connectionId, path });
}

export function sftpRmdir(connectionId: string, path: string): Promise<void> {
  if (!isTauri()) throw new Error("Open the desktop app to delete remote folders.");
  return invoke("sftp_rmdir", { connectionId, path });
}

export function sftpClose(connectionId: string): Promise<void> {
  if (!isTauri()) throw new Error("Open the desktop app to close the file transfer connection.");
  return invoke("sftp_close", { connectionId });
}

export function sftpDownload(
  connectionId: string,
  remotePath: string,
  localPath: string,
  options: SftpTransferOptions,
  onProgress: (progress: SftpTransferProgress) => void,
): Promise<SftpTransferResult> {
  if (!isTauri()) throw new Error("Open the desktop app to download files.");
  const progress = new Channel<SftpTransferProgress>();
  progress.onmessage = onProgress;
  return invoke("sftp_download", { connectionId, remotePath, localPath, options, progress });
}

export function sftpUpload(
  connectionId: string,
  localPath: string,
  remotePath: string,
  options: SftpTransferOptions,
  onProgress: (progress: SftpTransferProgress) => void,
): Promise<SftpTransferResult> {
  if (!isTauri()) throw new Error("Open the desktop app to upload files.");
  const progress = new Channel<SftpTransferProgress>();
  progress.onmessage = onProgress;
  return invoke("sftp_upload", { connectionId, localPath, remotePath, options, progress });
}

export function sftpCancelTransfer(jobId: string): Promise<void> {
  if (!isTauri()) throw new Error("Open the desktop app to cancel transfers.");
  return invoke("sftp_cancel_transfer", { jobId });
}

export function sftpPickUploadFiles(): Promise<string[]> {
  if (!isTauri()) throw new Error("Open the desktop app to choose files to upload.");
  return invoke("sftp_pick_upload_files");
}

export function sftpPickDownloadFolder(): Promise<string | null> {
  if (!isTauri()) throw new Error("Open the desktop app to choose a download folder.");
  return invoke("sftp_pick_download_folder");
}

export function sftpOpenLocalFile(path: string): Promise<void> {
  if (!isTauri()) throw new Error("Open the desktop app to open remote files.");
  return invoke("sftp_open_local_file", { path });
}

export interface RemoteEditSession {
  editId: string;
  remotePath: string;
  localPath: string;
  fileName: string;
  size: number;
  sha256: string;
}

export interface RemoteEditStatus {
  localChanged: boolean;
  remoteChanged: boolean;
  localSize: number;
  localSha256: string;
  remoteSize: number | null;
  remoteSha256: string | null;
}

export interface RemoteEditDiff {
  binary: boolean;
  lines: string[];
}

export interface RemoteEditSaveResult {
  status: "saved" | "conflict";
  sha256: string;
  size: number;
}

export function sftpStartRemoteEdit(connectionId: string, remotePath: string): Promise<RemoteEditSession> {
  if (!isTauri()) throw new Error("Open the desktop app to edit remote files.");
  return invoke("sftp_start_remote_edit", { connectionId, remotePath });
}

export function sftpRemoteEditStatus(editId: string): Promise<RemoteEditStatus> {
  if (!isTauri()) throw new Error("Open the desktop app to check remote edits.");
  return invoke("sftp_remote_edit_status", { editId });
}

export function sftpRemoteEditDiff(editId: string): Promise<RemoteEditDiff> {
  if (!isTauri()) throw new Error("Open the desktop app to compare remote edits.");
  return invoke("sftp_remote_edit_diff", { editId });
}

export function sftpSaveRemoteEdit(editId: string, force: boolean): Promise<RemoteEditSaveResult> {
  if (!isTauri()) throw new Error("Open the desktop app to save remote edits.");
  return invoke("sftp_save_remote_edit", { editId, force });
}

export function sftpDiscardRemoteEdit(editId: string): Promise<void> {
  if (!isTauri()) throw new Error("Open the desktop app to discard remote edits.");
  return invoke("sftp_discard_remote_edit", { editId });
}
