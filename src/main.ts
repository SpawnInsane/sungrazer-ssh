import { Terminal } from "@xterm/xterm";
import { FitAddon } from "@xterm/addon-fit";
import { SearchAddon } from "@xterm/addon-search";
import { WebglAddon } from "@xterm/addon-webgl";
import { Unicode11Addon } from "@xterm/addon-unicode11";
import { LigaturesAddon } from "@xterm/addon-ligatures";
import "@xterm/xterm/css/xterm.css";
import "./style.css";
import * as desktop from "./desktop";
import type { AgentConnectRequest, Endpoint, KeyExchangePolicy, McpPendingApproval, Profile, SerialOptions, SessionAuthPrompt, SessionCipher, SessionKind, SessionShareView, SshCapabilities } from "./desktop";
import {
  bindSavedLoginSession, loginAnswerError, sessionLoginHint, sessionLoginInputLabel, sessionLoginSaveLabel,
  sessionLoginTitle, suggestedLoginName,
} from "./session-login";
import { icon, type Icon } from "./icons";
import { bindDeviceManager } from "./device-library";
import { bindDeviceExport, backupAgentConfirmText } from "./device-export";
import { bindSavedSessions } from "./saved-sessions";
import { bindSidebarLayout } from "./sidebar-layout";
import { expandSendString, type SavedCommand } from "./command-library";
import {
  CREDENTIAL_FIELD_CHOICES, FUNCTION_LABELS, SCROLL_BAR_FUNCTIONS,
  TELNET_FUNCTIONS, VT_FUNCTIONS, TELNET_SEQUENCES, VT_SEQUENCES,
  splitCommandArguments, type CredentialFieldChoice,
} from "./command-functions";
import { bindCommandDock, type CommandDockHandle } from "./command-dock";
import { bindTransferPanel, type TransferPanelHandle } from "./transfer-panel";
import { bindContextMenu, bindContextMenuControls, openContextMenu, type ContextAction } from "./context-menu";
import { selectTabsToClose, type TabCloseScope } from "./tab-close";
import { isReconnectOnEnter } from "./reconnect-input";
import { bindCredentialVault, savedLoginEnabled, savedLoginPickerVisible, vaultLogins } from "./credential-vault";
import { keys, parseDevices, readStored, readTerminalPreferences } from "./workspace";
import type { SettingsLogin } from "./settings-export";
import type { Layout, SessionDescriptor, Snapshot, TerminalSettings } from "./workspace";
import { sessionHighlighter } from "./session-keywords";
import { editKeywords } from "./keyword-chooser";
import { bindKeywordEditor, keywords } from "./keyword-highlighting";
import { LogonRunner, emptyLogonActions, formatExpectSend, parseExpectSend, type LogonActions } from "./logon";
import { bindCommandWindow, type SendScope } from "./command-window";
import { bindButtonBar } from "./button-bar";
import { describeUpdate, downloadProgress, parseUpdatePreferences, publishedLabel, releasePageUrl, type UpdateInfo } from "./updates";
import { renderReleaseNotes } from "./release-notes-view";
import versionInfo from "./version.json";
import { buildIssueUrl, detectPlatform, type FeedbackKind } from "./feedback";
import { bindKnownHosts } from "./known-hosts";
import { bindSettingsWindow } from "./settings-window";
import { describeDiagnosticStatus } from "./diagnostics";
import { clampSftpDownloadWorkers } from "./sftp-settings";
import { clampPasteDelay, countPasteLines, hasLineBreak, needsPasteConfirmation, shouldPacePaste, splitPasteLines } from "./paste";
import { defaultLogSettings } from "./desktop";
import type { LogSettings } from "./desktop";
import { protocolInfo } from "./protocols";
import { importLabel, importPercent, ringOffset, type ImportStage } from "./import-progress";
import { syncProgressLabel, syncProgressPercent, type SyncProgressStage } from "./sync-progress";
import { describeCipher, describeKeyExchange } from "./session-cipher";
import { mountReadiness } from "./readiness-dashboard";
import { importLogins } from "./import-logins";
import { actionsForChord, chordFromEvent, loadBindings, shortcutDefinitions, type ShortcutBindings } from "./shortcuts";
import { bindShortcutSettings } from "./shortcut-settings";
import { bindSyncSettings } from "./sync-settings";
import { bindAgentSettings } from "./agent-settings";
import { bindAgentPolicyEditor } from "./agent-policy-editor";
import { bindMcpSettings } from "./mcp-settings";
import { bindAgentScope, toggleSessionShare, type ShareSurface } from "./agent-scope";
import { bindAgentAuditHistory } from "./agent-audit";
import { bindMcpClients } from "./mcp-clients";
import { bindAgentDock } from "./agent-dock";
import { bindAgentBudgetControls } from "./agent-budget-controls";
import {
  agentSpendStatus,
  increaseAgentSpendBudget,
  setAgentSpendCriticalConfirm,
  setAgentSpendPaused,
} from "./agent-budget";
import {
  bindAgentUsageFooter,
  readAgentUsageVisible,
  writeAgentUsageVisible,
} from "./agent-usage-footer";
import { listen } from "@tauri-apps/api/event";
import {
  accentContrastWarning, accentPresets, normalizeHexColor, parseAccent, parseThemeSelection,
  resolveAppTheme, themeFromLegacyMode, withAccent, type ThemeSelection,
} from "./app-themes";
import type { AppearanceTokens, ResolvedAppearance } from "./app-appearance";
import { chromeBaseForScheme, chromeTokensForScheme } from "./scheme-chrome";
import { clampUiFontSize, clampUiLineHeight, parseUiDensity, readUiAppearance } from "./ui-appearance";
import {
  clampCursorWidth, clampFontWeight, clampFontWeightBold, clampLetterSpacing, clampLineHeight,
  clampTerminalPadding, DEFAULT_TERMINAL_APPEARANCE, FONT_FAMILY_SUGGESTIONS,
  parseCursorInactiveStyle, parseCursorStyle, terminalFontFamily,
} from "./terminal-typography";
import {
  applyRemoteWorkspaceSettings,
  flushWorkspaceSettingChanges,
  hydrateWorkspaceSettings,
  noteWorkspaceSettingChanged,
  type SyncedWorkspaceKey,
} from "./workspace-sync";

import { appearanceForExport } from "./appearance-export";
import {
  backgroundLayerStyle, backgroundWithAlpha, clampBackgroundBlur, clampBackgroundDim, clampBackgroundOpacity,
  DEFAULT_TERMINAL_BACKGROUND, effectiveContrastFloor, effectiveThemeAlpha, isTranslucent,
  normalizeTerminalBackground, parseBackgroundFit, parseBackgroundImage, validateBackgroundImage,
  type BackgroundFit, type TerminalBackground,
} from "./terminal-background";
import { DEFAULT_BRIGHT_BOLD, DEFAULT_MINIMUM_CONTRAST_RATIO, colourSchemes } from "./terminal-schemes";
import { conptyCompatibility, sessionUsesConpty, type ConptyCompatibility } from "./terminal-platform";
import { beginConptyResize, finishConptyResize, type ConptyResizeGuard } from "./conpty-resize";
import {
  createCustomScheme, EDITABLE_SLOTS, importScheme, isKnownScheme, MAX_CUSTOM_SCHEMES, mergeCustomSchemes, parseCustomSchemes,
  resetSchemeSlot, resolveSchemeWithCustom, schemeShareJson, setSchemeSlot, type CustomScheme, type EditableSlot,
} from "./custom-schemes";

// Hydrate synced settings before the workspace reads localStorage. The bridge
// falls back to the local values when this is a browser preview or no sync is
// configured, so the rest of startup is unchanged.
await hydrateWorkspaceSettings();

// ConPTY (the Windows pseudoconsole used by PTY-backed sessions) reflows and
// repaints its own screen when the window resizes. Tell xterm.js so its reflow
// and scrollback handling match instead of disagreeing with that repaint; null
// on other platforms.
const windowsPty: ConptyCompatibility | undefined = conptyCompatibility(
  await desktop.windowsBuildNumber().catch(() => null),
);

const element = <T extends HTMLElement = HTMLElement>(id: string) => document.getElementById(id) as T;
for (const item of document.querySelectorAll<HTMLElement>("[data-icon]")) {
  item.innerHTML = icon(item.dataset.icon as Icon);
}

const dialog = element<HTMLDialogElement>("connection-dialog");
const formSlot = element("connection-form-slot");
const dialogSlot = element("connection-dialog-slot");
const defaultsStatus = element("connection-defaults-status");
const removeDialog = element<HTMLDialogElement>("remove-dialog");
const form = element<HTMLFormElement>("connection-form");
const formError = element("form-error");
const quickSave = element<HTMLInputElement>("quick-save");
const submit = element<HTMLButtonElement>("dialog-submit");
const removeConfirm = element<HTMLButtonElement>("remove-confirm");
const tabs = element("tabs");
const panes = element("panes");
const status = element("status");
const statusDot = element("status-dot");
const cipherBadge = element("session-cipher");
const cipherGlyph = element("session-cipher-glyph");
const cipherLabel = element("session-cipher-label");
const cipherSafety = element("session-cipher-safety");
const sessionAction = element<HTMLButtonElement>("session-action");
const manualConnect = element<HTMLButtonElement>("manual-connect");
const layoutPicker = element<HTMLSelectElement>("layout");
const settingsButton = element<HTMLButtonElement>("open-settings");
const toolsMenu = element<HTMLDetailsElement>("tools-menu");
const manager = element<HTMLDialogElement>("session-manager");
const readinessDialog = element<HTMLDialogElement>("crypto-readiness-dialog");
const readiness = mountReadiness(element("crypto-readiness-root"));
const findBar = element<HTMLFormElement>("find-bar");
const findTerm = element<HTMLInputElement>("find-term");
const findCase = element<HTMLInputElement>("find-case");
const findResult = element("find-result");
const logToggle = element<HTMLButtonElement>("session-logging");
const logPathButton = element<HTMLButtonElement>("show-log-path");
const forwardDirection = element<HTMLSelectElement>("forward-direction");
const terminalFields = {
  theme: "terminalTheme", cursor: "terminalCursor", fontSize: "terminalFontSize", scrollback: "terminalScrollback",
  columns: "terminalColumns", rows: "terminalRows", term: "terminalTerm",
  fontFamily: "terminalFontFamily", fontWeight: "terminalFontWeight", fontWeightBold: "terminalFontWeightBold",
  lineHeight: "terminalLineHeight", letterSpacing: "terminalLetterSpacing", padding: "terminalPadding",
  cursorBlink: "terminalCursorBlink", cursorWidth: "terminalCursorWidth", cursorInactive: "terminalCursorInactive",
  minimumContrastRatio: "terminalContrastFloor",
} as const;

let profiles: Profile[] = [];
let profileRevision = 0;
let editing: Profile | null = null;
let dialogMode: "quick" | "device" | "defaults" = "quick";
let connectionDefaults = readStored<Partial<Pick<Endpoint, "username" | "port" | "options" | "terminal">>>(keys.defaults, {});
let sshCapabilitiesPromise: Promise<SshCapabilities | null> | null = null;
let sshCapabilities: SshCapabilities | null = null;

function loadSshCapabilities(): Promise<SshCapabilities | null> {
  sshCapabilitiesPromise ??= desktop.sshCapabilities().catch(() => null).then((capabilities) => {
    sshCapabilities = capabilities;
    refreshReadiness();
    return capabilities;
  });
  return sshCapabilitiesPromise;
}

/** Push the latest saved devices and local client capabilities to the readiness view. */
function refreshReadiness(): void {
  readiness.refresh(profiles, sshCapabilities);
}
let libraryError = "";
let layout: Layout = "tabs";
let settings = readStored<TerminalSettings>(keys.settings, { theme: "dark", fontSize: 14, scrollback: 5000, confirmMultilinePaste: true, sftpDownloadWorkers: 4 });
const storedAppTheme = readStored<string>(keys.appTheme, "");
let appThemeId: ThemeSelection = storedAppTheme
  ? parseThemeSelection(storedAppTheme)
  : themeFromLegacyMode(readStored<unknown>(keys.appearance, null));
let accentColor = parseAccent(readStored<unknown>(keys.appAccent, ""));
let customSchemes: CustomScheme[] = (() => {
  try {
    return parseCustomSchemes(readStored<unknown>(keys.customSchemes, []));
  } catch {
    return [];
  }
})();
let uiAppearance = readUiAppearance();
let snapshots = readStored<Snapshot[]>(keys.snapshots, []);

type SessionState = "starting" | "open" | "stopping" | "ended";

/** A clipboard paste that is being sent one line at a time. */
interface PasteJob {
  cancelled: boolean;
  timer: number;
}

interface Session extends SessionDescriptor {
  pane: HTMLElement;
  originalName: string;
  terminal: Terminal;
  fit: FitAddon;
  find: SearchAddon;
  webgl: WebglAddon | null;
  ligatures: LigaturesAddon | null;
  state: SessionState;
  detail: string;
  id: string | null;
  removed: boolean;
  inputQueue: Promise<void>;
  pendingInput: Uint8Array[];
  logging: boolean;
  logPath: string | null;
  logPending: boolean;
  logSettings: LogSettings;
  cipher: SessionCipher | null;
  /** Cipher events after the initial negotiation, which count as rekeys. */
  rekeyCount: number;
  /** Cipher events that arrived before the session id was known. */
  pendingCiphers: SessionCipher[];
  received: Uint8Array;
  receivedTotal: number;
  inputHistory: string[];
  profileId: string | null;
  usingVault: boolean;
  loginMemory: string;
  highlight: ReturnType<typeof sessionHighlighter>;
  logonRunner: LogonRunner | null;
  pendingInitial: (() => void) | null;
  pasteJob: PasteJob | null;
  decoder: TextDecoder;
  resizeGuard: ConptyResizeGuard | null;
  resizeTimer: number | null;
  sentCols: number | null;
  sentRows: number | null;
  /** MCP request that caused this visible tab, and its owning client label. */
  agentRequestId: string | null;
  agentOwnerLabel: string | null;
}
const sessions: Session[] = [];
const selectedSessions = new Set<Session>();
const canceledAgentRequests = new Set<string>();
/** Backend session ids of agent-opened tabs, kept after the tab ends so a late close event still finds it. */
const agentSessionsById = new Map<string, Session>();

interface AgentOpen {
  requestId: string;
  ownerLabel: string;
}
let active: Session | null = null;
let deviceRestoreReady = false;
let transferPanel: TransferPanelHandle | null = null;
const sessionKeys = new WeakMap<Session, number>();
let nextSessionKey = 1;

function sessionKey(session: Session): string {
  let key = sessionKeys.get(session);
  if (key === undefined) {
    key = nextSessionKey;
    nextSessionKey += 1;
    sessionKeys.set(session, key);
  }
  return `${session.kind}:${key}`;
}

function activeSessionDescriptor(): {
  key: string; label: string; kind: SessionKind; state: string; endpoint: Endpoint | null;
  profileId: string | null; usingVault: boolean; id: string | null;
} | null {
  const session = active;
  if (!session || session.removed) return null;
  return {
    key: sessionKey(session),
    label: session.name,
    kind: session.kind,
    state: session.state,
    endpoint: session.endpoint,
    profileId: session.profileId,
    usingVault: session.usingVault,
    id: session.id,
  };
}

interface ReopenDevice {
  id: string;
  kind: "ssh" | "sftp";
  useVault?: boolean;
}

function make<K extends keyof HTMLElementTagNameMap>(tag: K, className: string, content?: string) {
  const node = document.createElement(tag);
  node.className = className;
  if (content !== undefined) node.textContent = content;
  return node;
}

function iconButton(className: string, glyph: Icon, label: string) {
  const button = make("button", className);
  button.type = "button";
  button.title = label;
  button.setAttribute("aria-label", label);
  button.innerHTML = icon(glyph);
  return button;
}

function errorMessage(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}

function address(endpoint: Endpoint) {
  const host = endpoint.host.includes(":") && !endpoint.host.startsWith("[") && endpoint.port
    ? `[${endpoint.host}]`
    : endpoint.host;
  return `${endpoint.username ? `${endpoint.username}@` : ""}${host}${endpoint.port ? `:${endpoint.port}` : ""}`;
}

function destination(session: SessionDescriptor) {
  if (session.kind === "local") return "This computer";
  if (session.kind === "serial") return session.serial?.port ?? "";
  return session.endpoint ? address(session.endpoint) : "";
}

const sessionKinds: Record<SessionKind, string> = {
  ssh: "SSH", sftp: "SFTP", local: "Local shell", serial: "Serial", telnet: "Telnet", raw: "Raw TCP",
};
const credentialVault = bindCredentialVault();

function profileKind(profile: Profile): SessionKind {
  const protocol = profile.protocol;
  return protocol === "sftp" || protocol === "telnet" || protocol === "raw" ? protocol : "ssh";
}

function renderDevices() {
  savedSessions.render();
}

// Resolve live folder moves without scanning the device library on every terminal flush.
const profileGroups = new Map<string, string>();
function setProfiles(next: Profile[]) {
  profiles = next;
  profileGroups.clear();
  for (const profile of next) profileGroups.set(profile.id, profile.group);
  profileRevision++;
  libraryError = "";
  refreshReadiness();
}

async function refreshDevices() {
  const revision = profileRevision;
  try {
    const next = await desktop.listProfiles();
    if (revision !== profileRevision) return true;
    setProfiles(next);
    renderDevices();
    return true;
  } catch (error) {
    if (revision !== profileRevision) return true;
    libraryError = errorMessage(error);
    if (profiles.length) message(libraryError);
    renderDevices();
    return false;
  }
}

function connectProfiles(devices: Profile[], kind: "ssh" | "sftp" = "ssh") {
  const used = sessions.filter((session) => session.state !== "ended").length;
  if (devices.length + used > 16) throw new Error("Choose fewer devices or close some sessions.");
  for (const device of devices) openSession(device, device.name, kind === "ssh" ? profileKind(device) : kind);
  requestAnimationFrame(() => fitTerminals(true));
}

function renderDevice(profile: Profile) {
  const row = make("div", "device");
  const connect = make("button", "device-connect");
  connect.type = "button";
  connect.title = `Double-click to connect to ${profile.name}`;
  connect.setAttribute("aria-label", profile.name);
  const emblem = make("span", "device-icon");
  emblem.innerHTML = icon("device");
  const label = make("span", "device-label");
  label.append(make("span", "device-name", profile.name), make("span", "device-address", address(profile)));
  connect.append(emblem, label);
  const edit = iconButton("icon-button device-edit", "edit", `Edit ${profile.name}`);
  edit.addEventListener("click", () => showDialog("device", profile));
  const transfer = iconButton("icon-button device-edit", "transfer", `Open SFTP for ${profile.name}`);
  transfer.addEventListener("click", () => openSession(profile, profile.name, "sftp"));
  if (profile.description) connect.title += ` · ${profile.description}`;
  row.append(connect, transfer, edit);
  return row;
}

/** Move the shared connection form between the settings pane and its dialog. */
function hostForm(host: "pane" | "dialog"): void {
  form.dataset.host = host;
  (host === "pane" ? formSlot : dialogSlot).append(form);
}

function fillConnectionForm(
  mode: typeof dialogMode,
  profile: Profile | null = null,
  group = "",
  draft?: { endpoint: Endpoint; name: string },
) {
  dialogMode = mode;
  editing = profile;
  form.reset();
  (form.elements.namedItem("group") as HTMLInputElement).value = group;
  formError.hidden = true;
  const quick = mode === "quick";
  const defaults = mode === "defaults";
  const device = mode === "device";
  updateProfileFields();
  element("field-quick-save").hidden = !quick;
  element("field-host").hidden = defaults;
  element<HTMLInputElement>("host").required = !defaults;
  element("reset-connection-defaults").hidden = !defaults;
  element("field-protocol").hidden = !quick;
  element("field-device-protocol").hidden = !device;
  element<HTMLSelectElement>("protocol").value = "ssh";
  element<HTMLSelectElement>("device-protocol").value = "ssh";
  element<HTMLDetailsElement>("connection-options").open = false;
  element<HTMLDetailsElement>("device-terminal-options").open = false;
  element<HTMLDetailsElement>("device-logon-options").open = false;
  element<HTMLDetailsElement>("device-logging-options").open = false;
  element("delete-device").hidden = !profile;
  element("dialog-title").textContent = defaults ? "Connection defaults" : quick ? "Express connect" : profile ? "Edit device" : "Add device";
  submit.textContent = defaults ? "Save defaults" : quick ? "Connect" : "Save device";
  if (profile) {
    element<HTMLSelectElement>("device-protocol").value = profile.protocol ?? "ssh";
    for (const key of ["name", "description", "host", "group"] as const) {
      const field = form.elements.namedItem(key) as HTMLInputElement;
      field.value = String(profile[key] ?? "");
    }
  }
  if (draft) {
    element<HTMLInputElement>("name").value = draft.name;
    element<HTMLInputElement>("host").value = draft.endpoint.host;
  }
  const template = profile ?? draft?.endpoint ?? connectionDefaults;
  for (const key of ["username", "port"] as const) {
    (form.elements.namedItem(key) as HTMLInputElement).value = String(template[key] ?? "");
  }
  for (const [key, value] of Object.entries(template.options ?? {})) {
    const field = form.elements.namedItem(key);
    if (!(field instanceof HTMLInputElement)) continue;
    if (field.type === "checkbox") field.checked = value === true;
    else field.value = String(value ?? "");
  }
  (form.elements.namedItem("keyExchange") as HTMLSelectElement).value = template.options?.keyExchange ?? "default";
  (form.elements.namedItem("hostKeyPolicy") as HTMLSelectElement).value = template.options?.hostKeyPolicy ?? "default";
  for (const key of Object.keys(terminalFields) as (keyof typeof terminalFields)[]) {
    const field = form.elements.namedItem(terminalFields[key]) as HTMLInputElement | HTMLSelectElement;
    const value = template.terminal?.[key];
    field.value = key === "term" && value === "xterm-256color" ? "" : String(value ?? "");
  }
  const forward = template.options?.tcpForward;
  if (forward) {
    forwardDirection.value = forward.direction;
    (form.elements.namedItem("forwardHost") as HTMLInputElement).value = forward.targetHost;
    (form.elements.namedItem("listenPort") as HTMLInputElement).value = String(forward.listenPort);
    (form.elements.namedItem("targetPort") as HTMLInputElement).value = String(forward.targetPort);
  }
  const logon = profile?.logon ?? emptyLogonActions();
  (form.elements.namedItem("initialCommand") as HTMLInputElement).value = logon.initialCommand;
  (form.elements.namedItem("sendInitialCarriageReturn") as HTMLInputElement).checked = logon.sendInitialCarriageReturn;
  (form.elements.namedItem("expectSend") as HTMLTextAreaElement).value = formatExpectSend(logon.expectSend);
  (form.elements.namedItem("logonEnabled") as HTMLInputElement).checked = logon.enabled !== false;
  const logging = profile?.logging ?? defaultLogSettings();
  (form.elements.namedItem("logMode") as HTMLSelectElement).value = logging.mode;
  (form.elements.namedItem("logFilename") as HTMLInputElement).value = logging.filename;
  (form.elements.namedItem("logStartOnConnect") as HTMLInputElement).checked = logging.startOnConnect;
  (form.elements.namedItem("logTimestamp") as HTMLInputElement).checked = logging.timestamp;
  (form.elements.namedItem("logMidnightRollover") as HTMLInputElement).checked = logging.midnightRollover;
  (form.elements.namedItem("logUniqueName") as HTMLInputElement).checked = logging.uniqueName;
  (form.elements.namedItem("logAppend") as HTMLInputElement).checked = logging.append;
  if (device || quick) credentialVault.showForDevice(device ? profile?.credentialId ?? null : null);
  updateForwardFields();
  updateProtocolHint();
  renderKeyExchangeHint();
}

function showDialog(
  mode: typeof dialogMode,
  profile: Profile | null = null,
  group = "",
  draft?: { endpoint: Endpoint; name: string },
): void {
  hostForm("dialog");
  fillConnectionForm(mode, profile, group, draft);
  dialog.showModal();
  if (mode === "defaults") (form.elements.namedItem("username") as HTMLInputElement).focus();
  else element<HTMLInputElement>(mode === "quick" ? "host" : "name").focus();
}

/** Show the defaults editor in place, with the same fields the dialog uses. */
function prepareDefaultsPane(): void {
  fillConnectionForm("defaults");
  hostForm("pane");
}

// A device, Express connect, or defaults dialog closing returns the form to the pane.
dialog.addEventListener("close", () => prepareDefaultsPane());

function updateProfileFields() {
  const show = dialogMode === "device" || (dialogMode === "quick" && quickSave.checked);
  for (const id of ["field-name", "field-group", "field-description"]) element(id).hidden = !show;
  element<HTMLInputElement>("name").required = show;
}

quickSave.addEventListener("change", updateProfileFields);

function renderKeyExchangeHint() {
  const hint = element("key-exchange-hint");
  void loadSshCapabilities().then((capabilities) => {
    const { text } = describeKeyExchange(capabilities);
    // The hint describes the local client only. Every option stays available
    // so the operator can override the preference for this destination.
    hint.textContent = text;
  });
}

function updateForwardFields() {
  const fields = element("forward-fields");
  fields.hidden = !forwardDirection.value;
  for (const input of fields.querySelectorAll("input")) input.required = !fields.hidden;
}
forwardDirection.addEventListener("change", updateForwardFields);

const deviceProtocol = element<HTMLSelectElement>("device-protocol");
const quickProtocol = element<HTMLSelectElement>("protocol");
function updateProtocolHint() {
  const select = dialogMode === "quick" ? quickProtocol : deviceProtocol;
  const info = protocolInfo(select.value as SessionKind);
  const port = form.elements.namedItem("port") as HTMLInputElement;
  port.placeholder = info ? `Default ${info.defaultPort}` : "SSH default";
  element("field-credential").hidden = !savedLoginPickerVisible(dialogMode, info?.vault === true, desktop.isDesktop());
}
deviceProtocol.addEventListener("change", updateProtocolHint);
quickProtocol.addEventListener("change", updateProtocolHint);
form.addEventListener("invalid", (event) => {
  const target = event.target;
  if (!(target instanceof HTMLElement)) return;
  const options = target.closest("details");
  if (options) options.open = true;
}, { capture: true });

function readLogonFields(fields: FormData): LogonActions {
  const parsed = parseExpectSend(String(fields.get("expectSend") ?? ""));
  if (parsed.error) throw new Error(parsed.error);
  return {
    initialCommand: String(fields.get("initialCommand") ?? "").trim(),
    sendInitialCarriageReturn: fields.has("sendInitialCarriageReturn"),
    expectSend: parsed.steps,
    enabled: fields.has("logonEnabled"),
  };
}

function readLoggingFields(fields: FormData): LogSettings {
  const filename = String(fields.get("logFilename") ?? "").trim();
  if ([...filename].length > 120 || /[\\/:*?"<>|\u0000-\u001f]/.test(filename) || filename.startsWith(".")) {
    throw new Error("Use a log file name without folders, colons, or control characters.");
  }
  return {
    ...defaultLogSettings(),
    mode: fields.get("logMode") === "screen" ? "screen" : "raw",
    filename,
    startOnConnect: fields.has("logStartOnConnect"),
    timestamp: fields.has("logTimestamp"),
    midnightRollover: fields.has("logMidnightRollover"),
    uniqueName: fields.has("logUniqueName"),
    append: fields.has("logAppend"),
  };
}

form.addEventListener("submit", async (event) => {
  event.preventDefault();
  const fields = new FormData(form);
  const value = (key: string) => String(fields.get(key) ?? "").trim();
  const number = (key: string) => value(key) ? Number(value(key)) : null;
  let terminal: Endpoint["terminal"];
  let logon: LogonActions;
  let logging: LogSettings;
  try {
    terminal = readTerminalPreferences(Object.fromEntries(Object.entries(terminalFields).map(([key, name]) => [key, value(name)])));
    logon = readLogonFields(fields);
    logging = readLoggingFields(fields);
  } catch (error) {
    formError.textContent = errorMessage(error);
    formError.hidden = false;
    return;
  }
  const quick = dialogMode === "quick";
  const kind = element<HTMLSelectElement>("protocol").value as SessionKind;
  const protocol = (quick ? kind : element<HTMLSelectElement>("device-protocol").value) as SessionKind;
  const usesVaultLogin = savedLoginEnabled(dialogMode, protocolInfo(protocol)?.vault === true);
  const endpoint: Endpoint = {
    host: value("host"),
    username: value("username"),
    port: number("port"),
    terminal,
    logon,
    logging,
    credentialId: usesVaultLogin ? value("credentialId") || null : null,
    options: {
      identityFile: value("identityFile"), certificateFile: value("certificateFile"), jumpHost: value("jumpHost"),
      keepAlive: number("keepAlive"), socksPort: number("socksPort"),
      compression: fields.has("compression"), forwardAgent: fields.has("forwardAgent"), forwardX11: fields.has("forwardX11"),
      keyExchange: value("keyExchange") as KeyExchangePolicy,
      hostKeyPolicy: value("hostKeyPolicy") as KeyExchangePolicy,
      tcpForward: forwardDirection.value ? {
        direction: forwardDirection.value === "remote" ? "remote" : "local", targetHost: value("forwardHost"),
        listenPort: Number(value("listenPort")), targetPort: Number(value("targetPort")),
      } : null,
    },
  };
  if (quick && availableSessionSlots() < 1) {
    formError.textContent = "Close a session before connecting.";
    formError.hidden = false;
    return;
  }
  if (quick && !quickSave.checked) {
    dialog.close();
    openSession(endpoint, endpoint.host || "SSH session", kind);
    return;
  }

  submit.disabled = true;
  formError.hidden = true;
  try {
    if (dialogMode === "defaults") {
      const { username, port, options, terminal } = await desktop.validateEndpoint({ ...endpoint, host: "localhost" });
      const next = { username, port, options, terminal };
      localStorage.setItem(keys.defaults, JSON.stringify(next));
      noteWorkspaceSettingChanged();
      connectionDefaults = next;
      if (form.dataset.host === "pane") defaultsStatus.textContent = "Connection defaults saved.";
      else dialog.close();
      message("Connection defaults saved.");
      return;
    }
    const saved = await desktop.saveProfile(editing?.id ?? null, {
      ...endpoint, name: value("name"), group: value("group"), description: value("description"), protocol,
    });
    setProfiles(saved);
    dialog.close();
    renderDevices();
    const added = saved.at(-1);
    if (quick && added) openSession(added, added.name, kind);
  } catch (error) {
    formError.textContent = errorMessage(error);
    formError.hidden = false;
  } finally {
    submit.disabled = false;
  }
});

let removingProfile: Profile | null = null;

function confirmRemoveProfile(profile: Profile) {
  removingProfile = profile;
  element("remove-description").textContent = `Remove ${profile.name} from the device library?`;
  removeDialog.showModal();
  element("remove-cancel").focus();
}

element("delete-device").addEventListener("click", () => {
  if (editing) confirmRemoveProfile(editing);
});
element("remove-cancel").addEventListener("click", () => {
  if (!removeConfirm.disabled) removeDialog.close();
});
removeConfirm.addEventListener("click", async () => {
  if (!removingProfile || removeConfirm.disabled) return;
  const profile = removingProfile;
  removeConfirm.disabled = true;
  try {
    setProfiles(await desktop.deleteProfile(profile.id));
    savedSessions.setKeywordChoice(`device:${profile.id}`, undefined);
    removeDialog.close();
    if (dialog.open) dialog.close();
    renderDevices();
  } catch (error) {
    removeDialog.close();
    if (dialog.open) {
      formError.textContent = errorMessage(error);
      formError.hidden = false;
    } else {
      message(errorMessage(error));
    }
  } finally {
    removeConfirm.disabled = false;
  }
});

const systemTheme = matchMedia("(prefers-color-scheme: dark)");

/** Tokens and base mode for the currently selected app theme. */
function currentAppearanceTheme(): { tokens: AppearanceTokens; base: ResolvedAppearance } {
  if (appThemeId === "terminal") {
    const scheme = resolveSchemeWithCustom(customSchemes, storedScheme(settings.theme), systemTheme.matches);
    return { tokens: chromeTokensForScheme(scheme), base: chromeBaseForScheme(scheme) };
  }
  const theme = resolveAppTheme(appThemeId, systemTheme.matches);
  return { tokens: theme.tokens, base: theme.base };
}

/** Apply the resolved theme and accent tokens, colour scheme, and theme-colour meta tag. */
function terminalBackground(): TerminalBackground {
  return normalizeTerminalBackground({
    opacity: settings.backgroundOpacity,
    blur: settings.backgroundBlur,
    dim: settings.backgroundDim,
    fit: parseBackgroundFit(settings.backgroundFit),
    image: parseBackgroundImage(settings.backgroundImage),
  });
}

/** Desktop windows can only be truly transparent on Windows without private APIs. */
function supportsDesktopTransparency(): boolean {
  return desktop.isDesktop() && /Windows/i.test(navigator.userAgent);
}

function applyAppearance(): void {
  const { tokens: themeTokens, base } = currentAppearanceTheme();
  const tokens = withAccent(themeTokens, accentColor);
  const root = document.documentElement;
  root.dataset.theme = base;
  root.style.colorScheme = base;
  for (const [name, value] of Object.entries(tokens)) root.style.setProperty(name, value);
  const meta = document.querySelector<HTMLMetaElement>('meta[name="theme-color"]');
  if (meta) meta.content = tokens["--bg"];
  const translucent = isTranslucent(terminalBackground()) && supportsDesktopTransparency();
  root.classList.toggle("terminal-translucent", translucent);
  void desktop.setWindowAppearance(base, tokens["--bg"], translucent).catch(() => {});
  const warning = accentContrastWarning(accentColor, tokens);
  const warningEl = document.getElementById("appearance-accent-warning");
  if (warningEl) {
    warningEl.hidden = !warning;
    warningEl.textContent = warning ?? "";
  }
}
applyAppearance();

/** Apply UI font size, line height, and density to the root element. */
function applyUiAppearance(): void {
  const root = document.documentElement;
  root.style.setProperty("--ui-font-size", `${uiAppearance.fontSize}px`);
  root.style.setProperty("--ui-line-height", String(uiAppearance.lineHeight));
  root.dataset.density = uiAppearance.density;
}
applyUiAppearance();

/** A stored scheme id, falling back to the default when the value is unknown. */
function storedScheme(id: string | null | undefined): string {
  return id && isKnownScheme(id, customSchemes) ? id : "dark";
}

/** The legibility floor as an xterm contrast ratio; 0 disables enforcement. */
function contrastFloor(value: number | undefined): number {
  return value === 4.5 || value === 7 ? value : DEFAULT_MINIMUM_CONTRAST_RATIO;
}

function terminalOptions(endpoint: Endpoint | null) {
  const prefs = endpoint?.terminal;
  const scheme = storedScheme(prefs?.theme ?? settings.theme);
  const background = terminalBackground();
  const baseTheme = resolveSchemeWithCustom(customSchemes, scheme, systemTheme.matches).theme;
  const alpha = effectiveThemeAlpha(background);
  const baseColour = String(baseTheme.background ?? "#0b111a");
  const theme = alpha < 1
    ? { ...baseTheme, background: backgroundWithAlpha(baseColour, alpha) }
    : baseTheme;
  return {
    theme,
    allowTransparency: true,
    fontSize: prefs?.fontSize ?? settings.fontSize,
    scrollback: prefs?.scrollback ?? settings.scrollback,
    cursorStyle: prefs?.cursor ?? parseCursorStyle(settings.cursorStyle),
    cursorBlink: prefs?.cursorBlink ?? settings.cursorBlink ?? DEFAULT_TERMINAL_APPEARANCE.cursorBlink,
    cursorWidth: clampCursorWidth(prefs?.cursorWidth ?? settings.cursorWidth),
    cursorInactiveStyle: parseCursorInactiveStyle(prefs?.cursorInactive ?? settings.cursorInactiveStyle),
    fontFamily: terminalFontFamily(prefs?.fontFamily ?? settings.fontFamily, settings.bundledFont !== false),
    fontWeight: clampFontWeight(prefs?.fontWeight ?? settings.fontWeight),
    fontWeightBold: clampFontWeightBold(prefs?.fontWeightBold ?? settings.fontWeightBold),
    lineHeight: clampLineHeight(prefs?.lineHeight ?? settings.lineHeight),
    letterSpacing: clampLetterSpacing(prefs?.letterSpacing ?? settings.letterSpacing),
    minimumContrastRatio: effectiveContrastFloor(
      contrastFloor(prefs?.minimumContrastRatio ?? settings.minimumContrastRatio),
      background,
    ),
    drawBoldTextInBrightColors: settings.brightBold ?? DEFAULT_BRIGHT_BOLD,
  } as const;
}

function terminalSize(session: Session) {
  return { cols: session.terminal.cols, rows: session.terminal.rows };
}

/** Send one negotiated cipher update to the readiness dashboard by saved device ID, never by label. */
function observeCipher(session: Session, cipher: SessionCipher): void {
  if (!session.endpoint) return;
  if (!session.id) {
    // The channel can deliver the first cipher event before startSession resolves.
    session.pendingCiphers.push(cipher);
    return;
  }
  readiness.observe(session.id, session.profileId, session.name, session.endpoint, cipher);
}

/** Extra badge-tooltip lines the negotiated cipher alone cannot show. */
function cipherNotes(session: Session): string[] {
  const notes: string[] = [];
  if (session.endpoint?.options?.jumpHost?.trim()) {
    notes.push(
      "Jump chain: Unverified — this session connects through a jump host; the jump hop's cryptographic algorithms are not reported here.",
    );
  }
  if (session.rekeyCount > 0) {
    notes.push(
      `Rekey count: ${session.rekeyCount} ${session.rekeyCount === 1 ? "rekey" : "rekeys"} since the connection opened (subsequent cipher updates).`,
    );
  }
  return notes;
}

function renderSessionStatus() {
  const count = sessions.filter((session) => session.state === "open").length;
  element("session-count").textContent = `${count} open ${count === 1 ? "session" : "sessions"}`;
  statusDot.dataset.state = active?.state ?? "ready";
  status.textContent = active
    ? `${active.detail} · ${destination(active)}`
    : "Ready";
  status.title = status.textContent;
  const cipher = active ? describeCipher(active.kind, active.cipher) : null;
  cipherBadge.hidden = !cipher;
  if (active && cipher) {
    const detail = [cipher.detail, ...cipherNotes(active)].join("\n");
    cipherGlyph.innerHTML = icon(cipher.state === "none" ? "unlock" : "lock");
    cipherLabel.textContent = cipher.label;
    cipherSafety.hidden = !cipher.postQuantum;
    cipherBadge.dataset.cipher = cipher.state;
    cipherBadge.dataset.postQuantum = String(cipher.postQuantum);
    cipherBadge.title = detail;
    cipherBadge.setAttribute("aria-label", `${cipher.label} hash algorithm${cipher.postQuantum ? ", post-quantum key exchange" : ""}. ${detail.replace(/\n+/g, ". ")}`);
  }
  sessionAction.hidden = !active || active.state === "starting" || active.state === "stopping";
  sessionAction.textContent = active?.state === "ended" ? "Reconnect" : "Disconnect";
  manualConnect.hidden = !active?.usingVault || active.state !== "ended";
  logToggle.disabled = active?.state !== "open" || active.logPending;
  logToggle.textContent = active?.logging ? "Stop session log" : "Start session log";
  logPathButton.hidden = !active?.logPath;
  logPathButton.textContent = active?.logging ? "Recording · Log file" : "Log file";
  element<HTMLButtonElement>("export-transcript").disabled = !active;
  element<HTMLButtonElement>("print-transcript").disabled = !active;
  element<HTMLButtonElement>("terminal-find").disabled = !active;
  element<HTMLButtonElement>("terminal-hex").disabled = !active;
  element<HTMLButtonElement>("compose-terminal").disabled = active?.state !== "open";
}

function renderSessions() {
  element("tab-bar").hidden = sessions.length === 0;
  element("welcome").hidden = sessions.length > 0;
  if (!sessions.length) findBar.hidden = true;
  panes.dataset.layout = layout;
  tabs.replaceChildren();
  for (const session of sessions) {
    const selected = session === active;
    session.pane.hidden = layout === "tabs" && !selected;
    session.pane.classList.toggle("selected", selected);
    const liveAgent = session.agentOwnerLabel && (session.state === "starting" || session.state === "open")
      ? session.agentOwnerLabel
      : null;
    const title = session.kind === "sftp" ? `SFTP · ${session.name}` : session.name;
    const paneLabel = session.pane.querySelector<HTMLElement>(".tile-label")!;
    paneLabel.replaceChildren(document.createTextNode(title));
    paneLabel.title = liveAgent ? `Opened by ${liveAgent} through MCP` : "";
    if (liveAgent) {
      const paneBadge = make("span", "tab-agent-badge", "Agent");
      paneBadge.title = `Opened by ${liveAgent} through MCP`;
      paneLabel.append(" ", paneBadge);
    }
    const tab = make("div", `tab${selected ? " selected" : ""}`);
    const select = make("button", "tab-select");
    select.type = "button";
    select.title = `${sessionKinds[session.kind]} · ${destination(session)}${liveAgent ? ` · Opened by ${liveAgent} through MCP` : ""}`;
    select.setAttribute("aria-pressed", String(selected));
    const marker = make("span", "tab-marker");
    marker.dataset.state = session.state;
    select.append(marker, make("span", "tab-name", title));
    if (liveAgent) {
      const tabBadge = make("span", "tab-agent-badge", "Agent");
      tabBadge.title = `Opened by ${liveAgent} through MCP`;
      select.append(tabBadge);
    }
    select.addEventListener("click", () => selectSession(session));
    const close = iconButton("icon-button tab-close", "close", `Close ${session.name}`);
    close.addEventListener("click", () => void removeSession(session));
    bindContextMenu(tab, select, (event, anchor) => showSessionMenu(event, anchor, session));
    tab.append(select, close);
    tabs.append(tab);
  }
  renderSessionStatus();
  if (manager.open) renderSessionManager();
  rememberOpenDevices();
  transferPanel?.onSessionChange();
}

function rememberOpenDevices() {
  if (!deviceRestoreReady || !settings.reopenDevices) return;
  const entries: ReopenDevice[] = [];
  for (const session of sessions) {
    const { profileId, kind, state } = session;
    if (session.agentRequestId) continue;
    if (profileId && (kind === "ssh" || kind === "sftp") && (state === "starting" || state === "open")) {
      entries.push({ id: profileId, kind, useVault: session.usingVault });
    }
  }
  try {
    localStorage.setItem(keys.reopen, JSON.stringify(entries));
  } catch {
    message("Could not save startup tabs in local storage.");
  }
}

function restoreOpenDevices() {
  const startup = snapshots.find((snapshot) => snapshot.startup);
  if (startup && desktop.isDesktop()) {
    openSnapshot(startup);
  } else if (settings.reopenDevices && desktop.isDesktop()) {
    const stored = readStored<ReopenDevice[]>(keys.reopen, []);
    const entries = Array.isArray(stored) ? stored : [];
    const saved = new Map(profiles.map((profile) => [profile.id, profile]));
    for (const entry of entries.slice(0, 16)) {
      const profile = saved.get(entry?.id);
      if (profile && (entry.kind === "ssh" || entry.kind === "sftp")) {
        openSession(profile, profile.name, entry.kind, null, entry.useVault ?? true);
      }
    }
  }
  deviceRestoreReady = desktop.isDesktop();
  rememberOpenDevices();
}

function selectSession(session: Session, focus = true) {
  if (active !== session) {
    active?.find.clearDecorations();
    active = session;
    renderSessions();
    agentDock.tabChanged();
    transferPanel?.onSessionChange();
    if (!findBar.hidden) findInTerminal();
  }
  fitTerminals(focus);
}

function fitTerminals(focus = false) {
  for (const session of sessions) {
    if (session.pane.hidden) continue;
    const { columns, rows } = session.endpoint?.terminal ?? {};
    if (columns == null && rows == null) {
      resizeSessionTerminal(session, () => session.fit.fit());
    } else {
      const fitted = session.fit.proposeDimensions();
      const nextCols = columns ?? (fitted ? Math.min(fitted.cols, 1000) : session.terminal.cols);
      const nextRows = rows ?? (fitted ? Math.min(fitted.rows, 500) : session.terminal.rows);
      if (Number.isInteger(nextCols) && Number.isInteger(nextRows)
        && (nextCols !== session.terminal.cols || nextRows !== session.terminal.rows)) {
        resizeSessionTerminal(session, () => session.terminal.resize(nextCols, nextRows));
      }
    }
  }
  if (focus) active?.terminal.focus();
}

/** How long the terminal size must hold still before the PTY is resized. */
const RESIZE_SETTLE_MS = 90;

/**
 * Resize a terminal locally. The PTY resize and ConPTY alignment wait for the
 * size to settle, so a window drag cannot feed ConPTY every intermediate
 * frame: it would drop rows from its screen and its repaints would race the
 * local reflow, leaving blank gaps in the terminal.
 */
function resizeSessionTerminal(session: Session, resize: () => void) {
  const cols = session.terminal.cols;
  const rows = session.terminal.rows;
  // Anchor once per drag so the top line is compared with where the drag began.
  const guard = session.resizeGuard ?? beginConptyResize(session.terminal);
  resize();
  if (session.terminal.cols === cols && session.terminal.rows === rows) return;
  session.resizeGuard = guard;
  if (session.resizeTimer !== null) clearTimeout(session.resizeTimer);
  session.resizeTimer = window.setTimeout(() => settleSessionResize(session), RESIZE_SETTLE_MS);
}

/** Realign xterm.js with ConPTY once the drag ends, then tell the PTY its new size. */
function settleSessionResize(session: Session) {
  session.resizeTimer = null;
  const guard = session.resizeGuard;
  session.resizeGuard = null;
  if (session.removed || !session.id) return;
  finishConptyResize(
    session.terminal,
    guard,
    session.highlight.atBoundary() ? (data) => session.terminal.write(data) : null,
  );
  void syncSessionSize(session);
}

/** Send the terminal's current size to the PTY when it differs from the last size sent. */
function syncSessionSize(session: Session): Promise<void> {
  const id = session.id;
  if (!id || session.removed) return Promise.resolve();
  const size = terminalSize(session);
  if (session.sentCols === size.cols && session.sentRows === size.rows) return Promise.resolve();
  return desktop.resizeSession(id, size).then(() => {
    session.sentCols = size.cols;
    session.sentRows = size.rows;
  }).catch((error: unknown) => {
    if (session.state === "open" && !session.removed) {
      session.detail = errorMessage(error);
      renderSessionStatus();
    }
  });
}

function queueInput(session: Session, bytes: Uint8Array) {
  if (session.removed) return;
  if (!session.id) {
    // The PTY can ask the terminal questions before the backend returns the
    // session id — for example ConPTY's startup cursor-position query
    // (`ESC [ 6 n`). Hold the reply so it is delivered once the session opens;
    // dropping it stalls the PTY and it never prints anything.
    if (session.state === "starting") session.pendingInput.push(bytes);
    return;
  }
  if (session.state !== "open") return;
  const id = session.id;
  session.inputQueue = session.inputQueue.then(async () => {
    for (let offset = 0; offset < bytes.length && session.state === "open"; offset += 8192) {
      await desktop.writeSession(id, bytes.subarray(offset, offset + 8192));
    }
  }).catch((error: unknown) => {
    if (session.state === "open") {
      session.detail = errorMessage(error);
      renderSessionStatus();
    }
  });
}

function startLogon(session: Session, actions: LogonActions) {
  const send = (text: string) => queueInput(session, new TextEncoder().encode(text));
  const sendInitial = () => {
    const command = actions.initialCommand.trim();
    if (command) send(`${command.replace(/\r?\n$/, "")}\r`);
  };
  if (actions.sendInitialCarriageReturn) send("\r");
  if (!actions.expectSend.length) {
    if (actions.initialCommand.trim()) session.pendingInitial = sendInitial;
    return;
  }
  let stepIndex = 0;
  const runner = new LogonRunner(actions.expectSend, {
    onSend: (text) => {
      void desktop.logUiDebug("logon", `step ${stepIndex} matched`);
      stepIndex += 1;
      send(text);
    },
    onTimeout: (step, index) => {
      void desktop.logUiDebug("logon", `step ${index} timed out`);
      session.terminal.writeln(`\r\n[Sungrazer SSH] Logon automation timed out waiting for "${step.expect}".`);
    },
    onDone: () => {
      session.logonRunner = null;
      sendInitial();
    },
  });
  session.logonRunner = runner;
  runner.start();
}

async function beginLogging(session: Session) {
  if (!session.id || session.logging || session.logPending) return;
  session.logPending = true;
  renderSessionStatus();
  try {
    const path = await desktop.setLogging(session.id, true, session.logSettings);
    if (session.state !== "open" || session.removed) return;
    session.logging = Boolean(path);
    if (path) session.logPath = path;
  } catch (error) {
    session.terminal.writeln(`\r\n[Sungrazer SSH] ${errorMessage(error)}`);
  } finally {
    session.logPending = false;
    renderSessionStatus();
  }
}

function promptUsername(host: string, canRemember: boolean): Promise<{ username: string; remember: boolean } | null> {
  const dialog = element<HTMLDialogElement>("username-prompt");
  const form = element<HTMLFormElement>("username-prompt-form");
  const input = element<HTMLInputElement>("username-prompt-value");
  const hint = element("username-prompt-hint");
  const error = element("username-prompt-error");
  const rememberField = element("username-prompt-remember-field");
  const remember = element<HTMLInputElement>("username-prompt-remember");
  hint.textContent = `Enter the SSH username for ${host}. OpenSSH would otherwise try this computer's account.`;
  input.value = "";
  error.hidden = true;
  remember.checked = false;
  rememberField.hidden = !canRemember;
  return new Promise((resolve) => {
    const finish = (value: { username: string; remember: boolean } | null) => {
      form.removeEventListener("submit", submit);
      dialog.removeEventListener("close", dismissed);
      if (dialog.open) dialog.close();
      resolve(value);
    };
    const submit = (event: Event) => {
      event.preventDefault();
      const value = input.value.trim();
      if (!value) {
        error.textContent = "Enter a username.";
        error.hidden = false;
        input.focus();
        return;
      }
      if (!/^[A-Za-z0-9_.@][A-Za-z0-9_.@-]{0,127}$/.test(value)) {
        error.textContent = "Use letters, digits, and _ . @ - only, not starting with a dash (up to 128).";
        error.hidden = false;
        input.focus();
        return;
      }
      finish({ username: value, remember: canRemember && remember.checked });
    };
    const dismissed = () => finish(null);
    form.addEventListener("submit", submit);
    dialog.addEventListener("close", dismissed);
    dialog.showModal();
    input.focus();
  });
}

/// Saves a username to a device so future connections skip the prompt.
function rememberUsername(profile: Profile, username: string): Promise<void> {
  const { id, ...fields } = profile;
  return desktop.saveProfile(id, { ...fields, username }).then((saved) => {
    setProfiles(saved);
    renderDevices();
  }).catch((error: unknown) => {
    message(`Could not save the username: ${errorMessage(error)}`);
  });
}

// ---- Session sign-in prompts ---------------------------------------------

const sessionLoginQueue: SessionAuthPrompt[] = [];
let sessionLoginBusy = false;

function promptSessionLogin(prompt: SessionAuthPrompt): Promise<{ answer: string; remember: boolean; save: boolean } | null> {
  const dialog = element<HTMLDialogElement>("session-login-dialog");
  const form = element<HTMLFormElement>("session-login-form");
  const title = element("session-login-title");
  const promptText = element("session-login-prompt");
  const inputLabel = element("session-login-input-label");
  const input = element<HTMLInputElement>("session-login-input");
  const rememberField = element("session-login-remember-field");
  const remember = element<HTMLInputElement>("session-login-remember");
  const saveField = element("session-login-save-field");
  const save = element<HTMLInputElement>("session-login-save");
  const saveLabel = element("session-login-save-label");
  const hint = element("session-login-hint");
  const error = element("session-login-error");
  const cancel = element<HTMLButtonElement>("session-login-cancel");
  title.textContent = sessionLoginTitle(prompt.host);
  promptText.textContent = prompt.prompt;
  input.type = prompt.secret ? "password" : "text";
  const label = sessionLoginInputLabel(prompt.secret);
  inputLabel.textContent = label;
  input.setAttribute("aria-label", label);
  const savedProfile = Boolean(prompt.profileId);
  saveLabel.textContent = sessionLoginSaveLabel(savedProfile);
  hint.textContent = sessionLoginHint(prompt.rememberable, prompt.savable, savedProfile);
  remember.checked = false;
  save.checked = false;
  rememberField.hidden = !prompt.rememberable;
  saveField.hidden = !prompt.savable;
  error.hidden = true;
  error.textContent = "";
  input.value = "";
  return new Promise((resolve) => {
    const finish = (value: { answer: string; remember: boolean; save: boolean } | null) => {
      form.removeEventListener("submit", submit);
      cancel.removeEventListener("click", cancelled);
      dialog.removeEventListener("cancel", cancelDialog);
      dialog.removeEventListener("close", dismissed);
      if (dialog.open) dialog.close();
      input.value = "";
      resolve(value);
    };
    const submit = (event: Event) => {
      event.preventDefault();
      const problem = loginAnswerError(input.value);
      if (problem) {
        error.textContent = problem;
        error.hidden = false;
        input.focus();
        return;
      }
      finish({
        answer: input.value,
        remember: remember.checked && prompt.rememberable,
        save: save.checked && prompt.savable,
      });
    };
    const cancelled = () => finish(null);
    const cancelDialog = (event: Event) => {
      event.preventDefault();
      finish(null);
    };
    const dismissed = () => finish(null);
    form.addEventListener("submit", submit);
    cancel.addEventListener("click", cancelled);
    dialog.addEventListener("cancel", cancelDialog);
    dialog.addEventListener("close", dismissed);
    dialog.showModal();
    input.focus();
    if (input.value) input.select();
  });
}

async function saveSessionLoginFromPrompt(prompt: SessionAuthPrompt, password: string): Promise<void> {
  const deviceName = profiles.find((profile) => profile.id === prompt.profileId)?.name ?? null;
  try {
    const saved = await desktop.saveSessionLogin({
      profileId: prompt.profileId,
      name: suggestedLoginName(deviceName, prompt.username, prompt.host),
      username: prompt.username,
      password,
    });
    setProfiles(saved.profiles);
    // A tab for this device can reconnect through the saved login too.
    if (prompt.profileId) {
      let rebound = false;
      for (const session of sessions) {
        if (session.removed) continue;
        if (bindSavedLoginSession(session, prompt.profileId, saved.credentialId)) rebound = true;
      }
      // Refresh the reconnect action and the startup-tab binding.
      if (rebound) renderSessions();
    }
    renderDevices();
    message(`Saved to Saved logins as "${saved.name}".`);
  } catch (error) {
    message(`Could not save the login: ${errorMessage(error)}`);
  }
}

async function runSessionLoginQueue(): Promise<void> {
  if (sessionLoginBusy) return;
  sessionLoginBusy = true;
  try {
    while (sessionLoginQueue.length) {
      const prompt = sessionLoginQueue.shift();
      if (!prompt) continue;
      const result = await promptSessionLogin(prompt).catch(() => null);
      if (!result) {
        await desktop.answerSessionPrompt(prompt.id, null, false).catch(() => {});
        continue;
      }
      let answered = true;
      await desktop.answerSessionPrompt(prompt.id, result.answer, result.remember).catch(() => {
        answered = false;
      });
      if (!answered) {
        await desktop.answerSessionPrompt(prompt.id, null, false).catch(() => {});
        message("The sign-in response could not be sent. The sign-in was cancelled.");
        continue;
      }
      if (result.save) await saveSessionLoginFromPrompt(prompt, result.answer);
    }
  } finally {
    sessionLoginBusy = false;
  }
}

function enqueueSessionLogin(prompt: SessionAuthPrompt): void {
  sessionLoginQueue.push(prompt);
  void runSessionLoginQueue();
}

function openSession(
  endpoint: Endpoint | null,
  name: string,
  kind: SessionKind = "ssh",
  serial: SerialOptions | null = null,
  useVault = true,
  loginMemory: string = crypto.randomUUID(),
  agent: AgentOpen | null = null,
) {
  if (agent && canceledAgentRequests.has(agent.requestId)) {
    canceledAgentRequests.delete(agent.requestId);
    void desktop.agentOpenFailed(agent.requestId).catch(() => {});
    return;
  }
  if (endpoint && "id" in endpoint && typeof endpoint.id === "string" && !endpoint.username.trim()) {
    const id = endpoint.id;
    const current = profiles.find((profile) => profile.id === id);
    if (current?.username) endpoint = { ...endpoint, username: current.username };
  }
  const usingVault = useVault && Boolean(endpoint?.credentialId);
  if (endpoint && !usingVault && (kind === "ssh" || kind === "sftp") && !endpoint.username.trim()) {
    const device =
      "id" in endpoint && typeof endpoint.id === "string" ? (endpoint as unknown as Profile) : null;
    void promptUsername(endpoint.host, device !== null).then((choice) => {
      if (!choice) {
        if (agent) {
          canceledAgentRequests.delete(agent.requestId);
          void desktop.agentOpenFailed(agent.requestId).catch(() => {});
        }
        return;
      }
      const connect = () =>
        openSession({ ...endpoint, username: choice.username }, name, kind, serial, useVault, loginMemory, agent);
      if (device && choice.remember) {
        void rememberUsername(device, choice.username).then(connect);
      } else {
        connect();
      }
    });
    return;
  }
  const authSource = usingVault ? "saved" : endpoint?.options?.identityFile ? "key" : "manual";
  void desktop.logUiDebug("session", `connect request kind=${kind} host=${endpoint?.host || "none"} auth=${authSource}`);
  const { columns, rows } = endpoint?.terminal ?? {};
  const terminal = new Terminal({
    ...terminalOptions(endpoint),
    cols: columns ?? 80,
    rows: rows ?? 24,
    ...(windowsPty && sessionUsesConpty(kind) ? { windowsPty } : {}),
    allowProposedApi: true, // xterm's search addon uses terminal decorations.
  });
  const fit = new FitAddon();
  const find = new SearchAddon();
  terminal.loadAddon(fit);
  terminal.loadAddon(find);
  terminal.loadAddon(new Unicode11Addon());
  terminal.unicode.activeVersion = settings.unicode11 === false ? "6" : "11";
  // Keep URLs received from SSH hosts as terminal text.
  terminal.parser.registerOscHandler(8, () => true);
  const pane = make("div", "terminal-pane");
  const paneLabel = make("button", "tile-label", kind === "sftp" ? `SFTP · ${name}` : name);
  paneLabel.type = "button";
  const surface = make("div", "terminal-content");
  surface.classList.toggle("fixed-terminal-grid", columns != null || rows != null);
  surface.classList.toggle("fixed-terminal-width", columns != null);
  surface.style.setProperty("--terminal-padding", `${sessionPadding(endpoint)}px`);
  pane.append(paneLabel, surface);
  panes.append(pane);
  const profileId = endpoint && "id" in endpoint && typeof endpoint.id === "string" ? endpoint.id : null;
  const session: Session = {
    endpoint, name, originalName: name, kind, serial, pane, terminal, fit, find, webgl: null, ligatures: null, state: "starting", detail: `Starting ${sessionKinds[kind]}`,
    id: null, removed: false, inputQueue: Promise.resolve(), pendingInput: [], logging: false, logPath: null, logPending: false,
    cipher: null,
    rekeyCount: 0,
    pendingCiphers: [],
    logSettings: endpoint?.logging ?? defaultLogSettings(),
    received: new Uint8Array(), receivedTotal: 0, inputHistory: [],
    profileId,
    usingVault: useVault && Boolean(endpoint?.credentialId),
    loginMemory,
    highlight: sessionHighlighter(profileId, profileGroups,
      (id, group) => savedSessions.effectiveKeywords(id, group), choice => keywords.rules(choice),
      kind === "local" ? undefined : () => keywords.sets),
    logonRunner: null, pendingInitial: null, pasteJob: null, decoder: new TextDecoder(),
    resizeGuard: null, resizeTimer: null, sentCols: null, sentRows: null,
    agentRequestId: agent?.requestId ?? null,
    agentOwnerLabel: agent?.ownerLabel ?? null,
  };
  paneLabel.addEventListener("click", () => selectSession(session));
  bindContextMenu(paneLabel, paneLabel, (event, anchor) => showSessionMenu(event, anchor, session));
  bindContextMenu(surface, surface, (event, anchor) => showTerminalMenu(event, anchor, session));
  surface.addEventListener("pointerdown", () => {
    if (session !== active) selectSession(session, false);
  });
  find.onDidChangeResults(({ resultIndex, resultCount }) => {
    if (active === session && !findBar.hidden) {
      findResult.textContent = resultIndex < 0 ? `${resultCount} matches` : `${resultIndex + 1} of ${resultCount}`;
    }
  });
  sessions.push(session);
  active?.find.clearDecorations();
  active = session;
  renderSessions();
  agentDock.tabChanged();
  terminal.open(surface);
  applyRendererAddons(session);
  applyTerminalBackdrop(pane);
  fitTerminals(true);
  if (!findBar.hidden) findInTerminal();
  terminal.onData((text) => {
    // Enter on a disconnected tab reconnects it, matching the Reconnect action.
    if (isReconnectOnEnter(session.state, text)) {
      queueMicrotask(() => {
        if (session !== active || session.removed || session.state !== "ended") return;
        reconnectSession(session);
      });
      return;
    }
    // Typing abandons a paced paste, so a long multiline paste can always be
    // stopped from the keyboard.
    cancelPasteJob(session);
    queueInput(session, new TextEncoder().encode(text));
  });
  terminal.onBinary((text) => queueInput(session, Uint8Array.from(text, (byte) => byte.charCodeAt(0))));
  // PTY resizes are sent by settleSessionResize(); see resizeSessionTerminal().

  if (session.usingVault) terminal.writeln("[Sungrazer SSH] Using a saved password. Verify the host key if prompted.");
  const startSize = terminalSize(session);
  session.sentCols = startSize.cols;
  session.sentRows = startSize.rows;
  void desktop.startSession(endpoint, kind, serial, session.usingVault, session.profileId, session.loginMemory, startSize, (event) => {
    if (session.removed) return;
    if (event.type === "output") {
      const bytes = Uint8Array.from(atob(event.data), (byte) => byte.charCodeAt(0));
      recordBytes(session, bytes);
      terminal.write(session.highlight.feed(bytes));
      const text = session.decoder.decode(bytes, { stream: true });
      if (text && session.logonRunner) session.logonRunner.feed(text);
      if (session.pendingInitial) {
        const start = session.pendingInitial;
        session.pendingInitial = null;
        start();
      }
    } else if (event.type === "logError") {
      session.logging = false;
      session.detail = event.message;
      if (active === session) renderSessionStatus();
    } else if (event.type === "cipher") {
      if (event.software) session.highlight.observeSoftware(event.software);
      if (session.cipher) session.rekeyCount += 1;
      session.cipher = event.cipher;
      observeCipher(session, event.cipher);
      if (active === session) renderSessionStatus();
    } else {
      endSession(session, session.state === "stopping"
        ? "Disconnected"
        : `Session ended (${event.status})`);
    }
  }, agent?.requestId ?? null).then((id) => {
    if (session.removed) {
      readiness.closeSession(id);
      void desktop.closeSession(id).catch((error: unknown) => console.error(error));
      return;
    }
    if (session.state === "ended") return;
    session.id = id;
    if (session.agentRequestId) agentSessionsById.set(id, session);
    session.state = "open";
    session.detail = kind === "local"
      ? "Local shell open"
      : `${sessionKinds[kind]} session open${session.agentOwnerLabel ? ` · Agent: ${session.agentOwnerLabel}` : ""}`;
    if (session.pendingCiphers.length) {
      const pending = session.pendingCiphers;
      session.pendingCiphers = [];
      for (const cipher of pending) observeCipher(session, cipher);
    }
    renderSessions();
    if (session.pendingInput.length) {
      const queued = session.pendingInput;
      session.pendingInput = [];
      for (const chunk of queued) queueInput(session, chunk);
    }
    void syncSessionSize(session);
    const logon = endpoint?.logon;
    const hasLogon = Boolean(logon && (logon.expectSend.length || logon.initialCommand || logon.sendInitialCarriageReturn));
    if (logon && hasLogon) {
      if (logon.enabled === false) {
        session.terminal.writeln("\r\n[Sungrazer SSH] Logon actions for this device are disabled. Review them in Edit device to enable automation.");
      } else {
        startLogon(session, logon);
      }
    }
    if (session.logSettings.startOnConnect) void beginLogging(session);
  }).catch((error: unknown) => {
    if (agent) void desktop.agentOpenFailed(agent.requestId).catch(() => {});
    if (!session.removed) endSession(session, errorMessage(error));
  });
}

function endSession(session: Session, detail: string) {
  if (session.state === "ended") return;
  const endedId = session.id;
  session.state = "ended";
  session.id = null;
  if (session.resizeTimer !== null) clearTimeout(session.resizeTimer);
  session.resizeTimer = null;
  session.resizeGuard = null;
  session.sentCols = null;
  session.sentRows = null;
  session.pendingInput = [];
  session.logging = false;
  session.logonRunner?.cancel();
  session.logonRunner = null;
  session.pendingInitial = null;
  cancelPasteJob(session);
  session.detail = detail;
  session.terminal.writeln(`\r\n[Sungrazer SSH] ${detail}`);
  renderSessions();
  if (endedId) {
    readiness.closeSession(endedId);
    agentDock.sessionEnded(endedId);
  }
  transferPanel?.onSessionChange();
}

async function disconnect(session: Session) {
  const id = session.id;
  if (!id) return;
  session.state = "stopping";
  session.detail = "Disconnecting";
  renderSessions();
  try {
    await desktop.closeSession(id);
    readiness.closeSession(id);
  } catch (error) {
    if (session.state === "stopping" && !session.removed) {
      session.state = "open";
      session.detail = errorMessage(error);
      renderSessions();
    }
  }
}

async function removeSession(session: Session, keepLoginMemory = false, closeBackend = true) {
  if (session.removed) return;
  session.removed = true;
  if (!keepLoginMemory) void desktop.forgetLoginMemory(session.loginMemory).catch(() => {});
  if (session.resizeTimer !== null) clearTimeout(session.resizeTimer);
  session.resizeTimer = null;
  session.resizeGuard = null;
  const removedId = session.id;
  session.id = null;
  for (const [id, entry] of agentSessionsById) {
    if (entry === session) agentSessionsById.delete(id);
  }
  cancelPasteJob(session);
  selectedSessions.delete(session);
  const index = sessions.indexOf(session);
  sessions.splice(index, 1);
  const activeChanged = active === session;
  if (active === session) active = sessions[Math.min(index, sessions.length - 1)] ?? null;
  session.terminal.dispose();
  session.pane.remove();
  renderSessions();
  if (activeChanged) agentDock.tabChanged();
  fitTerminals(!manager.open);
  if (active && !findBar.hidden) findInTerminal();
  if (removedId) {
    if (closeBackend) {
      try {
        await desktop.closeSession(removedId);
      } catch (error) {
        status.textContent = errorMessage(error);
      }
    }
    readiness.closeSession(removedId);
    agentDock.sessionEnded(removedId);
  }
}

function reconnectSession(session: Session, useVault = session.usingVault) {
  const { endpoint, name, kind, serial } = session;
  void removeSession(session, true);
  openSession(endpoint, name, kind, serial ?? null, useVault, session.loginMemory);
}

function changeLayout(next: Layout) {
  layout = next;
  layoutPicker.value = next;
  renderSessions();
  fitTerminals();
}
layoutPicker.addEventListener("change", () => changeLayout(layoutPicker.value as Layout));

const searchColors = {
  matchBackground: "#658756", matchOverviewRuler: "#598c60",
  activeMatchBackground: "#e5bb66", activeMatchColorOverviewRuler: "#e5bb66",
};

function findInTerminal(previous = false, incremental = false) {
  if (!active) return;
  if (!findTerm.value) {
    active.find.clearDecorations();
    findResult.textContent = "";
    return;
  }
  const options = { caseSensitive: findCase.checked, incremental, decorations: searchColors };
  const matched = previous
    ? active.find.findPrevious(findTerm.value, options)
    : active.find.findNext(findTerm.value, options);
  if (!matched) findResult.textContent = "No matches";
}

function showFind() {
  if (!active) return;
  findBar.hidden = false;
  const selection = active.terminal.getSelection();
  if (selection && !/[\r\n]/.test(selection)) findTerm.value = selection.slice(0, 200);
  findInTerminal(false, true);
  findTerm.focus();
  findTerm.select();
}

element("terminal-find").addEventListener("click", showFind);
findTerm.addEventListener("input", () => findInTerminal(false, true));
findCase.addEventListener("change", () => findInTerminal());
element("find-previous").addEventListener("click", () => findInTerminal(true));
findBar.addEventListener("submit", (event) => {
  event.preventDefault();
  findInTerminal();
});

function closeFind() {
  findBar.hidden = true;
  active?.find.clearDecorations();
  fitTerminals(true);
}
element("find-close").addEventListener("click", closeFind);

const pasteDialog = element<HTMLDialogElement>("paste-dialog");
const pasteText = element<HTMLTextAreaElement>("paste-text");
const historyPicker = element<HTMLSelectElement>("composer-history");
const rememberInput = element<HTMLInputElement>("remember-input");
const pasteSummary = element("paste-summary");
const pasteOptions = element("paste-options");
const pasteSkipConfirm = element<HTMLInputElement>("paste-skip-confirm");
const pasteDelayEnable = element<HTMLInputElement>("paste-delay-enable");
const pasteDelay = element<HTMLInputElement>("paste-delay");
const pasteCancelButton = pasteDialog.querySelector<HTMLButtonElement>('[data-dismiss="paste-dialog"]');
let pasteSession: Session | null = null;
let pasteMode = false;
let pendingClipboardCommand: { resolve: () => void; reject: (error: Error) => void } | null = null;
let pendingCredentialCommand: {
  resolve: () => void;
  reject: (error: Error) => void;
  send: () => Promise<void>;
} | null = null;

/** Multiline pastes are confirmed unless the operator turned the prompt off. */
function confirmMultilinePaste(): boolean {
  return settings.confirmMultilinePaste !== false;
}

function setConfirmMultilinePaste(value: boolean): void {
  if (confirmMultilinePaste() === value) return;
  settings = { ...settings, confirmMultilinePaste: value };
  localStorage.setItem(keys.settings, JSON.stringify(settings));
  noteWorkspaceSettingChanged();
  const toggle = element<HTMLInputElement>("confirm-multiline-paste");
  if (toggle) toggle.checked = value;
}

function refreshPasteSummary(): void {
  if (!pasteMode || !pasteSession) return;
  const text = pasteText.value;
  const lines = countPasteLines(text);
  const count = `${lines} ${lines === 1 ? "line" : "lines"} · ${text.length} characters.`;
  if (!pasteSession.terminal.modes.bracketedPasteMode) {
    pasteSummary.textContent = `${count} Each line runs when it is received.`;
    return;
  }
  pasteSummary.textContent = pasteDelayEnable.checked
    ? `${count} The application accepts bracketed paste, so a paced paste is sent line by line without bracketed framing.`
    : `${count} The application accepts bracketed paste, so the clipboard is sent as one block.`;
}

function reviewInput(session: Session, text = "", paste = false, commandName?: string) {
  pasteSession = session;
  pasteMode = paste;
  pasteText.readOnly = false;
  pasteText.value = text;
  element("paste-title").textContent = commandName ? `Review ${commandName}` : paste ? "Confirm multi-line paste" : "Compose terminal input";
  element("paste-confirm").textContent = paste ? "Paste" : "Send";
  element("paste-target").textContent = `Target: ${session.name} · ${destination(session)}`;
  rememberInput.checked = false;
  element("remember-input-label").hidden = paste;
  element("composer-history-label").hidden = paste || session.inputHistory.length === 0;
  historyPicker.replaceChildren(new Option("Choose recent input", ""), ...session.inputHistory.map((item, index) =>
    new Option(item.split(/\r?\n/, 1)[0].slice(0, 75) || `Entry ${index + 1}`, String(index)),
  ));
  // A paced paste is sent line by line, so it also drops the bracketed framing
  // an application asked for; the operator can still choose it here.
  pasteOptions.hidden = !paste;
  pasteSummary.hidden = !paste;
  pasteSkipConfirm.checked = false;
  pasteDelayEnable.checked = false;
  pasteDelayEnable.disabled = false;
  pasteDelay.value = "0";
  pasteDelay.disabled = true;
  refreshPasteSummary();
  pasteDialog.showModal();
  pasteText.focus();
}

/**
 * Confirm a command that pastes the local clipboard with the Send String \v
 * code. The dialog shows every destination and the clipboard snapshot before
 * any input is queued.
 */
function reviewClipboardCommand(targets: Session[], body: string, clipboardText: string): Promise<void> {
  if (pendingClipboardCommand) {
    pendingClipboardCommand.reject(new Error("Clipboard command replaced."));
    pendingClipboardCommand = null;
  }
  if (pendingCredentialCommand) {
    pendingCredentialCommand.reject(new Error("Credential command replaced."));
    pendingCredentialCommand = null;
  }
  if (pasteDialog.open) pasteDialog.close();
  pasteSession = null;
  pasteMode = false;
  pasteText.readOnly = true;
  element("paste-title").textContent = "Confirm clipboard command";
  element("paste-confirm").textContent = "Send";
  element("paste-target").textContent =
    `Target${targets.length === 1 ? "" : "s"}: ${targets.map((session) => `${session.name} · ${destination(session)}`).join("; ")}`;
  rememberInput.checked = false;
  element("remember-input-label").hidden = true;
  element("composer-history-label").hidden = true;
  pasteOptions.hidden = true;
  pasteSummary.hidden = true;
  pasteSkipConfirm.checked = false;
  pasteDelayEnable.checked = false;
  pasteDelayEnable.disabled = false;
  pasteDelay.value = "0";
  pasteDelay.disabled = true;
  pasteText.value = `Command: ${body}\n\nClipboard:\n${clipboardText}`;
  return new Promise((resolve, reject) => {
    pendingClipboardCommand = {
      resolve,
      reject,
    };
    pasteDialog.showModal();
    pasteCancelButton?.focus();
  });
}

function credentialFieldLabel(fields: CredentialFieldChoice): string {
  return CREDENTIAL_FIELD_CHOICES.find((choice) => choice.id === fields)?.label ?? fields;
}

function reviewCredentialCommand(
  session: Session,
  credential: { name: string; username: string },
  fields: CredentialFieldChoice,
  send: () => Promise<void>,
): Promise<void> {
  if (pendingCredentialCommand) {
    pendingCredentialCommand.reject(new Error("Credential command replaced."));
    pendingCredentialCommand = null;
  }
  if (pendingClipboardCommand) {
    pendingClipboardCommand.reject(new Error("Clipboard command replaced."));
    pendingClipboardCommand = null;
  }
  if (pasteDialog.open) pasteDialog.close();
  pasteSession = null;
  pasteMode = false;
  pasteText.readOnly = true;
  element("paste-title").textContent = "Confirm saved credentials";
  element("paste-confirm").textContent = "Send";
  element("paste-target").textContent = `Target: ${session.name} · ${destination(session)}`;
  rememberInput.checked = false;
  element("remember-input-label").hidden = true;
  element("composer-history-label").hidden = true;
  pasteOptions.hidden = true;
  pasteSummary.hidden = true;
  pasteSkipConfirm.checked = false;
  pasteDelayEnable.checked = false;
  pasteDelayEnable.disabled = false;
  pasteDelay.value = "0";
  pasteDelay.disabled = true;
  pasteText.value = `Saved login: ${credential.name}\nUsername: ${credential.username || "(not set)"}\nSend: ${credentialFieldLabel(fields)}\n\nPasswords come from the system credential store and are not shown here.`;
  return new Promise((resolve, reject) => {
    pendingCredentialCommand = { resolve, reject, send };
    pasteDialog.showModal();
    pasteCancelButton?.focus();
  });
}

pasteText.addEventListener("input", refreshPasteSummary);
pasteDelayEnable.addEventListener("change", () => {
  pasteDelay.disabled = !pasteDelayEnable.checked;
  refreshPasteSummary();
  if (!pasteDelay.disabled) {
    pasteDelay.focus();
    pasteDelay.select();
  }
});
historyPicker.addEventListener("change", () => {
  if (!pasteSession || historyPicker.value === "") return;
  pasteText.value = pasteSession.inputHistory[Number(historyPicker.value)] ?? "";
  pasteText.focus();
});
element("compose-terminal").addEventListener("click", () => {
  if (active?.state === "open") reviewInput(active);
});

function cancelPasteJob(session: Session): void {
  const job = session.pasteJob;
  if (!job) return;
  session.pasteJob = null;
  job.cancelled = true;
  if (job.timer) window.clearTimeout(job.timer);
  job.timer = 0;
}

/** Send clipboard text, one line per timer tick once a delay is set. */
function applyPaste(session: Session, text: string, delayMs: number): void {
  if (session.state !== "open" || session.removed || !text) return;
  cancelPasteJob(session);
  const chunks = splitPasteLines(text);
  // A paced paste is written line by line, which also bypasses bracketed paste;
  // the operator opted into that by setting a delay.
  const delay = clampPasteDelay(delayMs);
  if (!shouldPacePaste(chunks, delay)) {
    session.terminal.paste(text);
    return;
  }
  const job: PasteJob = { cancelled: false, timer: 0 };
  const encoder = new TextEncoder();
  const finish = () => {
    if (job.timer) window.clearTimeout(job.timer);
    job.timer = 0;
    if (session.pasteJob === job) session.pasteJob = null;
  };
  const step = () => {
    job.timer = 0;
    if (job.cancelled || session.removed || session.state !== "open") {
      finish();
      return;
    }
    const line = chunks.shift();
    if (line === undefined) {
      finish();
      return;
    }
    queueInput(session, encoder.encode(line));
    if (!chunks.length) {
      finish();
      return;
    }
    job.timer = window.setTimeout(step, delay);
  };
  session.pasteJob = job;
  step();
}

panes.addEventListener("paste", (event) => {
  const session = sessions.find((entry) => event.target instanceof Node && entry.pane.contains(event.target));
  if (!session || session.state !== "open") return;
  const text = event.clipboardData?.getData("text") ?? "";
  // A single-line paste is ordinary typing, and an unconfirmed paste stays with
  // xterm, which wraps and normalises the text itself.
  if (text && !hasLineBreak(text)) return;
  if (text && !confirmMultilinePaste()) return;
  // The Windows webview can fire a paste with no readable payload at all; the
  // text is then fetched from the clipboard instead of being pasted unconfirmed.
  event.preventDefault();
  event.stopImmediatePropagation();
  void pasteClipboard(session, text);
}, { capture: true });

/** Clipboard text: the backend first, then the webview's clipboard API. */
async function readClipboardText(): Promise<string | null> {
  try {
    const text = await desktop.readClipboard();
    if (text) return text;
  } catch {
    // Not the desktop app, or the platform has no backend reader.
  }
  try {
    return await navigator.clipboard.readText();
  } catch {
    return null;
  }
}

/**
 * Run the confirmed paste flow for clipboard text. `known` is the payload a
 * paste event carried, or empty when the webview delivered none.
 */
async function pasteClipboard(session: Session, known: string): Promise<void> {
  let text = known;
  if (!text) {
    const read = await readClipboardText();
    if (read === null) {
      message("Could not read the clipboard. Try Ctrl+V to paste.");
      return;
    }
    text = read;
  }
  if (!text || session.removed || session.state !== "open") return;
  // Confirmation covers every multiline paste. Bracketed paste only decides
  // whether the text can be paced line by line, which the dialog handles.
  if (needsPasteConfirmation(text, confirmMultilinePaste())) {
    reviewInput(session, text, true);
    return;
  }
  applyPaste(session, text, 0);
}

element("paste-confirm").addEventListener("click", () => {
  if (pendingClipboardCommand) {
    const pending = pendingClipboardCommand;
    pendingClipboardCommand = null;
    pasteText.readOnly = false;
    pasteText.value = "";
    pasteDialog.close();
    pending.resolve();
    return;
  }
  if (pendingCredentialCommand) {
    const pending = pendingCredentialCommand;
    pendingCredentialCommand = null;
    pasteText.readOnly = false;
    pasteText.value = "";
    pasteDialog.close();
    void pending.send().then(pending.resolve, pending.reject);
    return;
  }
  const session = pasteSession;
  const text = pasteText.value;
  const remember = rememberInput.checked;
  const paste = pasteMode;
  const skipPrompt = paste && pasteSkipConfirm.checked;
  const delay = paste && pasteDelayEnable.checked ? clampPasteDelay(pasteDelay.valueAsNumber) : 0;
  pasteDialog.close();
  if (session?.state === "open" && !session.removed) {
    if (remember && text.trim()) {
      session.inputHistory = [text, ...session.inputHistory.filter((entry) => entry !== text)].slice(0, 30);
    }
    if (paste) {
      if (skipPrompt) setConfirmMultilinePaste(false);
      applyPaste(session, text, delay);
    } else {
      session.terminal.paste(text);
    }
    session.terminal.focus();
  }
});
pasteDialog.addEventListener("close", () => {
  // A close() followed immediately by showModal() queues a stale close event
  // with the dialog already open again; keep the reopened dialog's state.
  if (pasteDialog.open) return;
  const pending = pendingClipboardCommand;
  const credential = pendingCredentialCommand;
  pendingClipboardCommand = null;
  pendingCredentialCommand = null;
  pasteText.readOnly = false;
  pasteText.value = "";
  pasteSession = null;
  pasteMode = false;
  if (pending) pending.reject(new Error("Clipboard command cancelled."));
  if (credential) credential.reject(new Error("Credential command cancelled."));
});
function cancelClipboardCommand(): void {
  const pending = pendingClipboardCommand;
  const credential = pendingCredentialCommand;
  if (!pending && !credential) return;
  pendingClipboardCommand = null;
  pendingCredentialCommand = null;
  pasteText.readOnly = false;
  pasteText.value = "";
  pasteSession = null;
  pasteMode = false;
  if (pending) pending.reject(new Error("Clipboard command cancelled."));
  if (credential) credential.reject(new Error("Credential command cancelled."));
}
pasteCancelButton?.addEventListener("click", cancelClipboardCommand);
pasteDialog.addEventListener("cancel", cancelClipboardCommand);

const renameTabDialog = element<HTMLDialogElement>("rename-tab-dialog");
const renameTabName = element<HTMLInputElement>("rename-tab-name");
const renameTabError = element("rename-tab-error");
let renamingTab: Session | null = null;

function renameTab(session: Session) {
  renamingTab = session;
  renameTabName.value = session.name;
  renameTabError.hidden = true;
  renameTabDialog.showModal();
  renameTabName.select();
}

element("rename-tab-form").addEventListener("submit", (event) => {
  event.preventDefault();
  if (!renamingTab || renamingTab.removed) {
    renameTabDialog.close();
    return;
  }
  const name = renameTabName.value.trim();
  if (!name || /\p{Cc}/u.test(name)) {
    renameTabError.textContent = "Enter a tab name without control characters.";
    renameTabError.hidden = false;
    return;
  }
  renamingTab.name = name;
  renameTabDialog.close();
  renderSessions();
});

function assertSessionReady(session: Session) {
  if (session.removed || session.state !== "open") throw new Error("This session is no longer open.");
}

function showSessionMenu(event: MouseEvent | KeyboardEvent, anchor: HTMLElement, session: Session) {
  const profile = profiles.find(({ id }) => id === session.profileId);
  const endpoint = session.endpoint;
  const reconnect = session.state === "ended";
  const edits: ContextAction[] = [
    { label: "Rename tab…", run: () => renameTab(session) },
    { label: "Reset tab name", disabled: session.name === session.originalName, run: () => {
      session.name = session.originalName;
      renderSessions();
    } },
  ];
  if (profile) edits.push({ label: "Edit saved session…", run: () => showDialog("device", profile) });
  else if (endpoint && !session.profileId) edits.push({
    label: "Save as session…", run: () => showDialog("device", null, "", { endpoint, name: session.name }),
  });
  openContextMenu(event, anchor, session.name, [
    [
      {
        label: reconnect ? "Reconnect" : "Disconnect",
        disabled: reconnect ? availableSessionSlots() < 1 : session.state !== "open",
        run: () => {
          if (session.removed) return;
          if (!reconnect && session.state === "open") return disconnect(session);
          if (!reconnect || session.state !== "ended") return;
          if (availableSessionSlots() < 1) throw new Error("Close a session before reconnecting.");
          reconnectSession(session);
        },
      },
      { label: "Clone session", disabled: availableSessionSlots() < 1, run: () => {
        if (session.removed || availableSessionSlots() < 1) return;
        openSession(endpoint, session.name, session.kind, session.serial ?? null, session.usingVault);
      } },
      ...(session.kind === "ssh" && endpoint ? [{ label: "Open SFTP", disabled: availableSessionSlots() < 1, run: () => {
        if (session.removed || availableSessionSlots() < 1) return;
        openSession(endpoint, session.name, "sftp", null, session.usingVault);
      } }] : []),
    ],
    edits,
    [
      { label: "Command Dock…", disabled: session.state !== "open", run: () => {
        assertSessionReady(session);
        selectSession(session);
        commandDock.open();
      } },
      { label: "Save transcript…", run: () => session.removed ? undefined : saveText("transcript", getTranscript(session.terminal)) },
    ],
    [
      { label: "Close tab", run: () => removeSession(session) },
      { label: "Close other tabs", disabled: selectTabsToClose(sessions, session, "others").length === 0, run: () => closeTabs("others", session) },
      { label: "Close tabs to the right", disabled: selectTabsToClose(sessions, session, "right").length === 0, run: () => closeTabs("right", session) },
      { label: "Close disconnected tabs", disabled: selectTabsToClose(sessions, session, "disconnected").length === 0, run: () => closeTabs("disconnected", session) },
      { label: "Close all tabs", run: () => closeTabs("all", session) },
    ],
  ], (error) => message(errorMessage(error)));
}

function closeTabs(scope: TabCloseScope, session: Session) {
  for (const target of selectTabsToClose(sessions, session, scope)) void removeSession(target);
}

function showTerminalMenu(event: MouseEvent | KeyboardEvent, anchor: HTMLElement, session: Session) {
  const selection = session.terminal.getSelection();
  openContextMenu(event, anchor, session.name, [
    [
      { label: "Copy selection", disabled: !selection, run: () => navigator.clipboard.writeText(selection) },
      { label: "Review clipboard paste…", disabled: session.state !== "open", run: async () => {
        assertSessionReady(session);
        const text = await readClipboardText();
        assertSessionReady(session);
        // A menu paste always shows its destination, whatever the keyboard
        // paste preference says.
        if (text) reviewInput(session, text, true);
        else message("Could not read the clipboard.");
      } },
      { label: "Select all output", run: () => {
        if (!session.removed) session.terminal.selectAll();
      } },
    ],
    [
      { label: "Find in terminal…", run: () => {
        if (session.removed) return;
        selectSession(session, false);
        showFind();
      } },
      { label: "Compose input…", disabled: session.state !== "open", run: () => {
        assertSessionReady(session);
        reviewInput(session);
      } },
      { label: "Command Dock…", disabled: session.state !== "open", run: () => {
        assertSessionReady(session);
        selectSession(session);
        commandDock.open();
      } },
    ],
  ], (error) => message(errorMessage(error)));
}

const sessionList = element("session-list");
const sessionFilter = element<HTMLInputElement>("session-filter");
const sessionShares = new Map<string, SessionShareView>();

async function refreshSessionShares(): Promise<void> {
  try {
    const shares = await desktop.agentSessionShares();
    sessionShares.clear();
    for (const share of shares) sessionShares.set(share.id, share);
  } catch (error) {
    message(errorMessage(error));
  }
}

function appendSessionShareControls(row: HTMLElement, session: Session): void {
  const sessionId = session.id;
  if (!sessionId) return;
  const current = sessionShares.get(sessionId) ?? { id: sessionId, name: session.name, builtin: false, mcp: false };
  for (const surface of ["builtin", "mcp"] as ShareSurface[]) {
    const label = document.createElement("label");
    label.className = "checkbox-line managed-share";
    const input = document.createElement("input");
    input.type = "checkbox";
    input.checked = current[surface];
    input.setAttribute(
      "aria-label",
      surface === "builtin"
        ? `Share ${session.name} with the built-in AI agent`
        : `Share ${session.name} with MCP`,
    );
    input.addEventListener("change", async () => {
      const before = sessionShares.get(sessionId) ?? current;
      const next = toggleSessionShare(before, surface, input.checked);
      input.disabled = true;
      try {
        const saved = await desktop.setAgentSessionShare(sessionId, next.builtin, next.mcp);
        sessionShares.set(sessionId, saved);
      } catch (error) {
        input.checked = !input.checked;
        message(errorMessage(error));
      } finally {
        input.disabled = false;
      }
    });
    const text = document.createElement("span");
    text.textContent = surface === "builtin" ? "Built-in AI" : "MCP";
    label.append(input, text);
    row.append(label);
  }
}
const snapshotName = element<HTMLInputElement>("snapshot-name");
const snapshotList = element<HTMLSelectElement>("workspaces");
const workspaceError = element("workspace-error");

function availableSessionSlots() {
  return 16 - sessions.filter((session) => session.state !== "ended").length;
}

function updateBatchButtons() {
  const selected = [...selectedSessions];
  element<HTMLButtonElement>("disconnect-selected").disabled = !selected.some((session) => session.state === "open");
  element<HTMLButtonElement>("close-selected").disabled = !selected.length;
  const reconnectCount = selected.filter((session) => session.state === "ended").length;
  element<HTMLButtonElement>("reconnect-selected").disabled = reconnectCount === 0 || reconnectCount > availableSessionSlots();
  element<HTMLButtonElement>("clone-selected").disabled = selected.length !== 1 || availableSessionSlots() < 1;
  const index = selected.length === 1 ? sessions.indexOf(selected[0]) : -1;
  element<HTMLButtonElement>("move-session-earlier").disabled = index < 1;
  element<HTMLButtonElement>("move-session-later").disabled = index < 0 || index >= sessions.length - 1;
}

function renderSessionManager() {
  sessionList.replaceChildren();
  const needle = sessionFilter.value.trim().toLocaleLowerCase();
  const visible = sessions.filter((session) =>
    [session.name, destination(session), session.detail].some((field) => field.toLocaleLowerCase().includes(needle)),
  );
  for (const session of visible) {
    const row = make("div", "managed-session");
    const check = make("input", "");
    check.type = "checkbox";
    check.checked = selectedSessions.has(session);
    check.setAttribute("aria-label", `Select ${session.name}`);
    check.addEventListener("change", () => {
      if (check.checked) selectedSessions.add(session);
      else selectedSessions.delete(session);
      updateBatchButtons();
    });
    const label = make("button", "managed-label");
    label.type = "button";
    label.append(make("strong", "", `${session.name} · ${sessionKinds[session.kind]}`),
      make("span", "", `${session === active ? "Active · " : ""}${session.detail} · ${destination(session)}`));
    label.addEventListener("click", () => {
      manager.close();
      selectSession(session);
    });
    row.append(check, label);
    if (session.kind === "ssh") appendSessionShareControls(row, session);
    sessionList.append(row);
  }
  if (!visible.length) sessionList.append(make("p", "library-message", needle ? "No matching sessions." : "No sessions."));
  updateBatchButtons();
  updateSnapshotActions();
}

function selectedSnapshot() {
  return snapshots.find((snapshot) => snapshot.name === snapshotList.value);
}

function updateSnapshotActions() {
  const snapshot = selectedSnapshot();
  const canCapture = sessions.length > 0 && sessions.length <= 16;
  element<HTMLButtonElement>("save-workspace").disabled = !canCapture;
  for (const id of ["restore-workspace", "delete-workspace", "rename-workspace", "duplicate-workspace"]) {
    element<HTMLButtonElement>(id).disabled = !snapshot;
  }
  element<HTMLButtonElement>("update-workspace").disabled = !snapshot || !canCapture;
  const startup = element<HTMLButtonElement>("startup-workspace");
  startup.disabled = !snapshot || !desktop.isDesktop();
  startup.textContent = snapshot?.startup ? "Clear startup layout" : "Open on startup";
}

function renderSnapshots(selected = snapshotList.value) {
  snapshotList.replaceChildren();
  for (const snapshot of snapshots) {
    const label = snapshot.startup ? `${snapshot.name} (startup)` : snapshot.name;
    snapshotList.add(new Option(label, snapshot.name));
  }
  if (snapshots.some((snapshot) => snapshot.name === selected)) snapshotList.value = selected;
  snapshotList.disabled = snapshots.length === 0;
  updateSnapshotActions();
}

function setWorkspaceError(message: string) {
  workspaceError.textContent = message;
  workspaceError.hidden = !message;
}

function persistSnapshots(next: Snapshot[], selected?: string) {
  try {
    localStorage.setItem(keys.snapshots, JSON.stringify(next));
    snapshots = next;
    noteWorkspaceSettingChanged();
    setWorkspaceError("");
    renderSnapshots(selected);
    return true;
  } catch (error) {
    setWorkspaceError(errorMessage(error));
    return false;
  }
}

function newSnapshotName() {
  const name = snapshotName.value.trim();
  if (name && !snapshots.some((snapshot) => snapshot.name.toLowerCase() === name.toLowerCase())) return name;
  setWorkspaceError(name ? "A layout with that name already exists." : "Enter a name for this layout.");
  snapshotName.focus();
  return null;
}

function captureSnapshot(name: string): Snapshot {
  return { name, layout, sessions: sessions.map(({ endpoint, kind, name, serial, usingVault }) =>
    ({ endpoint, kind, name, serial, useVault: usingVault })) };
}

function openSnapshot(snapshot: Snapshot) {
  changeLayout(snapshot.layout);
  for (const { endpoint, kind, name, serial, useVault } of snapshot.sessions) {
    openSession(endpoint, name, kind, serial ?? null, useVault ?? true);
  }
}

element("manage-sessions").addEventListener("click", () => {
  selectedSessions.clear();
  snapshotName.value = "";
  sessionFilter.value = "";
  setWorkspaceError("");
  renderSessionManager();
  renderSnapshots();
  manager.showModal();
  sessionFilter.focus();
  void refreshSessionShares().then(() => {
    if (manager.open) renderSessionManager();
  });
});
sessionFilter.addEventListener("input", renderSessionManager);
snapshotList.addEventListener("change", () => {
  setWorkspaceError("");
  updateSnapshotActions();
});
element("disconnect-selected").addEventListener("click", () => {
  const targets = [...selectedSessions].filter((session) => session.state === "open");
  selectedSessions.clear();
  for (const session of targets) void disconnect(session);
});
element("close-selected").addEventListener("click", () => {
  for (const session of [...selectedSessions]) void removeSession(session);
});
element("reconnect-selected").addEventListener("click", () => {
  const targets = [...selectedSessions].filter((session) => session.state === "ended");
  if (!targets.length || targets.length > availableSessionSlots()) return;
  manager.close();
  for (const session of targets) reconnectSession(session);
});
element("clone-selected").addEventListener("click", () => {
  const [session] = selectedSessions;
  if (selectedSessions.size !== 1 || availableSessionSlots() < 1) return;
  manager.close();
  openSession(session.endpoint, session.name, session.kind, session.serial ?? null, session.usingVault);
});
function moveSelectedSession(offset: -1 | 1) {
  const [session] = selectedSessions;
  if (selectedSessions.size !== 1) return;
  const index = sessions.indexOf(session);
  const next = index + offset;
  if (!sessions[next]) return;
  const neighbor = sessions[next];
  sessions[index] = neighbor;
  sessions[next] = session;
  if (offset < 0) panes.insertBefore(session.pane, neighbor.pane);
  else panes.insertBefore(neighbor.pane, session.pane);
  renderSessions();
  fitTerminals();
}

element("move-session-earlier").addEventListener("click", () => moveSelectedSession(-1));
element("move-session-later").addEventListener("click", () => moveSelectedSession(1));
element("save-workspace").addEventListener("click", () => {
  const name = newSnapshotName();
  if (name && persistSnapshots([...snapshots, captureSnapshot(name)], name)) snapshotName.value = "";
});
element("delete-workspace").addEventListener("click", () => {
  const snapshot = selectedSnapshot();
  if (snapshot) persistSnapshots(snapshots.filter((entry) => entry !== snapshot));
});
element("rename-workspace").addEventListener("click", () => {
  const snapshot = selectedSnapshot();
  const name = newSnapshotName();
  if (!snapshot || !name) return;
  const next = snapshots.map((entry) => entry === snapshot ? { ...snapshot, name } : entry);
  if (persistSnapshots(next, name)) snapshotName.value = "";
});
element("duplicate-workspace").addEventListener("click", () => {
  const snapshot = selectedSnapshot();
  const name = newSnapshotName();
  if (!snapshot || !name) return;
  const copy = { name, layout: snapshot.layout, sessions: snapshot.sessions };
  if (persistSnapshots([...snapshots, copy], name)) snapshotName.value = "";
});
element("update-workspace").addEventListener("click", () => {
  const snapshot = selectedSnapshot();
  if (!snapshot) return;
  const updated = { ...captureSnapshot(snapshot.name), startup: snapshot.startup };
  persistSnapshots(snapshots.map((entry) => entry === snapshot ? updated : entry));
});
element("startup-workspace").addEventListener("click", () => {
  const snapshot = selectedSnapshot();
  if (!snapshot) return;
  persistSnapshots(snapshots.map((entry) => ({ ...entry, startup: entry === snapshot && !snapshot.startup })));
});
element("restore-workspace").addEventListener("click", () => {
  const snapshot = selectedSnapshot();
  if (!snapshot) return;
  if (snapshot.sessions.length > availableSessionSlots()) {
    setWorkspaceError("Close some sessions to make room for this layout.");
    return;
  }
  manager.close();
  openSnapshot(snapshot);
});

function message(text: string) {
  status.textContent = text;
  status.title = text;
}

logToggle.addEventListener("click", async () => {
  const session = active;
  if (!session?.id || session.logPending) return;
  session.logPending = true;
  renderSessionStatus();
  try {
    const path = await desktop.setLogging(session.id, !session.logging, session.logSettings);
    if (session.state !== "open" || session.removed) return;
    session.logging = Boolean(path);
    if (path) session.logPath = path;
  } catch (error) {
    session.detail = errorMessage(error);
  } finally {
    session.logPending = false;
    renderSessionStatus();
  }
});
logPathButton.addEventListener("click", () => {
  if (!active?.logPath) return;
  element<HTMLInputElement>("log-path").value = active.logPath;
  element<HTMLDialogElement>("log-dialog").showModal();
});

function getTranscript(terminal: Terminal) {
  const selected = terminal.getSelection();
  if (selected) return selected;
  const buffer = terminal.buffer.active;
  const lines: string[] = [];
  for (let index = 0; index < buffer.length; index += 1) {
    const line = buffer.getLine(index);
    if (!line) continue;
    const text = line.translateToString(!buffer.getLine(index + 1)?.isWrapped);
    if (line.isWrapped && lines.length) lines[lines.length - 1] += text;
    else lines.push(text);
  }
  return lines.join("\n").trimEnd();
}

async function saveText(kind: Parameters<typeof desktop.saveText>[0], text: string) {
  try {
    if (await desktop.saveText(kind, text)) message("File saved.");
  } catch (error) {
    message(errorMessage(error));
  }
}
element("export-transcript").addEventListener("click", () => {
  if (active) void saveText("transcript", getTranscript(active.terminal));
});
const deviceExport = bindDeviceExport({
  message: (text) => {
    void desktop.logUiDebug("settings", `export finished: ${text}`);
    message(text);
  },
  appearance: () => appearanceForExport({
    theme: appThemeId,
    accent: accentColor,
    fontSize: uiAppearance.fontSize,
    lineHeight: uiAppearance.lineHeight,
    density: uiAppearance.density,
    customSchemes,
  }),
});
element("export-devices").addEventListener("click", () => {
  void desktop.logUiDebug("settings", `export devices started count=${profiles.length}`);
  void deviceExport.open(profiles);
});

const importFile = element<HTMLInputElement>("import-file");
element("import-devices").addEventListener("click", () => importFile.click());

// ---- Import progress ----------------------------------------------------
const importDialog = element<HTMLDialogElement>("import-progress-dialog");
const importRing = document.getElementById("import-ring-value") as unknown as SVGCircleElement;
const importRingBox = element("import-ring");
const importPercentText = element("import-percent");
const importStageText = element("import-stage");
const importRingCircumference = 2 * Math.PI * Number(importRing.getAttribute("r") ?? 40);
/** Don't flash a window for an import that finishes in a blink. */
const importProgressDelay = 220;
/** Logins per credential-store call: fine enough that the ring keeps moving. */
const importBatchSize = 10;
const passphraseWaitLabel = "Waiting for the export passphrase…";

importRing.setAttribute("stroke-dasharray", `${importRingCircumference}`);
importRing.setAttribute("stroke-dashoffset", `${importRingCircumference}`);
// The import keeps running behind the window, so it cannot be dismissed.
importDialog.addEventListener("cancel", (event) => event.preventDefault());

let importProgressTimer = 0;
let importProgressOpen = false;

function paintImportProgress(stage: ImportStage, done = 1, total = 1, label?: string) {
  const percent = importPercent(stage, done, total);
  importPercentText.textContent = `${percent}%`;
  importRing.setAttribute("stroke-dashoffset", `${ringOffset(percent, importRingCircumference)}`);
  importRingBox.setAttribute("aria-valuenow", `${percent}`);
  importStageText.textContent = label ?? importLabel(stage, done, total);
}

/**
 * Show the ring window once the import has been running long enough to be
 * worth a window, and keep painting it as each stage advances.
 */
function reportImportProgress(stage: ImportStage, done = 1, total = 1) {
  paintImportProgress(stage, done, total);
  if (importProgressOpen || importProgressTimer) return;
  importProgressTimer = window.setTimeout(() => {
    importProgressTimer = 0;
    // Never stack over the passphrase prompt the import may have opened; the
    // settings window is allowed underneath, where the import started.
    if (importDialog.open || document.querySelector("dialog[open]:not(#settings-window)")) return;
    importDialog.showModal();
    importProgressOpen = true;
  }, importProgressDelay);
}

function closeImportProgress() {
  window.clearTimeout(importProgressTimer);
  importProgressTimer = 0;
  importProgressOpen = false;
  if (importDialog.open) importDialog.close();
}

/** Let the browser draw, so a long synchronous step shows its label first. */
function nextPaint() {
  return new Promise<void>((resolve) => {
    let settled = false;
    const finish = () => {
      if (settled) return;
      settled = true;
      resolve();
    };
    // A backgrounded window stops animation frames, so never wait on them alone.
    window.setTimeout(finish, 120);
    requestAnimationFrame(() => requestAnimationFrame(finish));
  });
}

/** Read the chosen file in chunks so the ring moves while a large export loads. */
async function readImportFile(file: File, onProgress: (read: number, total: number) => void) {
  if (typeof file.stream !== "function") return file.text();
  const reader = file.stream().getReader();
  const decoder = new TextDecoder();
  const chunks: string[] = [];
  let received = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    received += value.byteLength;
    chunks.push(decoder.decode(value, { stream: true }));
    onProgress(received, file.size);
  }
  chunks.push(decoder.decode());
  return chunks.join("");
}

/**
 * Settings exports encrypt saved passwords with the export's configuration passphrase
 * (usually none). Ask for it only when the import could not read a password.
 */
function askExportPassphrase(locked: number, wrong: boolean): Promise<string | null> {
  const passphraseDialog = element<HTMLDialogElement>("export-passphrase");
  const passphraseForm = element<HTMLFormElement>("export-passphrase-form");
  const input = element<HTMLInputElement>("export-passphrase-value");
  const error = element("export-passphrase-error");
  const skip = element<HTMLButtonElement>("skip-export-passphrase");
  element("export-passphrase-hint").textContent = wrong
    ? `${locked} ${locked === 1 ? "login is" : "logins are"} still locked. Check the passphrase, or skip to import the devices without ${locked === 1 ? "that password" : "those passwords"}.`
    : `${locked} saved ${locked === 1 ? "login needs" : "logins need"} the configuration passphrase this export was protected with. Skip to import the devices without ${locked === 1 ? "that password" : "those passwords"}.`;
  error.hidden = true;
  input.value = "";
  passphraseDialog.showModal();
  input.focus();
  return new Promise((resolve) => {
    const finish = (value: string | null) => {
      passphraseForm.removeEventListener("submit", submit);
      skip.removeEventListener("click", cancel);
      passphraseDialog.removeEventListener("cancel", dismiss);
      input.value = "";
      if (passphraseDialog.open) passphraseDialog.close();
      resolve(value);
    };
    const submit = (event: SubmitEvent) => {
      event.preventDefault();
      const value = input.value;
      if (!value) {
        error.textContent = "Enter the export's configuration passphrase, or skip the logins.";
        error.hidden = false;
        return;
      }
      finish(value);
    };
    const cancel = () => finish(null);
    const dismiss = (event: Event) => {
      event.preventDefault();
      finish(null);
    };
    passphraseForm.addEventListener("submit", submit);
    skip.addEventListener("click", cancel);
    passphraseDialog.addEventListener("cancel", dismiss);
  });
}

async function exportFingerprint(text: string): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text));
  return Array.from(new Uint8Array(digest), (byte) => byte.toString(16).padStart(2, "0")).join("");
}

type BackupPassphraseKind = "logins" | "agent";

/**
 * A version-2 or version-3 backup encrypts its saved logins or AI agent
 * settings with a passphrase chosen at export time. Ask until it unlocks, or
 * skip to import the devices alone.
 */
function askBackupPassphrase(wrong: boolean, kind: BackupPassphraseKind = "logins"): Promise<string | null> {
  const passphraseDialog = element<HTMLDialogElement>("backup-passphrase");
  const passphraseForm = element<HTMLFormElement>("backup-passphrase-form");
  const title = element("backup-passphrase-title");
  const input = element<HTMLInputElement>("backup-passphrase-value");
  const error = element("backup-passphrase-error");
  const skip = element<HTMLButtonElement>("skip-backup-passphrase");
  const agent = kind === "agent";
  title.textContent = agent ? "AI agent settings passphrase" : "Saved login passphrase";
  skip.textContent = agent ? "Skip AI agent settings" : "Skip logins";
  element("backup-passphrase-hint").textContent = wrong
    ? agent
      ? "That passphrase did not unlock the AI agent settings. Try again, or skip to import the devices without them."
      : "That passphrase did not unlock the saved logins. Try again, or skip to import the devices without them."
    : agent
      ? "This backup includes AI agent settings protected with a passphrase. Enter it to restore them, or skip to import the devices without them."
      : "This backup includes saved logins protected with a passphrase. Enter it to restore them, or skip to import the devices without them.";
  error.hidden = true;
  input.value = "";
  passphraseDialog.showModal();
  input.focus();
  return new Promise((resolve) => {
    const finish = (value: string | null) => {
      passphraseForm.removeEventListener("submit", submit);
      skip.removeEventListener("click", cancel);
      passphraseDialog.removeEventListener("cancel", dismiss);
      input.value = "";
      if (passphraseDialog.open) passphraseDialog.close();
      resolve(value);
    };
    const submit = (event: SubmitEvent) => {
      event.preventDefault();
      const value = input.value;
      if (!value) {
        error.textContent = agent
          ? "Enter the backup passphrase, or skip the AI agent settings."
          : "Enter the backup passphrase, or skip the logins.";
        error.hidden = false;
        return;
      }
      finish(value);
    };
    const cancel = () => finish(null);
    const dismiss = (event: Event) => {
      event.preventDefault();
      finish(null);
    };
    passphraseForm.addEventListener("submit", submit);
    skip.addEventListener("click", cancel);
    passphraseDialog.addEventListener("cancel", dismiss);
  });
}

async function unlockBackupCredentials(
  credentials: desktop.EncryptedBackupCredentials,
): Promise<{ result: desktop.BackupCredentialImport; passphrase: string } | null> {
  let wrong = false;
  for (;;) {
    const passphrase = await askBackupPassphrase(wrong);
    if (passphrase === null) return null;
    try {
      return { result: await desktop.importBackupCredentials(passphrase, credentials), passphrase };
    } catch (error) {
      if (error instanceof desktop.BackupPassphraseError) {
        wrong = true;
        continue;
      }
      throw error;
    }
  }
}

function confirmBackupAgent(preview: desktop.BackupAgentPreview): Promise<boolean> {
  const dialog = element<HTMLDialogElement>("backup-agent-confirm");
  const text = element("backup-agent-confirm-text");
  const skip = element<HTMLButtonElement>("skip-backup-agent");
  const confirm = element<HTMLButtonElement>("confirm-backup-agent");
  text.textContent = backupAgentConfirmText(preview);
  dialog.showModal();
  confirm.focus();
  return new Promise((resolve) => {
    const finish = (value: boolean) => {
      skip.removeEventListener("click", onSkip);
      confirm.removeEventListener("click", onConfirm);
      dialog.removeEventListener("cancel", onCancel);
      if (dialog.open) dialog.close();
      resolve(value);
    };
    const onSkip = () => finish(false);
    const onConfirm = () => finish(true);
    const onCancel = (event: Event) => {
      event.preventDefault();
      finish(false);
    };
    skip.addEventListener("click", onSkip);
    confirm.addEventListener("click", onConfirm);
    dialog.addEventListener("cancel", onCancel);
  });
}

/**
 * Preview a backup's encrypted AI agent block, ask the operator to confirm the
 * replacement, then restore it. Keys stay in the backend and are never shown.
 */
async function restoreBackupAgent(
  agent: desktop.EncryptedBackupAgent,
  knownPassphrase: string | null,
): Promise<"restored" | "skipped" | "wrong-passphrase"> {
  let secret: string | null = knownPassphrase;
  let preview: desktop.BackupAgentPreview | null = null;
  if (secret !== null) {
    try {
      preview = await desktop.previewBackupAgent(secret, agent);
    } catch (error) {
      if (error instanceof desktop.BackupPassphraseError) return "wrong-passphrase";
      throw error;
    }
  } else {
    let wrong = false;
    for (;;) {
      const entered = await askBackupPassphrase(wrong, "agent");
      if (entered === null) return "skipped";
      try {
        preview = await desktop.previewBackupAgent(entered, agent);
        secret = entered;
        break;
      } catch (error) {
        if (error instanceof desktop.BackupPassphraseError) {
          wrong = true;
          continue;
        }
        throw error;
      }
    }
  }
  if (preview === null || secret === null) return "skipped";
  if (!await confirmBackupAgent(preview)) return "skipped";
  await desktop.importBackupAgent(secret, agent);
  return "restored";
}

/**
 * Store the export's saved logins in batches, keeping the ring's login stage in
 * step and pausing it for the passphrase prompt when a password stays locked.
 * Every store call carries the export fingerprint, so re-importing the same
 * file keeps its own logins in place instead of replacing or duplicating them.
 */
function collectLoginIds(logins: SettingsLogin[], source: string): Promise<(string | null)[]> {
  return importLogins(logins, {
    batchSize: importBatchSize,
    store: (passphrase, batch) =>
      desktop.importSettingsLogins(
        passphrase,
        batch.map((login) => ({ ...login, source })),
      ),
    ask: (locked, wrong) => askExportPassphrase(locked, wrong),
    onAdvance: (done, total) => reportImportProgress("logins", done, total),
    onWait: () => paintImportProgress("logins", 1, 1, passphraseWaitLabel),
  });
}

importFile.addEventListener("change", async () => {
  const file = importFile.files?.[0];
  importFile.value = "";
  if (!file) return;
  void desktop.logUiDebug("settings", `import started bytes=${file.size}`);
  try {
    if (file.size > 32 * 1024 * 1024) throw new Error("Choose a device backup or settings export under 32 MB.");
    reportImportProgress("reading", 0, Math.max(file.size, 1));
    const text = await readImportFile(file, (read, total) => reportImportProgress("reading", read, Math.max(total, 1)));
    reportImportProgress("parsing");
    await nextPaint();
    const { devices, logins, bindings, backupCredentials, backupAgent, appearance } = parseDevices(text, file.name);
    const source = await exportFingerprint(text);
    const slots = new Map<string, string | null>();
    let totalLogins = 0;
    let importedLogins = 0;
    let skippedLogins = 0;
    let backupPassphrase: string | null = null;
    if (logins.length) {
      const stored = logins.filter((login) => login.secret).length;
      reportImportProgress("logins", 0, Math.max(stored, 1));
      const ids = await collectLoginIds(logins, source);
      logins.forEach((login, index) => slots.set(login.key, ids[index] ?? null));
      const imported = logins.filter((_login, index) => Boolean(ids[index])).length;
      totalLogins += logins.length;
      importedLogins += imported;
      skippedLogins += logins.length - imported;
    }
    if (backupCredentials && backupCredentials.count > 0) {
      if (desktop.isDesktop()) {
        reportImportProgress("logins", 1, 1);
        paintImportProgress("logins", 1, 1, "Unlocking saved logins…");
        const unlocked = await unlockBackupCredentials(backupCredentials);
        if (unlocked) {
          backupPassphrase = unlocked.passphrase;
          const result = unlocked.result;
          for (const [key, id] of Object.entries(result.ids)) slots.set(key, id);
          totalLogins += result.imported + result.skipped;
          importedLogins += result.imported;
          skippedLogins += result.skipped;
        } else {
          totalLogins += backupCredentials.count;
          skippedLogins += backupCredentials.count;
        }
      } else {
        totalLogins += backupCredentials.count;
        skippedLogins += backupCredentials.count;
      }
    }
    let agentNote = "";
    if (backupAgent) {
      if (desktop.isDesktop()) {
        paintImportProgress("logins", 1, 1, "Checking AI agent settings…");
        const outcome = await restoreBackupAgent(backupAgent, backupPassphrase);
        if (outcome === "restored") agentNote = " AI agent settings were restored.";
        else if (outcome === "wrong-passphrase") {
          agentNote = " AI agent settings were not restored because the passphrase did not unlock them.";
        }
      } else {
        agentNote = " AI agent settings were not restored; open the desktop app to restore them.";
      }
    }
    reportImportProgress("logins", 1, 1);
    devices.forEach((device, index) => {
      const key = bindings[index];
      if (!key) return;
      const id = slots.get(key) ?? null;
      if (id) device.credentialId = id;
    });
    reportImportProgress("devices", 0, Math.max(devices.length, 1));
    const before = profiles.length;
    setProfiles(await desktop.importProfiles(devices));
    renderDevices();
    const added = profiles.length - before;
    void desktop.logUiDebug("settings", `import finished devices=${devices.length} added=${added} logins=${importedLogins} skipped=${skippedLogins}`);
    const suffix = totalLogins
      ? ` and ${importedLogins} ${importedLogins === 1 ? "login" : "logins"}${skippedLogins ? ` (${skippedLogins} password${skippedLogins === 1 ? "" : "s"} left out)` : ""}.`
      : ".";
    let schemeNote = "";
    if (appearance) {
      if (appearance.customSchemes) {
        const merged = mergeCustomSchemes(customSchemes, appearance.customSchemes);
        customSchemes = merged.schemes;
        localStorage.setItem(keys.customSchemes, JSON.stringify(customSchemes));
        noteWorkspaceSettingChanged();
        populateSchemeSelect();
        refreshSchemeSettings();
        if (merged.added || merged.skipped) {
          const dropped = merged.dropped.length
            ? ` (${merged.dropped.length} dropped because the custom colour scheme library is full)`
            : "";
          schemeNote = ` ${merged.added} custom colour ${merged.added === 1 ? "scheme" : "schemes"} merged${merged.skipped ? `, ${merged.skipped} skipped${dropped}` : ""}.`;
        }
      }
      appThemeId = appearance.theme;
      accentColor = appearance.accent;
      uiAppearance = { fontSize: appearance.ui.fontSize, lineHeight: appearance.ui.lineHeight, density: appearance.ui.density };
      localStorage.setItem(keys.appTheme, JSON.stringify(appThemeId));
      localStorage.setItem(keys.appAccent, JSON.stringify(accentColor));
      localStorage.setItem(keys.ui, JSON.stringify(uiAppearance));
      noteWorkspaceSettingChanged();
      applyAppearance();
      applyUiAppearance();
      refreshAppearanceSettings();
    }
    message(`Imported ${added} ${added === 1 ? "device" : "devices"}${suffix}${appearance ? ` Appearance settings were applied.${schemeNote}` : ""}${agentNote}`);
    paintImportProgress("devices", 1, 1, "Import complete");
    // Let the full ring read as finished before the window goes away.
    if (importProgressOpen) await new Promise((resolve) => window.setTimeout(resolve, 260));
  } catch (error) {
    void desktop.logUiDebug("settings", "import failed");
    message(`Import failed. ${errorMessage(error)}`);
  } finally {
    closeImportProgress();
  }
});

// ---- Update checks ------------------------------------------------------
const appVersion = versionInfo.version;
let updatePreferences = parseUpdatePreferences(localStorage.getItem(keys.updates));
const updateStatus = element("update-status");
const updateResult = element("update-result");
const updateVersion = element("update-version");
const updatePublished = element("update-published");
const updateNotes = element("update-notes");
const updateOpenButton = element<HTMLButtonElement>("update-open");
const updateInstallButton = element<HTMLButtonElement>("update-install");
const updateAuto = element<HTMLInputElement>("update-auto");
const updatePrereleases = element<HTMLInputElement>("update-prereleases");
const appVersionButton = element<HTMLButtonElement>("app-version");
const appVersionNote = element("app-version-note");
let availableUpdate: UpdateInfo | null = null;
let updateCheckPending = false;

appVersionNote.hidden = true;
element("app-version-value").textContent = appVersion;
element("update-current").textContent = `Installed version ${appVersion}.`;
appVersionButton.title = `Sungrazer SSH ${appVersion} — check for updates`;

// ---- Feedback forms -----------------------------------------------------
function openFeedbackForm(kind: FeedbackKind) {
  const url = buildIssueUrl(kind, { version: appVersion, platform: detectPlatform(navigator.userAgent) });
  if (!desktop.isDesktop()) {
    window.open(url, "_blank", "noopener,noreferrer");
    return;
  }
  void desktop.openIssuePage(url).catch((error) => message(errorMessage(error)));
}

element("report-bug").addEventListener("click", () => openFeedbackForm("bug"));
element("request-feature").addEventListener("click", () => openFeedbackForm("feature"));

updateAuto.checked = updatePreferences.auto;
updatePrereleases.checked = updatePreferences.prereleases;

function persistUpdatePreferences() {
  updatePreferences.auto = updateAuto.checked;
  updatePreferences.prereleases = updatePrereleases.checked;
  localStorage.setItem(keys.updates, JSON.stringify(updatePreferences));
  noteWorkspaceSettingChanged();
}

function refreshUpdatePreferences() {
  updatePreferences = parseUpdatePreferences(localStorage.getItem(keys.updates));
  updateAuto.checked = updatePreferences.auto;
  updatePrereleases.checked = updatePreferences.prereleases;
}

function showUpdate(info: UpdateInfo | null) {
  availableUpdate = info;
  appVersionNote.hidden = !info;
  // The release page is always reachable: an update's page when one exists,
  // otherwise the installed version's page (see releasePageUrl).
  updateOpenButton.disabled = !desktop.isDesktop();
  updateInstallButton.disabled = !info || !desktop.isDesktop();
  updateResult.hidden = !info;
  if (!info) return;
  updateVersion.textContent = `${info.tag}${info.prerelease ? " · pre-release" : ""}`;
  updatePublished.textContent = publishedLabel(info.publishedAt);
  renderReleaseNotes(updateNotes, info.notes);
}

async function checkForUpdates(manual: boolean) {
  if (updateCheckPending) return;
  updateCheckPending = true;
  const button = element<HTMLButtonElement>("update-check");
  button.disabled = true;
  updateStatus.textContent = "Checking GitHub for updates…";
  try {
    const info = await desktop.checkForUpdate(appVersion, updatePreferences.prereleases);
    showUpdate(info);
    updateStatus.textContent = describeUpdate(info, appVersion);
    if (manual) message(describeUpdate(info, appVersion));
  } catch (error) {
    showUpdate(null);
    updateStatus.textContent = errorMessage(error);
  } finally {
    updateCheckPending = false;
    button.disabled = false;
  }
}

function openUpdateDialog() {
  openSettings("updates");
}

appVersionButton.addEventListener("click", openUpdateDialog);
element("update-check").addEventListener("click", () => void checkForUpdates(true));
updateOpenButton.addEventListener("click", async () => {
  try {
    await desktop.openReleasePage(releasePageUrl(availableUpdate, appVersion));
  } catch (error) {
    updateStatus.textContent = errorMessage(error);
  }
});
for (const input of [updateAuto, updatePrereleases]) {
  input.addEventListener("change", () => {
    const channelChanged = updatePrereleases.checked !== updatePreferences.prereleases;
    persistUpdatePreferences();
    if (channelChanged && settingsWindow.open && settingsHandle.section === "updates") void checkForUpdates(false);
  });
}

const installDialog = element<HTMLDialogElement>("update-install-dialog");
const installMessage = element("update-install-message");
const installProgress = element("update-install-progress");
const installBar = element<HTMLProgressElement>("update-download");
const installStatus = element("update-install-status");
const installError = element("update-install-error");
const installConfirmButton = element<HTMLButtonElement>("update-install-confirm");
const installCancelButton = element<HTMLButtonElement>("update-install-cancel");
let installingUpdate = false;

updateInstallButton.addEventListener("click", () => {
  if (!availableUpdate) return;
  installMessage.textContent = `Download and install ${availableUpdate.tag}? Sungrazer SSH will verify the download against its update key, install it, and restart.`;
  installProgress.hidden = true;
  installBar.value = 0;
  installBar.max = 100;
  installStatus.textContent = "";
  installError.textContent = "";
  installError.hidden = true;
  installConfirmButton.disabled = false;
  installCancelButton.disabled = false;
  installingUpdate = false;
  installDialog.showModal();
});

installCancelButton.addEventListener("click", () => {
  if (!installingUpdate) installDialog.close();
});

installConfirmButton.addEventListener("click", async () => {
  if (!availableUpdate || installingUpdate) return;
  installingUpdate = true;
  installConfirmButton.disabled = true;
  installCancelButton.disabled = true;
  installProgress.hidden = false;
  installError.hidden = true;
  installStatus.textContent = "Starting the download…";
  const target = availableUpdate.tag;
  let received = 0;
  let installing = false;
  try {
    await desktop.installUpdate(updatePreferences.prereleases, (event) => {
      if (event.event === "started") {
        installStatus.textContent = `Downloading ${event.version ?? target}…`;
      } else if (event.event === "downloading") {
        received += event.chunk ?? 0;
        const progress = downloadProgress(received, event.total);
        if (progress.percent === null) {
          installBar.removeAttribute("value");
        } else {
          installBar.max = 100;
          installBar.value = progress.percent;
        }
        installStatus.textContent = progress.text;
      } else if (event.event === "installing") {
        installing = true;
        installBar.value = installBar.max;
        installStatus.textContent = "Installing… Sungrazer SSH will restart when the update is applied.";
      }
    });
    installStatus.textContent = "Update installed. Restarting…";
    message(`Installed ${target}.`);
    window.setTimeout(() => void desktop.restartApp(), 1_200);
  } catch (error) {
    // Windows exits the app while its installer runs, so a dropped call is expected.
    if (installing) {
      installStatus.textContent = "Installing… Sungrazer SSH will restart when the update is applied.";
      return;
    }
    installError.textContent = errorMessage(error);
    installError.hidden = false;
    installConfirmButton.disabled = false;
    installCancelButton.disabled = false;
    installingUpdate = false;
  }
});
if (desktop.isDesktop() && updatePreferences.auto) {
  window.setTimeout(() => void checkForUpdates(false), 4_000);
}

const settingsWindow = element<HTMLDialogElement>("settings-window");
const appearanceThemeSelect = element<HTMLSelectElement>("appearance-theme");
const appearanceAccentPreset = element<HTMLSelectElement>("appearance-accent-preset");
const appearanceAccentCustom = element<HTMLInputElement>("appearance-accent-custom");
const uiFontSizeInput = element<HTMLInputElement>("ui-font-size");
const uiLineHeightInput = element<HTMLInputElement>("ui-line-height");
const uiDensitySelect = element<HTMLSelectElement>("ui-density");
const selectedTheme = element<HTMLSelectElement>("terminal-theme");
const fontFamilyInput = element<HTMLInputElement>("terminal-font-family");
const lineHeightInput = element<HTMLInputElement>("terminal-line-height");
const fontWeightInput = element<HTMLInputElement>("terminal-font-weight");
const fontWeightBoldInput = element<HTMLInputElement>("terminal-font-weight-bold");
const letterSpacingInput = element<HTMLInputElement>("terminal-letter-spacing");
const fontSize = element<HTMLInputElement>("terminal-font-size");
const scrollback = element<HTMLInputElement>("terminal-scrollback");
const paddingInput = element<HTMLInputElement>("terminal-padding");
const cursorStyleSelect = element<HTMLSelectElement>("terminal-cursor-style");
const cursorInactiveSelect = element<HTMLSelectElement>("terminal-cursor-inactive");
const cursorWidthInput = element<HTMLInputElement>("terminal-cursor-width");
const cursorBlinkInput = element<HTMLInputElement>("terminal-cursor-blink");
const contrastFloorSelect = element<HTMLSelectElement>("terminal-contrast-floor");
const brightBoldToggle = element<HTMLInputElement>("terminal-bright-bold");
const bundledFontToggle = element<HTMLInputElement>("terminal-bundled-font");
const ligaturesToggle = element<HTMLInputElement>("terminal-ligatures");
const unicode11Toggle = element<HTMLInputElement>("terminal-unicode11");
const webglToggle = element<HTMLInputElement>("terminal-webgl");
const bgOpacityInput = element<HTMLInputElement>("terminal-bg-opacity");
const bgBlurInput = element<HTMLInputElement>("terminal-bg-blur");
const bgDimInput = element<HTMLInputElement>("terminal-bg-dim");
const bgFitSelect = element<HTMLSelectElement>("terminal-bg-fit");
const bgImageButton = element<HTMLButtonElement>("terminal-bg-image");
const bgImageClearButton = element<HTMLButtonElement>("terminal-bg-image-clear");
const bgFileInput = element<HTMLInputElement>("terminal-bg-file");
const bgStatus = element("terminal-bg-status");
const reopenDevices = element<HTMLInputElement>("reopen-devices");
const confirmPaste = element<HTMLInputElement>("confirm-multiline-paste");
const sftpWorkersInput = element<HTMLInputElement>("sftp-download-workers");

const fontFamilies = element<HTMLDataListElement>("terminal-font-families");
for (const family of FONT_FAMILY_SUGGESTIONS) {
  const option = document.createElement("option");
  option.value = family;
  fontFamilies.append(option);
}

function clampSetting(value: number, fallback: number, min: number, max: number): number {
  if (!Number.isFinite(value)) return fallback;
  return Math.min(max, Math.max(min, Math.round(value)));
}

function sftpDownloadWorkers(): number {
  return clampSftpDownloadWorkers(settings.sftpDownloadWorkers);
}

function saveAppearance(): void {
  localStorage.setItem(keys.appTheme, JSON.stringify(appThemeId));
  localStorage.setItem(keys.appAccent, JSON.stringify(accentColor));
  noteWorkspaceSettingChanged();
  applyAppearance();
}

function refreshAppearanceSettings(): void {
  appearanceThemeSelect.value = appThemeId;
  const isPreset = accentColor !== "" && accentPresets.some((preset) => preset.value === accentColor);
  const isCustom = accentColor !== "" && !isPreset;
  appearanceAccentPreset.value = accentColor === "" ? "" : isPreset ? accentColor : "custom";
  appearanceAccentCustom.disabled = !isCustom;
  appearanceAccentCustom.value = accentColor || currentAppearanceTheme().tokens["--accent"];
  uiFontSizeInput.value = String(uiAppearance.fontSize);
  uiLineHeightInput.value = String(uiAppearance.lineHeight);
  uiDensitySelect.value = uiAppearance.density;
}

function applyUiSettings(): void {
  uiAppearance = {
    fontSize: clampUiFontSize(uiFontSizeInput.valueAsNumber, uiAppearance.fontSize),
    lineHeight: clampUiLineHeight(uiLineHeightInput.valueAsNumber, uiAppearance.lineHeight),
    density: parseUiDensity(uiDensitySelect.value),
  };
  uiFontSizeInput.value = String(uiAppearance.fontSize);
  uiLineHeightInput.value = String(uiAppearance.lineHeight);
  localStorage.setItem(keys.ui, JSON.stringify(uiAppearance));
  noteWorkspaceSettingChanged();
  applyUiAppearance();
}

for (const input of [uiFontSizeInput, uiLineHeightInput, uiDensitySelect]) {
  input.addEventListener("change", applyUiSettings);
}

appearanceThemeSelect.addEventListener("change", () => {
  appThemeId = parseThemeSelection(appearanceThemeSelect.value);
  saveAppearance();
  refreshAppearanceSettings();
});

appearanceAccentPreset.addEventListener("change", () => {
  const choice = appearanceAccentPreset.value;
  if (choice === "custom") {
    accentColor = normalizeHexColor(appearanceAccentCustom.value) ?? "";
    appearanceAccentCustom.disabled = false;
  } else {
    accentColor = parseAccent(choice);
    appearanceAccentCustom.disabled = true;
  }
  saveAppearance();
  refreshAppearanceSettings();
});

appearanceAccentCustom.addEventListener("input", () => {
  accentColor = parseAccent(appearanceAccentCustom.value);
  saveAppearance();
});

function applyTerminalPadding(): void {
  document.documentElement.style.setProperty("--terminal-padding", `${clampTerminalPadding(settings.padding)}px`);
}
applyTerminalPadding();

function refreshTerminalSettings(): void {
  populateSchemeSelect();
  selectedTheme.value = storedScheme(settings.theme);
  fontFamilyInput.value = settings.fontFamily ?? DEFAULT_TERMINAL_APPEARANCE.fontFamily;
  lineHeightInput.value = String(clampLineHeight(settings.lineHeight));
  fontWeightInput.value = String(clampFontWeight(settings.fontWeight));
  fontWeightBoldInput.value = String(clampFontWeightBold(settings.fontWeightBold));
  letterSpacingInput.value = String(clampLetterSpacing(settings.letterSpacing));
  fontSize.value = String(settings.fontSize);
  scrollback.value = String(settings.scrollback);
  paddingInput.value = String(clampTerminalPadding(settings.padding));
  cursorStyleSelect.value = parseCursorStyle(settings.cursorStyle);
  cursorInactiveSelect.value = parseCursorInactiveStyle(settings.cursorInactiveStyle);
  cursorWidthInput.value = String(clampCursorWidth(settings.cursorWidth));
  cursorBlinkInput.checked = settings.cursorBlink ?? DEFAULT_TERMINAL_APPEARANCE.cursorBlink;
  reopenDevices.checked = Boolean(settings.reopenDevices);
  confirmPaste.checked = confirmMultilinePaste();
  sftpWorkersInput.value = String(sftpDownloadWorkers());
  contrastFloorSelect.value = String(contrastFloor(settings.minimumContrastRatio));
  brightBoldToggle.checked = settings.brightBold ?? DEFAULT_BRIGHT_BOLD;
  bundledFontToggle.checked = settings.bundledFont !== false;
  ligaturesToggle.checked = settings.ligatures === true;
  unicode11Toggle.checked = settings.unicode11 !== false;
  webglToggle.checked = settings.webgl === true;
  const background = terminalBackground();
  bgOpacityInput.value = String(background.opacity);
  bgBlurInput.value = String(background.blur);
  bgDimInput.value = String(background.dim);
  bgFitSelect.value = background.fit;
  bgImageClearButton.disabled = !background.image;
}

function applyTerminalSettings(): void {
  settings = {
    theme: storedScheme(selectedTheme.value),
    fontFamily: fontFamilyInput.value.trim(),
    fontWeight: clampFontWeight(fontWeightInput.valueAsNumber, clampFontWeight(settings.fontWeight)),
    fontWeightBold: clampFontWeightBold(fontWeightBoldInput.valueAsNumber, clampFontWeightBold(settings.fontWeightBold)),
    lineHeight: clampLineHeight(lineHeightInput.valueAsNumber, clampLineHeight(settings.lineHeight)),
    letterSpacing: clampLetterSpacing(letterSpacingInput.valueAsNumber, clampLetterSpacing(settings.letterSpacing)),
    fontSize: clampSetting(fontSize.valueAsNumber, settings.fontSize, 10, 32),
    scrollback: clampSetting(scrollback.valueAsNumber, settings.scrollback, 100, 128000),
    padding: clampTerminalPadding(paddingInput.valueAsNumber, clampTerminalPadding(settings.padding)),
    cursorStyle: parseCursorStyle(cursorStyleSelect.value),
    cursorInactiveStyle: parseCursorInactiveStyle(cursorInactiveSelect.value),
    cursorWidth: clampCursorWidth(cursorWidthInput.valueAsNumber, clampCursorWidth(settings.cursorWidth)),
    cursorBlink: cursorBlinkInput.checked,
    confirmMultilinePaste: confirmPaste.checked,
    reopenDevices: reopenDevices.checked,
    minimumContrastRatio: contrastFloor(Number(contrastFloorSelect.value)),
    brightBold: brightBoldToggle.checked,
    bundledFont: bundledFontToggle.checked,
    ligatures: ligaturesToggle.checked,
    unicode11: unicode11Toggle.checked,
    webgl: webglToggle.checked,
    backgroundOpacity: clampBackgroundOpacity(bgOpacityInput.value),
    backgroundBlur: clampBackgroundBlur(bgBlurInput.value),
    backgroundDim: clampBackgroundDim(bgDimInput.value),
    backgroundFit: parseBackgroundFit(bgFitSelect.value),
    backgroundImage: parseBackgroundImage(settings.backgroundImage),
    sftpDownloadWorkers: clampSftpDownloadWorkers(sftpWorkersInput.valueAsNumber, sftpDownloadWorkers()),
  };
  bgOpacityInput.value = String(settings.backgroundOpacity);
  bgBlurInput.value = String(settings.backgroundBlur);
  bgDimInput.value = String(settings.backgroundDim);
  bgFitSelect.value = String(settings.backgroundFit);
  contrastFloorSelect.value = String(settings.minimumContrastRatio);
  fontSize.value = String(settings.fontSize);
  scrollback.value = String(settings.scrollback);
  lineHeightInput.value = String(settings.lineHeight);
  fontWeightInput.value = String(settings.fontWeight);
  fontWeightBoldInput.value = String(settings.fontWeightBold);
  letterSpacingInput.value = String(settings.letterSpacing);
  paddingInput.value = String(settings.padding);
  cursorWidthInput.value = String(settings.cursorWidth);
  localStorage.setItem(keys.settings, JSON.stringify(settings));
  noteWorkspaceSettingChanged();
  if (settings.reopenDevices) rememberOpenDevices();
  else localStorage.removeItem(keys.reopen);
  applyTerminalPadding();
  refreshTerminalSettings();
  updateTerminalSettings();
  if (appThemeId === "terminal") applyAppearance();
}

// Terminal settings apply as soon as each control changes; there is no Apply button.
for (const input of [
  selectedTheme, fontFamilyInput, lineHeightInput, fontWeightInput, fontWeightBoldInput, letterSpacingInput,
  fontSize, scrollback, paddingInput, cursorStyleSelect, cursorInactiveSelect, cursorWidthInput, cursorBlinkInput,
  contrastFloorSelect, brightBoldToggle, bundledFontToggle, ligaturesToggle, unicode11Toggle, webglToggle,
  bgOpacityInput, bgBlurInput, bgDimInput, bgFitSelect,
  reopenDevices, confirmPaste,
  sftpWorkersInput,
]) {
  input.addEventListener("change", applyTerminalSettings);
}

const BG_IMAGE_TYPES = ["image/png", "image/jpeg", "image/webp", "image/gif"];
const BG_IMAGE_MAX_BYTES = 1_500_000;

function setBackgroundStatus(text: string): void {
  bgStatus.textContent = text || "With translucency or an image set, at least WCAG AA text contrast is kept automatically and text never sits on an image at full brightness. Images are stored locally as PNG, JPEG, WebP, or GIF data (up to 1.5 MB).";
}

bgImageButton.addEventListener("click", () => bgFileInput.click());
bgFileInput.addEventListener("change", () => {
  const file = bgFileInput.files?.[0];
  bgFileInput.value = "";
  if (!file) return;
  if (!BG_IMAGE_TYPES.includes(file.type)) {
    setBackgroundStatus("Choose a PNG, JPEG, WebP, or GIF image. SVG and other formats are not accepted.");
    return;
  }
  if (file.size > BG_IMAGE_MAX_BYTES) {
    setBackgroundStatus("That image is larger than 1.5 MB; choose a smaller one.");
    return;
  }
  const reader = new FileReader();
  reader.addEventListener("load", () => {
    try {
      const image = validateBackgroundImage(reader.result);
      settings = { ...settings, backgroundImage: image };
      localStorage.setItem(keys.settings, JSON.stringify(settings));
      noteWorkspaceSettingChanged();
      refreshTerminalSettings();
      updateTerminalSettings();
      applyAppearance();
      setBackgroundStatus("Background image set.");
    } catch (error) {
      setBackgroundStatus(errorMessage(error));
    }
  });
  reader.addEventListener("error", () => setBackgroundStatus("Could not read that image file."));
  reader.readAsDataURL(file);
});
bgImageClearButton.addEventListener("click", () => {
  settings = { ...settings, backgroundImage: "" };
  localStorage.setItem(keys.settings, JSON.stringify(settings));
  noteWorkspaceSettingChanged();
  refreshTerminalSettings();
  updateTerminalSettings();
  applyAppearance();
  setBackgroundStatus("Background image removed.");
});

// ---- Custom colour schemes ----------------------------------------------
const schemeImportText = element<HTMLTextAreaElement>("scheme-import-text");
const schemeImportButton = element<HTMLButtonElement>("scheme-import");
const schemeImportFileButton = element<HTMLButtonElement>("scheme-import-file");
const schemeFileInput = element<HTMLInputElement>("scheme-file-input");
const schemeImportName = element<HTMLInputElement>("scheme-import-name");
const schemeImportStatus = element("scheme-import-status");
const customSchemeSelect = element<HTMLSelectElement>("custom-scheme-select");
const customSchemeEditor = element("custom-scheme-editor");
const schemeDuplicateSource = element<HTMLSelectElement>("scheme-duplicate-source");
const schemeDuplicateButton = element<HTMLButtonElement>("scheme-duplicate");
const schemeCopyButton = element<HTMLButtonElement>("scheme-copy");
const schemeDeleteButton = element<HTMLButtonElement>("scheme-delete");

function populateSchemeSelect(): void {
  const entries: [string, string][] = [
    ...Object.values(colourSchemes).map((scheme): [string, string] => [scheme.id, scheme.name]),
    ...customSchemes.map((scheme): [string, string] => [scheme.id, scheme.name]),
    ["system", "Follow system"],
  ];
  selectedTheme.replaceChildren(...entries.map(([value, label]) => {
    const option = document.createElement("option");
    option.value = value;
    option.textContent = label;
    return option;
  }));
}

function slotLabel(slot: EditableSlot): string {
  const words = slot.replace(/([a-z0-9])([A-Z])/g, "$1 $2").toLowerCase();
  return words.charAt(0).toUpperCase() + words.slice(1);
}

function schemeStatus(text: string): void {
  schemeImportStatus.textContent = text;
}

function activeCustomScheme(): CustomScheme | undefined {
  return customSchemes.find((scheme) => scheme.id === customSchemeSelect.value) ?? customSchemes[0];
}

function persistCustomSchemes(): void {
  localStorage.setItem(keys.customSchemes, JSON.stringify(customSchemes));
  noteWorkspaceSettingChanged();
  populateSchemeSelect();
  refreshSchemeSettings();
  if (appThemeId === "terminal") applyAppearance();
  updateTerminalSettings();
}

function refreshSchemeSettings(): void {
  const selected = customSchemeSelect.value;
  customSchemeSelect.replaceChildren(...customSchemes.map((scheme) => {
    const option = document.createElement("option");
    option.value = scheme.id;
    option.textContent = scheme.name;
    return option;
  }));
  if (customSchemes.some((scheme) => scheme.id === selected)) customSchemeSelect.value = selected;
  const active = activeCustomScheme();
  schemeCopyButton.disabled = !active;
  schemeDeleteButton.disabled = !active;
  if (!active) {
    customSchemeEditor.replaceChildren();
    return;
  }
  customSchemeSelect.value = active.id;
  customSchemeEditor.replaceChildren(...EDITABLE_SLOTS.map((slot) => {
    const row = make("div", "scheme-row");
    const label = make("span", "", slotLabel(slot));
    const input = document.createElement("input");
    input.type = "color";
    input.value = /^#[0-9a-f]{6}$/i.test(String(active.theme[slot])) ? String(active.theme[slot]) : "#000000";
    input.setAttribute("aria-label", `${slotLabel(slot)} colour`);
    input.addEventListener("change", () => {
      try {
        const current = customSchemes.find((scheme) => scheme.id === active.id);
        if (!current) return;
        const theme = setSchemeSlot(current.theme, slot, input.value);
        customSchemes = customSchemes.map((scheme) => scheme.id === active.id ? { ...scheme, theme } : scheme);
        persistCustomSchemes();
      } catch (error) {
        schemeStatus(errorMessage(error));
      }
    });
    const reset = make("button", "button small secondary", "Reset");
    reset.type = "button";
    reset.setAttribute("aria-label", `Reset ${slotLabel(slot)} colour`);
    reset.addEventListener("click", () => {
      const current = customSchemes.find((scheme) => scheme.id === active.id);
      if (!current) return;
      const theme = resetSchemeSlot(current.theme, slot);
      customSchemes = customSchemes.map((scheme) => scheme.id === active.id ? { ...scheme, theme } : scheme);
      persistCustomSchemes();
    });
    row.append(label, input, reset);
    return row;
  }));
}

function importSchemeText(text: string, filename?: string): void {
  try {
    if (customSchemes.length >= MAX_CUSTOM_SCHEMES) throw new Error(`Store up to ${MAX_CUSTOM_SCHEMES} custom colour schemes.`);
    const parsed = importScheme(text, { filename, name: schemeImportName.value.trim() || undefined });
    const created = createCustomScheme(parsed, customSchemes.map((scheme) => scheme.id));
    customSchemes = [...customSchemes, created];
    persistCustomSchemes();
    customSchemeSelect.value = created.id;
    refreshSchemeSettings();
    schemeImportText.value = "";
    schemeImportName.value = "";
    schemeStatus(`Imported "${created.name}".`);
  } catch (error) {
    schemeStatus(errorMessage(error));
  }
}

schemeDuplicateSource.replaceChildren(...Object.values(colourSchemes).map((scheme) => {
  const option = document.createElement("option");
  option.value = scheme.id;
  option.textContent = scheme.name;
  return option;
}));

schemeImportButton.addEventListener("click", () => importSchemeText(schemeImportText.value));
schemeImportFileButton.addEventListener("click", () => schemeFileInput.click());
schemeFileInput.addEventListener("change", () => {
  const file = schemeFileInput.files?.[0];
  schemeFileInput.value = "";
  if (!file) return;
  void file.text().then((text) => importSchemeText(text, file.name)).catch((error) => schemeStatus(errorMessage(error)));
});
customSchemeSelect.addEventListener("change", refreshSchemeSettings);
schemeDuplicateButton.addEventListener("click", () => {
  try {
    if (customSchemes.length >= MAX_CUSTOM_SCHEMES) throw new Error(`Store up to ${MAX_CUSTOM_SCHEMES} custom colour schemes.`);
    const source = colourSchemes[schemeDuplicateSource.value as keyof typeof colourSchemes] ?? colourSchemes.dark;
    const created = createCustomScheme({ name: `${source.name} copy`, theme: source.theme }, customSchemes.map((scheme) => scheme.id));
    customSchemes = [...customSchemes, created];
    persistCustomSchemes();
    customSchemeSelect.value = created.id;
    refreshSchemeSettings();
    schemeStatus(`Duplicated "${source.name}".`);
  } catch (error) {
    schemeStatus(errorMessage(error));
  }
});
schemeCopyButton.addEventListener("click", () => {
  const active = activeCustomScheme();
  if (!active) return;
  if (!navigator.clipboard) {
    schemeStatus("Copying is not available here.");
    return;
  }
  const json = schemeShareJson(active.name, active.theme);
  void navigator.clipboard.writeText(json)
    .then(() => schemeStatus(`Copied "${active.name}" as JSON.`))
    .catch((error) => schemeStatus(errorMessage(error)));
});
schemeDeleteButton.addEventListener("click", () => {
  const active = activeCustomScheme();
  if (!active) return;
  customSchemes = customSchemes.filter((scheme) => scheme.id !== active.id);
  if (settings.theme === active.id) {
    settings = { ...settings, theme: "dark" };
    localStorage.setItem(keys.settings, JSON.stringify(settings));
    noteWorkspaceSettingChanged();
  }
  persistCustomSchemes();
  refreshTerminalSettings();
  schemeStatus(`Deleted "${active.name}".`);
});

function sessionPadding(endpoint: Endpoint | null): number {
  return clampTerminalPadding(endpoint?.terminal?.padding ?? settings.padding);
}

/** Enable or dispose the optional ligatures and WebGL renderer addons. */
function applyRendererAddons(session: Session): void {
  const { terminal } = session;
  if (session.removed || session.state === "stopping" || session.state === "ended" || !terminal.element) return;
  if (settings.ligatures === true && !session.ligatures) {
    const addon = new LigaturesAddon();
    try {
      terminal.loadAddon(addon);
      session.ligatures = addon;
    } catch {
      try { addon.dispose(); } catch { /* already disposed */ }
      session.ligatures = null;
    }
  } else if (settings.ligatures !== true && session.ligatures) {
    session.ligatures.dispose();
    session.ligatures = null;
  }
  if (settings.webgl === true && !session.webgl) {
    const addon = new WebglAddon();
    try {
      addon.onContextLoss(() => {
        addon.dispose();
        session.webgl = null;
      });
      terminal.loadAddon(addon);
      session.webgl = addon;
    } catch {
      try { addon.dispose(); } catch { /* already disposed */ }
      session.webgl = null;
    }
  } else if (settings.webgl !== true && session.webgl) {
    session.webgl.dispose();
    session.webgl = null;
  }
}

/** Paint the blur/dim/image backdrop layer behind a terminal pane. */
function applyTerminalBackdrop(pane: HTMLElement): void {
  const content = pane.querySelector<HTMLElement>(".terminal-content");
  if (!content) return;
  const style = backgroundLayerStyle(terminalBackground());
  content.style.setProperty("--terminal-bg-image", style.image);
  content.style.setProperty("--terminal-bg-size", style.size);
  content.style.setProperty("--terminal-bg-repeat", style.repeat);
  content.style.setProperty("--terminal-bg-blur", style.blur);
  content.style.setProperty("--terminal-bg-dim", style.dim);
}

function updateTerminalSettings(): void {
  for (const session of sessions) {
    const { terminal, endpoint, pane } = session;
    terminal.options = terminalOptions(endpoint);
    terminal.unicode.activeVersion = settings.unicode11 === false ? "6" : "11";
    applyRendererAddons(session);
    applyTerminalBackdrop(pane);
    pane.querySelector<HTMLElement>(".terminal-content")?.style.setProperty("--terminal-padding", `${sessionPadding(endpoint)}px`);
  }
  fitTerminals();
  applyAppearance();
}
systemTheme.addEventListener("change", () => {
  if (appThemeId === "system") applyAppearance();
  if (settings.theme === "system" || sessions.some(({ endpoint }) => endpoint?.terminal?.theme === "system")) {
    updateTerminalSettings();
  }
});

const diagnosticPath = element<HTMLInputElement>("diagnostic-log-path");
const diagnosticStatus = element("diagnostic-log-status");
const diagnosticDebugMode = element<HTMLInputElement>("diagnostic-debug-mode");

async function refreshDiagnostics() {
  diagnosticStatus.textContent = "Loading…";
  const desktopOnly = !desktop.isDesktop();
  diagnosticDebugMode.disabled = desktopOnly;
  diagnosticDebugMode.title = desktopOnly ? "Open the desktop app to change debug logging." : "";
  try {
    const info = await desktop.diagnosticLog();
    diagnosticPath.value = info.path;
    diagnosticDebugMode.checked = info.debug;
    diagnosticStatus.textContent = describeDiagnosticStatus(info);
  } catch (error) {
    diagnosticStatus.textContent = errorMessage(error);
  }
}

diagnosticDebugMode.addEventListener("change", async () => {
  const next = diagnosticDebugMode.checked;
  diagnosticDebugMode.disabled = true;
  try {
    const info = await desktop.setDebugLogging(next);
    diagnosticDebugMode.checked = info.debug;
    diagnosticStatus.textContent = describeDiagnosticStatus(info);
  } catch (error) {
    diagnosticDebugMode.checked = !next;
    diagnosticStatus.textContent = errorMessage(error);
  } finally {
    diagnosticDebugMode.disabled = !desktop.isDesktop();
  }
});

element("reveal-diagnostic-log").addEventListener("click", async () => {
  try {
    await desktop.revealDiagnosticLog();
  } catch (error) {
    diagnosticStatus.textContent = errorMessage(error);
  }
});

window.addEventListener("error", (event) => {
  void desktop.logUiError("window", `${event.message} (${event.filename}:${event.lineno}:${event.colno})`);
});
window.addEventListener("unhandledrejection", (event) => {
  void desktop.logUiError("promise", errorMessage(event.reason));
});

let shortcutBindings: ShortcutBindings = loadBindings(readStored(keys.shortcuts, null));
const shortcutSettings = bindShortcutSettings({
  onChange: (next) => { shortcutBindings = next; },
});
shortcutBindings = shortcutSettings.bindings;

// ---- Sync progress -------------------------------------------------------
const syncProgressDialog = element<HTMLDialogElement>("sync-progress-dialog");
const syncProgressTitle = element("sync-progress-title");
const syncProgressRing = document.getElementById("sync-progress-ring-value") as unknown as SVGCircleElement;
const syncProgressRingBox = element("sync-progress-ring");
const syncProgressPercentText = element("sync-progress-percent");
const syncProgressStageText = element("sync-progress-stage");
const syncProgressCircumference = 2 * Math.PI * Number(syncProgressRing.getAttribute("r") ?? 40);

syncProgressRing.setAttribute("stroke-dasharray", `${syncProgressCircumference}`);
syncProgressRing.setAttribute("stroke-dashoffset", `${syncProgressCircumference}`);
syncProgressDialog.addEventListener("cancel", (event) => event.preventDefault());

let syncProgressOpen = false;
let syncProgressActive = false;
let syncProgressValue = 0;

function paintSyncProgress(stage: SyncProgressStage, done = 1, total = 1) {
  const computed = syncProgressPercent(stage, done, total);
  // Nested stages (join runs a final sync loop) can report an earlier band;
  // keep the ring monotonic.
  syncProgressValue = Math.max(syncProgressValue, computed);
  syncProgressPercentText.textContent = `${syncProgressValue}%`;
  syncProgressRing.setAttribute(
    "stroke-dashoffset",
    `${ringOffset(syncProgressValue, syncProgressCircumference)}`,
  );
  syncProgressRingBox.setAttribute("aria-valuenow", `${syncProgressValue}`);
  syncProgressStageText.textContent = syncProgressLabel(stage, done, total);
}

function openSyncProgress() {
  if (syncProgressOpen || syncProgressDialog.open) return;
  // The Sync pane lives inside the Settings dialog, so Settings being modal
  // must not block the ring; only some other modal dialog (for example a
  // confirmation prompt) does. The ring opens above Settings in the top layer.
  const blocked = Array.from(document.querySelectorAll<HTMLDialogElement>("dialog[open]")).some(
    (dialog) => dialog !== syncProgressDialog && dialog.id !== "settings-window",
  );
  if (blocked) return;
  syncProgressDialog.showModal();
  syncProgressOpen = true;
}

function reportSyncProgress(stage: SyncProgressStage, done = 1, total = 1) {
  paintSyncProgress(stage, done, total);
  openSyncProgress();
}

function closeSyncProgress() {
  syncProgressOpen = false;
  if (syncProgressDialog.open) syncProgressDialog.close();
}

async function finishSyncProgress(completed: boolean) {
  syncProgressActive = false;
  if (completed) {
    paintSyncProgress("done", 1, 1);
    if (syncProgressOpen) {
      await new Promise<void>((resolve) => window.setTimeout(resolve, 250));
    }
  }
  closeSyncProgress();
}

async function runSyncWithProgress<T>(title: string, work: () => Promise<T>): Promise<T> {
  syncProgressActive = true;
  syncProgressValue = 0;
  syncProgressTitle.textContent = title;
  paintSyncProgress("connecting", 0, 1);
  // Show immediately: a cloud-folder sync with no local changes can finish in
  // a few milliseconds, and waiting for a delay would hide the feedback.
  openSyncProgress();
  try {
    const result = await work();
    await finishSyncProgress(true);
    return result;
  } catch (reason) {
    await finishSyncProgress(false);
    throw reason;
  }
}

const syncSettings = bindSyncSettings({
  syncStatus: () => desktop.syncStatus(),
  syncSetup: async (request) => {
    // Settings changed in the debounce window must be in the backend store
    // before the first snapshot is uploaded.
    await flushWorkspaceSettingChanges();
    return runSyncWithProgress("Setting up sync", () => desktop.syncSetup(request));
  },
  syncMfa: (request) => desktop.syncMfa(request),
  syncDevices: (request) => desktop.syncDevices(request),
  syncNow: async () => {
    await flushWorkspaceSettingChanges();
    return runSyncWithProgress("Syncing", () => desktop.syncNow());
  },
  syncDisconnect: () => desktop.syncDisconnect(),
  pickSyncFolder: () => desktop.pickSyncFolder(),
  onSyncApplied: () => {
    void applyWorkspaceAfterSync();
  },
});

let agentUsageFooter: ReturnType<typeof bindAgentUsageFooter> | null = null;
let agentBudgetControls: ReturnType<typeof bindAgentBudgetControls> | null = null;
let activeAgentProviderId: string | null = null;

const agentSettings = bindAgentSettings({
  status: () => desktop.agentStatus(),
  saveProvider: (profile, key) => desktop.saveAgentProvider(profile, key),
  deleteProvider: (id) => desktop.deleteAgentProvider(id),
  setActiveProvider: (id) => desktop.setActiveAgentProvider(id),
  clearKey: (id) => desktop.clearAgentKey(id),
  testProvider: (draft) => desktop.testAgentProviderDraft(draft),
  fetchModels: (draft) => desktop.fetchAgentModelsDraft(draft),
  readInstructions: () => desktop.readAgentInstructions(),
  writeInstructions: (text) => desktop.writeAgentInstructions(text),
  createInstructionsTemplate: () => desktop.createAgentInstructionsTemplate(),
  openInstructions: () => desktop.openAgentInstructions(),
  confirmPendingPolicy: () => desktop.agentConfirmPendingPolicy(),
  discardPendingPolicy: () => desktop.agentDiscardPendingPolicy(),
  onStatusChanged: (status) => {
    activeAgentProviderId = status.active;
    agentUsageFooter?.providerChanged(status.active);
    agentBudgetControls?.providerChanged(status.active);
  },
});

const agentPolicyEditor = bindAgentPolicyEditor({
  readInstructions: () => desktop.readAgentInstructions(),
  writeInstructions: (text) => desktop.writeAgentInstructions(text),
  presets: () => desktop.agentPolicyPresets(),
  inspect: (text) => desktop.inspectAgentPolicy(text),
  simulate: (request) => desktop.simulateAgentPolicy(request),
  migrationPreview: (text) => desktop.previewAgentPolicyMigration(text),
  confirm: (message) => window.confirm(message),
  onSaved: (text) => {
    const field = document.getElementById("agent-instructions-text");
    if (field instanceof HTMLTextAreaElement) field.value = text;
  },
});

const mcpSettings = bindMcpSettings({
  mcpStatus: () => desktop.mcpStatus(),
  updateMcp: (enabled, port) => desktop.mcpUpdateConfig(enabled, port),
  copyMcpConfig: (kind) => desktop.mcpCopyConfig(kind),
  regenerateMcpToken: () => desktop.mcpRegenerateToken(),
});

const agentScopeSettings = bindAgentScope({
  status: () => desktop.agentScopeStatus(),
  save: (key, policy) => desktop.saveAgentScopeAssignment(key, policy),
  remove: (key) => desktop.deleteAgentScopeAssignment(key),
});

const agentAuditSettings = bindAgentAuditHistory({
  history: () => desktop.agentAuditHistory(),
  clear: () => desktop.clearAgentAuditHistory(),
});

const mcpClientSettings = bindMcpClients({
  status: () => desktop.mcpClientsStatus(),
  create: (name, permissions) => desktop.createMcpClient(name, permissions),
  updatePermissions: (id, permissions) => desktop.updateMcpClientPermissions(id, permissions),
  regenerateToken: (id) => desktop.regenerateMcpClientToken(id),
  revoke: (id) => desktop.revokeMcpClient(id),
});

const agentDock = bindAgentDock({
  chat: (threadId, message, onEvent) => desktop.agentChat(threadId, message, onEvent),
  cancel: (threadId) => desktop.cancelAgentChat(threadId),
  newConversation: (threadId) => desktop.newAgentConversation(threadId),
  approve: (requestId, decision) => desktop.approveAgentRequest(requestId, decision),
  status: () => desktop.agentStatus(),
  deviceIdentity: (sessionId) => desktop.agentDeviceIdentity(sessionId),
  setPlatformOverride: (sessionId, platform) => desktop.setAgentPlatformOverride(sessionId, platform),
  attachSessions: (sessions) =>
    desktop.attachAgentSessions(sessions.map(({ id, name }) => ({ id, name }))),
  threadForSession: (sessionId) => desktop.agentThreadForSession(sessionId),
  sessionEnded: (sessionId) => desktop.agentSessionEnded(sessionId),
  openExternalUrl: (url) => desktop.openExternalUrl(url),
  mcpPendingApprovals: () => desktop.mcpPendingApprovals(),
  approveMcp: (requestId, decision) => desktop.mcpApprove(requestId, decision),
  activeSession: () => {
    if (active && active.state === "open" && active.id && active.kind === "ssh") {
      return { id: active.id, name: active.name, kind: active.kind };
    }
    return null;
  },
  openSessions: () =>
    sessions
      .filter((session) => !session.removed && session.state === "open" && session.id && session.kind === "ssh")
      .map((session) => ({ id: session.id!, name: session.name, kind: session.kind })),
  usage: {
    opened: () => {
      agentUsageFooter?.dockOpened();
      agentBudgetControls?.dockOpened();
    },
    closed: () => {
      agentUsageFooter?.dockClosed();
      agentBudgetControls?.dockClosed();
    },
    sessionChanged: (sessionId) => {
      agentUsageFooter?.sessionChanged(sessionId);
      agentBudgetControls?.sessionChanged(sessionId);
    },
    turnStarted: () => {
      agentUsageFooter?.turnStarted();
      agentBudgetControls?.turnStarted();
    },
    turnEnded: () => {
      agentUsageFooter?.turnEnded();
      agentBudgetControls?.turnEnded();
    },
    statusChanged: (providerId) => {
      activeAgentProviderId = providerId;
      agentUsageFooter?.providerChanged(providerId);
      agentBudgetControls?.providerChanged(providerId);
    },
  },
});

agentUsageFooter = bindAgentUsageFooter({
  usage: (sessionId, refresh) => desktop.agentUsage(sessionId, refresh),
  visible: () => readAgentUsageVisible(),
  activeProviderId: () => activeAgentProviderId,
  activeSessionId: () => {
    if (active && active.state === "open" && active.id && active.kind === "ssh") {
      return active.id;
    }
    return null;
  },
});

agentBudgetControls = bindAgentBudgetControls({
  status: (sessionId) => agentSpendStatus(sessionId),
  setPaused: (paused) => setAgentSpendPaused(paused),
  setCriticalConfirm: (enabled) => setAgentSpendCriticalConfirm(enabled),
  increase: (sessionId, scope, amount, confirm) =>
    increaseAgentSpendBudget(sessionId, scope, amount, confirm),
  confirm: (message) => window.confirm(message),
  activeSessionId: () => {
    if (active && active.state === "open" && active.id && active.kind === "ssh") {
      return active.id;
    }
    return null;
  },
});

const agentUsageVisible = element<HTMLInputElement>("agent-usage-visible");
agentUsageVisible.checked = readAgentUsageVisible();
agentUsageVisible.addEventListener("change", () => {
  writeAgentUsageVisible(agentUsageVisible.checked);
  agentUsageFooter?.setVisible(agentUsageVisible.checked);
});

/** Apply settings pulled by sync, then refresh the device list and vault. */
function applyWorkspaceAfterSync(): Promise<void> {
  return applyRemoteWorkspaceSettings()
    .then((changed) => {
      applySyncedWorkspaceSettings(changed);
      return refreshDevices();
    })
    .then(() => credentialVault.refresh());
}

function applySyncedWorkspaceSettings(changedKeys: SyncedWorkspaceKey[]): void {
  if (!changedKeys.length) return;
  void desktop.logUiDebug("sync", `workspace settings applied: ${changedKeys.join(", ")}`);
  const changed = new Set(changedKeys);
  if (changed.has("app-theme") || changed.has("app-accent")) {
    const storedTheme = readStored<string>(keys.appTheme, "");
    appThemeId = storedTheme
      ? parseThemeSelection(storedTheme)
      : themeFromLegacyMode(readStored<unknown>(keys.appearance, null));
    accentColor = parseAccent(readStored<unknown>(keys.appAccent, ""));
    refreshAppearanceSettings();
  }
  if (changed.has("ui-appearance")) {
    uiAppearance = readUiAppearance();
    refreshAppearanceSettings();
  }
  if (changed.has("custom-schemes")) {
    try {
      customSchemes = parseCustomSchemes(readStored<unknown>(keys.customSchemes, []));
    } catch {
      customSchemes = [];
    }
    populateSchemeSelect();
    refreshSchemeSettings();
  }
  if (changed.has("terminal")) {
    settings = readStored<TerminalSettings>(keys.settings, {
      theme: "dark", fontSize: 14, scrollback: 5000, confirmMultilinePaste: true, sftpDownloadWorkers: 4,
    });
    applyTerminalPadding();
    refreshTerminalSettings();
  }
  if (changed.has("app-theme") || changed.has("app-accent") || changed.has("ui-appearance")
    || changed.has("custom-schemes") || changed.has("terminal")) {
    // Terminal settings and custom schemes feed the app chrome when the app
    // theme follows the terminal, so reapply appearance for those keys too.
    if (changed.has("app-accent") || changed.has("app-theme")
      || changed.has("terminal") || changed.has("custom-schemes")) {
      applyAppearance();
    }
    if (changed.has("ui-appearance")) applyUiAppearance();
    updateTerminalSettings();
  }
  if (changed.has("snapshots")) {
    snapshots = readStored<Snapshot[]>(keys.snapshots, []);
    renderSnapshots();
  }
  if (changed.has("notes")) {
    notesText.value = readStored(keys.notes, "");
  }
  if (changed.has("connection-defaults")) {
    connectionDefaults = readStored<Partial<Pick<Endpoint, "username" | "port" | "options" | "terminal">>>(keys.defaults, {});
    if (settingsWindow.open) prepareDefaultsPane();
  }
  if (changed.has("device-library")) savedSessions.reload();
  if (changed.has("sidebar")) sidebarLayout?.reload();
  if (changed.has("keywords")) {
    keywords.reload();
    keywordEditor.refresh();
  }
  if (changed.has("shortcuts")) shortcutSettings.refresh();
  if (changed.has("commands") || changed.has("command-dock")) commandDock.reload();
  if (changed.has("button-bar")) buttonBar.reload();
  if (changed.has("command-history")) commandWindow.reload();
  if (changed.has("updates")) refreshUpdatePreferences();
  message("Workspace settings updated from sync.");
}

async function resolveAgentOwner(owner: string): Promise<string> {
  try {
    const status = await desktop.mcpClientsStatus();
    const client = status.clients.find((entry) => entry.id === owner);
    if (client) return client.name;
  } catch {
    // Fall back to the generic visible owner label.
  }
  return "Agent";
}

async function handleAgentConnect(request: AgentConnectRequest): Promise<void> {
  if (canceledAgentRequests.has(request.requestId)) {
    canceledAgentRequests.delete(request.requestId);
    return;
  }
  let profile = profiles.find((entry) => entry.id === request.device);
  if (!profile) {
    await refreshDevices();
    profile = profiles.find((entry) => entry.id === request.device);
  }
  if (!profile) {
    void desktop.agentOpenFailed(request.requestId).catch(() => {});
    return;
  }
  const ownerLabel = await resolveAgentOwner(request.owner);
  if (canceledAgentRequests.has(request.requestId)) {
    canceledAgentRequests.delete(request.requestId);
    return;
  }
  openSession(profile, profile.name, "ssh", null, true, crypto.randomUUID(), {
    requestId: request.requestId,
    ownerLabel,
  });
}

// Background sync (or a sync triggered elsewhere) can change the library while
// the window is open, so refresh the device list, vault and Sync pane when it
// finishes. `sync-progress` events only move the ring for a foreground run
// started by runSyncWithProgress; a background poll never opens the ring.
if (desktop.isDesktop()) {
  void listen<{ stage: SyncProgressStage; done?: number; total?: number }>("sync-progress", (event) => {
    if (!syncProgressActive) return;
    reportSyncProgress(event.payload.stage, event.payload.done ?? 0, event.payload.total ?? 0);
  }).catch((error) => console.error("sync-progress listener failed", error));
  void listen("sync-finished", () => {
    void applyWorkspaceAfterSync().then(() => syncSettings.refresh());
  }).catch(() => {});
  void listen<McpPendingApproval>("mcp-approval-request", (event) => {
    agentDock.mcpApprovalRequested(event.payload);
  }).catch((error) => console.error("mcp-approval-request listener failed", error));
  void listen<{ id: string }>("mcp-approval-resolved", (event) => {
    agentDock.mcpApprovalResolved(event.payload.id);
  }).catch((error) => console.error("mcp-approval-resolved listener failed", error));
  void listen<AgentConnectRequest>("agent-connection-request", (event) => {
    void handleAgentConnect(event.payload);
  }).catch((error) => console.error("agent-connection-request listener failed", error));
  void listen<{ session: string }>("agent-connection-closed", (event) => {
    const session =
      sessions.find((entry) => entry.id === event.payload.session) ??
      agentSessionsById.get(event.payload.session);
    if (session && sessions.includes(session)) void removeSession(session, false, false);
  }).catch((error) => console.error("agent-connection-closed listener failed", error));
  void listen<{ requestId: string }>("agent-connection-cancel", (event) => {
    canceledAgentRequests.add(event.payload.requestId);
    for (const session of [...sessions]) {
      if (session.agentRequestId === event.payload.requestId) void removeSession(session);
    }
  }).catch((error) => console.error("agent-connection-cancel listener failed", error));
  void listen<SessionAuthPrompt>("session-auth-prompt", (event) => enqueueSessionLogin(event.payload)).catch(
    (error) => console.error("session-auth-prompt listener failed", error),
  );
}

const settingsHandle = bindSettingsWindow({
  dialog: settingsWindow,
  rail: element("settings-sections"),
  panes: element("settings-panes"),
  search: element<HTMLInputElement>("settings-search"),
  clear: element<HTMLButtonElement>("settings-search-clear"),
  empty: element("settings-no-results"),
  versionLabel: element("settings-version"),
  version: versionInfo.version,
  onShow: (sectionId) => {
    refreshAppearanceSettings();
    refreshTerminalSettings();
    if (sectionId === "updates") void checkForUpdates(false);
    else if (sectionId === "connection") prepareDefaultsPane();
    else if (sectionId === "keywords") keywordEditor.open();
    else if (sectionId === "vault") credentialVault.open();
    else if (sectionId === "known-hosts") knownHosts.open();
    else if (sectionId === "sync") void syncSettings.refresh();
    else if (sectionId === "agent") {
      void agentSettings.refresh();
      void agentPolicyEditor.refresh();
      void agentBudgetControls?.refresh();
    }
    else if (sectionId === "mcp") void mcpSettings.refresh();
    else if (sectionId === "access") {
      void agentScopeSettings.refresh();
      void agentAuditSettings.refresh();
      void mcpClientSettings.refresh();
    }
    else if (sectionId === "diagnostics") void refreshDiagnostics();
    else if (sectionId === "shortcuts") shortcutSettings.refresh();
    else if (sectionId === "schemes") refreshSchemeSettings();
  },
});

function openSettings(sectionId?: string): void {
  settingsHandle.open(sectionId);
}

const notesText = element<HTMLTextAreaElement>("notes-text");
element("open-notes").addEventListener("click", () => {
  notesText.value = readStored(keys.notes, "");
  element<HTMLDialogElement>("notes-dialog").showModal();
});
element("open-crypto-readiness").addEventListener("click", () => {
  // Opening always shows the latest saved devices and local client support.
  void loadSshCapabilities();
  refreshReadiness();
  readinessDialog.showModal();
});
notesText.addEventListener("input", () => {
  localStorage.setItem(keys.notes, JSON.stringify(notesText.value));
  noteWorkspaceSettingChanged();
});
element("export-notes").addEventListener("click", () => void saveText("notes", notesText.value));
element("local-shell").addEventListener("click", () => openSession(null, "Local shell", "local"));

const serialDialog = element<HTMLDialogElement>("serial-dialog");
const serialForm = element<HTMLFormElement>("serial-form");
element("serial-console").addEventListener("click", () => {
  const list = element("serial-ports");
  const serialError = element("serial-error");
  list.replaceChildren();
  serialError.hidden = true;
  serialDialog.showModal();
  element("serial-port").focus();
  void desktop.listSerialPorts().then((ports) => {
    list.replaceChildren(...ports.map((port) => new Option(port, port)));
  }).catch((error: unknown) => {
    serialError.textContent = errorMessage(error);
    serialError.hidden = false;
  });
});
serialForm.addEventListener("submit", (event) => {
  event.preventDefault();
  const fields = new FormData(serialForm);
  const get = (key: string) => String(fields.get(key) ?? "").trim();
  const port = get("port");
  if (!port) return;
  serialDialog.close();
  openSession(null, port, "serial", {
    port, baud: Number(get("baud")), dataBits: Number(get("dataBits")), stopBits: Number(get("stopBits")),
    parity: get("parity"), flow: get("flow"),
  });
});

const hexDialog = element<HTMLDialogElement>("hex-dialog");
let hexSession: Session | null = null;
let hexFrame = 0;
function renderHex() {
  if (!hexSession) return;
  const { received, receivedTotal, name } = hexSession;
  const rows: string[] = [];
  const hex = (value: number) => value.toString(16).padStart(2, "0");
  for (let index = 0; index < received.length; index += 16) {
    const row = received.subarray(index, index + 16);
    const offset = (receivedTotal - received.length + index).toString(16).padStart(8, "0");
    const bytes = Array.from(row, hex).join(" ").padEnd(47);
    const ascii = Array.from(row, (value) => value >= 32 && value <= 126 ? String.fromCharCode(value) : ".").join("");
    rows.push(`${offset}  ${bytes}  ${ascii}`);
  }
  element("hex-summary").textContent = `${name} · showing ${received.length} of ${receivedTotal} bytes`;
  element("hex-output").textContent = rows.join("\n");
}
function recordBytes(session: Session, bytes: Uint8Array) {
  const limit = 4096;
  const tail = bytes.subarray(Math.max(0, bytes.length - limit));
  const history = session.received.subarray(Math.max(0, session.received.length - (limit - tail.length)));
  session.received = new Uint8Array(history.length + tail.length);
  session.received.set(history);
  session.received.set(tail, history.length);
  session.receivedTotal += bytes.length;
  if (hexSession === session && !hexFrame) {
    hexFrame = requestAnimationFrame(() => {
      hexFrame = 0;
      renderHex();
    });
  }
}
element("terminal-hex").addEventListener("click", () => {
  if (!active) return;
  hexSession = active;
  renderHex();
  hexDialog.showModal();
});
hexDialog.addEventListener("close", () => { hexSession = null; });

settingsButton.addEventListener("click", () => openSettings());
toolsMenu.addEventListener("click", (event) => {
  if (event.target instanceof HTMLButtonElement) toolsMenu.open = false;
});
document.addEventListener("click", (event) => {
  if (event.target instanceof Node && !toolsMenu.contains(event.target)) toolsMenu.open = false;
});
for (const button of document.querySelectorAll<HTMLButtonElement>("[data-dismiss]")) {
  button.addEventListener("click", () => element<HTMLDialogElement>(button.dataset.dismiss!).close());
}
/** True for typing surfaces whose own copy/paste and key handling must win. */
function isTextEntry(target: EventTarget | null): boolean {
  if (!(target instanceof HTMLElement)) return false;
  // xterm keeps focus in a hidden textarea; terminal shortcuts must still run.
  if (target.classList.contains("xterm-helper-textarea")) return false;
  return target.isContentEditable
    || target instanceof HTMLInputElement
    || target instanceof HTMLTextAreaElement
    || target instanceof HTMLSelectElement;
}

function stepTab(offset: number): void {
  if (sessions.length < 2) return;
  const index = active ? sessions.indexOf(active) : -1;
  selectSession(sessions[(index + offset + sessions.length) % sessions.length]);
}

function selectTab(number: number): void {
  const session = sessions[number - 1];
  if (session) selectSession(session);
}

const zoomBases = new WeakMap<Session, number>();

/** Zoom changes the rendered font only; the saved terminal preference is untouched. */
function zoomTerminals(step: number | null): void {
  if (!sessions.length) { message("Open a session before zooming."); return; }
  let width = settings.fontSize;
  for (const session of sessions) {
    const base = zoomBases.get(session) ?? (Number(session.terminal.options.fontSize) || settings.fontSize);
    zoomBases.set(session, base);
    width = step === null ? base : Math.min(32, Math.max(10, base + step));
    session.terminal.options.fontSize = width;
  }
  fitTerminals();
  message(step === null ? "Zoom reset." : `Font size ${width}px.`);
}

async function toggleFullScreen(): Promise<void> {
  try {
    if (document.fullscreenElement) await document.exitFullscreen();
    else await document.documentElement.requestFullscreen();
  } catch (error: unknown) {
    message(errorMessage(error));
  }
}

function copySelection(): void {
  const text = active?.terminal.getSelection() ?? "";
  if (!text) { message("Select text in the terminal before copying."); return; }
  void navigator.clipboard.writeText(text)
    .then(() => message("Copied the selection."))
    .catch((error: unknown) => message(errorMessage(error)));
}

function openCommandFor(scope: SendScope): void {
  const picker = element<HTMLSelectElement>("command-target");
  if (picker.value === scope) commandWindow.toggle(true);
  else {
    picker.value = scope;
    picker.dispatchEvent(new Event("change"));
  }
}

/** Actions a shortcut can run. Each tolerates having no active session. */
const shortcutActions: Record<string, () => void> = {
  "session.connect": () => showDialog("device"),
  "session.express": () => showDialog("quick"),
  "session.localShell": () => openSession(null, "Local shell", "local"),
  "session.sftp": () => {
    if (!active?.endpoint) { message("Open a saved SSH session first."); return; }
    openSession(active.endpoint, active.name, "sftp", null, active.usingVault);
  },
  "session.reconnect": () => { if (active) reconnectSession(active); },
  "session.reconnectAll": () => {
    const targets = sessions.filter((session) => session.state === "ended");
    if (!targets.length) { message("No ended tabs to reconnect."); return; }
    const slots = availableSessionSlots();
    if (slots <= 0) { message("Close a tab before reconnecting."); return; }
    for (const session of targets.slice(0, slots)) reconnectSession(session);
  },
  "session.disconnect": () => { if (active?.state === "open") void disconnect(active); },
  "session.disconnectAll": () => {
    for (const session of sessions.filter((candidate) => candidate.state === "open")) void disconnect(session);
  },
  "session.clone": () => {
    if (!active) return;
    if (availableSessionSlots() <= 0) { message("Close a tab before cloning."); return; }
    openSession(active.endpoint, active.name, active.kind, active.serial ?? null, active.usingVault);
  },
  "session.activeList": () => element<HTMLButtonElement>("manage-sessions").click(),
  "tab.next": () => stepTab(1),
  "tab.previous": () => stepTab(-1),
  "tab.close": () => { if (active) void removeSession(active); },
  "tab.select1": () => selectTab(1),
  "tab.select2": () => selectTab(2),
  "tab.select3": () => selectTab(3),
  "tab.select4": () => selectTab(4),
  "tab.select5": () => selectTab(5),
  "tab.select6": () => selectTab(6),
  "tab.select7": () => selectTab(7),
  "tab.select8": () => selectTab(8),
  "tab.select9": () => selectTab(9),
  "tab.select0": () => selectTab(10),
  "terminal.copy": copySelection,
  "terminal.paste": () => {
    if (!active) return;
    if (active.state !== "open") { message("Open a session before pasting."); return; }
    void pasteClipboard(active, "");
  },
  "terminal.selectAll": () => active?.terminal.selectAll(),
  "terminal.find": () => showFind(),
  "terminal.clear": () => active?.terminal.clear(),
  "terminal.reset": () => active?.terminal.reset(),
  "view.zoomIn": () => zoomTerminals(1),
  "view.zoomOut": () => zoomTerminals(-1),
  "view.zoomReset": () => zoomTerminals(null),
  "view.fullScreen": () => void toggleFullScreen(),
  "view.sidebar": () => sidebarLayout?.toggle(),
  "view.commandWindow": () => commandWindow.toggle(),
  "view.commandDock": () => commandDock.toggle(),
  "command.active": () => openCommandFor("active"),
  "command.visible": () => openCommandFor("visible"),
  "command.all": () => openCommandFor("all"),
  "commandDock.filter": () => commandDock.focusFilter(),
  "app.settings": () => openSettings(),
};

const textEntrySensitive = new Set(["terminal.copy", "terminal.paste", "terminal.selectAll"]);

document.addEventListener("keydown", (event) => {
  if (event.key === "Escape" && toolsMenu.open) toolsMenu.open = false;
  if (event.defaultPrevented) return;
  // A modal dialog, including the shortcut recorder, owns the keyboard.
  if (document.querySelector("dialog[open]")) return;
  const chord = chordFromEvent(event);
  if (!chord) return;
  const action = actionsForChord(shortcutBindings, chord).find((id) => shortcutActions[id]);
  if (!action) return;
  // Text fields keep their own copy, paste and select-all behaviour.
  if (isTextEntry(event.target) && textEntrySensitive.has(action)) return;
  event.preventDefault();
  event.stopPropagation();
  shortcutActions[action]();
}, { capture: true });findBar.addEventListener("keydown", (event) => {
  if (event.key === "Escape") closeFind();
});

sessionAction.addEventListener("click", () => {
  if (!active) return;
  if (active.state === "ended") {
    reconnectSession(active);
  } else {
    void disconnect(active);
  }
});
manualConnect.addEventListener("click", () => {
  if (active?.state !== "ended" || !active.usingVault) return;
  reconnectSession(active, false);
});
hostForm("pane");
element("reset-connection-defaults").addEventListener("click", () => {
  if (submit.disabled) return;
  try {
    localStorage.removeItem(keys.defaults);
    noteWorkspaceSettingChanged();
    connectionDefaults = {};
    prepareDefaultsPane();
    defaultsStatus.textContent = "Connection defaults restored.";
    message("Connection defaults restored.");
  } catch (error) {
    formError.textContent = errorMessage(error);
    formError.hidden = false;
  }
});
element("quick-connect").addEventListener("click", () => showDialog("quick"));
for (const id of ["add-device", "welcome-add"]) {
  element(id).addEventListener("click", () => showDialog("device"));
}
for (const id of ["dialog-close", "dialog-cancel"]) {
  element(id).addEventListener("click", () => {
    if (!submit.disabled) dialog.close();
  });
}
dialog.addEventListener("cancel", (event) => {
  if (submit.disabled) event.preventDefault();
});
removeDialog.addEventListener("cancel", (event) => {
  if (removeConfirm.disabled) event.preventDefault();
});
const savedSessions = bindSavedSessions({
  editKeywords(key, label) {
    editKeywords(label, savedSessions.keywordChoice(key), keywords.sets,
      choice => savedSessions.setKeywordChoice(key, choice));
  },
  list: () => profiles,
  refresh: async () => { await refreshDevices(); },
  renameFolder: async (from, to) => setProfiles(await desktop.renameProfileFolder(from, to)),
  moveEntries: async (folders, ids, destination) => setProfiles(await desktop.moveProfileEntries(folders, ids, destination)),
  deleteFolders: async (folders, ids) => setProfiles(await desktop.deleteProfileFolders(folders, ids)),
  addDevice: (group) => showDialog("device", null, group),
  connect: connectProfiles,
  editProfiles: (targets) => {
    if (targets.length === 1) showDialog("device", targets[0]);
    else deviceManager.editProfiles(targets);
  },
  removeProfile: confirmRemoveProfile,
  exportProfiles: async (targets) => { await deviceExport.open(targets, true); },
  renderDevice,
  error: () => libraryError,
});
const deviceManager = bindDeviceManager({
  tree: savedSessions.tree,
  set: (devices) => {
    setProfiles(devices);
    renderDevices();
  },
  connect: connectProfiles,
  exportDevices: (devices, redact) => deviceExport.open(devices, redact),
});
function scopeSessions(scope: SendScope): Session[] {
  const open = sessions.filter((session) => session.state === "open");
  if (scope === "active") return active?.state === "open" ? [active] : [];
  if (scope === "visible") return open.filter((session) => !session.pane.hidden);
  return open;
}

function sendToScope(scope: SendScope, text: string): number {
  const targets = scopeSessions(scope);
  const bytes = new TextEncoder().encode(text);
  for (const session of targets) queueInput(session, bytes);
  return targets.length;
}

async function sendCommandToScope(scope: SendScope, body: string, appendEnter: boolean): Promise<number> {
  let targets = scopeSessions(scope);
  if (!targets.length) return 0;
  const parts = expandSendString(body, appendEnter);
  let clipboardText: string | null = null;
  if (parts.some((part) => part.type === "clipboard")) {
    clipboardText = await readClipboardText();
    if (clipboardText === null) throw new Error("Could not read the clipboard.");
    targets = targets.filter((session) => !session.removed && session.state === "open");
    if (!targets.length) return 0;
    await reviewClipboardCommand(targets, body, clipboardText);
    targets = targets.filter((session) => !session.removed && session.state === "open");
    if (!targets.length) return 0;
  }
  const encoder = new TextEncoder();
  for (const part of parts) {
    if (part.type === "pause") {
      await new Promise((resolve) => window.setTimeout(resolve, part.ms));
      targets = targets.filter((session) => !session.removed && session.state === "open");
    } else {
      const bytes = part.type === "clipboard" ? encoder.encode(clipboardText ?? "") : part.bytes;
      if (!bytes.length) continue;
      for (const session of targets) queueInput(session, bytes);
    }
  }
  return targets.length;
}

function scopeLabel(scope: SendScope): string {
  return scope === "active" ? "the active session" : scope === "visible" ? "visible sessions" : "all sessions";
}

function scopeEmptyMessage(scope: SendScope): string {
  return scope === "active"
    ? "Open a terminal session first."
    : scope === "visible"
      ? "No visible sessions are open."
      : "No sessions are open.";
}

function choiceLabel(choices: readonly { id: string; label: string }[], id: string): string {
  return choices.find((choice) => choice.id === id)?.label ?? id;
}

async function sendStringToText(body: string): Promise<string> {
  const parts = expandSendString(body, false);
  const decoder = new TextDecoder();
  let text = "";
  for (const part of parts) {
    if (part.type === "data") {
      text += decoder.decode(part.bytes, { stream: true });
    } else if (part.type === "pause") {
      text += decoder.decode();
    } else {
      const clipboard = await readClipboardText();
      if (clipboard === null) throw new Error("Could not read the clipboard.");
      text += clipboard;
    }
  }
  return text + decoder.decode();
}

function applyScrollAction(terminal: Terminal, action: string): void {
  switch (action) {
    case "SB_LINE_UP": terminal.scrollLines(-1); break;
    case "SB_LINE_DOWN": terminal.scrollLines(1); break;
    case "SB_PAGE_UP": terminal.scrollPages(-1); break;
    case "SB_PAGE_DOWN": terminal.scrollPages(1); break;
    case "SB_HALF_PAGE_UP": terminal.scrollLines(-Math.max(1, Math.floor(terminal.rows / 2))); break;
    case "SB_HALF_PAGE_DOWN": terminal.scrollLines(Math.max(1, Math.floor(terminal.rows / 2))); break;
    case "SB_BEGIN": terminal.scrollToTop(); break;
    case "SB_END": terminal.scrollToBottom(); break;
    default: throw new Error("This terminal has no horizontal scrollback.");
  }
}

function localFileName(path: string): string {
  const parts = path.split(/[\\/]/);
  return parts[parts.length - 1] || path;
}

async function executeCommand(command: SavedCommand, scope: SendScope): Promise<string> {
  switch (command.function) {
    case "send-string": {
      if (scopeSessions(scope).length === 0) throw new Error(scopeEmptyMessage(scope));
      const recipients = await sendCommandToScope(scope, command.body, command.appendEnter);
      if (!recipients) throw new Error(scopeEmptyMessage(scope));
      return `${command.name} sent to ${recipients} ${recipients === 1 ? "session" : "sessions"} (${scopeLabel(scope)}).`;
    }
    case "send-to-command-window": {
      const text = await sendStringToText(command.body);
      commandWindow.insert(text, scope);
      return `Loaded ${command.name} in the command window (${scopeLabel(scope)}).`;
    }
    case "credentials": {
      if (scope !== "active") throw new Error("Credentials commands only run for the active session.");
      const session = active;
      if (!session || session.removed || session.state !== "open" || !session.id) {
        throw new Error("Open a terminal session to send credentials.");
      }
      const sessionId = session.id;
      const logins = vaultLogins(await desktop.listCredentials());
      const credential = logins.find((login) => login.id === command.detail);
      if (!credential) throw new Error("This saved login is missing from Settings → Credentials.");
      await reviewCredentialCommand(session, credential, command.credentialFields, () =>
        desktop.sendSavedCredential(sessionId, credential.id, command.credentialFields));
      return `Sent ${credentialFieldLabel(command.credentialFields).toLowerCase()} for "${credential.name}" to ${session.name}.`;
    }
    case "menu": {
      const action = shortcutActions[command.detail];
      if (!action) throw new Error("This menu action is not available.");
      action();
      const label = shortcutDefinitions.find((item) => item.id === command.detail)?.label ?? command.detail;
      return `Ran ${label}.`;
    }
    case "scroll-bar": {
      if (["SB_COLUMN_LEFT", "SB_COLUMN_RIGHT", "SB_PAGE_LEFT", "SB_PAGE_RIGHT"].includes(command.detail)) {
        throw new Error("This terminal has no horizontal scrollback.");
      }
      const targets = scopeSessions(scope);
      if (!targets.length) throw new Error(scopeEmptyMessage(scope));
      for (const session of targets) applyScrollAction(session.terminal, command.detail);
      return `Ran ${choiceLabel(SCROLL_BAR_FUNCTIONS, command.detail)} in ${targets.length} ${targets.length === 1 ? "session" : "sessions"} (${scopeLabel(scope)}).`;
    }
    case "telnet": {
      const targets = scopeSessions(scope).filter((session) => session.kind === "telnet");
      if (!targets.length) throw new Error("Open a Telnet session to send Telnet functions.");
      const sequence = TELNET_SEQUENCES[command.detail];
      if (!sequence) throw new Error("This Telnet function is not available.");
      const bytes = Uint8Array.from(sequence);
      for (const session of targets) queueInput(session, bytes);
      return `Sent ${choiceLabel(TELNET_FUNCTIONS, command.detail)} to ${targets.length} Telnet ${targets.length === 1 ? "session" : "sessions"}.`;
    }
    case "tn3270":
      throw new Error("TN3270 functions require a TN3270 session, which this app does not emulate.");
    case "vt": {
      if (command.detail === "VT_PRINT_SCREEN") {
        const session = active;
        if (!session || session.removed || session.state !== "open") throw new Error("Open a terminal session to print.");
        const opened = await desktop.printTranscript(getTranscript(session.terminal));
        return opened ? "Opened a printable screen transcript." : "Printing was cancelled.";
      }
      if (command.detail === "VT_AUTO_PRINT" || command.detail === "VT_HOLD_SCREEN") {
        throw new Error(`${choiceLabel(VT_FUNCTIONS, command.detail)} is not available in this terminal.`);
      }
      const sequence = VT_SEQUENCES[command.detail];
      if (!sequence) throw new Error("This VT function is not available.");
      const targets = scopeSessions(scope);
      if (!targets.length) throw new Error(scopeEmptyMessage(scope));
      for (const session of targets) queueInput(session, Uint8Array.from(sequence));
      return `Sent ${choiceLabel(VT_FUNCTIONS, command.detail)} to ${targets.length} ${targets.length === 1 ? "session" : "sessions"} (${scopeLabel(scope)}).`;
    }
    case "ssh": {
      const sshTargets = () => scopeSessions(scope).filter((session) => session.kind === "ssh");
      switch (command.detail) {
        case "SSH_BREAK": {
          const targets = sshTargets();
          if (!targets.length) throw new Error("Open an SSH session to send BREAK.");
          const sequence = new TextEncoder().encode("~B");
          for (const session of targets) queueInput(session, sequence);
          return `Sent BREAK to ${targets.length} SSH ${targets.length === 1 ? "session" : "sessions"}.`;
        }
        case "SSH_CLOSE_SESSION": {
          const targets = sshTargets();
          if (!targets.length) throw new Error("Open an SSH session to close.");
          const count = targets.length;
          for (const session of [...targets]) await removeSession(session);
          return `Closed ${count} SSH ${count === 1 ? "session" : "sessions"}.`;
        }
        case "SSH_NEW_SESSION": {
          if (availableSessionSlots() <= 0) throw new Error("Close a tab before opening another session.");
          if (active && active.state === "open" && active.kind === "ssh" && active.endpoint) {
            const name = active.name;
            openSession(active.endpoint, name, "ssh", null, active.usingVault);
            return `Opened a new ${name} session.`;
          }
          openSession(null, "Local shell", "local");
          return "Opened a local shell session.";
        }
        case "SSH_NEXT_SESSION":
        case "SSH_PREV_SESSION": {
          if (sessions.length === 0) return "Open a session first.";
          if (sessions.length === 1) return "Only one session is open.";
          stepTab(command.detail === "SSH_NEXT_SESSION" ? 1 : -1);
          return `Switched to ${active?.name ?? "the next session"}.`;
        }
        case "SSH_FLUSH_AGENT":
          return "SSH agent identities are managed by the system ssh-agent; nothing was flushed.";
        case "SSH_TOGGLE_MONITOR_SERVER":
          throw new Error("The monitoring server is not available in this app.");
        default:
          throw new Error("This SSH function is not available.");
      }
    }
    case "button-bar": {
      const visible = command.detail === "show" ? true : command.detail === "hide" ? false : !buttonBar.isVisible();
      buttonBar.setVisible(visible);
      return `${visible ? "Showing" : "Hiding"} the button bar.`;
    }
    case "run-script": {
      const args = splitCommandArguments(command.arguments);
      await desktop.launchLocal(command.detail, args);
      return `Started ${localFileName(command.detail)}.`;
    }
    case "launch-application": {
      await desktop.launchLocal(command.detail, []);
      return `Launched ${localFileName(command.detail)}.`;
    }
    default:
      throw new Error(`The ${FUNCTION_LABELS[command.function] ?? command.function} function is not available.`);
  }
}

const commandWindow = bindCommandWindow({
  send: sendToScope,
  count: (scope) => scopeSessions(scope).length,
});
const buttonBar = bindButtonBar({ send: sendToScope });
const commandDockBase = bindCommandDock({
  execute: executeCommand,
  review: (command) => {
    const session = active;
    if (!session || session.removed || session.state !== "open") return false;
    reviewInput(session, command.body, false, command.name);
    return true;
  },
  count: (scope) => scopeSessions(scope).length,
  credentials: async () => vaultLogins(await desktop.listCredentials()),
  focusSession: () => {
    if (active && !active.removed && active.state === "open") active.terminal.focus();
  },
});
function hideTransferForDock(): boolean {
  if (!transferPanel?.isOpen) return true;
  transferPanel.hide();
  return !transferPanel.isOpen;
}
const commandDock: CommandDockHandle = {
  open(options) {
    if (!hideTransferForDock()) return;
    commandDockBase.open(options);
  },
  hide: () => commandDockBase.hide(),
  minimize: () => commandDockBase.minimize(),
  unminimize() {
    if (!hideTransferForDock()) return;
    commandDockBase.unminimize();
  },
  toggle() {
    if (commandDockBase.isOpen) {
      commandDockBase.hide();
      return;
    }
    if (!hideTransferForDock()) return;
    commandDockBase.open();
  },
  focusFilter: () => commandDockBase.focusFilter(),
  reload: () => commandDockBase.reload(),
  get isOpen() {
    return commandDockBase.isOpen;
  },
};
transferPanel = bindTransferPanel({
  activeSession: activeSessionDescriptor,
  focusSession: () => {
    if (active && !active.removed && active.state === "open") active.terminal.focus();
  },
  hideCommandDock: () => commandDockBase.hide(),
  sftpDownloadWorkers: () => sftpDownloadWorkers(),
});
element<HTMLButtonElement>("transfer-expand").addEventListener("click", () => transferPanel?.open());
element<HTMLButtonElement>("open-transfer").addEventListener("click", () => transferPanel?.toggle());
bindContextMenuControls();
const sidebarLayout = bindSidebarLayout();
const keywordEditor = bindKeywordEditor();
const knownHosts = bindKnownHosts();
element("print-transcript").addEventListener("click", () => {
  if (!active) return;
  void desktop.printTranscript(getTranscript(active.terminal))
    .then((opened) => { if (opened) message("Opened a printable transcript."); })
    .catch((error: unknown) => message(errorMessage(error)));
});
let fitFrame = 0;
new ResizeObserver(() => {
  cancelAnimationFrame(fitFrame);
  fitFrame = requestAnimationFrame(() => fitTerminals());
}).observe(panes);

renderSessions();
void refreshDevices().then((loaded) => {
  if (loaded) restoreOpenDevices();
});
