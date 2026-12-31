import type { DeviceTerminalPreferences, EncryptedBackupAgent, EncryptedBackupCredentials, Endpoint, Profile, ProfileFields, SerialOptions, SessionKind, SshOptions, TerminalTheme } from "./desktop";
import { parseSettingsExport } from "./settings-export";
import type { DeviceImport } from "./settings-export";
import type { ExportedAppearance } from "./appearance-export";
import { parseExportedAppearance } from "./appearance-export";

export type Layout = "tabs" | "columns" | "rows";
export type Theme = TerminalTheme;

export interface TerminalSettings {
  /** Bundled scheme id, `system`, or a custom scheme id. */
  theme: string;
  fontSize: number;
  scrollback: number;
  reopenDevices?: boolean;
  /** Ask before a clipboard paste submits more than one line. Absent means yes. */
  confirmMultilinePaste?: boolean;
  /** Minimum contrast ratio for terminal text: 0 off, 4.5 AA, 7 AAA. */
  minimumContrastRatio?: number;
  /** Draw bold text in the bright ANSI colours. Absent means yes. */
  brightBold?: boolean;
  /** Custom font family, or empty/absent for the bundled stack. */
  fontFamily?: string;
  fontWeight?: number;
  fontWeightBold?: number;
  lineHeight?: number;
  letterSpacing?: number;
  cursorStyle?: "bar" | "block" | "underline";
  cursorBlink?: boolean;
  cursorWidth?: number;
  cursorInactiveStyle?: "outline" | "block" | "bar" | "underline" | "none";
  /** Padding around the terminal surface, in pixels. */
  padding?: number;
  /** Use the bundled monospace face first. Absent means yes. */
  bundledFont?: boolean;
  /** Enable programming ligatures in terminals. Absent means no. */
  ligatures?: boolean;
  /** Use Unicode 11 character widths. Absent means yes. */
  unicode11?: boolean;
  /** Use the WebGL renderer with automatic DOM fallback. Absent means no. */
  webgl?: boolean;
  /** Terminal background opacity, 0.2–1. Absent means 1. */
  backgroundOpacity?: number;
  /** Blur radius for the terminal background layer, in pixels. */
  backgroundBlur?: number;
  /** Dimming applied to a terminal background image, 0–0.9. */
  backgroundDim?: number;
  /** Image fit mode: cover, contain, stretch, or tile. */
  backgroundFit?: string;
  /** Raster background image as a data URL. */
  backgroundImage?: string;
  /** Parallel download connections for the File transfer pane, 1–8. Absent means 4. */
  sftpDownloadWorkers?: number;
}

export interface SessionDescriptor {
  name: string;
  endpoint: Endpoint | null;
  kind: SessionKind;
  serial?: SerialOptions | null;
  useVault?: boolean;
}

export interface Snapshot {
  name: string;
  layout: Layout;
  sessions: SessionDescriptor[];
  startup?: boolean;
}

export const keys = {
  settings: "sungrazer-ssh-terminal-v1",
  snapshots: "sungrazer-ssh-snapshots-v1",
  notes: "sungrazer-ssh-notes-v1",
  reopen: "sungrazer-ssh-reopen-devices-v1",
  defaults: "sungrazer-ssh-connection-defaults-v1",
  deviceLibrary: "sungrazer-ssh-device-library-v1",
  sidebar: "sungrazer-ssh-sidebar-v1",
  appearance: "sungrazer-ssh-appearance-v1",
  appTheme: "sungrazer-ssh-app-theme-v1",
  appAccent: "sungrazer-ssh-app-accent-v1",
  ui: "sungrazer-ssh-ui-appearance-v1",
  keywords: "sungrazer-ssh-keywords-v1",
  updates: "sungrazer-ssh-updates-v1",
  shortcuts: "sungrazer-ssh-shortcuts-v1",
  customSchemes: "sungrazer-ssh-custom-schemes-v1",
  commands: "sungrazer-ssh-commands-v1",
  commandDock: "sungrazer-ssh-command-dock-v1",
  buttonBar: "sungrazer-ssh-button-bar-v1",
  commandHistory: "sungrazer-ssh-command-history-v1",
};

export function readStored<T>(key: string, initial: T): T {
  try {
    return JSON.parse(localStorage.getItem(key) ?? "null") as T ?? initial;
  } catch {
    return initial;
  }
}

function parseDelimited(text: string, delimiter: string): string[][] {
  const records: string[][] = [];
  let record: string[] = [];
  let field = "";
  let quoted = false;
  let closedQuote = false;
  for (let index = 0; index < text.length; index += 1) {
    const char = text[index];
    if (quoted) {
      if (char === '"' && text[index + 1] === '"') {
        field += '"';
        index += 1;
      } else if (char === '"') {
        quoted = false;
        closedQuote = true;
      } else {
        field += char;
      }
    } else if (char === delimiter || char === "\n" || char === "\r") {
      record.push(field);
      field = "";
      closedQuote = false;
      if (char !== delimiter) {
        if (record.some(Boolean)) records.push(record);
        record = [];
        if (char === "\r" && text[index + 1] === "\n") index += 1;
      }
    } else if (char === '"' && !field && !closedQuote) {
      quoted = true;
    } else if (closedQuote || char === '"') {
      throw new Error("A delimited field contains unexpected quotes.");
    } else {
      field += char;
    }
  }
  if (quoted) throw new Error("A delimited field is missing its closing quote.");
  record.push(field);
  if (record.some(Boolean)) records.push(record);
  return records;
}

function profilePort(value: unknown) {
  if (value === "" || value == null) return null;
  const number = typeof value === "string" && /^\d+$/.test(value) ? Number(value) : value;
  if (typeof number !== "number" || !Number.isInteger(number) || number < 1 || number > 65535) {
    throw new Error("SSH ports must be whole numbers between 1 and 65535.");
  }
  return number;
}

export function readTerminalPreferences(value: unknown): DeviceTerminalPreferences {
  if (value == null) return {};
  if (typeof value !== "object" || Array.isArray(value)) throw new Error("Invalid terminal preferences.");
  const data = value as Record<string, unknown>;
  const choice = <T extends string>(label: string, input: unknown, choices: readonly T[]): T | null => {
    if (input == null || input === "") return null;
    const found = choices.find((entry) => entry === input);
    if (!found) throw new Error(`Invalid terminal ${label}.`);
    return found;
  };
  const integer = (label: string, input: unknown, min: number, max: number) => {
    if (input == null || input === "") return null;
    const number = typeof input === "string" && /^\d+$/.test(input) ? Number(input) : input;
    if (typeof number !== "number" || !Number.isInteger(number) || number < min || number > max) {
      throw new Error(`Terminal ${label} must be a whole number between ${min} and ${max}.`);
    }
    return number;
  };
  const decimal = (label: string, input: unknown, min: number, max: number) => {
    if (input == null || input === "") return null;
    const number = typeof input === "string" ? Number(input) : input;
    if (typeof number !== "number" || !Number.isFinite(number) || number < min || number > max) {
      throw new Error(`Terminal ${label} must be between ${min} and ${max}.`);
    }
    return number;
  };
  const flag = (label: string, input: unknown) => {
    if (input == null || input === "") return null;
    if (typeof input === "boolean") return input;
    if (input === "true") return true;
    if (input === "false") return false;
    throw new Error(`Invalid terminal ${label}.`);
  };
  const family = (() => {
    if (data.fontFamily == null || data.fontFamily === "") return null;
    if (typeof data.fontFamily !== "string") throw new Error("Invalid terminal font family.");
    const trimmed = data.fontFamily.trim();
    if ([...trimmed].length > 120 || /[\u0000-\u001f\u007f]/.test(trimmed)) {
      throw new Error("Use a terminal font family of at most 120 characters without control characters.");
    }
    return trimmed || null;
  })();
  const themeId = (input: unknown): string | null => {
    if (input == null || input === "") return null;
    if (typeof input !== "string") throw new Error("Invalid terminal theme.");
    const id = input.trim();
    // Bundled scheme ids, `system` and custom `custom-<slug>` ids all fit this
    // shape; anything else cannot name a scheme. Unknown but well-formed ids
    // are allowed so a profile or backup from another install keeps its scheme
    // choice, and resolveSchemeWithCustom falls back to the default theme.
    if (id.length > 64 || !/^[a-z0-9]+(?:-[a-z0-9]+)*$/.test(id)) {
      throw new Error("Invalid terminal theme.");
    }
    return id;
  };
  return {
    theme: themeId(data.theme),
    fontSize: integer("font size", data.fontSize, 10, 32),
    scrollback: integer("scrollback", data.scrollback, 100, 128000),
    columns: integer("columns", data.columns, 2, 1000),
    rows: integer("rows", data.rows, 1, 500),
    cursor: choice("cursor", data.cursor, ["bar", "block", "underline"] as const),
    term: choice("type", data.term, ["xterm-256color", "xterm", "vt100", "vt102", "vt220", "vt320", "ansi", "scoansi", "linux", "dumb"] as const),
    fontFamily: family,
    fontWeight: integer("font weight", data.fontWeight, 100, 900),
    fontWeightBold: integer("bold weight", data.fontWeightBold, 100, 900),
    lineHeight: decimal("line height", data.lineHeight, 0.8, 2),
    letterSpacing: decimal("letter spacing", data.letterSpacing, -1, 5),
    padding: integer("padding", data.padding, 0, 24),
    cursorBlink: flag("cursor blink", data.cursorBlink),
    cursorWidth: integer("cursor width", data.cursorWidth, 1, 10),
    cursorInactive: choice("inactive cursor", data.cursorInactive, ["outline", "block", "bar", "underline", "none"] as const),
    minimumContrastRatio: decimal("minimum contrast ratio", data.minimumContrastRatio, 0, 7),
  };
}

const protocolIds = ["ssh", "sftp", "telnet", "raw"] as const;

function readProtocol(value: unknown): ProfileFields["protocol"] {
  if (value == null || value === "") return "ssh";
  const found = protocolIds.find((id) => id === value);
  if (!found) throw new Error("Choose a protocol of SSH, SFTP, Telnet, or Raw TCP.");
  return found;
}

function readLogon(value: unknown): NonNullable<ProfileFields["logon"]> {
  if (typeof value !== "object" || value === null || Array.isArray(value)) {
    throw new Error("Invalid logon actions.");
  }
  const data = value as Record<string, unknown>;
  if (data.initialCommand != null && typeof data.initialCommand !== "string") {
    throw new Error("Invalid logon command.");
  }
  if (data.expectSend != null && !Array.isArray(data.expectSend)) {
    throw new Error("Invalid logon steps.");
  }
  const steps = (data.expectSend ?? []) as unknown[];
  if (steps.length > 32) throw new Error("Use at most 32 logon steps.");
  return {
    initialCommand: String(data.initialCommand ?? ""),
    sendInitialCarriageReturn: data.sendInitialCarriageReturn === true,
    expectSend: steps.map((step) => {
      if (typeof step !== "object" || step === null) throw new Error("Invalid logon step.");
      const entry = step as Record<string, unknown>;
      if (typeof entry.expect !== "string" || typeof entry.send !== "string") {
        throw new Error("Invalid logon step.");
      }
      return {
        expect: entry.expect,
        send: entry.send,
        timeoutMs: typeof entry.timeoutMs === "number" ? entry.timeoutMs : null,
      };
    }),
    // A file never arms automation: the operator must review and enable it on
    // the saved device before it can type into a connection.
    enabled: false,
  };
}

function readLogging(value: unknown): NonNullable<ProfileFields["logging"]> {
  if (typeof value !== "object" || value === null || Array.isArray(value)) {
    throw new Error("Invalid logging settings.");
  }
  const data = value as Record<string, unknown>;
  const mode = data.mode === "screen" ? "screen" : "raw";
  return {
    mode,
    filename: typeof data.filename === "string" ? data.filename.slice(0, 120) : "",
    startOnConnect: data.startOnConnect === true,
    timestamp: data.timestamp === true,
    midnightRollover: data.midnightRollover === true,
    uniqueName: data.uniqueName !== false,
    append: data.append === true,
  };
}

function readBackupDevice(entry: unknown): ProfileFields {
  if (typeof entry !== "object" || entry === null || !("host" in entry)
    || typeof entry.host !== "string" || !entry.host.trim()) {
    throw new Error("Each device needs a host.");
  }
  const fields = entry as Record<string, unknown>;
  for (const key of ["name", "username", "group", "description"]) {
    if (fields[key] != null && typeof fields[key] !== "string") throw new Error(`Invalid device ${key}.`);
  }
  const host = entry.host.trim();
  const device: ProfileFields = { host, name: String(fields.name ?? "").trim() || host, group: String(fields.group ?? "").trim(),
    protocol: readProtocol(fields.protocol), username: String(fields.username ?? "").trim(), port: profilePort(fields.port) };
  if (typeof fields.description === "string") device.description = fields.description.trim();
  if (fields.terminal != null) device.terminal = readTerminalPreferences(fields.terminal);
  if (fields.logon != null) device.logon = readLogon(fields.logon);
  if (fields.logging != null) device.logging = readLogging(fields.logging);
  if (fields.options == null) return device;
  if (typeof fields.options !== "object" || Array.isArray(fields.options)) throw new Error("Invalid SSH options.");
  const options = fields.options as Partial<SshOptions>;
  return { ...device, options: {
    identityFile: options.identityFile ?? "", certificateFile: options.certificateFile ?? "",
    jumpHost: options.jumpHost ?? "", keepAlive: options.keepAlive ?? null, socksPort: options.socksPort ?? null,
    compression: options.compression ?? false, forwardAgent: options.forwardAgent ?? false, forwardX11: options.forwardX11 ?? false,
    tcpForward: options.tcpForward ?? null,
  } };
}

export function buildDeviceBackup(profiles: readonly Profile[], redact = false, appearance?: ExportedAppearance): string {
  const devices = profiles.map(({ id: _id, credentialId: _credentialId, username, options, ...fields }) => {
    if (!redact) return { ...fields, username, options };
    if (!options) return fields;
    const { identityFile: _identity, certificateFile: _certificate, jumpHost: _jump, ...transferable } = options;
    return { ...fields, options: transferable };
  });
  const document: Record<string, unknown> = { version: 1, devices };
  if (appearance) document.appearance = appearance;
  return JSON.stringify(document, null, 2);
}

function readBackupCredentialBinding(entry: unknown): string | null {
  const key = (entry as Record<string, unknown> | null)?.credentialKey;
  if (typeof key !== "string") return null;
  const trimmed = key.trim();
  return trimmed && [...trimmed].length <= 300 ? trimmed : null;
}

function readBackupCredentials(value: unknown): EncryptedBackupCredentials | undefined {
  if (value == null) return undefined;
  if (typeof value !== "object" || Array.isArray(value)) throw new Error("Invalid backup login data.");
  const data = value as Record<string, unknown>;
  if (data.format !== "sungrazer-credentials" || data.version !== 1) {
    throw new Error("This backup uses unsupported saved-login encryption.");
  }
  const text = (key: string) => {
    const field = data[key];
    if (typeof field !== "string" || !field) throw new Error("Invalid backup login data.");
    return field;
  };
  const number = (key: string, min: number, max: number) => {
    const field = data[key];
    if (typeof field !== "number" || !Number.isInteger(field) || field < min || field > max) {
      throw new Error("Invalid backup login data.");
    }
    return field;
  };
  return {
    format: "sungrazer-credentials",
    version: 1,
    kdf: text("kdf"),
    rounds: number("rounds", 1, 64),
    salt: text("salt"),
    iv: text("iv"),
    cipher: text("cipher"),
    mac: text("mac"),
    data: text("data"),
    tag: text("tag"),
    exportId: text("exportId"),
    count: number("count", 0, 5000),
  };
}

function readBackupAgent(value: unknown): EncryptedBackupAgent | undefined {
  if (value == null) return undefined;
  if (typeof value !== "object" || Array.isArray(value)) throw new Error("Invalid backup AI agent data.");
  const data = value as Record<string, unknown>;
  if (data.format !== "sungrazer-agent" || data.version !== 1) {
    throw new Error("This backup uses unsupported AI agent encryption.");
  }
  const text = (key: string) => {
    const field = data[key];
    if (typeof field !== "string" || !field) throw new Error("Invalid backup AI agent data.");
    return field;
  };
  const number = (key: string, min: number, max: number) => {
    const field = data[key];
    if (typeof field !== "number" || !Number.isInteger(field) || field < min || field > max) {
      throw new Error("Invalid backup AI agent data.");
    }
    return field;
  };
  return {
    format: "sungrazer-agent",
    version: 1,
    kdf: text("kdf"),
    rounds: number("rounds", 1, 64),
    salt: text("salt"),
    iv: text("iv"),
    cipher: text("cipher"),
    mac: text("mac"),
    data: text("data"),
    tag: text("tag"),
    exportId: text("exportId"),
    count: number("count", 0, 5000),
  };
}

export function parseDevices(text: string, filename: string): DeviceImport {
  const content = text.replace(/^\uFEFF/, "");
  if (filename.toLowerCase().endsWith(".xml")) return parseSettingsExport(content);
  const plain = (devices: ProfileFields[]): DeviceImport => ({ devices, logins: [], bindings: devices.map(() => null) });
  if (filename.toLowerCase().endsWith(".json")) {
    const backup: unknown = JSON.parse(content);
    if (typeof backup !== "object" || backup === null || !("devices" in backup)
      || !Array.isArray(backup.devices) || !("version" in backup)
      || (backup.version !== 1 && backup.version !== 2 && backup.version !== 3)) {
      throw new Error("Choose a Sungrazer SSH device backup with version 1, 2 or 3.");
    }
    const raw = backup.devices;
    const devices = raw.map(readBackupDevice);
    const record = backup as Record<string, unknown>;
    const appearance = record.appearance === undefined ? undefined : parseExportedAppearance(record.appearance);
    if (backup.version === 1) return { ...plain(devices), ...(appearance ? { appearance } : {}) };
    const credentials = readBackupCredentials(record.credentials);
    const agent = backup.version === 3 ? readBackupAgent(record.agent) : undefined;
    return {
      devices,
      logins: [],
      bindings: raw.map(readBackupCredentialBinding),
      ...(credentials ? { backupCredentials: credentials } : {}),
      ...(agent ? { backupAgent: agent } : {}),
      ...(appearance ? { appearance } : {}),
    };
  }
  const [header, ...rows] = parseDelimited(content, filename.toLowerCase().endsWith(".tsv") ? "\t" : ",");
  const columns = header?.map((cell) => cell.trim().toLowerCase()) ?? [];
  if (!columns.includes("host")) throw new Error("The first row must contain a host column.");
  const lookup = (column: string) => columns.indexOf(column);
  return plain(rows.map((row, index) => {
    if (row.length !== columns.length) throw new Error(`Device row ${index + 2} has the wrong number of columns.`);
    const get = (column: string) => row[lookup(column)]?.trim() ?? "";
    return readBackupDevice({ host: get("host"), name: get("name"), username: get("username"), group: get("group"), port: get("port"), protocol: get("protocol"), description: get("description") });
  }));
}
