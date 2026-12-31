import {
  commandFunctionSearchText,
  isCommandFunction,
  isCredentialFieldChoice,
  isValidFunctionDetail,
  validScriptArguments,
  type CommandFunction,
  type CredentialFieldChoice,
} from "./command-functions";
import { keys } from "./workspace";
import { noteWorkspaceSettingChanged } from "./workspace-sync";

export type CommandColor = "red" | "orange" | "yellow" | "green" | "teal" | "blue" | "purple" | "pink";

export const COMMAND_COLORS: readonly { id: CommandColor; label: string }[] = [
  { id: "red", label: "Red" },
  { id: "orange", label: "Orange" },
  { id: "yellow", label: "Yellow" },
  { id: "green", label: "Green" },
  { id: "teal", label: "Teal" },
  { id: "blue", label: "Blue" },
  { id: "purple", label: "Purple" },
  { id: "pink", label: "Pink" },
];

export interface SavedCommand {
  id: string;
  /** Label, trimmed, 1..80 chars. */
  name: string;
  /** Normalized folder path "A/B" or "". */
  folder: string;
  /** Function genre; default "send-string". */
  function: CommandFunction;
  /** Send String or Send String to Command Window text; empty for other functions. */
  body: string;
  /** Single-line hint, default "". */
  description: string;
  /** Icon colour id, default "". */
  iconColor: CommandColor | "";
  /** Send a carriage return after Send String; default true for send-string, false otherwise. */
  appendEnter: boolean;
  /** Function detail: catalog/action id, saved-login id, or local path; default "". */
  detail: string;
  /** Run Script arguments; default "". */
  arguments: string;
  /** Credentials: which fields to send; default "username". */
  credentialFields: CredentialFieldChoice;
}

export interface CommandDockState {
  /** Explicit folder paths (includes empty folders), normalized/deduped. */
  folders: string[];
  /** Collapsed folder paths. */
  collapsed: string[];
  /** Persisted panel width or null for the CSS default. */
  width: number | null;
  visible: boolean;
}

export interface CommandFolderNode {
  /** "" for root. */
  path: string;
  /** "" for root, last path segment otherwise. */
  name: string;
  folders: CommandFolderNode[];
  commands: SavedCommand[];
}

export type SendSegment =
  | { type: "data"; bytes: Uint8Array }
  | { type: "pause"; ms: number }
  | { type: "clipboard" };

export const COMMAND_STORAGE_KEY = keys.commands;
export const COMMAND_STATE_KEY = keys.commandDock;
export const MAX_COMMANDS = 1000;

const MAX_NAME = 80;
const MAX_FOLDER = 60;
const MAX_BODY = 12000;
const MAX_DESCRIPTION = 250;

// Body allows tab, LF and CR; everything else hidden is rejected.
const BODY_CONTROL = /[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f-\u009f\u202a-\u202e\u2066-\u2069]/u;
// Descriptions and folder segments must be single-line printable text.
const INLINE_CONTROL = /[\u0000-\u001f\u007f-\u009f\u202a-\u202e\u2066-\u2069]/u;

const naturalSort = new Intl.Collator(undefined, { numeric: true });
const encoder = new TextEncoder();

export function newCommandId(): string {
  return Array.from(crypto.getRandomValues(new Uint8Array(16)), (byte) => byte.toString(16).padStart(2, "0")).join("");
}

export function normalizeFolderPath(input: string): string {
  return input.split("/").map((part) => part.trim()).filter(Boolean).join("/");
}

export function folderPathParts(input: string): string[] {
  const normalized = normalizeFolderPath(input);
  return normalized ? normalized.split("/") : [];
}

export function withinFolder(path: string, folder: string): boolean {
  return folder === "" || path === folder || path.startsWith(`${folder}/`);
}

export function validCommandBody(body: string): boolean {
  return Boolean(body.trim()) && body.length <= MAX_BODY && !BODY_CONTROL.test(body);
}

/**
 * Validates a folder path after normalization. Input may have surrounding
 * whitespace or repeated slashes; validation applies to the normalized path.
 * Root "" is not a valid explicit folder path.
 */
export function validFolderPath(path: string): boolean {
  const normalized = normalizeFolderPath(path);
  return normalized.length > 0 && normalized.length <= MAX_FOLDER && !INLINE_CONTROL.test(normalized);
}

export function isValidIconColor(value: unknown): value is CommandColor {
  return COMMAND_COLORS.some(({ id }) => id === value);
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function uniqueId(seen: Set<string>): string {
  let id = newCommandId();
  while (seen.has(id)) id = newCommandId();
  seen.add(id);
  return id;
}

export function parseStoredCommands(value: unknown): SavedCommand[] {
  if (!Array.isArray(value)) return [];
  const commands: SavedCommand[] = [];
  const seen = new Set<string>();
  for (const item of value) {
    if (commands.length >= MAX_COMMANDS) break;
    if (!isRecord(item)) continue;
    const name = typeof item.name === "string" ? item.name.trim() : "";
    if (!name || name.length > MAX_NAME) continue;
    let functionId: CommandFunction;
    if (item.function === undefined) functionId = "send-string";
    else if (isCommandFunction(item.function)) functionId = item.function;
    else continue;
    const isText = functionId === "send-string" || functionId === "send-to-command-window";
    if (isText && (typeof item.body !== "string" || !validCommandBody(item.body))) continue;
    let folder = typeof item.folder === "string" ? normalizeFolderPath(item.folder) : "";
    if (folder && !validFolderPath(folder)) continue;
    const description = typeof item.description === "string"
      && item.description.length <= MAX_DESCRIPTION && !INLINE_CONTROL.test(item.description)
      ? item.description
      : "";
    const iconColor = isValidIconColor(item.iconColor) ? item.iconColor : "";

    let detail = "";
    let args = "";
    let credentialFields: CredentialFieldChoice = "username";
    if (!isText) {
      if (typeof item.detail !== "string" || !isValidFunctionDetail(functionId, item.detail)) continue;
      detail = item.detail;
      if (item.arguments !== undefined) {
        if (typeof item.arguments !== "string" || !validScriptArguments(item.arguments)) continue;
        if (functionId === "run-script") args = item.arguments;
      }
      if (functionId === "credentials" && item.credentialFields !== undefined) {
        if (!isCredentialFieldChoice(item.credentialFields)) continue;
        credentialFields = item.credentialFields;
      }
    }

    const appendEnter = functionId === "send-string" && item.appendEnter !== false;

    const keep = typeof item.id === "string" && item.id.length > 0 && !seen.has(item.id);
    const id = keep ? (item.id as string) : uniqueId(seen);
    if (keep) seen.add(id);
    commands.push({
      id,
      name,
      folder,
      function: functionId,
      body: isText ? (item.body as string) : "",
      description,
      iconColor,
      appendEnter,
      detail,
      arguments: args,
      credentialFields,
    });
  }
  return commands;
}

export function readCommands(): SavedCommand[] {
  try {
    const raw = localStorage.getItem(COMMAND_STORAGE_KEY);
    return raw === null ? [] : parseStoredCommands(JSON.parse(raw));
  } catch {
    return [];
  }
}

export function writeCommands(commands: SavedCommand[]): void {
  // Quota and storage errors are left for the caller to surface.
  localStorage.setItem(COMMAND_STORAGE_KEY, JSON.stringify(commands));
  noteWorkspaceSettingChanged();
}

export function parseCommandState(value: unknown): CommandDockState {
  const state: CommandDockState = { folders: [], collapsed: [], width: null, visible: false };
  if (!isRecord(value)) return state;
  const paths = (input: unknown): string[] => {
    if (!Array.isArray(input)) return [];
    const result: string[] = [];
    for (const entry of input) {
      if (typeof entry !== "string") continue;
      const normalized = normalizeFolderPath(entry);
      if (!normalized || normalized.length > MAX_FOLDER || INLINE_CONTROL.test(normalized)) continue;
      if (!result.includes(normalized)) result.push(normalized);
    }
    return result;
  };
  state.folders = paths(value.folders);
  state.collapsed = paths(value.collapsed);
  if (typeof value.width === "number" && Number.isFinite(value.width) && value.width > 0) state.width = value.width;
  state.visible = value.visible === true;
  return state;
}

export function readCommandState(): CommandDockState {
  try {
    const raw = localStorage.getItem(COMMAND_STATE_KEY);
    return raw === null ? parseCommandState(null) : parseCommandState(JSON.parse(raw));
  } catch {
    return parseCommandState(null);
  }
}

export function writeCommandState(state: CommandDockState): void {
  localStorage.setItem(COMMAND_STATE_KEY, JSON.stringify(state));
  noteWorkspaceSettingChanged();
}

function withAncestors(paths: Iterable<string>, target: Set<string>): void {
  for (const path of paths) {
    const parts = folderPathParts(path);
    for (let count = 1; count <= parts.length; count += 1) target.add(parts.slice(0, count).join("/"));
  }
}

export function allCommandFolders(commands: SavedCommand[], folders: string[]): string[] {
  const all = new Set<string>();
  const explicit = folders.map(normalizeFolderPath).filter((path) => path && path.length <= MAX_FOLDER && !INLINE_CONTROL.test(path));
  withAncestors(explicit, all);
  withAncestors(commands.map((command) => normalizeFolderPath(command.folder)).filter(Boolean), all);
  return [...all].sort((a, b) => naturalSort.compare(a, b));
}

export function commandTree(commands: SavedCommand[], folders: string[], query = ""): CommandFolderNode {
  const root: CommandFolderNode = { path: "", name: "", folders: [], commands: [] };
  const nodes = new Map<string, CommandFolderNode>([["", root]]);
  const ensure = (rawPath: string): CommandFolderNode => {
    const path = normalizeFolderPath(rawPath);
    const existing = nodes.get(path);
    if (existing) return existing;
    const parts = folderPathParts(path);
    const parent = ensure(parts.slice(0, -1).join("/"));
    const node: CommandFolderNode = { path, name: parts[parts.length - 1], folders: [], commands: [] };
    nodes.set(path, node);
    parent.folders.push(node);
    return node;
  };

  const trimmed = query.trim().toLowerCase();
  const folderMode = trimmed.endsWith("/");
  const needle = folderMode ? normalizeFolderPath(trimmed.slice(0, -1)).toLowerCase() : trimmed;
  const includeAll = !folderMode && needle === "";

  if (includeAll || folderMode) {
    for (const folder of folders) {
      const path = normalizeFolderPath(folder);
      if (!path || path.length > MAX_FOLDER || INLINE_CONTROL.test(path)) continue;
      if (includeAll || path.toLowerCase().includes(needle)) ensure(path);
    }
  }

  for (const command of commands) {
    const folder = normalizeFolderPath(command.folder);
    if (!includeAll) {
      if (folderMode) {
        if (!folder.toLowerCase().includes(needle)) continue;
      } else {
        const haystacks = [
          command.name,
          command.description,
          command.body,
          folder,
          commandFunctionSearchText(command.function, command.detail),
          command.detail,
          command.arguments,
        ];
        if (!haystacks.some((text) => text.toLowerCase().includes(needle))) continue;
      }
    }
    ensure(folder).commands.push(command);
  }

  const sortNode = (node: CommandFolderNode) => {
    node.folders.sort((a, b) => naturalSort.compare(a.name, b.name));
    node.commands.sort((a, b) => naturalSort.compare(a.name, b.name));
    node.folders.forEach(sortNode);
  };
  sortNode(root);
  return root;
}

export function parseCommandBackup(text: string): { commands: Omit<SavedCommand, "id">[]; folders: string[] } {
  let data: unknown;
  try {
    data = JSON.parse(text.replace(/^\uFEFF/, ""));
  } catch {
    throw new Error("The command backup is not valid JSON.");
  }
  if (!isRecord(data) || (data.version !== 1 && data.version !== 2) || !Array.isArray(data.commands) || data.commands.length > MAX_COMMANDS) {
    throw new Error("Choose a Sungrazer SSH command backup with version 1 or 2 and up to 1,000 entries.");
  }
  const version = data.version;

  const folders: string[] = [];
  if (data.folders !== undefined) {
    if (!Array.isArray(data.folders) || data.folders.length > MAX_COMMANDS) {
      throw new Error("The backup contains an invalid folder entry.");
    }
    for (const entry of data.folders) {
      if (typeof entry !== "string") throw new Error("The backup contains an invalid folder entry.");
      const normalized = normalizeFolderPath(entry);
      if (!normalized || normalized.length > MAX_FOLDER || INLINE_CONTROL.test(normalized)) {
        throw new Error("The backup contains an invalid folder entry.");
      }
      if (!folders.includes(normalized)) folders.push(normalized);
    }
  }

  const invalidCommand = () => new Error("The backup contains an invalid command entry.");
  const commands = data.commands.map((item: unknown): Omit<SavedCommand, "id"> => {
    if (!isRecord(item)) throw invalidCommand();
    const name = typeof item.name === "string" ? item.name.trim() : "";
    if (!name || name.length > MAX_NAME) throw invalidCommand();
    if (typeof item.folder !== "string") throw invalidCommand();
    const folder = normalizeFolderPath(item.folder);
    if (folder && (folder.length > MAX_FOLDER || INLINE_CONTROL.test(folder))) throw invalidCommand();

    let description = "";
    if (item.description !== undefined) {
      if (typeof item.description !== "string" || item.description.length > MAX_DESCRIPTION
        || INLINE_CONTROL.test(item.description)) {
        throw invalidCommand();
      }
      description = item.description;
    }

    let iconColor: CommandColor | "" = "";
    if (item.iconColor !== undefined && item.iconColor !== "") {
      if (!isValidIconColor(item.iconColor)) throw new Error("The backup contains an unknown icon colour.");
      iconColor = item.iconColor;
    }

    if (version === 1) {
      if (item.function !== undefined && item.function !== "send-string") throw invalidCommand();
      if (typeof item.body !== "string" || !validCommandBody(item.body)) throw invalidCommand();
      let appendEnter = true;
      if (item.appendEnter !== undefined) {
        if (typeof item.appendEnter !== "boolean") throw invalidCommand();
        appendEnter = item.appendEnter;
      }
      return {
        name,
        folder,
        function: "send-string",
        body: item.body,
        description,
        iconColor,
        appendEnter,
        detail: "",
        arguments: "",
        credentialFields: "username",
      };
    }

    if (!isCommandFunction(item.function)) throw invalidCommand();
    const functionId = item.function;
    const isText = functionId === "send-string" || functionId === "send-to-command-window";
    let body = "";
    let detail = "";
    let args = "";
    let credentialFields: CredentialFieldChoice = "username";

    if (isText) {
      if (typeof item.body !== "string" || !validCommandBody(item.body)) throw invalidCommand();
      body = item.body;
      if (item.detail !== undefined && item.detail !== "") throw invalidCommand();
      if (item.arguments !== undefined && item.arguments !== "") throw invalidCommand();
      if (item.credentialFields !== undefined && !isCredentialFieldChoice(item.credentialFields)) {
        throw invalidCommand();
      }
    } else {
      if (item.body !== undefined && (typeof item.body !== "string" || item.body !== "")) throw invalidCommand();
      if (typeof item.detail !== "string" || !isValidFunctionDetail(functionId, item.detail)) throw invalidCommand();
      detail = item.detail;
      if (item.arguments !== undefined) {
        if (typeof item.arguments !== "string" || !validScriptArguments(item.arguments)) throw invalidCommand();
        if (functionId === "run-script") args = item.arguments;
        else if (item.arguments !== "") throw invalidCommand();
      }
      if (item.credentialFields !== undefined) {
        if (!isCredentialFieldChoice(item.credentialFields)) throw invalidCommand();
        if (functionId === "credentials") credentialFields = item.credentialFields;
      }
    }

    let appendEnter = functionId === "send-string";
    if (item.appendEnter !== undefined) {
      if (typeof item.appendEnter !== "boolean") throw invalidCommand();
      if (functionId === "send-string") appendEnter = item.appendEnter;
    }

    return {
      name,
      folder,
      function: functionId,
      body,
      description,
      iconColor,
      appendEnter,
      detail,
      arguments: args,
      credentialFields,
    };
  });

  return { commands, folders };
}

export function serializeCommandBackup(commands: SavedCommand[], folders: string[]): string {
  return JSON.stringify({
    version: 2,
    folders: allCommandFolders(commands, folders),
    commands: commands.map((command) => ({
      name: command.name,
      folder: normalizeFolderPath(command.folder),
      function: command.function,
      body: command.body,
      description: command.description,
      iconColor: command.iconColor,
      appendEnter: command.appendEnter,
      detail: command.detail,
      arguments: command.arguments,
      credentialFields: command.credentialFields,
    })),
  }, null, 2);
}

export function expandSendString(text: string, appendEnter = false): SendSegment[] {
  if (text === "") return [];
  let source = text;
  // Strip one trailing literal line ending so the checkbox adds the final CR.
  if (appendEnter) source = source.replace(/\r\n$|\n$|\r$/, "");

  const segments: SendSegment[] = [];
  let pending: number[] = [];
  const flush = () => {
    if (pending.length) {
      segments.push({ type: "data", bytes: new Uint8Array(pending) });
      pending = [];
    }
  };
  const pushBytes = (bytes: Uint8Array | number[]) => {
    for (const byte of bytes) pending.push(byte);
  };
  const pushText = (value: string) => pushBytes(encoder.encode(value));

  const simpleEscapes: Record<string, number> = {
    r: 0x0d,
    n: 0x0a,
    b: 0x08,
    e: 0x1b,
    t: 0x09,
    "\\": 0x5c,
  };

  let index = 0;
  while (index < source.length) {
    const char = source[index];
    if (char === "\\") {
      if (index + 1 >= source.length) {
        pushBytes([0x5c]);
        index += 1;
        continue;
      }
      const next = source[index + 1];
      if (next === "p") {
        flush();
        segments.push({ type: "pause", ms: 1000 });
        index += 2;
      } else if (next === "v") {
        flush();
        segments.push({ type: "clipboard" });
        index += 2;
      } else if (next >= "0" && next <= "7") {
        let end = index + 1;
        while (end < source.length && end < index + 4 && source[end] >= "0" && source[end] <= "7") end += 1;
        pending.push(parseInt(source.slice(index + 1, end), 8) & 0xff);
        index = end;
      } else if (next in simpleEscapes) {
        pending.push(simpleEscapes[next]);
        index += 2;
      } else {
        // Unknown escape: keep the backslash and the character literally.
        pushText("\\");
        pushText(next);
        index += 2;
      }
      continue;
    }
    if (char === "\r" || char === "\n") {
      // Literal line breaks (CR, LF, CRLF) send a single carriage return.
      if (char === "\r" && source[index + 1] === "\n") index += 2;
      else index += 1;
      pending.push(0x0d);
      continue;
    }
    let end = index;
    while (end < source.length && source[end] !== "\\" && source[end] !== "\r" && source[end] !== "\n") end += 1;
    pushText(source.slice(index, end));
    index = end;
  }

  if (appendEnter) pending.push(0x0d);
  flush();
  return segments;
}
