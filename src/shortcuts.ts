/**
 * Keyboard shortcut definitions, chord parsing, and the binding store.
 *
 * The defaults are modelled on the accelerator table of a mature commercial
 * terminal client: every action keeps both a modern and, where the reference
 * client offered one, a legacy accelerator (Ctrl+Insert beside Ctrl+Shift+C,
 * for example). Actions the reference client binds to features this app does
 * not offer are simply absent, and every binding stays user-editable.
 */

export type ShortcutGroup = "Sessions" | "Tabs" | "Terminal" | "View" | "Command window" | "Command Manager" | "Application";

export interface ShortcutDefinition {
  id: string;
  label: string;
  group: ShortcutGroup;
  description: string;
  /** Canonical chords. An empty list means the action starts unbound. */
  defaults: string[];
}

export type ShortcutBindings = Record<string, string[]>;

export const shortcutDefinitions: ShortcutDefinition[] = [
  {
    id: "session.connect",
    label: "New device",
    group: "Sessions",
    description: "Add a saved device and connect to it.",
    defaults: ["Alt+C"],
  },
  {
    id: "session.express",
    label: "Express connect",
    group: "Sessions",
    description: "Connect to a host without saving it.",
    defaults: ["Alt+Q"],
  },
  {
    id: "session.localShell",
    label: "Local shell",
    group: "Sessions",
    description: "Open a shell on this machine.",
    defaults: ["Alt+Shift+L"],
  },
  {
    id: "session.sftp",
    label: "SFTP session",
    group: "Sessions",
    description: "Open an SFTP tab for the active session.",
    defaults: ["Alt+P"],
  },
  {
    id: "session.reconnect",
    label: "Reconnect active tab",
    group: "Sessions",
    description: "Reconnect the active session.",
    defaults: ["Alt+Shift+R"],
  },
  {
    id: "session.reconnectAll",
    label: "Reconnect all ended tabs",
    group: "Sessions",
    description: "Reconnect every tab that has ended, up to the session limit.",
    defaults: ["Alt+A"],
  },
  {
    id: "session.disconnect",
    label: "Disconnect active tab",
    group: "Sessions",
    description: "Close the connection but keep the tab.",
    defaults: ["Alt+D"],
  },
  {
    id: "session.disconnectAll",
    label: "Disconnect all tabs",
    group: "Sessions",
    description: "Close every open connection, keeping the tabs.",
    defaults: ["Alt+Shift+D"],
  },
  {
    id: "session.clone",
    label: "Clone active tab",
    group: "Sessions",
    description: "Open another session with the same device and options.",
    defaults: ["Alt+Shift+C"],
  },
  {
    id: "session.activeList",
    label: "Active sessions",
    group: "Sessions",
    description: "Open the active-session manager.",
    defaults: ["Alt+Z"],
  },
  {
    id: "tab.next",
    label: "Next tab",
    group: "Tabs",
    description: "Select the next open tab.",
    defaults: ["Ctrl+Tab"],
  },
  {
    id: "tab.previous",
    label: "Previous tab",
    group: "Tabs",
    description: "Select the previous open tab.",
    defaults: ["Ctrl+Shift+Tab"],
  },
  {
    id: "tab.close",
    label: "Close tab",
    group: "Tabs",
    description: "Close the active tab and its connection.",
    defaults: ["Ctrl+F4"],
  },
  { id: "tab.select1", label: "Go to tab 1", group: "Tabs", description: "Select the first open tab.", defaults: ["Alt+1"] },
  { id: "tab.select2", label: "Go to tab 2", group: "Tabs", description: "Select the second open tab.", defaults: ["Alt+2"] },
  { id: "tab.select3", label: "Go to tab 3", group: "Tabs", description: "Select the third open tab.", defaults: ["Alt+3"] },
  { id: "tab.select4", label: "Go to tab 4", group: "Tabs", description: "Select the fourth open tab.", defaults: ["Alt+4"] },
  { id: "tab.select5", label: "Go to tab 5", group: "Tabs", description: "Select the fifth open tab.", defaults: ["Alt+5"] },
  { id: "tab.select6", label: "Go to tab 6", group: "Tabs", description: "Select the sixth open tab.", defaults: ["Alt+6"] },
  { id: "tab.select7", label: "Go to tab 7", group: "Tabs", description: "Select the seventh open tab.", defaults: ["Alt+7"] },
  { id: "tab.select8", label: "Go to tab 8", group: "Tabs", description: "Select the eighth open tab.", defaults: ["Alt+8"] },
  { id: "tab.select9", label: "Go to tab 9", group: "Tabs", description: "Select the ninth open tab.", defaults: ["Alt+9"] },
  { id: "tab.select0", label: "Go to tab 10", group: "Tabs", description: "Select the tenth open tab.", defaults: ["Alt+0"] },
  {
    id: "terminal.copy",
    label: "Copy selection",
    group: "Terminal",
    description: "Copy the terminal selection to the clipboard.",
    defaults: ["Ctrl+Shift+C", "Ctrl+Ins"],
  },
  {
    id: "terminal.paste",
    label: "Paste",
    group: "Terminal",
    description: "Paste the clipboard into the active session, confirming a multi-line paste.",
    defaults: ["Ctrl+Shift+V", "Shift+Ins"],
  },
  {
    id: "terminal.selectAll",
    label: "Select all output",
    group: "Terminal",
    description: "Select the scrollback buffer and the current screen.",
    defaults: ["Ctrl+Shift+A"],
  },
  {
    id: "terminal.find",
    label: "Find in terminal",
    group: "Terminal",
    description: "Search the active terminal's output.",
    defaults: ["Ctrl+F"],
  },
  {
    id: "terminal.clear",
    label: "Clear screen",
    group: "Terminal",
    description: "Clear the visible screen without closing the session.",
    defaults: ["Ctrl+Shift+K"],
  },
  {
    id: "terminal.reset",
    label: "Reset terminal",
    group: "Terminal",
    description: "Reset the terminal emulator, clearing the screen and scrollback.",
    defaults: [],
  },
  {
    id: "view.zoomIn",
    label: "Zoom in",
    group: "View",
    description: "Increase the terminal font size.",
    defaults: ["Ctrl+="],
  },
  {
    id: "view.zoomOut",
    label: "Zoom out",
    group: "View",
    description: "Decrease the terminal font size.",
    defaults: ["Ctrl+-"],
  },
  {
    id: "view.zoomReset",
    label: "Reset zoom",
    group: "View",
    description: "Restore the font size configured for each terminal.",
    defaults: ["Ctrl+0"],
  },
  {
    id: "view.fullScreen",
    label: "Full screen",
    group: "View",
    description: "Toggle the window between full screen and normal.",
    defaults: ["Alt+Enter"],
  },
  {
    id: "view.sidebar",
    label: "Toggle Device Manager",
    group: "View",
    description: "Collapse or expand the Device Manager sidebar.",
    defaults: ["Alt+M"],
  },
  {
    id: "view.commandWindow",
    label: "Command window",
    group: "View",
    description: "Show or hide the command window.",
    defaults: ["Alt+G"],
  },
  {
    id: "view.commandManager",
    label: "Command Manager",
    group: "View",
    description: "Show or hide the Command Manager.",
    defaults: ["Alt+J"],
  },
  {
    id: "command.active",
    label: "Send commands to the active session",
    group: "Command window",
    description: "Point the command window at the active session and open it.",
    defaults: ["Ctrl+Shift+T"],
  },
  {
    id: "command.visible",
    label: "Send commands to visible sessions",
    group: "Command window",
    description: "Point the command window at the visible sessions and open it.",
    defaults: ["Ctrl+Shift+B"],
  },
  {
    id: "command.all",
    label: "Send commands to all sessions",
    group: "Command window",
    description: "Point the command window at every open session and open it.",
    defaults: ["Ctrl+Shift+S"],
  },
  {
    id: "commandManager.filter",
    label: "Focus the command filter",
    group: "Command Manager",
    description: "Move focus to the Command Manager filter.",
    defaults: ["Alt+Y"],
  },
  {
    id: "app.settings",
    label: "Settings",
    group: "Application",
    description: "Open the settings window.",
    defaults: ["Ctrl+,"],
  },
];

export const shortcutGroups: ShortcutGroup[] = ["Sessions", "Tabs", "Terminal", "View", "Command window", "Command Manager", "Application"];

const modifierOrder = ["Ctrl", "Alt", "Shift", "Meta"] as const;
type Modifier = (typeof modifierOrder)[number];

const modifierAliases: Record<string, Modifier> = {
  ctrl: "Ctrl",
  control: "Ctrl",
  alt: "Alt",
  option: "Alt",
  opt: "Alt",
  shift: "Shift",
  meta: "Meta",
  cmd: "Meta",
  command: "Meta",
  win: "Meta",
  super: "Meta",
};

const keyAliases: Record<string, string> = {
  esc: "Esc",
  escape: "Esc",
  enter: "Enter",
  return: "Enter",
  space: "Space",
  spacebar: "Space",
  " ": "Space",
  ins: "Ins",
  insert: "Ins",
  del: "Del",
  delete: "Del",
  backspace: "Backspace",
  bksp: "Backspace",
  tab: "Tab",
  home: "Home",
  end: "End",
  up: "Up",
  arrowup: "Up",
  down: "Down",
  arrowdown: "Down",
  left: "Left",
  arrowleft: "Left",
  right: "Right",
  arrowright: "Right",
  pageup: "PgUp",
  pgup: "PgUp",
  pagedown: "PgDn",
  pgdn: "PgDn",
  plus: "+",
  add: "+",
  numpadadd: "+",
  minus: "-",
  subtract: "-",
  numpadsubtract: "-",
  multiply: "*",
  numpadmultiply: "*",
  divide: "/",
  numpaddivide: "/",
  numpaddecimal: ".",
  equal: "=",
  comma: ",",
  period: ".",
  slash: "/",
  backslash: "\\",
  semicolon: ";",
  quote: "'",
  apostrophe: "'",
  backquote: "`",
  grave: "`",
  bracketleft: "[",
  bracketright: "]",
};

function normalizeKey(raw: string): string | null {
  const value = raw.trim();
  if (!value) return null;
  if (value === " ") return "Space";
  if (/^f([1-9]|1[0-9]|2[0-4])$/i.test(value)) return value.toUpperCase();
  if (/^[a-z]$/i.test(value)) return value.toUpperCase();
  if (/^[0-9]$/.test(value)) return value;
  const alias = keyAliases[value.toLowerCase()];
  if (alias) return alias;
  if (value.length === 1) return value;
  return null;
}

/** Canonicalise a chord such as `shift + ctrl + insert` to `Ctrl+Shift+Ins`. */
export function normalizeChord(input: string): string | null {
  const text = input.trim();
  if (!text) return null;
  const parts = text.split("+");
  let key = "";
  const modifiers = new Set<Modifier>();

  for (let index = 0; index < parts.length; index += 1) {
    const part = parts[index].trim();
    if (!part) {
      // A trailing "+" (or "Ctrl++") names the plus key itself.
      if (index === parts.length - 1 || index === parts.length - 2) key = "+";
      else return null;
      continue;
    }
    const modifier = modifierAliases[part.toLowerCase()];
    if (modifier) {
      modifiers.add(modifier);
      continue;
    }
    const normalized = normalizeKey(part);
    if (!normalized || key) return null;
    key = normalized;
  }

  if (!key) return null;
  const ordered = modifierOrder.filter((modifier) => modifiers.has(modifier));
  return [...ordered, key].join("+");
}

export interface KeyEventLike {
  key: string;
  code?: string;
  ctrlKey?: boolean;
  altKey?: boolean;
  shiftKey?: boolean;
  metaKey?: boolean;
}

const modifierKeys = new Set(["Control", "ControlLeft", "ControlRight", "Shift", "ShiftLeft", "ShiftRight", "Alt", "AltLeft", "AltRight", "Meta", "MetaLeft", "MetaRight", "OS", "CapsLock"]);

/** The canonical chord a keydown represents, or null for a bare modifier press. */
export function chordFromEvent(event: KeyEventLike): string | null {
  let raw = event.key;
  if (modifierKeys.has(raw)) return null;
  // AltGr and some layouts report a composed character on the key; the physical
  // key code is the stable identity for letters in that case.
  const code = event.code ?? "";
  if (/^Key[A-Z]$/.test(code) && !/^[A-Za-z]$/.test(raw)) raw = code.slice(3);
  if (/^Digit[0-9]$/.test(code) && !/^[0-9]$/.test(raw)) raw = code.slice(5);
  const key = normalizeKey(raw);
  if (!key) return null;
  const modifiers: Modifier[] = [];
  if (event.ctrlKey) modifiers.push("Ctrl");
  if (event.altKey) modifiers.push("Alt");
  if (event.shiftKey) modifiers.push("Shift");
  if (event.metaKey) modifiers.push("Meta");
  return [...modifierOrder.filter((modifier) => modifiers.includes(modifier)), key].join("+");
}

/** A shortcut must use a modifier, unless it is a function key. */
const functionKey = /^F([1-9]|1[0-9]|2[0-4])$/;
const navigationKeys = new Set(["Ins", "Del", "Home", "End", "PgUp", "PgDn", "Up", "Down", "Left", "Right"]);
const modifierNames = new Set(["Ctrl", "Alt", "Shift", "Meta"]);

/**
 * A binding must not steal ordinary typing. Require Ctrl, Alt, or Meta, except
 * for a function key on its own and Shift with a navigation key (Shift+Insert
 * for paste, for example).
 */
export function isUsableChord(chord: string): boolean {
  const parts = chord.split("+");
  let key = parts.pop() ?? "";
  if (!key) {
    key = "+";
    parts.pop();
  }
  const held = parts.filter(Boolean);
  if (!key || modifierNames.has(key)) return false;
  if (!held.length) return functionKey.test(key);
  if (held.includes("Ctrl") || held.includes("Alt") || held.includes("Meta")) return true;
  return held.length === 1 && held[0] === "Shift" && (navigationKeys.has(key) || functionKey.test(key));
}

export function defaultBindings(definitions: ShortcutDefinition[] = shortcutDefinitions): ShortcutBindings {
  const result: ShortcutBindings = {};
  for (const definition of definitions) result[definition.id] = [...definition.defaults];
  return result;
}

function cleanBindings(value: unknown): string[] {
  if (!Array.isArray(value)) return [];
  const result: string[] = [];
  for (const item of value) {
    if (typeof item !== "string") continue;
    const chord = normalizeChord(item);
    if (!chord || !isUsableChord(chord) || result.includes(chord)) continue;
    result.push(chord);
  }
  return result;
}

/**
 * Merge stored bindings over the defaults: unknown actions are dropped, an
 * action missing from storage keeps its defaults, and an action stored as an
 * empty list stays deliberately unbound.
 */
export function loadBindings(stored: unknown, definitions: ShortcutDefinition[] = shortcutDefinitions): ShortcutBindings {
  if (!stored || typeof stored !== "object" || Array.isArray(stored)) return defaultBindings(definitions);
  const source = stored as Record<string, unknown>;
  const result: ShortcutBindings = {};
  for (const definition of definitions) {
    const value = source[definition.id];
    if (value === undefined) result[definition.id] = [...definition.defaults];
    else if (Array.isArray(value)) result[definition.id] = cleanBindings(value);
  }
  return result;
}

/** The action that currently uses `chord`, ignoring `excludeId`. */
export function findConflict(bindings: ShortcutBindings, chord: string, excludeId?: string): string | null {
  for (const [id, chords] of Object.entries(bindings)) {
    if (id === excludeId) continue;
    if (chords.includes(chord)) return id;
  }
  return null;
}

export function conflictsFor(bindings: ShortcutBindings): Map<string, string[]> {
  const owners = new Map<string, string[]>();
  for (const [id, chords] of Object.entries(bindings)) {
    for (const chord of chords) {
      const list = owners.get(chord) ?? [];
      list.push(id);
      owners.set(chord, list);
    }
  }
  const duplicates = new Map<string, string[]>();
  for (const [id, chords] of Object.entries(bindings)) {
    const shared = chords.filter((chord) => (owners.get(chord)?.length ?? 0) > 1);
    if (shared.length) duplicates.set(id, shared);
  }
  return duplicates;
}

export function assignBinding(
  bindings: ShortcutBindings,
  id: string,
  index: number,
  chord: string,
): ShortcutBindings {
  const normalized = normalizeChord(chord);
  if (!normalized) return bindings;
  const next: ShortcutBindings = {};
  for (const [key, chords] of Object.entries(bindings)) {
    // A chord can only belong to one action: moving it also clears it from the
    // action that used to own it.
    next[key] = chords.filter((item) => item !== normalized);
  }
  const chords = [...(next[id] ?? [])];
  const slot = Number.isInteger(index) && index >= 0 ? index : chords.length;
  if (slot >= chords.length) chords.push(normalized);
  else chords[slot] = normalized;
  next[id] = chords;
  return next;
}

export function removeBinding(bindings: ShortcutBindings, id: string, index: number): ShortcutBindings {
  const next: ShortcutBindings = {};
  for (const [key, chords] of Object.entries(bindings)) {
    next[key] = key === id ? chords.filter((_, position) => position !== index) : [...chords];
  }
  return next;
}

export function resetBinding(bindings: ShortcutBindings, id: string, definitions: ShortcutDefinition[] = shortcutDefinitions): ShortcutBindings {
  const definition = definitions.find((item) => item.id === id);
  if (!definition) return bindings;
  const chords = [...definition.defaults];
  const next: ShortcutBindings = {};
  for (const [key, value] of Object.entries(bindings)) {
    next[key] = key === id
      ? chords
      : value.filter((chord) => !chords.includes(chord));
  }
  return next;
}

export function resetAllBindings(definitions: ShortcutDefinition[] = shortcutDefinitions): ShortcutBindings {
  return defaultBindings(definitions);
}

export function bindingsEqual(a: ShortcutBindings, b: ShortcutBindings): boolean {
  const ids = new Set([...Object.keys(a), ...Object.keys(b)]);
  for (const id of ids) {
    const left = a[id] ?? [];
    const right = b[id] ?? [];
    if (left.length !== right.length || left.some((chord, index) => chord !== right[index])) return false;
  }
  return true;
}

/** Chord for display: friendly key names, and Cmd instead of Meta on macOS. */
export function describeChord(chord: string, platform = typeof navigator === "undefined" ? "" : navigator.userAgent): string {
  const mac = /mac|iphone|ipad/i.test(platform);
  const labels: Record<string, string> = {
    Ctrl: "Ctrl",
    Alt: mac ? "Option" : "Alt",
    Shift: "Shift",
    Meta: mac ? "Cmd" : "Win",
    Ins: "Insert",
    Del: "Delete",
    PgUp: "Page Up",
    PgDn: "Page Down",
  };
  return chord.split("+").map((part) => labels[part] ?? part).join("+");
}

export function shortcutById(id: string, definitions: ShortcutDefinition[] = shortcutDefinitions): ShortcutDefinition | undefined {
  return definitions.find((definition) => definition.id === id);
}

/** Every action that matched `chord`, in definition order. */
export function actionsForChord(bindings: ShortcutBindings, chord: string, definitions: ShortcutDefinition[] = shortcutDefinitions): string[] {
  return definitions.filter((definition) => (bindings[definition.id] ?? []).includes(chord)).map((definition) => definition.id);
}
