import { shortcutDefinitions } from "./shortcuts";

export type CommandFunction =
  | "send-string"
  | "send-to-command-window"
  | "credentials"
  | "menu"
  | "scroll-bar"
  | "telnet"
  | "tn3270"
  | "vt"
  | "ssh"
  | "button-bar"
  | "run-script"
  | "launch-application";

export type CredentialFieldChoice = "username" | "password" | "username-and-password";

export interface FunctionChoice {
  id: string;
  label: string;
  description?: string;
}

export interface CommandFunctionDefinition {
  id: CommandFunction;
  label: string;
}

export const COMMAND_FUNCTIONS: readonly CommandFunctionDefinition[] = [
  { id: "send-string", label: "Send String" },
  { id: "send-to-command-window", label: "Send String to Command Window" },
  { id: "credentials", label: "Credentials" },
  { id: "menu", label: "Menu Function" },
  { id: "scroll-bar", label: "Scroll Bar Function" },
  { id: "telnet", label: "Telnet Function" },
  { id: "tn3270", label: "TN3270 Function" },
  { id: "vt", label: "VT Function" },
  { id: "ssh", label: "SSH Function" },
  { id: "button-bar", label: "Button Bar Function" },
  { id: "run-script", label: "Run Script" },
  { id: "launch-application", label: "Launch Application" },
];

export const FUNCTION_LABELS: Readonly<Record<CommandFunction, string>> = Object.fromEntries(
  COMMAND_FUNCTIONS.map(({ id, label }) => [id, label]),
) as Record<CommandFunction, string>;

export const CREDENTIAL_FIELD_CHOICES: readonly { id: CredentialFieldChoice; label: string }[] = [
  { id: "username", label: "Username" },
  { id: "password", label: "Password" },
  { id: "username-and-password", label: "Username and password" },
];

export const SCROLL_BAR_FUNCTIONS: readonly FunctionChoice[] = [
  { id: "SB_LINE_UP", label: "Line up", description: "Scroll the viewport up by one line." },
  { id: "SB_LINE_DOWN", label: "Line down", description: "Scroll the viewport down by one line." },
  { id: "SB_PAGE_UP", label: "Page up", description: "Scroll the viewport up by one page." },
  { id: "SB_PAGE_DOWN", label: "Page down", description: "Scroll the viewport down by one page." },
  { id: "SB_HALF_PAGE_UP", label: "Half page up", description: "Scroll the viewport up by half a page." },
  { id: "SB_HALF_PAGE_DOWN", label: "Half page down", description: "Scroll the viewport down by half a page." },
  { id: "SB_BEGIN", label: "Scroll to top", description: "Move the viewport to the top of the scrollback buffer." },
  { id: "SB_END", label: "Scroll to bottom", description: "Move the viewport to the bottom of the scrollback buffer." },
  { id: "SB_COLUMN_LEFT", label: "One column left", description: "Scroll the viewport left by one column." },
  { id: "SB_COLUMN_RIGHT", label: "One column right", description: "Scroll the viewport right by one column." },
  { id: "SB_PAGE_LEFT", label: "One page left", description: "Scroll the viewport left by one page." },
  { id: "SB_PAGE_RIGHT", label: "One page right", description: "Scroll the viewport right by one page." },
];

export const TELNET_FUNCTIONS: readonly FunctionChoice[] = [
  { id: "TN_ABORT_OUTPUT", label: "Abort output (AO)" },
  { id: "TN_ARE_YOU_THERE", label: "Are you there (AYT)" },
  { id: "TN_BREAK", label: "Break" },
  { id: "TN_INTERRUPT_PROCESS", label: "Interrupt process (IP)" },
  { id: "TN_SYNCH", label: "Synchronize (SYNCH)" },
];

export const TELNET_SEQUENCES: Readonly<Record<string, readonly number[]>> = {
  TN_ABORT_OUTPUT: [255, 245],
  TN_ARE_YOU_THERE: [255, 246],
  TN_BREAK: [255, 243],
  TN_INTERRUPT_PROCESS: [255, 244],
  TN_SYNCH: [255, 242],
};

function range(prefix: string, start: number, end: number, labelPrefix: string): FunctionChoice[] {
  const choices: FunctionChoice[] = [];
  for (let value = start; value <= end; value += 1) {
    choices.push({ id: `${prefix}${value}`, label: `${labelPrefix}${value}` });
  }
  return choices;
}

export const TN3270_FUNCTIONS: readonly FunctionChoice[] = [
  ...range("TN3270_PF", 1, 24, "PF"),
  ...range("TN3270_PA", 1, 3, "PA"),
  { id: "TN3270_RESET", label: "Reset" },
  { id: "TN3270_CLEAR", label: "Clear" },
  { id: "TN3270_ERASE_EOF", label: "Erase to end of field" },
  { id: "TN3270_ERASE_INPUT", label: "Erase input" },
  { id: "TN3270_CURSOR_UP", label: "Cursor up" },
  { id: "TN3270_CURSOR_DOWN", label: "Cursor down" },
  { id: "TN3270_CURSOR_LEFT", label: "Cursor left" },
  { id: "TN3270_CURSOR_RIGHT", label: "Cursor right" },
  { id: "TN3270_INSERT", label: "Insert mode" },
  { id: "TN3270_TAB", label: "Tab" },
  { id: "TN3270_TAB_BACK", label: "Back tab" },
  { id: "TN3270_RETURN", label: "Return" },
  { id: "TN3270_ENTER", label: "Enter" },
  { id: "TN3270_DELETE", label: "Delete" },
  { id: "TN3270_BACKSPACE", label: "Backspace" },
  { id: "TN3270_ATTN", label: "Attention" },
  { id: "TN3270_HOME", label: "Home" },
];

export const VT_FUNCTIONS: readonly FunctionChoice[] = [
  ...range("VT_PF", 1, 4, "PF"),
  ...range("VT_KEYPAD_", 0, 9, "Keypad "),
  { id: "VT_KEYPAD_MINUS", label: "Keypad -" },
  { id: "VT_KEYPAD_COMMA", label: "Keypad ," },
  { id: "VT_KEYPAD_PERIOD", label: "Keypad ." },
  { id: "VT_KEYPAD_ENTER", label: "Keypad Enter" },
  { id: "VT_CURSOR_UP", label: "Cursor up" },
  { id: "VT_CURSOR_DOWN", label: "Cursor down" },
  { id: "VT_CURSOR_LEFT", label: "Cursor left" },
  { id: "VT_CURSOR_RIGHT", label: "Cursor right" },
  { id: "VT_HOLD_SCREEN", label: "Hold screen" },
  { id: "VT_PRINT_SCREEN", label: "Print screen" },
  { id: "VT_AUTO_PRINT", label: "Auto print" },
  ...range("VT_F", 6, 20, "F"),
  { id: "VT_FIND", label: "Find" },
  { id: "VT_INSERT_HERE", label: "Insert here" },
  { id: "VT_REMOVE", label: "Remove" },
  { id: "VT_SELECT", label: "Select" },
  { id: "VT_PREV_SCREEN", label: "Previous screen" },
  { id: "VT_NEXT_SCREEN", label: "Next screen" },
  { id: "VT_HELP", label: "Help" },
  { id: "VT_DO", label: "Do" },
];

const ESC = 27;
const CSI = [ESC, 91];
const tilde = (code: string): number[] => [...CSI, ...[...code].map((char) => char.charCodeAt(0)), 126];
const ss3 = (char: string): number[] => [ESC, 79, char.charCodeAt(0)];
const key = (char: string): number[] => [char.charCodeAt(0)];

export const VT_SEQUENCES: Readonly<Record<string, readonly number[]>> = {
  VT_PF1: ss3("P"),
  VT_PF2: ss3("Q"),
  VT_PF3: ss3("R"),
  VT_PF4: ss3("S"),
  VT_KEYPAD_0: key("0"),
  VT_KEYPAD_1: key("1"),
  VT_KEYPAD_2: key("2"),
  VT_KEYPAD_3: key("3"),
  VT_KEYPAD_4: key("4"),
  VT_KEYPAD_5: key("5"),
  VT_KEYPAD_6: key("6"),
  VT_KEYPAD_7: key("7"),
  VT_KEYPAD_8: key("8"),
  VT_KEYPAD_9: key("9"),
  VT_KEYPAD_MINUS: key("-"),
  VT_KEYPAD_COMMA: key(","),
  VT_KEYPAD_PERIOD: key("."),
  VT_KEYPAD_ENTER: [13],
  VT_CURSOR_UP: [...CSI, 65],
  VT_CURSOR_DOWN: [...CSI, 66],
  VT_CURSOR_LEFT: [...CSI, 68],
  VT_CURSOR_RIGHT: [...CSI, 67],
  VT_F6: tilde("17"),
  VT_F7: tilde("18"),
  VT_F8: tilde("19"),
  VT_F9: tilde("20"),
  VT_F10: tilde("21"),
  VT_F11: tilde("23"),
  VT_F12: tilde("24"),
  VT_F13: tilde("25"),
  VT_F14: tilde("26"),
  VT_F15: tilde("28"),
  VT_F16: tilde("29"),
  VT_F17: tilde("31"),
  VT_F18: tilde("32"),
  VT_F19: tilde("33"),
  VT_F20: tilde("34"),
  VT_FIND: tilde("1"),
  VT_INSERT_HERE: tilde("2"),
  VT_REMOVE: tilde("3"),
  VT_SELECT: tilde("4"),
  VT_PREV_SCREEN: tilde("5"),
  VT_NEXT_SCREEN: tilde("6"),
  VT_HELP: tilde("28"),
  VT_DO: tilde("29"),
};

export const SSH_FUNCTIONS: readonly FunctionChoice[] = [
  { id: "SSH_NEW_SESSION", label: "Open a new session" },
  { id: "SSH_NEXT_SESSION", label: "Next session" },
  { id: "SSH_PREV_SESSION", label: "Previous session" },
  { id: "SSH_CLOSE_SESSION", label: "Close session" },
  { id: "SSH_BREAK", label: "Send BREAK" },
  { id: "SSH_FLUSH_AGENT", label: "Flush SSH agent cache" },
  { id: "SSH_TOGGLE_MONITOR_SERVER", label: "Toggle monitoring server" },
];

export const BUTTON_BAR_FUNCTIONS: readonly FunctionChoice[] = [
  { id: "show", label: "Show the button bar" },
  { id: "hide", label: "Hide the button bar" },
  { id: "toggle", label: "Show or hide the button bar" },
];

export const MENU_FUNCTIONS: readonly FunctionChoice[] = shortcutDefinitions.map((shortcut) => ({
  id: shortcut.id,
  label: `${shortcut.label} (${shortcut.group})`,
  description: shortcut.description,
}));

const MENU_FUNCTION_IDS = new Set(MENU_FUNCTIONS.map((choice) => choice.id));
const CREDENTIAL_FIELD_ID_SET = new Set<string>(CREDENTIAL_FIELD_CHOICES.map((choice) => choice.id));
const SCROLL_BAR_ID_SET = new Set(SCROLL_BAR_FUNCTIONS.map((choice) => choice.id));
const TELNET_ID_SET = new Set(TELNET_FUNCTIONS.map((choice) => choice.id));
const TN3270_ID_SET = new Set(TN3270_FUNCTIONS.map((choice) => choice.id));
const VT_ID_SET = new Set(VT_FUNCTIONS.map((choice) => choice.id));
const SSH_ID_SET = new Set(SSH_FUNCTIONS.map((choice) => choice.id));
const BUTTON_BAR_ID_SET = new Set(BUTTON_BAR_FUNCTIONS.map((choice) => choice.id));
const FUNCTION_ID_SET = new Set<string>(COMMAND_FUNCTIONS.map((entry) => entry.id));

const DETAIL_CONTROL = /[\u0000-\u001f\u007f-\u009f\u202a-\u202e\u2066-\u2069]/u;
const MAX_CREDENTIAL_ID = 128;
const MAX_PATH = 1024;
const MAX_ARGUMENTS = 2000;

export function isCommandFunction(value: unknown): value is CommandFunction {
  return typeof value === "string" && FUNCTION_ID_SET.has(value);
}

export function isCredentialFieldChoice(value: unknown): value is CredentialFieldChoice {
  return typeof value === "string" && CREDENTIAL_FIELD_ID_SET.has(value);
}

export function isMenuFunctionId(id: string): boolean {
  return MENU_FUNCTION_IDS.has(id);
}

export function isValidFunctionDetail(functionId: CommandFunction, detail: string): boolean {
  if (typeof detail !== "string") return false;
  switch (functionId) {
    case "send-string":
    case "send-to-command-window":
      return detail === "";
    case "credentials":
      return detail.length >= 1 && detail.length <= MAX_CREDENTIAL_ID && !DETAIL_CONTROL.test(detail);
    case "menu":
      return isMenuFunctionId(detail);
    case "scroll-bar":
      return SCROLL_BAR_ID_SET.has(detail);
    case "telnet":
      return TELNET_ID_SET.has(detail);
    case "tn3270":
      return TN3270_ID_SET.has(detail);
    case "vt":
      return VT_ID_SET.has(detail);
    case "ssh":
      return SSH_ID_SET.has(detail);
    case "button-bar":
      return BUTTON_BAR_ID_SET.has(detail);
    case "run-script":
    case "launch-application":
      return detail.length >= 1
        && detail.length <= MAX_PATH
        && detail.trim().length > 0
        && !DETAIL_CONTROL.test(detail);
    default:
      return false;
  }
}

export function validScriptArguments(text: string): boolean {
  return typeof text === "string" && text.length <= MAX_ARGUMENTS && !DETAIL_CONTROL.test(text);
}

export function splitCommandArguments(text: string): string[] {
  const args: string[] = [];
  let current = "";
  let inToken = false;
  let quote: "\"" | "'" | null = null;

  for (let index = 0; index < text.length; index += 1) {
    const char = text[index];
    if (quote) {
      if (char === "\\") {
        if (index + 1 < text.length) {
          current += text[index + 1];
          index += 1;
        } else {
          current += "\\";
        }
      } else if (char === quote) {
        quote = null;
      } else {
        current += char;
      }
      continue;
    }
    if (char === "\\") {
      inToken = true;
      if (index + 1 < text.length) {
        current += text[index + 1];
        index += 1;
      } else {
        current += "\\";
      }
    } else if (char === "\"" || char === "'") {
      quote = char;
      inToken = true;
    } else if (/\s/.test(char)) {
      if (inToken) {
        args.push(current);
        current = "";
        inToken = false;
      }
    } else {
      current += char;
      inToken = true;
    }
  }

  if (quote) throw new Error("Close the quote in the script arguments.");
  if (inToken) args.push(current);
  return args;
}

const DETAIL_CHOICE_LISTS: readonly (readonly FunctionChoice[])[] = [
  SCROLL_BAR_FUNCTIONS,
  TELNET_FUNCTIONS,
  TN3270_FUNCTIONS,
  VT_FUNCTIONS,
  SSH_FUNCTIONS,
  BUTTON_BAR_FUNCTIONS,
  MENU_FUNCTIONS,
];

export function commandFunctionSearchText(functionId: CommandFunction, detail: string): string {
  const parts: string[] = [FUNCTION_LABELS[functionId] ?? ""];
  if (detail) {
    let matched = false;
    for (const list of DETAIL_CHOICE_LISTS) {
      const choice = list.find((entry) => entry.id === detail);
      if (choice) {
        parts.push(choice.label);
        matched = true;
        break;
      }
    }
    if (!matched) parts.push(detail);
  }
  return parts.filter(Boolean).join(" ");
}
