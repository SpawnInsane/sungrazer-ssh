import { describe, expect, it } from "vitest";
import { shortcutDefinitions } from "./shortcuts";
import {
  BUTTON_BAR_FUNCTIONS,
  COMMAND_FUNCTIONS,
  CREDENTIAL_FIELD_CHOICES,
  FUNCTION_LABELS,
  MENU_FUNCTIONS,
  SCROLL_BAR_FUNCTIONS,
  SSH_FUNCTIONS,
  TELNET_FUNCTIONS,
  TELNET_SEQUENCES,
  TN3270_FUNCTIONS,
  VT_FUNCTIONS,
  VT_SEQUENCES,
  commandFunctionSearchText,
  isCommandFunction,
  isCredentialFieldChoice,
  isMenuFunctionId,
  isValidFunctionDetail,
  splitCommandArguments,
  validScriptArguments,
} from "./command-functions";

describe("command function catalog", () => {
  it("lists the twelve genres in order with labels", () => {
    expect(COMMAND_FUNCTIONS.map((entry) => entry.id)).toEqual([
      "send-string",
      "send-to-command-window",
      "credentials",
      "menu",
      "scroll-bar",
      "telnet",
      "tn3270",
      "vt",
      "ssh",
      "button-bar",
      "run-script",
      "launch-application",
    ]);
    expect(COMMAND_FUNCTIONS.map((entry) => entry.label)).toEqual([
      "Send String",
      "Send String to Command Window",
      "Credentials",
      "Menu Function",
      "Scroll Bar Function",
      "Telnet Function",
      "TN3270 Function",
      "VT Function",
      "SSH Function",
      "Button Bar Function",
      "Run Script",
      "Launch Application",
    ]);
    for (const entry of COMMAND_FUNCTIONS) {
      expect(FUNCTION_LABELS[entry.id]).toBe(entry.label);
    }
  });

  it("defines credential field choices", () => {
    expect(CREDENTIAL_FIELD_CHOICES).toEqual([
      { id: "username", label: "Username" },
      { id: "password", label: "Password" },
      { id: "username-and-password", label: "Username and password" },
    ]);
  });

  it("defines the function choice catalogs with expected counts and unique ids", () => {
    expect(SCROLL_BAR_FUNCTIONS).toHaveLength(12);
    expect(TELNET_FUNCTIONS).toHaveLength(5);
    expect(TN3270_FUNCTIONS).toHaveLength(44);
    expect(VT_FUNCTIONS).toHaveLength(48);
    expect(SSH_FUNCTIONS).toHaveLength(7);
    expect(BUTTON_BAR_FUNCTIONS).toHaveLength(3);
    for (const list of [SCROLL_BAR_FUNCTIONS, TELNET_FUNCTIONS, TN3270_FUNCTIONS, VT_FUNCTIONS, SSH_FUNCTIONS, BUTTON_BAR_FUNCTIONS]) {
      expect(new Set(list.map((entry) => entry.id)).size).toBe(list.length);
      for (const entry of list) {
        expect(entry.id.length).toBeGreaterThan(0);
        expect(entry.label.length).toBeGreaterThan(0);
      }
    }
    for (const entry of SCROLL_BAR_FUNCTIONS) expect(entry.description).toBeTruthy();
  });

  it("matches the shortcut definitions for menu functions", () => {
    expect(MENU_FUNCTIONS).toHaveLength(shortcutDefinitions.length);
    for (const shortcut of shortcutDefinitions) {
      expect(MENU_FUNCTIONS).toContainEqual({
        id: shortcut.id,
        label: `${shortcut.label} (${shortcut.group})`,
        description: shortcut.description,
      });
      expect(isMenuFunctionId(shortcut.id)).toBe(true);
    }
    expect(isMenuFunctionId("not.a.shortcut")).toBe(false);
  });

  it("uses the exact choice ids for scroll bar, button bar, ssh, and tn3270", () => {
    expect(SCROLL_BAR_FUNCTIONS.map((entry) => entry.id)).toEqual([
      "SB_LINE_UP", "SB_LINE_DOWN", "SB_PAGE_UP", "SB_PAGE_DOWN",
      "SB_HALF_PAGE_UP", "SB_HALF_PAGE_DOWN", "SB_BEGIN", "SB_END",
      "SB_COLUMN_LEFT", "SB_COLUMN_RIGHT", "SB_PAGE_LEFT", "SB_PAGE_RIGHT",
    ]);
    expect(BUTTON_BAR_FUNCTIONS.map((entry) => entry.id)).toEqual(["show", "hide", "toggle"]);
    expect(SSH_FUNCTIONS.map((entry) => entry.id)).toEqual([
      "SSH_NEW_SESSION", "SSH_NEXT_SESSION", "SSH_PREV_SESSION", "SSH_CLOSE_SESSION",
      "SSH_BREAK", "SSH_FLUSH_AGENT", "SSH_TOGGLE_MONITOR_SERVER",
    ]);
    expect(TN3270_FUNCTIONS.map((entry) => entry.id)).toContain("TN3270_PF1");
    expect(TN3270_FUNCTIONS.map((entry) => entry.id)).toContain("TN3270_PF24");
    expect(TN3270_FUNCTIONS.map((entry) => entry.id)).toContain("TN3270_PA3");
    expect(TN3270_FUNCTIONS.map((entry) => entry.id)).toContain("TN3270_HOME");
    expect(TN3270_FUNCTIONS.find((entry) => entry.id === "TN3270_PF1")?.label).toBe("PF1");
  });

  it("maps every telnet function to its IAC sequence", () => {
    for (const entry of TELNET_FUNCTIONS) {
      expect(TELNET_SEQUENCES[entry.id]).toBeDefined();
    }
    expect(TELNET_SEQUENCES.TN_ABORT_OUTPUT).toEqual([255, 245]);
    expect(TELNET_SEQUENCES.TN_ARE_YOU_THERE).toEqual([255, 246]);
    expect(TELNET_SEQUENCES.TN_BREAK).toEqual([255, 243]);
    expect(TELNET_SEQUENCES.TN_INTERRUPT_PROCESS).toEqual([255, 244]);
    expect(TELNET_SEQUENCES.TN_SYNCH).toEqual([255, 242]);
  });
});

describe("VT function catalog", () => {
  it("contains 48 choices with the exact ids", () => {
    expect(VT_FUNCTIONS).toHaveLength(48);
    expect(VT_FUNCTIONS.map((entry) => entry.id)).toEqual([
      "VT_PF1", "VT_PF2", "VT_PF3", "VT_PF4",
      "VT_KEYPAD_0", "VT_KEYPAD_1", "VT_KEYPAD_2", "VT_KEYPAD_3", "VT_KEYPAD_4",
      "VT_KEYPAD_5", "VT_KEYPAD_6", "VT_KEYPAD_7", "VT_KEYPAD_8", "VT_KEYPAD_9",
      "VT_KEYPAD_MINUS", "VT_KEYPAD_COMMA", "VT_KEYPAD_PERIOD", "VT_KEYPAD_ENTER",
      "VT_CURSOR_UP", "VT_CURSOR_DOWN", "VT_CURSOR_LEFT", "VT_CURSOR_RIGHT",
      "VT_HOLD_SCREEN", "VT_PRINT_SCREEN", "VT_AUTO_PRINT",
      "VT_F6", "VT_F7", "VT_F8", "VT_F9", "VT_F10", "VT_F11", "VT_F12", "VT_F13",
      "VT_F14", "VT_F15", "VT_F16", "VT_F17", "VT_F18", "VT_F19", "VT_F20",
      "VT_FIND", "VT_INSERT_HERE", "VT_REMOVE", "VT_SELECT",
      "VT_PREV_SCREEN", "VT_NEXT_SCREEN", "VT_HELP", "VT_DO",
    ]);
  });

  it("maps every byte-sending VT id to its exact sequence", () => {
    const expected: Record<string, number[]> = {
      VT_PF1: [27, 79, 80],
      VT_PF2: [27, 79, 81],
      VT_PF3: [27, 79, 82],
      VT_PF4: [27, 79, 83],
      VT_KEYPAD_0: [48],
      VT_KEYPAD_1: [49],
      VT_KEYPAD_2: [50],
      VT_KEYPAD_3: [51],
      VT_KEYPAD_4: [52],
      VT_KEYPAD_5: [53],
      VT_KEYPAD_6: [54],
      VT_KEYPAD_7: [55],
      VT_KEYPAD_8: [56],
      VT_KEYPAD_9: [57],
      VT_KEYPAD_MINUS: [45],
      VT_KEYPAD_COMMA: [44],
      VT_KEYPAD_PERIOD: [46],
      VT_KEYPAD_ENTER: [13],
      VT_CURSOR_UP: [27, 91, 65],
      VT_CURSOR_DOWN: [27, 91, 66],
      VT_CURSOR_LEFT: [27, 91, 68],
      VT_CURSOR_RIGHT: [27, 91, 67],
      VT_F6: [27, 91, 49, 55, 126],
      VT_F7: [27, 91, 49, 56, 126],
      VT_F8: [27, 91, 49, 57, 126],
      VT_F9: [27, 91, 50, 48, 126],
      VT_F10: [27, 91, 50, 49, 126],
      VT_F11: [27, 91, 50, 51, 126],
      VT_F12: [27, 91, 50, 52, 126],
      VT_F13: [27, 91, 50, 53, 126],
      VT_F14: [27, 91, 50, 54, 126],
      VT_F15: [27, 91, 50, 56, 126],
      VT_F16: [27, 91, 50, 57, 126],
      VT_F17: [27, 91, 51, 49, 126],
      VT_F18: [27, 91, 51, 50, 126],
      VT_F19: [27, 91, 51, 51, 126],
      VT_F20: [27, 91, 51, 52, 126],
      VT_FIND: [27, 91, 49, 126],
      VT_INSERT_HERE: [27, 91, 50, 126],
      VT_REMOVE: [27, 91, 51, 126],
      VT_SELECT: [27, 91, 52, 126],
      VT_PREV_SCREEN: [27, 91, 53, 126],
      VT_NEXT_SCREEN: [27, 91, 54, 126],
      VT_HELP: [27, 91, 50, 56, 126],
      VT_DO: [27, 91, 50, 57, 126],
    };
    const special = new Set(["VT_HOLD_SCREEN", "VT_PRINT_SCREEN", "VT_AUTO_PRINT"]);
    const mappedIds = VT_FUNCTIONS.map((entry) => entry.id).filter((id) => !special.has(id));
    expect(mappedIds.sort()).toEqual(Object.keys(expected).sort());
    for (const [id, sequence] of Object.entries(expected)) {
      expect(VT_SEQUENCES[id], id).toEqual(sequence);
    }
    for (const id of special) expect(VT_SEQUENCES[id]).toBeUndefined();
  });
});

describe("command function helpers", () => {
  it("recognizes command functions", () => {
    expect(isCommandFunction("send-string")).toBe(true);
    expect(isCommandFunction("launch-application")).toBe(true);
    expect(isCommandFunction("credentials")).toBe(true);
    expect(isCommandFunction("scroll-bar")).toBe(true);
    expect(isCommandFunction("not-a-function")).toBe(false);
    expect(isCommandFunction("")).toBe(false);
    expect(isCommandFunction(null)).toBe(false);
    expect(isCommandFunction(42)).toBe(false);
  });

  it("recognizes credential field choices", () => {
    expect(isCredentialFieldChoice("username")).toBe(true);
    expect(isCredentialFieldChoice("password")).toBe(true);
    expect(isCredentialFieldChoice("username-and-password")).toBe(true);
    expect(isCredentialFieldChoice("both")).toBe(false);
    expect(isCredentialFieldChoice("")).toBe(false);
    expect(isCredentialFieldChoice(undefined)).toBe(false);
  });

  it("validates function details per genre", () => {
    expect(isValidFunctionDetail("send-string", "")).toBe(true);
    expect(isValidFunctionDetail("send-string", "show run")).toBe(false);
    expect(isValidFunctionDetail("send-to-command-window", "")).toBe(true);
    expect(isValidFunctionDetail("send-to-command-window", "x")).toBe(false);

    expect(isValidFunctionDetail("credentials", "login-id")).toBe(true);
    expect(isValidFunctionDetail("credentials", "")).toBe(false);
    expect(isValidFunctionDetail("credentials", "x".repeat(128))).toBe(true);
    expect(isValidFunctionDetail("credentials", "x".repeat(129))).toBe(false);
    expect(isValidFunctionDetail("credentials", "bad\u0007id")).toBe(false);
    expect(isValidFunctionDetail("credentials", "bad\u202eid")).toBe(false);

    const shortcut = shortcutDefinitions[0];
    expect(isValidFunctionDetail("menu", shortcut.id)).toBe(true);
    expect(isValidFunctionDetail("menu", "missing.shortcut")).toBe(false);

    expect(isValidFunctionDetail("scroll-bar", "SB_PAGE_UP")).toBe(true);
    expect(isValidFunctionDetail("scroll-bar", "SB_NOPE")).toBe(false);
    expect(isValidFunctionDetail("telnet", "TN_BREAK")).toBe(true);
    expect(isValidFunctionDetail("telnet", "TN_NOPE")).toBe(false);
    expect(isValidFunctionDetail("tn3270", "TN3270_PF1")).toBe(true);
    expect(isValidFunctionDetail("tn3270", "TN3270_NOPE")).toBe(false);
    expect(isValidFunctionDetail("vt", "VT_F6")).toBe(true);
    expect(isValidFunctionDetail("vt", "VT_NOPE")).toBe(false);
    expect(isValidFunctionDetail("ssh", "SSH_BREAK")).toBe(true);
    expect(isValidFunctionDetail("ssh", "SSH_NOPE")).toBe(false);
    expect(isValidFunctionDetail("button-bar", "toggle")).toBe(true);
    expect(isValidFunctionDetail("button-bar", "next")).toBe(false);

    expect(isValidFunctionDetail("run-script", "/usr/local/bin/run.sh")).toBe(true);
    expect(isValidFunctionDetail("run-script", "C:\\Scripts\\my script.ps1")).toBe(true);
    expect(isValidFunctionDetail("run-script", "   ")).toBe(false);
    expect(isValidFunctionDetail("run-script", "")).toBe(false);
    expect(isValidFunctionDetail("run-script", "x".repeat(1024))).toBe(true);
    expect(isValidFunctionDetail("run-script", "x".repeat(1025))).toBe(false);
    expect(isValidFunctionDetail("run-script", "/tmp/a\u001bb")).toBe(false);
    expect(isValidFunctionDetail("launch-application", "/Applications/App.app")).toBe(true);
    expect(isValidFunctionDetail("launch-application", "")).toBe(false);
  });

  it("validates script argument text", () => {
    expect(validScriptArguments("")).toBe(true);
    expect(validScriptArguments("--flag 'two words'")).toBe(true);
    expect(validScriptArguments("x".repeat(2000))).toBe(true);
    expect(validScriptArguments("x".repeat(2001))).toBe(false);
    expect(validScriptArguments("bad\nnewline")).toBe(false);
    expect(validScriptArguments("bad\u0007bell")).toBe(false);
    expect(validScriptArguments("bad\u202ebidi")).toBe(false);
  });

  it("splits script arguments with quotes and backslash escapes", () => {
    expect(splitCommandArguments("")).toEqual([]);
    expect(splitCommandArguments("   \t\n  ")).toEqual([]);
    expect(splitCommandArguments("one two\tthree\nfour")).toEqual(["one", "two", "three", "four"]);
    expect(splitCommandArguments("--name 'two words'")).toEqual(["--name", "two words"]);
    expect(splitCommandArguments("--name \"two words\"")).toEqual(["--name", "two words"]);
    expect(splitCommandArguments("\"a'b\" 'c\"d'")).toEqual(["a'b", "c\"d"]);
    expect(splitCommandArguments("\"\" ''")).toEqual(["", ""]);
    expect(splitCommandArguments("pre\"\"post")).toEqual(["prepost"]);
    expect(splitCommandArguments("a\\ b")).toEqual(["a b"]);
    expect(splitCommandArguments("\"say \\\"hi\\\"\"")).toEqual(["say \"hi\""]);
    expect(splitCommandArguments("'it\\'s'")).toEqual(["it's"]);
    expect(splitCommandArguments("one\\")).toEqual(["one\\"]);
    expect(splitCommandArguments("  spaced   out  ")).toEqual(["spaced", "out"]);
    expect(() => splitCommandArguments("'unterminated")).toThrow("Close the quote in the script arguments.");
    expect(() => splitCommandArguments("\"unterminated")).toThrow("Close the quote in the script arguments.");
  });

  it("builds searchable text from the label and detail", () => {
    expect(commandFunctionSearchText("scroll-bar", "SB_PAGE_UP")).toContain("Scroll Bar Function");
    expect(commandFunctionSearchText("scroll-bar", "SB_PAGE_UP")).toContain("Page up");
    expect(commandFunctionSearchText("credentials", "login-id")).toContain("Credentials");
    expect(commandFunctionSearchText("credentials", "login-id")).toContain("login-id");
    expect(commandFunctionSearchText("send-string", "")).toBe("Send String");
  });
});
