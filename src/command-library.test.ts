import { afterEach, describe, expect, it, vi } from "vitest";
import {
  COMMAND_COLORS,
  COMMAND_STATE_KEY,
  COMMAND_STORAGE_KEY,
  MAX_COMMANDS,
  type CommandFolderNode,
  type SavedCommand,
  allCommandFolders,
  commandTree,
  expandSendString,
  folderPathParts,
  isValidIconColor,
  newCommandId,
  normalizeFolderPath,
  parseCommandBackup,
  parseCommandState,
  parseStoredCommands,
  readCommands,
  readCommandState,
  serializeCommandBackup,
  validCommandBody,
  validFolderPath,
  withinFolder,
  writeCommandState,
  writeCommands,
} from "./command-library";

function command(overrides: Partial<SavedCommand> = {}): SavedCommand {
  return {
    id: "id-1",
    name: "Show version",
    folder: "",
    body: "show version",
    description: "",
    iconColor: "",
    appendEnter: true,
    ...overrides,
  };
}

function dataBytes(...segments: ReturnType<typeof expandSendString>): number[][] {
  return segments.map((segment) => {
    expect(segment.type).toBe("data");
    return [...(segment.type === "data" ? segment.bytes : [])];
  });
}

function folderPaths(node: CommandFolderNode): string[] {
  return node.folders.flatMap((child) => [child.path, ...folderPaths(child)]);
}

describe("command storage parsing", () => {
  it("fills defaults for legacy rows that only have id, name, folder and body", () => {
    const [parsed] = parseStoredCommands([{ id: "abc", name: "  Show running config  ", folder: " / Lab / Core ", body: "show run" }]);
    expect(parsed).toEqual({
      id: "abc",
      name: "Show running config",
      folder: "Lab/Core",
      body: "show run",
      description: "",
      iconColor: "",
      appendEnter: true,
    });
  });

  it("preserves optional fields and defaults invalid ones", () => {
    const parsed = parseStoredCommands([
      command({ id: "a", description: "Reloads the router", iconColor: "teal", appendEnter: false }),
      { id: "b", name: "Bad options", folder: "", body: "x", description: 42, iconColor: "chartreuse", appendEnter: "no" },
      { id: "c", name: "Newline description", folder: "", body: "x", description: "two\nlines" },
    ]);
    expect(parsed[0]).toMatchObject({ description: "Reloads the router", iconColor: "teal", appendEnter: false });
    expect(parsed[1]).toMatchObject({ description: "", iconColor: "", appendEnter: true });
    expect(parsed[2].description).toBe("");
  });

  it("drops invalid entries and returns [] for non-arrays", () => {
    const parsed = parseStoredCommands([
      null,
      "text",
      [],
      { id: "x", name: "Missing body", folder: "" },
      { id: "y", name: "   ", folder: "", body: "ok" },
      { id: "z", name: "Hidden", folder: "", body: "bad\u0000body" },
      { id: "w", name: "Bad folder", folder: "A/\u001b", body: "ok" },
      { id: "v", name: "Valid", folder: "Ops", body: "show clock" },
    ]);
    expect(parsed.map((entry) => entry.name)).toEqual(["Valid"]);
    expect(parseStoredCommands(null)).toEqual([]);
    expect(parseStoredCommands({ commands: [] })).toEqual([]);
  });

  it("regenerates missing and duplicate ids and caps the list", () => {
    const parsed = parseStoredCommands([
      { name: "No id", folder: "", body: "one" },
      { id: "dup", name: "First", folder: "", body: "two" },
      { id: "dup", name: "Second", folder: "", body: "three" },
      { id: "", name: "Empty id", folder: "", body: "four" },
    ]);
    expect(parsed).toHaveLength(4);
    expect(parsed[1].id).toBe("dup");
    expect(new Set(parsed.map((entry) => entry.id)).size).toBe(4);
    for (const entry of [parsed[0], parsed[2], parsed[3]]) expect(entry.id).toMatch(/^[0-9a-f]{32}$/);

    const many = Array.from({ length: MAX_COMMANDS + 5 }, (_, index) => ({ name: `Cmd ${index}`, folder: "", body: "x" }));
    expect(parseStoredCommands(many)).toHaveLength(MAX_COMMANDS);
  });

  it("reads and writes commands and state through localStorage", () => {
    const store = new Map<string, string>();
    vi.stubGlobal("localStorage", {
      getItem: (key: string) => store.get(key) ?? null,
      setItem: (key: string, value: string) => void store.set(key, value),
    });
    const list = [command({ id: "one", name: "Ping" })];
    writeCommands(list);
    expect(store.get(COMMAND_STORAGE_KEY)).toBe(JSON.stringify(list));
    expect(readCommands()).toEqual(list);

    store.set(COMMAND_STORAGE_KEY, "{not json");
    expect(readCommands()).toEqual([]);

    const state = { folders: ["A"], collapsed: ["A"], width: 320, visible: true, minimized: true };
    writeCommandState(state);
    expect(store.get(COMMAND_STATE_KEY)).toBe(JSON.stringify(state));
    expect(readCommandState()).toEqual(state);

    store.set(COMMAND_STATE_KEY, "nope");
    expect(readCommandState()).toEqual({ folders: [], collapsed: [], width: null, visible: false, minimized: false });
  });
});

describe("folder paths and validation", () => {
  it("normalizes folder paths", () => {
    expect(normalizeFolderPath(" / Lab / Core // Edge / ")).toBe("Lab/Core/Edge");
    expect(normalizeFolderPath("")).toBe("");
    expect(normalizeFolderPath("///")).toBe("");
    expect(folderPathParts("Lab/Core")).toEqual(["Lab", "Core"]);
    expect(folderPathParts(" ")).toEqual([]);
  });

  it("checks folder membership", () => {
    expect(withinFolder("Lab/Core", "")).toBe(true);
    expect(withinFolder("Lab/Core", "Lab")).toBe(true);
    expect(withinFolder("Lab/Core", "Lab/Core")).toBe(true);
    expect(withinFolder("Lab/Edge", "Lab/Core")).toBe(false);
    expect(withinFolder("Lab", "Lab/Core")).toBe(false);
    expect(withinFolder("Laboratory", "Lab")).toBe(false);
  });

  it("validates command bodies", () => {
    expect(validCommandBody("show run")).toBe(true);
    expect(validCommandBody("line one\nline two\tindented")).toBe(true);
    expect(validCommandBody("   \n ")).toBe(false);
    expect(validCommandBody("")).toBe(false);
    expect(validCommandBody("bell\u0007")).toBe(false);
    expect(validCommandBody("escape\u001b")).toBe(false);
    expect(validCommandBody("bidi\u202e")).toBe(false);
    expect(validCommandBody("x".repeat(12000))).toBe(true);
    expect(validCommandBody("x".repeat(12001))).toBe(false);
  });

  it("validates folder paths and colour ids", () => {
    expect(validFolderPath("Lab/Core")).toBe(true);
    expect(validFolderPath(" Lab // Core ")).toBe(true);
    expect(validFolderPath("")).toBe(false);
    expect(validFolderPath("   ")).toBe(false);
    expect(validFolderPath("A/".concat("b".repeat(59)))).toBe(false);
    expect(validFolderPath("A/\u0007")).toBe(false);
    expect(validFolderPath("A\u2066")).toBe(false);

    expect(COMMAND_COLORS.map((color) => color.id)).toEqual([
      "red", "orange", "yellow", "green", "teal", "blue", "purple", "pink",
    ]);
    expect(isValidIconColor("teal")).toBe(true);
    expect(isValidIconColor("")).toBe(false);
    expect(isValidIconColor("magenta")).toBe(false);
    expect(isValidIconColor(null)).toBe(false);
  });
});

describe("command tree", () => {
  const commands = [
    command({ id: "1", name: "Show version", folder: "Lab/Core", body: "show version" }),
    command({ id: "2", name: "Show version 10", folder: "Lab/Core", body: "show version 10" }),
    command({ id: "3", name: "Reload router", folder: "Lab/Edge", body: "reload", description: "Confirm prompt" }),
    command({ id: "4", name: "Clear counters", folder: "", body: "clear counters" }),
  ];

  it("synthesizes parent folders and naturally sorts folders and commands", () => {
    const tree = commandTree(commands, ["Zeta/Empty", "Alpha"]);
    expect(tree.path).toBe("");
    expect(tree.name).toBe("");
    expect(tree.folders.map((folder) => folder.name)).toEqual(["Alpha", "Lab", "Zeta"]);
    expect(folderPaths(tree)).toEqual(["Alpha", "Lab", "Lab/Core", "Lab/Edge", "Zeta", "Zeta/Empty"]);
    const lab = tree.folders.find((folder) => folder.name === "Lab")!;
    const core = lab.folders.find((folder) => folder.name === "Core")!;
    expect(core.commands.map((entry) => entry.name)).toEqual(["Show version", "Show version 10"]);
    expect(tree.commands.map((entry) => entry.name)).toEqual(["Clear counters"]);
    expect(tree.folders.find((folder) => folder.name === "Zeta")!.folders[0].folders).toEqual([]);
  });

  it("filters folders when the query ends with a slash, keeping empty matches", () => {
    const tree = commandTree(commands, ["Lab/Empty", "Other/Empty"], "lab/");
    expect(folderPaths(tree)).toEqual(["Lab", "Lab/Core", "Lab/Edge", "Lab/Empty"]);
    const empty = tree.folders[0].folders.find((folder) => folder.name === "Empty")!;
    expect(empty.commands).toEqual([]);
    expect(tree.path).toBe("");

    const rootFilter = commandTree(commands, ["Lab/Empty"], "/");
    expect(folderPaths(rootFilter)).toEqual(["Lab", "Lab/Core", "Lab/Edge", "Lab/Empty"]);
    expect(rootFilter.commands).toHaveLength(1);
  });

  it("matches name, description, body and folder without empty explicit folders", () => {
    const byDescription = commandTree(commands, ["Lab/Empty", "Unused"], "confirm");
    expect(folderPaths(byDescription)).toEqual(["Lab", "Lab/Edge"]);
    expect(byDescription.folders[0].folders[0].commands.map((entry) => entry.name)).toEqual(["Reload router"]);

    const byBody = commandTree(commands, [], "clear counters");
    expect(byBody.commands.map((entry) => entry.name)).toEqual(["Clear counters"]);
    expect(byBody.folders).toEqual([]);

    const byFolder = commandTree(commands, [], "edge");
    expect(folderPaths(byFolder)).toEqual(["Lab", "Lab/Edge"]);

    expect(commandTree(commands, ["Unused"], "missing").folders).toEqual([]);
  });

  it("does not mutate its inputs", () => {
    const inputCommands = [...commands].reverse();
    const inputFolders = ["Zeta/Empty", "Lab"];
    const snapshotCommands = inputCommands.map((entry) => ({ ...entry }));
    const snapshotFolders = [...inputFolders];
    commandTree(inputCommands, inputFolders, "");
    expect(inputCommands).toEqual(snapshotCommands);
    expect(inputFolders).toEqual(snapshotFolders);
  });

  it("lists all folders with ancestors, natural-sorted", () => {
    const folders = allCommandFolders(
      [command({ folder: "Lab/Core/Edge" }), command({ folder: "Lab/Core" })],
      ["Empty/Sub", "Lab", "Empty/Sub"],
    );
    expect(folders).toEqual(["Empty", "Empty/Sub", "Lab", "Lab/Core", "Lab/Core/Edge"]);
    expect(allCommandFolders([], ["v2", "v10"])).toEqual(["v2", "v10"]);
  });
});

describe("command backups", () => {
  it("round trips commands and folders through serialize and parse", () => {
    const saved = [
      command({ id: "a", name: "Ping", folder: "Ops/Net", body: "ping 1.1.1.1", description: "Loopback", iconColor: "blue", appendEnter: false }),
      command({ id: "b", name: "Reload", folder: "", body: "reload\n", iconColor: "red" }),
    ];
    const text = serializeCommandBackup(saved, ["Ops/Empty"]);
    const parsed = parseCommandBackup(text);
    expect(parsed.folders).toEqual(["Ops", "Ops/Empty", "Ops/Net"]);
    expect(parsed.commands).toEqual([
      { name: "Ping", folder: "Ops/Net", body: "ping 1.1.1.1", description: "Loopback", iconColor: "blue", appendEnter: false },
      { name: "Reload", folder: "", body: "reload\n", description: "", iconColor: "red", appendEnter: true },
    ]);
    const json = JSON.parse(text) as { version: number };
    expect(json.version).toBe(1);
    expect(JSON.stringify(parsed.commands[0])).not.toContain("\"id\"");
  });

  it("accepts a legacy v1 backup without optional fields and strips a BOM", () => {
    const legacy = "\uFEFF" + JSON.stringify({
      version: 1,
      commands: [{ name: " Show clock ", folder: " Lab // Core ", body: "show clock" }],
    });
    const parsed = parseCommandBackup(legacy);
    expect(parsed.folders).toEqual([]);
    expect(parsed.commands).toEqual([
      { name: "Show clock", folder: "Lab/Core", body: "show clock", description: "", iconColor: "", appendEnter: true },
    ]);
  });

  it("preserves folder order and deduplicates", () => {
    const text = JSON.stringify({
      version: 1,
      folders: [" B ", "A/B", "B", "A"],
      commands: [],
    });
    expect(parseCommandBackup(text).folders).toEqual(["B", "A/B", "A"]);
  });

  it("rejects malformed backups", () => {
    expect(() => parseCommandBackup("{oops")).toThrow("The command backup is not valid JSON.");
    const shape = "Choose a Sungrazer SSH command backup with version 1 and up to 1,000 entries.";
    expect(() => parseCommandBackup("[]")).toThrow(shape);
    expect(() => parseCommandBackup(JSON.stringify({ version: 2, commands: [] }))).toThrow(shape);
    expect(() => parseCommandBackup(JSON.stringify({ version: 1 }))).toThrow(shape);
    expect(() => parseCommandBackup(JSON.stringify({ version: 1, commands: {}, folders: [] }))).toThrow(shape);
    expect(() => parseCommandBackup(JSON.stringify({
      version: 1,
      commands: Array.from({ length: MAX_COMMANDS + 1 }, () => ({ name: "x", folder: "", body: "x" })),
    }))).toThrow(shape);
  });

  it("strictly validates command entries and folders", () => {
    const invalid = "The backup contains an invalid command entry.";
    const backup = (item: Record<string, unknown>) => JSON.stringify({ version: 1, commands: [item] });
    const base = { name: "Ping", folder: "", body: "ping" };
    expect(() => parseCommandBackup(backup({ ...base, name: "  " }))).toThrow(invalid);
    expect(() => parseCommandBackup(backup({ ...base, name: "x".repeat(81) }))).toThrow(invalid);
    expect(() => parseCommandBackup(backup({ ...base, folder: 42 }))).toThrow(invalid);
    expect(() => parseCommandBackup(backup({ ...base, folder: "x".repeat(61) }))).toThrow(invalid);
    expect(() => parseCommandBackup(backup({ ...base, folder: "A\u0007B" }))).toThrow(invalid);
    expect(() => parseCommandBackup(backup({ ...base, body: "bad\u0000" }))).toThrow(invalid);
    expect(() => parseCommandBackup(backup({ ...base, description: "multi\nline" }))).toThrow(invalid);
    expect(() => parseCommandBackup(backup({ ...base, description: "x".repeat(251) }))).toThrow(invalid);
    expect(() => parseCommandBackup(backup({ ...base, description: 12 }))).toThrow(invalid);
    expect(() => parseCommandBackup(backup({ ...base, appendEnter: "yes" }))).toThrow(invalid);
    expect(() => parseCommandBackup(backup({ ...base, iconColor: "magenta" }))).toThrow("The backup contains an unknown icon colour.");
    expect(() => parseCommandBackup("{\"version\":1,\"commands\":[\"text\"]}")).toThrow(invalid);
    expect(() => parseCommandBackup(JSON.stringify({ version: 1, folders: "Lab", commands: [] })))
      .toThrow("The backup contains an invalid folder entry.");
    expect(() => parseCommandBackup(JSON.stringify({ version: 1, folders: [3], commands: [] })))
      .toThrow("The backup contains an invalid folder entry.");
    expect(() => parseCommandBackup(JSON.stringify({ version: 1, folders: ["A/\u001b"], commands: [] })))
      .toThrow("The backup contains an invalid folder entry.");
    expect(parseCommandBackup(backup({ ...base, iconColor: "" })).commands[0].iconColor).toBe("");
    expect(parseCommandBackup(backup({ ...base, description: "Fine", appendEnter: false })).commands[0])
      .toMatchObject({ description: "Fine", appendEnter: false });
  });
});

describe("command dock state", () => {
  it("parses valid state and normalizes folder lists", () => {
    const parsed = parseCommandState({
      folders: [" / Lab / Core ", "Lab/Core", "", "Bad\u0007", 7, "Zeta"],
      collapsed: ["Lab/Core", "Lab/Core", "   ", "x".repeat(61)],
      width: 360,
      visible: true,
      minimized: true,
    });
    expect(parsed).toEqual({
      folders: ["Lab/Core", "Zeta"],
      collapsed: ["Lab/Core"],
      width: 360,
      visible: true,
      minimized: true,
    });
  });

  it("falls back to defaults for lenient reads", () => {
    expect(parseCommandState(null)).toEqual({ folders: [], collapsed: [], width: null, visible: false, minimized: false });
    expect(parseCommandState({ folders: "nope", collapsed: null, width: -5, visible: "yes", minimized: true }))
      .toEqual({ folders: [], collapsed: [], width: null, visible: false, minimized: false });
    expect(parseCommandState({ visible: true, minimized: "yes" }))
      .toEqual({ folders: [], collapsed: [], width: null, visible: true, minimized: false });
    expect(parseCommandState({ width: Number.POSITIVE_INFINITY }).width).toBeNull();
    expect(parseCommandState({ width: Number.NaN }).width).toBeNull();
    expect(parseCommandState({ width: "320" }).width).toBeNull();
    expect(parseCommandState({ width: 0 }).width).toBeNull();
  });
});

describe("send string expansion", () => {
  it("expands standard escapes into one coalesced data segment", () => {
    const segments = expandSendString("A\\r\\n\\b\\e\\t\\\\B");
    expect(segments).toHaveLength(1);
    expect(dataBytes(...segments)).toEqual([[0x41, 0x0d, 0x0a, 0x08, 0x1b, 0x09, 0x5c, 0x42]]);
  });

  it("expands octal escapes of one to three digits", () => {
    expect(dataBytes(...expandSendString("\\033"))).toEqual([[27]]);
    expect(dataBytes(...expandSendString("\\0"))).toEqual([[0]]);
    expect(dataBytes(...expandSendString("\\377"))).toEqual([[255]]);
    expect(dataBytes(...expandSendString("\\101\\12"))).toEqual([[65, 10]]);
    expect(dataBytes(...expandSendString("\\1011"))).toEqual([[65, 0x31]]);
  });

  it("keeps unknown escapes and trailing backslashes literally", () => {
    expect(dataBytes(...expandSendString("\\q"))).toEqual([[0x5c, 0x71]]);
    expect(dataBytes(...expandSendString("a\\xb"))).toEqual([[0x61, 0x5c, 0x78, 0x62]]);
    expect(dataBytes(...expandSendString("end\\"))).toEqual([[0x65, 0x6e, 0x64, 0x5c]]);
  });

  it("sends one carriage return for literal CRLF, CR and LF", () => {
    expect(dataBytes(...expandSendString("a\r\nb\nc\rd"))).toEqual([[0x61, 0x0d, 0x62, 0x0d, 0x63, 0x0d, 0x64]]);
  });

  it("encodes non-ASCII text as UTF-8", () => {
    const text = "héllo → 日本語";
    expect(dataBytes(...expandSendString(text))).toEqual([[...new TextEncoder().encode(text)]]);
  });

  it("produces pause and clipboard segments around data", () => {
    const segments = expandSendString("a\\pb\\vc");
    expect(segments.map((segment) => segment.type)).toEqual(["data", "pause", "data", "clipboard", "data"]);
    expect(segments[1]).toEqual({ type: "pause", ms: 1000 });
    expect(segments[3]).toEqual({ type: "clipboard" });
    expect(expandSendString("")).toEqual([]);
    expect(expandSendString("\\p")).toEqual([{ type: "pause", ms: 1000 }]);
    expect(expandSendString("\\v")).toEqual([{ type: "clipboard" }]);
  });

  it("strips one trailing literal line ending and appends a final CR", () => {
    expect(dataBytes(...expandSendString("show version\n", true))).toEqual([[...new TextEncoder().encode("show version"), 0x0d]]);
    expect(dataBytes(...expandSendString("show version", true))).toEqual([[...new TextEncoder().encode("show version"), 0x0d]]);
    expect(dataBytes(...expandSendString("line\r\n", true))).toEqual([[...new TextEncoder().encode("line"), 0x0d]]);
    expect(dataBytes(...expandSendString("line\r", true))).toEqual([[...new TextEncoder().encode("line"), 0x0d]]);
    // Only one trailing literal newline is stripped; the other still sends CR.
    expect(dataBytes(...expandSendString("line\n\n", true))).toEqual([[...new TextEncoder().encode("line"), 0x0d, 0x0d]]);
    expect(dataBytes(...expandSendString("show version"))).toEqual([[0x73, 0x68, 0x6f, 0x77, 0x20, 0x76, 0x65, 0x72, 0x73, 0x69, 0x6f, 0x6e]]);
  });

  it("sends two carriage returns when \\r is used with appendEnter", () => {
    expect(dataBytes(...expandSendString("reload\\r", true))).toEqual([[0x72, 0x65, 0x6c, 0x6f, 0x61, 0x64, 0x0d, 0x0d]]);
  });

  it("adds the appended CR after pause or clipboard segments", () => {
    const withPause = expandSendString("a\\p", true);
    expect(withPause.map((segment) => segment.type)).toEqual(["data", "pause", "data"]);
    expect(dataBytes(withPause[2])).toEqual([[0x0d]]);
    const withClipboard = expandSendString("\\v", true);
    expect(withClipboard.map((segment) => segment.type)).toEqual(["clipboard", "data"]);
    expect(dataBytes(withClipboard[1])).toEqual([[0x0d]]);
  });
});

describe("command ids", () => {
  it("generates unique 32-character hex ids", () => {
    const ids = new Set(Array.from({ length: 50 }, () => newCommandId()));
    expect(ids.size).toBe(50);
    for (const id of ids) expect(id).toMatch(/^[0-9a-f]{32}$/);
  });

  afterEach(() => {
    vi.unstubAllGlobals();
  });
});
