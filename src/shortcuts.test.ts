import { describe, expect, it } from "vitest";
import {
  actionsForChord,
  assignBinding,
  bindingsEqual,
  chordFromEvent,
  conflictsFor,
  defaultBindings,
  describeChord,
  findConflict,
  isUsableChord,
  loadBindings,
  normalizeChord,
  removeBinding,
  resetBinding,
  shortcutDefinitions,
} from "./shortcuts";

const ids = new Set(shortcutDefinitions.map((definition) => definition.id));

describe("chord normalisation", () => {
  it("orders modifiers and canonicalises key names", () => {
    expect(normalizeChord("ctrl+shift+c")).toBe("Ctrl+Shift+C");
    expect(normalizeChord("Shift+Ctrl+Insert")).toBe("Ctrl+Shift+Ins");
    expect(normalizeChord("alt + enter")).toBe("Alt+Enter");
    expect(normalizeChord("option+command+k")).toBe("Alt+Meta+K");
    expect(normalizeChord("control+f4")).toBe("Ctrl+F4");
  });

  it("keeps the plus key", () => {
    expect(normalizeChord("Ctrl++")).toBe("Ctrl++");
    expect(normalizeChord("Ctrl+Shift++")).toBe("Ctrl+Shift++");
  });

  it("rejects chords without a key or with two keys", () => {
    expect(normalizeChord("Ctrl+Shift")).toBeNull();
    expect(normalizeChord("Ctrl+A+B")).toBeNull();
    expect(normalizeChord("")).toBeNull();
    expect(normalizeChord("Hyper+X")).toBeNull();
  });

  it("requires a modifier unless the chord is a function key", () => {
    expect(isUsableChord("Ctrl+A")).toBe(true);
    expect(isUsableChord("F5")).toBe(true);
    expect(isUsableChord("Shift+Ins")).toBe(true);
    expect(isUsableChord("Ctrl++")).toBe(true);
    expect(isUsableChord("A")).toBe(false);
    expect(isUsableChord("Enter")).toBe(false);
    expect(isUsableChord("Shift+A")).toBe(false);
    expect(isUsableChord("Shift+F5")).toBe(true);
  });
});

describe("reading a keydown", () => {
  it("builds the canonical chord", () => {
    expect(chordFromEvent({ key: "C", ctrlKey: true, shiftKey: true })).toBe("Ctrl+Shift+C");
    expect(chordFromEvent({ key: "Insert", shiftKey: true })).toBe("Shift+Ins");
    expect(chordFromEvent({ key: "1", altKey: true })).toBe("Alt+1");
    expect(chordFromEvent({ key: "=", ctrlKey: true })).toBe("Ctrl+=");
    expect(chordFromEvent({ key: "Tab", ctrlKey: true, shiftKey: true })).toBe("Ctrl+Shift+Tab");
    expect(chordFromEvent({ key: ",", ctrlKey: true })).toBe("Ctrl+,");
    expect(chordFromEvent({ key: "Enter", altKey: true })).toBe("Alt+Enter");
  });

  it("ignores bare modifier presses", () => {
    expect(chordFromEvent({ key: "Control", ctrlKey: true })).toBeNull();
    expect(chordFromEvent({ key: "Shift", shiftKey: true })).toBeNull();
    expect(chordFromEvent({ key: "Meta" })).toBeNull();
  });

  it("falls back to the physical key when a layout composes a character", () => {
    expect(chordFromEvent({ key: "\u00b5", code: "KeyM", ctrlKey: true })).toBe("Ctrl+M");
  });
});

describe("default bindings", () => {
  it("are unique, usable and conflict free", () => {
    const bindings = defaultBindings();
    expect(Object.keys(bindings)).toHaveLength(shortcutDefinitions.length);
    expect(ids.size).toBe(shortcutDefinitions.length);

    const seen = new Map<string, string>();
    for (const definition of shortcutDefinitions) {
      for (const chord of definition.defaults) {
        expect(normalizeChord(chord), `${definition.id} ${chord}`).toBe(chord);
        expect(isUsableChord(chord), `${definition.id} ${chord}`).toBe(true);
        expect(seen.has(chord), `${chord} used by ${definition.id} and ${seen.get(chord)}`).toBe(false);
        seen.set(chord, definition.id);
      }
    }
    expect(conflictsFor(bindings).size).toBe(0);
  });

  it("mirrors the reference client's dual copy and paste accelerators", () => {
    const bindings = defaultBindings();
    expect(bindings["terminal.copy"]).toEqual(["Ctrl+Shift+C", "Ctrl+Ins"]);
    expect(bindings["terminal.paste"]).toEqual(["Ctrl+Shift+V", "Shift+Ins"]);
    expect(bindings["tab.select1"]).toEqual(["Alt+1"]);
    expect(bindings["tab.select0"]).toEqual(["Alt+0"]);
  });

  it("leaves reset unbound", () => {
    expect(defaultBindings()["terminal.reset"]).toEqual([]);
  });

  it("opens terminal search with Ctrl+F", () => {
    const bindings = defaultBindings();
    expect(bindings["terminal.find"]).toEqual(["Ctrl+F"]);
    expect(actionsForChord(bindings, "Ctrl+F")).toEqual(["terminal.find"]);
    expect(actionsForChord(bindings, "Ctrl+Shift+F")).toEqual([]);
  });
});

describe("loading stored bindings", () => {
  it("falls back to the defaults for unusable storage", () => {
    expect(loadBindings(null)).toEqual(defaultBindings());
    expect(loadBindings("nope")).toEqual(defaultBindings());
    expect(loadBindings([1, 2])).toEqual(defaultBindings());
  });

  it("drops unknown actions and restores missing ones", () => {
    const loaded = loadBindings({ "gone.action": ["Ctrl+Q"], "tab.close": ["Ctrl+W"] });
    expect(loaded["gone.action"]).toBeUndefined();
    expect(loaded["tab.close"]).toEqual(["Ctrl+W"]);
    expect(loaded["terminal.copy"]).toEqual(["Ctrl+Shift+C", "Ctrl+Ins"]);
  });

  it("keeps a deliberately empty list and filters junk entries", () => {
    const loaded = loadBindings({ "terminal.reset": [], "tab.next": ["Ctrl+Tab", "bogus", "ctrl+tab", 5] });
    expect(loaded["terminal.reset"]).toEqual([]);
    expect(loaded["tab.next"]).toEqual(["Ctrl+Tab"]);
  });
});

describe("editing bindings", () => {
  it("steals a chord from the action that used it", () => {
    const next = assignBinding(defaultBindings(), "tab.close", -1, "Alt+C");
    expect(next["tab.close"]).toEqual(["Ctrl+F4", "Alt+C"]);
    expect(next["session.connect"]).toEqual([]);
  });

  it("replaces the chord at the given slot", () => {
    const next = assignBinding(defaultBindings(), "terminal.copy", 1, "Ctrl+C");
    expect(next["terminal.copy"]).toEqual(["Ctrl+Shift+C", "Ctrl+C"]);
  });

  it("removes one binding", () => {
    const next = removeBinding(defaultBindings(), "terminal.copy", 0);
    expect(next["terminal.copy"]).toEqual(["Ctrl+Ins"]);
  });

  it("resets an action and frees the chords it re-claims", () => {
    const custom = assignBinding(defaultBindings(), "tab.close", 0, "Ctrl+Shift+Tab");
    expect(custom["tab.previous"]).toEqual([]);
    const reset = resetBinding(custom, "tab.close");
    expect(reset["tab.close"]).toEqual(["Ctrl+F4"]);
    expect(reset["tab.previous"]).toHaveLength(0);
  });

  it("reports conflicts", () => {
    const bindings = defaultBindings();
    bindings["tab.close"] = ["Alt+C"];
    expect(findConflict(bindings, "Alt+C", "tab.close")).toBe("session.connect");
    expect(conflictsFor(bindings).get("session.connect")).toEqual(["Alt+C"]);
    expect(actionsForChord(bindings, "Alt+C")).toEqual(["session.connect", "tab.close"]);
  });

  it("compares binding maps regardless of key order", () => {
    const left = defaultBindings();
    const right = Object.fromEntries(Object.entries(left).reverse());
    expect(bindingsEqual(left, right)).toBe(true);
    right["tab.close"] = [];
    expect(bindingsEqual(left, right)).toBe(false);
  });
});

describe("display labels", () => {
  it("uses platform modifier names", () => {
    expect(describeChord("Ctrl+Shift+Ins", "Windows NT 10.0")).toBe("Ctrl+Shift+Insert");
    expect(describeChord("Alt+Meta+K", "Macintosh")).toBe("Option+Cmd+K");
  });
});
