import { beforeEach, describe, expect, it, vi } from "vitest";
import { bindSavedSessions } from "./saved-sessions";
import type { Profile } from "./desktop";
import { keys } from "./workspace";
import { openContextMenu } from "./context-menu";

vi.mock("./context-menu", () => ({ bindContextMenu: vi.fn(), openContextMenu: vi.fn() }));

class FakeClassList {
  private values = new Set<string>();
  add(...names: string[]) { for (const name of names) this.values.add(name); }
  remove(...names: string[]) { for (const name of names) this.values.delete(name); }
  toggle(name: string, force?: boolean) {
    if (force === undefined) {
      if (this.values.has(name)) this.values.delete(name);
      else this.values.add(name);
    } else if (force) this.values.add(name);
    else this.values.delete(name);
  }
  contains(name: string) { return this.values.has(name); }
}

class FakeElement {
  children: FakeElement[] = [];
  listeners = new Map<string, Array<(event: any) => void>>();
  hidden = false;
  disabled = false;
  required = false;
  checked = false;
  open = false;
  value = "";
  textContent: string | null = "";
  innerHTML = "";
  type = "";
  title = "";
  className = "";
  tabIndex = 0;
  dataset: Record<string, string> = {};
  classList = new FakeClassList();
  style: Record<string, string> = {};
  options: FakeElement[] = [];
  constructor(public tagName = "div") {}
  addEventListener(type: string, listener: (event: any) => void) {
    const list = this.listeners.get(type) ?? [];
    list.push(listener);
    this.listeners.set(type, list);
  }
  dispatch(type: string, event: any = {}) {
    return Promise.all((this.listeners.get(type) ?? []).map((listener) => listener(event)));
  }
  setAttribute() {}
  append(...nodes: Array<FakeElement | string>) {
    for (const node of nodes) if (typeof node !== "string") this.children.push(node);
  }
  replaceChildren(...nodes: FakeElement[]) { this.children = [...nodes]; }
  querySelector(selector: string): FakeElement | null {
    if (selector === "h2") return new FakeElement("h2");
    if (selector === ".device-connect") return new FakeElement("button");
    return null;
  }
  querySelectorAll() { return []; }
  closest() { return null; }
  matches() { return false; }
  focus() {}
  select() {}
  showModal() { this.open = true; }
  close() { this.open = false; }
  getBoundingClientRect() { return { top: 0, left: 0, right: 0, bottom: 0, width: 0, height: 0 }; }
  add(option: FakeElement) { this.options.push(option); }
}

function profile(id: string, group = ""): Profile {
  return { id, name: id, host: "10.0.0.1", username: "", port: null, group, protocol: "ssh" } as unknown as Profile;
}

function setup(initialProfiles: Profile[], stored?: unknown) {
  const elements = new Map<string, FakeElement>();
  const getElement = (id: string) => {
    let element = elements.get(id);
    if (!element) {
      element = new FakeElement(id);
      elements.set(id, element);
    }
    return element;
  };
  const storage = new Map<string, string>();
  if (stored !== undefined) storage.set(keys.deviceLibrary, JSON.stringify(stored));
  vi.stubGlobal("localStorage", {
    getItem: (key: string) => storage.get(key) ?? null,
    setItem: (key: string, value: string) => storage.set(key, value),
    removeItem: (key: string) => storage.delete(key),
  });
  vi.stubGlobal("document", {
    getElementById: getElement,
    createElement: (tag: string) => new FakeElement(tag),
    querySelector: () => new FakeElement(),
  });
  vi.stubGlobal("Option", class { constructor(public text: string, public value: string) {} });
  let profiles = [...initialProfiles];
  const actions = {
    list: () => profiles,
    refresh: async () => {},
    renameFolder: vi.fn(async (_from: string, _to: string) => {}),
    moveEntries: vi.fn(async (_folders: string[], _ids: string[], _destination: string) => {}),
    deleteFolders: async () => {},
    addDevice: () => {},
    connect: () => {},
    editProfiles: () => {},
    removeProfile: () => {},
    exportProfiles: async () => {},
    renderDevice: () => {
      const row = new FakeElement("div");
      const button = new FakeElement("button");
      button.className = "device-connect";
      row.querySelector = (selector: string) => selector === ".device-connect" ? button : null;
      return row as unknown as HTMLElement;
    },
    error: () => "",
    editKeywords: () => {},
  };
  const sessions = bindSavedSessions(actions);
  return { sessions, storage, getElement, actions, setProfiles: (next: Profile[]) => { profiles = next; } };
}

describe("saved sessions keyword assignments", () => {
  beforeEach(() => {
    vi.unstubAllGlobals();
    vi.clearAllMocks();
  });

  it.each(["rename", "move", "failed move", "colliding move"] as const)("keeps persisted folder assignments consistent with a %s", async (operation) => {
    const original = { "folder:Lab": "off", "folder:Lab/Core": "global" };
    const collision = operation === "colliding move" ? { "folder:Storage/Lab/Core": "off" } : {};
    const { sessions, storage, getElement, actions } = setup([], {
      folders: ["Lab", "Lab/Core", "Storage"], collapsed: [], order: {},
      keywordProfiles: { ...original, ...collision },
    });
    sessions.render();
    const header = getElement("devices").children[0].children[0];
    expect(header.children[0].title).toBe("Lab");
    await header.children[1].dispatch("click");
    const label = operation === "rename" ? "Rename folder…" : "Move selection…";
    await vi.mocked(openContextMenu).mock.lastCall![3].flat().find((item) => item.label === label)!.run();
    getElement("device-folder-name").value = "Network";
    getElement("device-folder-parent").value = "Storage";
    if (operation === "failed move") actions.moveEntries.mockRejectedValueOnce(new Error("Move failed"));
    await getElement("device-folder-form").dispatch("submit", { preventDefault() {} });

    if (operation === "rename") expect(actions.renameFolder).toHaveBeenCalledWith("Lab", "Network");
    else if (operation === "colliding move") {
      expect(actions.moveEntries).not.toHaveBeenCalled();
      expect(getElement("device-folder-error").textContent).toMatch(/keyword assignment already exists/i);
    }
    else expect(actions.moveEntries).toHaveBeenCalledWith(["Lab"], [], "Storage");
    const folder = operation === "rename" ? "Network" : operation === "move" ? "Storage/Lab" : "Lab";
    const expected = { [`folder:${folder}`]: "off", [`folder:${folder}/Core`]: "global", ...collision };
    expect(JSON.parse(storage.get(keys.deviceLibrary)!).keywordProfiles).toEqual(expected);
    expect(sessions.keywordChoice(`folder:${folder}/Core`)).toBe("global");
  });

  it("stores, reads and clears choices while persisting the device library state", () => {
    const { sessions, storage } = setup([profile("d1", "Lab/Core")]);
    sessions.setKeywordChoice("device:d1", { ids: ["errors", "errors"], includeGlobal: false });
    expect(sessions.keywordChoice("device:d1")).toEqual({ ids: ["errors"], includeGlobal: false });
    sessions.setKeywordChoice("folder: Lab / Core ", "off");
    expect(sessions.keywordChoice("folder:Lab/Core")).toBe("off");
    let state = JSON.parse(storage.get(keys.deviceLibrary)!);
    expect(state.keywordProfiles).toEqual({
      "device:d1": { ids: ["errors"], includeGlobal: false },
      "folder:Lab/Core": "off",
    });
    sessions.setKeywordChoice("device:d1", undefined);
    expect(sessions.keywordChoice("device:d1")).toBeUndefined();
    state = JSON.parse(storage.get(keys.deviceLibrary)!);
    expect(state.keywordProfiles).toEqual({ "folder:Lab/Core": "off" });
    sessions.setKeywordChoice("folder:Lab/Core", undefined);
    state = JSON.parse(storage.get(keys.deviceLibrary)!);
    expect(state.keywordProfiles).toBeUndefined();
  });

  it("resolves the nearest folder then automatic detection, with device overrides", () => {
    const { sessions } = setup([profile("d1", "Lab/Core/Edge"), profile("d2", "Lab")]);
    sessions.setKeywordChoice("folder:Lab", "off");
    sessions.setKeywordChoice("folder:Lab/Core", { ids: ["warn"], includeGlobal: true });
    sessions.setKeywordChoice("device:d2", "global");
    expect(sessions.effectiveKeywords("d1", "Lab/Core/Edge")).toEqual({ ids: ["warn"], includeGlobal: true });
    expect(sessions.effectiveKeywords("d2", "Lab")).toBe("global");
    expect(sessions.effectiveKeywords("d3", "Lab")).toBe("off");
    expect(sessions.effectiveKeywords("d3", "Other")).toBe("auto");
    expect(sessions.effectiveKeywords("d4", "")).toBe("auto");
  });

  it("rejects invalid keys and choices", () => {
    const { sessions } = setup([]);
    expect(() => sessions.setKeywordChoice("", "off")).toThrow(/key/i);
    expect(() => sessions.setKeywordChoice("folder: ", "off")).toThrow(/key/i);
    expect(() => sessions.setKeywordChoice("folder:Lab", "inherit" as never)).toThrow(/keyword/i);
    expect(sessions.keywordChoice("not-a-key")).toBeUndefined();
  });

  it("drops malformed stored assignments when binding and reloading", () => {
    const { sessions, storage } = setup([profile("d1", "Lab")], {
      folders: ["Lab"],
      collapsed: [],
      order: {},
      keywordProfiles: {
        "folder:Lab": "off",
        "folder:": "global",
        "device:d1": { ids: "bad", includeGlobal: true },
      },
    });
    expect(sessions.keywordChoice("folder:Lab")).toBe("off");
    expect(sessions.keywordChoice("device:d1")).toBeUndefined();
    storage.set(keys.deviceLibrary, JSON.stringify({
      folders: [],
      collapsed: [],
      order: {},
      keywordProfiles: { "folder:Storage": { ids: ["x"], includeGlobal: true }, "device:d1": "off" },
    }));
    sessions.reload();
    expect(sessions.keywordChoice("folder:Storage")).toEqual({ ids: ["x"], includeGlobal: true });
    expect(sessions.effectiveKeywords("d1", "")).toBe("off");
  });

  it("preserves device assignments when the device list is missing or reloaded", () => {
    const { sessions, storage, setProfiles } = setup([profile("d1", "Lab"), profile("d2", "Lab")]);
    sessions.setKeywordChoice("device:d1", "off");
    sessions.setKeywordChoice("device:d2", "off");
    setProfiles([profile("d1", "Lab")]);
    sessions.render();
    expect(sessions.keywordChoice("device:d1")).toBe("off");
    expect(sessions.keywordChoice("device:d2")).toBe("off");
    const state = JSON.parse(storage.get(keys.deviceLibrary)!);
    expect(state.keywordProfiles).toEqual({ "device:d1": "off", "device:d2": "off" });
  });

  it("preserves synced device assignments that arrive before the device list loads", () => {
    const { sessions, storage } = setup([], {
      folders: [],
      collapsed: [],
      order: {},
      keywordProfiles: {
        "folder:Lab": "off",
        "device:future": { ids: ["warn"], includeGlobal: true },
      },
    });
    sessions.render();
    expect(sessions.keywordChoice("device:future")).toEqual({ ids: ["warn"], includeGlobal: true });
    expect(sessions.effectiveKeywords("future", "Lab")).toEqual({ ids: ["warn"], includeGlobal: true });
    sessions.reload();
    expect(sessions.keywordChoice("device:future")).toEqual({ ids: ["warn"], includeGlobal: true });
    expect(sessions.keywordChoice("folder:Lab")).toBe("off");
    const state = JSON.parse(storage.get(keys.deviceLibrary)!);
    expect(state.keywordProfiles).toEqual({
      "folder:Lab": "off",
      "device:future": { ids: ["warn"], includeGlobal: true },
    });
  });
});
