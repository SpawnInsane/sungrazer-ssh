import { beforeEach, describe, expect, it } from "vitest";
import { editKeywords } from "./keyword-chooser";
import type { KeywordChoice } from "./device-library";
import type { KeywordSet } from "./highlight";

class FakeElement {
  hidden = false;
  disabled = false;
  checked = false;
  open = false;
  type = "";
  name = "";
  value = "";
  id = "";
  className = "";
  textContent = "";
  children: FakeElement[] = [];
  parent: FakeElement | null = null;
  ownerDocument: FakeDocument | null = null;
  isConnected = true;
  focusCount = 0;
  attributes = new Map<string, string>();
  listeners = new Map<string, Array<(event: FakeEvent) => unknown>>();

  constructor(readonly tagName: string) {}

  setAttribute(name: string, value: string): void {
    this.attributes.set(name, value);
  }

  getAttribute(name: string): string | null {
    return this.attributes.get(name) ?? null;
  }

  addEventListener(type: string, listener: (event: FakeEvent) => unknown): void {
    const handlers = this.listeners.get(type) ?? [];
    handlers.push(listener);
    this.listeners.set(type, handlers);
  }

  dispatch(type: string, event: FakeEvent = {}): void {
    const full = { preventDefault() {}, stopPropagation() {}, ...event };
    for (const handler of this.listeners.get(type) ?? []) handler(full);
  }

  append(...nodes: FakeElement[]): void {
    for (const node of nodes) {
      node.parent = this;
      node.isConnected = this.isConnected;
      this.children.push(node);
    }
  }

  remove(): void {
    if (this.parent) {
      const index = this.parent.children.indexOf(this);
      if (index >= 0) this.parent.children.splice(index, 1);
      this.parent = null;
    }
    const mark = (node: FakeElement) => {
      node.isConnected = false;
      for (const child of node.children) mark(child);
    };
    mark(this);
  }

  focus(): void {
    this.focusCount += 1;
    if (this.ownerDocument) this.ownerDocument.activeElement = this;
  }

  showModal(): void {
    this.open = true;
  }

  close(): void {
    if (!this.open) return;
    this.open = false;
    this.dispatch("close");
  }

  all(): FakeElement[] {
    return this.children.flatMap((child) => [child, ...child.all()]);
  }

  byTag(tag: string): FakeElement[] {
    return this.all().filter((element) => element.tagName === tag);
  }
}

interface FakeEvent {
  key?: string;
  preventDefault?: () => void;
  stopPropagation?: () => void;
}

class FakeDocument {
  body = new FakeElement("body");
  activeElement: FakeElement | null = null;

  constructor() {
    this.body.ownerDocument = this;
  }

  createElement(tag: string): FakeElement {
    const element = new FakeElement(tag);
    element.ownerDocument = this;
    return element;
  }
}

let doc: FakeDocument;

function installDom(): FakeDocument {
  doc = new FakeDocument();
  (globalThis as unknown as { document: unknown }).document = doc;
  return doc;
}

function dialog(): FakeElement {
  const found = doc.body.byTag("dialog")[0];
  if (!found) throw new Error("No keyword chooser dialog is open.");
  return found;
}

function radio(dialogElement: FakeElement, value: string): FakeElement {
  const found = dialogElement.byTag("input").find((input) => input.type === "radio" && input.value === value);
  if (!found) throw new Error(`No ${value} radio.`);
  return found;
}

function checkboxFor(dialogElement: FakeElement, setName: string): FakeElement {
  const label = dialogElement.byTag("label").find(
    (entry) => entry.byTag("input").some((input) => input.type === "checkbox") && entry.all().some((child) => child.textContent === setName),
  );
  if (!label) throw new Error(`No checkbox for ${setName}.`);
  return label.byTag("input")[0];
}

function includeGlobalBox(dialogElement: FakeElement): FakeElement {
  const label = dialogElement.byTag("label").find((entry) =>
    entry.all().some((child) => child.textContent.includes("Global default")) && entry.byTag("input").some((input) => input.type === "checkbox"));
  if (!label) throw new Error("No include-global checkbox.");
  return label.byTag("input")[0];
}

function button(dialogElement: FakeElement, label: string): FakeElement {
  const found = dialogElement.byTag("button").find((entry) => entry.textContent === label);
  if (!found) throw new Error(`No ${label} button.`);
  return found;
}

function choose(dialogElement: FakeElement, value: string): FakeElement {
  const inputs = dialogElement.byTag("input").filter((input) => input.type === "radio");
  for (const input of inputs) input.checked = input.value === value;
  const picked = radio(dialogElement, value);
  picked.dispatch("change");
  return picked;
}

const sets: KeywordSet[] = [
  { id: "alerts", name: "Alerts", enabled: true, rules: [] },
  { id: "errors", name: "Errors", enabled: true, rules: [] },
  { id: "logs", name: "Logs", enabled: false, rules: [] },
];

function capture() {
  const saved: Array<KeywordChoice | undefined> = [];
  return {
    saved,
    save: (value: KeywordChoice | undefined) => saved.push(value),
  };
}

beforeEach(() => {
  installDom();
});

describe("keyword chooser accessibility", () => {
  it("labels the dialog, groups the choices, and focuses the current choice", () => {
    editKeywords("Core router", undefined, sets, capture().save);
    const chooser = dialog();
    expect(chooser.tagName).toBe("dialog");
    expect(chooser.className).toContain("keyword-chooser-dialog");
    const title = chooser.byTag("h2")[0];
    expect(title.textContent).toBe("Keywords for Core router");
    expect(chooser.getAttribute("aria-labelledby")).toBe(title.id);
    const hint = chooser.all().find((element) => element.id === chooser.getAttribute("aria-describedby"));
    expect(hint?.textContent.length).toBeGreaterThan(0);
    expect(chooser.byTag("fieldset").length).toBe(2);
    const legends = chooser.byTag("legend");
    expect(legends.some((legend) => legend.className === "sr-only" && legend.textContent.length > 0)).toBe(true);
    expect(radio(chooser, "inherit").checked).toBe(true);
    expect(doc.activeElement).toBe(radio(chooser, "inherit"));
    expect(doc.activeElement?.focusCount).toBeGreaterThan(0);
    expect(chooser.open).toBe(true);
  });

  it("offers Inherit, Global default, Disabled, and Custom in that order", () => {
    editKeywords("Core", undefined, sets, capture().save);
    const chooser = dialog();
    const values = chooser.byTag("input").filter((input) => input.type === "radio").map((input) => input.value);
    expect(values).toEqual(["inherit", "global", "off", "custom"]);
    const labels = chooser.byTag("label").filter((label) => label.byTag("input").some((input) => input.type === "radio"));
    const names = labels.map((label) => label.byTag("strong")[0].textContent);
    expect(names).toEqual(["Inherit", "Global default", "Disabled", "Custom"]);
  });

  it("explains automatic vendor detection on Inherit and that Global default bypasses detection", () => {
    editKeywords("Core", undefined, sets, capture().save);
    const chooser = dialog();
    const labels = chooser.byTag("label").filter((label) => label.byTag("input").some((input) => input.type === "radio"));
    const hints = new Map(labels.map((label) => [label.byTag("input")[0].value, label.byTag("small")[0].textContent]));
    expect(hints.get("inherit")).toMatch(/automatic/i);
    expect(hints.get("inherit")).toMatch(/vendor detection/i);
    expect(hints.get("inherit")).toMatch(/without (needing |any )?folders/i);
    expect(hints.get("global")).toMatch(/bypass(es)? .*detection/i);
  });
});

describe("keyword chooser values", () => {
  it("saves undefined for Inherit, global for Global default, and off for Disabled", () => {
    for (const [mode, expected] of [["inherit", undefined], ["global", "global"], ["off", "off"]] as const) {
      installDom();
      const { saved, save } = capture();
      editKeywords("Core", "off", sets, save);
      choose(dialog(), mode);
      button(dialog(), "Save").dispatch("click");
      expect(saved).toEqual([expected]);
      expect(doc.body.byTag("dialog")).toHaveLength(0);
    }
  });

  it("opens on the current choice and saves an edited custom selection", () => {
    const { saved, save } = capture();
    editKeywords("Core", { ids: ["alerts", "errors"], includeGlobal: true }, sets, save);
    const chooser = dialog();
    expect(radio(chooser, "custom").checked).toBe(true);
    const custom = chooser.byTag("fieldset")[1];
    expect(custom.hidden).toBe(false);
    expect(checkboxFor(chooser, "Alerts").checked).toBe(true);
    expect(checkboxFor(chooser, "Errors").checked).toBe(true);
    expect(checkboxFor(chooser, "Logs").checked).toBe(false);
    expect(includeGlobalBox(chooser).checked).toBe(true);

    checkboxFor(chooser, "Errors").checked = false;
    checkboxFor(chooser, "Logs").checked = true;
    button(chooser, "Save").dispatch("click");
    expect(saved).toEqual([{ ids: ["alerts", "logs"], includeGlobal: true }]);
  });

  it("saves custom sets in the order they are listed and drops unchecked sets", () => {
    const { saved, save } = capture();
    editKeywords("Core", "global", sets, save);
    const chooser = dialog();
    choose(chooser, "custom");
    expect(chooser.byTag("fieldset")[1].hidden).toBe(false);
    checkboxFor(chooser, "Errors").checked = true;
    checkboxFor(chooser, "Alerts").checked = true;
    button(chooser, "Save").dispatch("click");
    expect(saved).toEqual([{ ids: ["alerts", "errors"], includeGlobal: false }]);
  });

  it("shows a note for sets that are disabled in Settings but still lets them be chosen", () => {
    editKeywords("Core", { ids: ["logs"], includeGlobal: false }, sets, capture().save);
    const chooser = dialog();
    const logsLabel = checkboxFor(chooser, "Logs").parent!;
    expect(logsLabel.all().some((child) => child.textContent === "Off in Settings")).toBe(true);
    expect(checkboxFor(chooser, "Logs").checked).toBe(true);
  });
});

describe("keyword chooser missing sets", () => {
  it("ignores selected sets that no longer exist, says so, and saves only existing ones", () => {
    const { saved, save } = capture();
    editKeywords("Core", { ids: ["alerts", "gone", "also-gone"], includeGlobal: false }, [sets[0]], save);
    const chooser = dialog();
    expect(radio(chooser, "custom").checked).toBe(true);
    expect(chooser.byTag("input").filter((input) => input.type === "checkbox" && input.value !== "").map((input) => input.value))
      .toEqual(["alerts"]);
    const notice = chooser.all().find((element) => element.textContent.includes("2") && element.textContent.includes("no longer available"));
    expect(notice).toBeDefined();
    button(chooser, "Save").dispatch("click");
    expect(saved).toEqual([{ ids: ["alerts"], includeGlobal: false }]);
  });

  it("shows an empty message when no keyword sets exist and still saves include-global custom", () => {
    const { saved, save } = capture();
    editKeywords("Core", { ids: ["gone"], includeGlobal: false }, [], save);
    const chooser = dialog();
    expect(chooser.all().some((element) => element.textContent === "No keyword sets are available yet.")).toBe(true);
    includeGlobalBox(chooser).checked = true;
    button(chooser, "Save").dispatch("click");
    expect(saved).toEqual([{ ids: [], includeGlobal: true }]);
  });
});

describe("keyword chooser dismissal and focus", () => {
  it("closes without saving on Cancel and restores focus to the opener", () => {
    const opener = doc.createElement("button");
    doc.body.append(opener);
    opener.focus();
    const { saved, save } = capture();
    editKeywords("Core", "global", sets, save);
    button(dialog(), "Cancel").dispatch("click");
    expect(saved).toEqual([]);
    expect(doc.body.byTag("dialog")).toHaveLength(0);
    expect(doc.activeElement).toBe(opener);
  });

  it("closes without saving on Escape and on the native cancel event", () => {
    const opener = doc.createElement("button");
    doc.body.append(opener);
    opener.focus();
    let prevented = false;
    editKeywords("Core", "off", sets, capture().save);
    dialog().dispatch("keydown", { key: "Escape", preventDefault: () => { prevented = true; } });
    expect(prevented).toBe(true);
    expect(doc.body.byTag("dialog")).toHaveLength(0);
    expect(doc.activeElement).toBe(opener);

    const second = capture();
    editKeywords("Core", "off", sets, second.save);
    let cancelPrevented = false;
    dialog().dispatch("cancel", { preventDefault: () => { cancelPrevented = true; } });
    expect(cancelPrevented).toBe(true);
    expect(second.saved).toEqual([]);
    expect(doc.body.byTag("dialog")).toHaveLength(0);
    expect(doc.activeElement).toBe(opener);
  });

  it("calls save once even when Escape follows a Save click", () => {
    const { saved, save } = capture();
    editKeywords("Core", "off", sets, save);
    const chooser = dialog();
    button(chooser, "Save").dispatch("click");
    chooser.dispatch("keydown", { key: "Escape" });
    expect(saved).toEqual(["off"]);
  });

  it("only keeps one chooser open at a time", () => {
    const first = capture();
    const second = capture();
    editKeywords("First", undefined, sets, first.save);
    editKeywords("Second", undefined, sets, second.save);
    expect(doc.body.byTag("dialog")).toHaveLength(1);
    expect(dialog().byTag("h2")[0].textContent).toBe("Keywords for Second");
    expect(first.saved).toEqual([]);
  });
});
