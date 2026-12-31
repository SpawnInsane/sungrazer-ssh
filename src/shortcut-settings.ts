import {
  assignBinding,
  bindingsEqual,
  chordFromEvent,
  defaultBindings,
  describeChord,
  isUsableChord,
  loadBindings,
  normalizeChord,
  removeBinding,
  resetAllBindings,
  resetBinding,
  shortcutById,
  shortcutDefinitions,
  shortcutGroups,
  type ShortcutBindings,
  type ShortcutDefinition,
} from "./shortcuts";
import { keys } from "./workspace";
import { noteWorkspaceSettingChanged } from "./workspace-sync";

export interface ShortcutSettingsOptions {
  /** Called after every change so the key dispatcher can rebuild its index. */
  onChange?: (bindings: ShortcutBindings) => void;
  storage?: Pick<Storage, "getItem" | "setItem">;
  definitions?: ShortcutDefinition[];
}

export interface ShortcutSettingsHandle {
  readonly bindings: ShortcutBindings;
  /** Re-read storage, for example when another window changed the bindings. */
  refresh(): void;
}

const MAX_BINDINGS = 3;

function readStoredBindings(storage: Pick<Storage, "getItem">, definitions: ShortcutDefinition[]): ShortcutBindings {
  let raw: unknown = null;
  try {
    raw = JSON.parse(storage.getItem(keys.shortcuts) ?? "null");
  } catch {
    raw = null;
  }
  return loadBindings(raw, definitions);
}

/** Wires the Keyboard shortcuts pane: list, capture, reset, and persistence. */
export function bindShortcutSettings(options: ShortcutSettingsOptions = {}): ShortcutSettingsHandle {
  const definitions = options.definitions ?? shortcutDefinitions;
  const storage = options.storage ?? window.localStorage;
  const get = <T extends HTMLElement = HTMLElement>(id: string) => document.getElementById(id) as T;
  const filter = get<HTMLInputElement>("shortcut-filter");
  const list = get("shortcut-list");
  const status = get("shortcut-status");
  const resetAll = get<HTMLButtonElement>("shortcut-reset-all");
  const empty = get("shortcut-empty");

  let bindings = readStoredBindings(storage, definitions);
  let captureCleanup: (() => void) | null = null;

  function save(next: ShortcutBindings): void {
    bindings = next;
    try {
      storage.setItem(keys.shortcuts, JSON.stringify(bindings));
      noteWorkspaceSettingChanged();
      options.onChange?.(bindings);
    } catch {
      status.textContent = "Could not save shortcuts in local storage.";
    }
  }

  function playerLabel(): string {
    return typeof navigator === "undefined" ? "" : navigator.userAgent;
  }

  function say(text: string): void {
    status.textContent = text;
  }

  function visibleDefinitions(): ShortcutDefinition[] {
    const needle = filter.value.trim().toLocaleLowerCase();
    if (!needle) return definitions;
    return definitions.filter((definition) => {
      const chords = (bindings[definition.id] ?? []).map((chord) => describeChord(chord, playerLabel()));
      return [definition.label, definition.description, definition.group, ...chords]
        .some((text) => text.toLocaleLowerCase().includes(needle));
    });
  }

  function stopCapture(renderAgain = true): void {
    captureCleanup?.();
    captureCleanup = null;
    if (renderAgain) render();
  }

  function beginCapture(id: string, index: number, target: HTMLButtonElement): void {
    stopCapture(false);
    target.classList.add("capturing");
    target.textContent = "Press keys…";
    say("Press the new shortcut, Backspace to clear it, or Esc to cancel.");
    const onKey = (event: KeyboardEvent) => {
      event.preventDefault();
      event.stopPropagation();
      if (event.key === "Escape") {
        say("Shortcut unchanged.");
        stopCapture();
        return;
      }
      if (event.key === "Backspace" || event.key === "Delete") {
        const definition = shortcutById(id, definitions);
        save(removeBinding(bindings, id, index));
        say(`${definition?.label ?? "Shortcut"} cleared.`);
        stopCapture();
        return;
      }
      const chord = chordFromEvent(event);
      if (!chord) return;
      const normalized = normalizeChord(chord);
      if (!normalized || !isUsableChord(normalized)) {
        say("Use Ctrl or Alt with a key, or a function key on its own.");
        return;
      }
      const owner = definitions.find((definition) =>
        definition.id !== id && (bindings[definition.id] ?? []).includes(normalized));
      save(assignBinding(bindings, id, index, normalized));
      const definition = shortcutById(id, definitions);
      say(owner
        ? `${describeChord(normalized, playerLabel())} moved from ${owner.label} to ${definition?.label ?? "this action"}.`
        : `${definition?.label ?? "Shortcut"} set to ${describeChord(normalized, playerLabel())}.`);
      stopCapture();
    };
    const onPointer = (event: PointerEvent) => {
      if (event.target instanceof Element && event.target.closest(".shortcut-row")) return;
      say("Shortcut unchanged.");
      stopCapture();
    };
    document.addEventListener("keydown", onKey, true);
    document.addEventListener("pointerdown", onPointer, true);
    captureCleanup = () => {
      document.removeEventListener("keydown", onKey, true);
      document.removeEventListener("pointerdown", onPointer, true);
    };
    window.setTimeout(() => target.focus({ preventScroll: true }), 0);
  }

  function bindingButton(definition: ShortcutDefinition, chord: string, index: number): HTMLButtonElement {
    const button = document.createElement("button");
    button.type = "button";
    button.className = "keycap";
    button.dataset.index = String(index);
    button.textContent = describeChord(chord, playerLabel());
    button.title = "Click, then press a replacement shortcut";
    button.setAttribute("aria-label", `Change ${definition.label}, currently ${describeChord(chord, playerLabel())}`);
    button.addEventListener("click", () => beginCapture(definition.id, index, button));
    return button;
  }

  function addButton(definition: ShortcutDefinition): HTMLButtonElement {
    const button = document.createElement("button");
    button.type = "button";
    button.className = "shortcut-add";
    button.textContent = "+";
    button.title = "Add another shortcut";
    button.setAttribute("aria-label", `Add another shortcut for ${definition.label}`);
    button.addEventListener("click", () => {
      // The slot fills in when the new chord is captured; it is not saved empty.
      beginCapture(definition.id, (bindings[definition.id] ?? []).length, button);
    });
    return button;
  }

  function resetButton(definition: ShortcutDefinition): HTMLButtonElement {
    const button = document.createElement("button");
    button.type = "button";
    button.className = "shortcut-reset";
    button.textContent = "Reset";
    button.title = `Restore the default for ${definition.label}`;
    button.addEventListener("click", () => {
      save(resetBinding(bindings, definition.id, definitions));
      say(`${definition.label} restored to its default.`);
    });
    return button;
  }

  function row(definition: ShortcutDefinition): HTMLElement {
    const wrapper = document.createElement("div");
    wrapper.className = "shortcut-row";
    wrapper.dataset.action = definition.id;

    const summary = document.createElement("div");
    summary.className = "shortcut-summary";
    const label = document.createElement("span");
    label.className = "shortcut-label";
    label.textContent = definition.label;
    const description = document.createElement("span");
    description.className = "shortcut-description";
    description.textContent = definition.description;
    summary.append(label, description);

    const controls = document.createElement("div");
    controls.className = "shortcut-controls";
    const chords = bindings[definition.id] ?? [];
    if (!chords.length) {
      const unbound = document.createElement("span");
      unbound.className = "shortcut-unbound";
      unbound.textContent = "Not assigned";
      controls.append(unbound);
    }
    chords.forEach((chord, index) => controls.append(bindingButton(definition, chord, index)));
    if (chords.length < MAX_BINDINGS) controls.append(addButton(definition));

    const defaults = definition.defaults;
    if (!bindingsEqual({ [definition.id]: chords }, { [definition.id]: defaults })) {
      controls.append(resetButton(definition));
    }
    wrapper.append(summary, controls);
    return wrapper;
  }

  function render(): void {
    const visible = visibleDefinitions();
    list.replaceChildren();
    for (const groupName of shortcutGroups) {
      const rows = visible.filter((definition) => definition.group === groupName);
      if (!rows.length) continue;
      const heading = document.createElement("p");
      heading.className = "shortcut-group";
      heading.textContent = groupName;
      list.append(heading);
      for (const definition of rows) list.append(row(definition));
    }
    empty.hidden = visible.length > 0;
    resetAll.disabled = bindingsEqual(bindings, defaultBindings(definitions));
  }

  filter.addEventListener("input", () => {
    stopCapture(false);
    render();
  });

  resetAll.addEventListener("click", () => {
    if (bindingsEqual(bindings, defaultBindings(definitions))) return;
    save(resetAllBindings(definitions));
    say("All shortcuts restored to their defaults.");
  });

  render();

  return {
    get bindings() {
      return bindings;
    },
    refresh() {
      bindings = readStoredBindings(storage, definitions);
      render();
      options.onChange?.(bindings);
    },
  };
}
