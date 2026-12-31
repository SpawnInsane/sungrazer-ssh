import type { KeywordChoice } from "./device-library";
import type { KeywordSet } from "./highlight";

type ChoiceMode = "inherit" | "global" | "off" | "custom";

interface ChoiceCopy {
  value: ChoiceMode;
  label: string;
  hint: string;
}

const CHOICES: readonly ChoiceCopy[] = [
  { value: "inherit", label: "Inherit", hint: "Automatic vendor detection without folders; explicit Global default bypasses detection." },
  { value: "global", label: "Global default", hint: "Use the keyword sets enabled in Settings; bypasses vendor detection." },
  { value: "off", label: "Disabled", hint: "Do not highlight keywords for this entry." },
  { value: "custom", label: "Custom", hint: "Pick exactly which keyword sets apply." },
];

const TITLE_ID = "keyword-chooser-title";
const HINT_ID = "keyword-chooser-hint";
const RADIO_NAME = "keyword-chooser-mode";

interface CustomChoice {
  ids: readonly string[];
  includeGlobal: boolean;
}

function customChoice(current: KeywordChoice | undefined): CustomChoice | null {
  if (!current || typeof current !== "object") return null;
  return {
    ids: Array.isArray(current.ids) ? current.ids.filter((id): id is string => typeof id === "string") : [],
    includeGlobal: Boolean(current.includeGlobal),
  };
}

function initialMode(current: KeywordChoice | undefined): ChoiceMode {
  if (current === "global" || current === "off") return current;
  return customChoice(current) ? "custom" : "inherit";
}

/** Closes the chooser that is currently open, if any. */
let closeActive: (() => void) | null = null;

/**
 * Open a modal dialog for choosing how keyword highlighting applies to a saved
 * device or folder. `undefined` inherits the surrounding default and otherwise
 * uses automatic vendor detection; `"global"` follows the sets enabled in
 * Settings without detection; `"off"` disables highlighting; and a
 * custom choice selects individual sets, optionally with the global default.
 *
 * The dialog is built in the DOM rather than in index.html so any surface can
 * call it. Escape, Cancel, and the native dialog cancel event dismiss it
 * without saving; saving closes it and restores focus to the opener first.
 */
export function editKeywords(
  label: string,
  current: KeywordChoice | undefined,
  sets: readonly KeywordSet[],
  save: (value: KeywordChoice | undefined) => void,
): void {
  closeActive?.();

  const active = document.activeElement as HTMLElement | null;
  const opener = active && typeof active.focus === "function" ? active : null;
  const subject = label.trim() || "this entry";
  const selectedMode = initialMode(current);
  const custom = customChoice(current);

  const known = new Set(sets.map((set) => set.id));
  const selectedIds = new Set((custom?.ids ?? []).filter((id) => known.has(id)));
  const missingCount = (custom?.ids ?? []).filter((id) => !known.has(id)).length;

  const dialog = document.createElement("dialog");
  dialog.className = "keyword-chooser-dialog";
  dialog.setAttribute("aria-labelledby", TITLE_ID);
  dialog.setAttribute("aria-describedby", HINT_ID);

  const header = document.createElement("div");
  header.className = "dialog-header";
  const title = document.createElement("h2");
  title.id = TITLE_ID;
  title.textContent = `Keywords for ${subject}`;
  header.append(title);

  const fields = document.createElement("div");
  fields.className = "dialog-fields";

  const hint = document.createElement("p");
  hint.id = HINT_ID;
  hint.className = "hint";
  hint.textContent = "Choose how keyword sets highlight this entry.";

  const options = document.createElement("fieldset");
  options.className = "keyword-chooser-options";
  const optionsLegend = document.createElement("legend");
  optionsLegend.className = "sr-only";
  optionsLegend.textContent = "Keyword highlighting";
  options.append(optionsLegend);

  const radios = new Map<ChoiceMode, HTMLInputElement>();
  for (const choice of CHOICES) {
    const row = document.createElement("label");
    row.className = "keyword-chooser-option";
    const radio = document.createElement("input");
    radio.type = "radio";
    radio.name = RADIO_NAME;
    radio.value = choice.value;
    radio.checked = choice.value === selectedMode;
    radios.set(choice.value, radio);

    const text = document.createElement("span");
    text.className = "keyword-chooser-option-text";
    const name = document.createElement("strong");
    name.textContent = choice.label;
    const detail = document.createElement("small");
    detail.textContent = choice.hint;
    text.append(name, detail);

    row.append(radio, text);
    options.append(row);
  }

  const customFieldset = document.createElement("fieldset");
  customFieldset.className = "keyword-chooser-custom";
  customFieldset.hidden = selectedMode !== "custom";
  const customLegend = document.createElement("legend");
  customLegend.textContent = "Custom keyword sets";
  customFieldset.append(customLegend);

  if (missingCount > 0) {
    const notice = document.createElement("p");
    notice.className = "hint keyword-chooser-missing";
    notice.setAttribute("role", "status");
    notice.textContent = missingCount === 1
      ? "1 chosen keyword set is no longer available and will be removed when you save."
      : `${missingCount} chosen keyword sets are no longer available and will be removed when you save.`;
    customFieldset.append(notice);
  }

  const setList = document.createElement("div");
  setList.className = "keyword-chooser-sets";
  const boxes = new Map<string, HTMLInputElement>();
  if (!sets.length) {
    const empty = document.createElement("p");
    empty.className = "hint keyword-chooser-empty";
    empty.textContent = "No keyword sets are available yet.";
    setList.append(empty);
  }
  for (const set of sets) {
    const row = document.createElement("label");
    row.className = "keyword-chooser-set";
    const box = document.createElement("input");
    box.type = "checkbox";
    box.value = set.id;
    box.checked = selectedIds.has(set.id);
    boxes.set(set.id, box);
    const name = document.createElement("span");
    name.textContent = set.name;
    row.append(box, name);
    if (!set.enabled) {
      const note = document.createElement("small");
      note.textContent = "Off in Settings";
      row.append(note);
    }
    setList.append(row);
  }
  customFieldset.append(setList);

  const includeRow = document.createElement("label");
  includeRow.className = "checkbox-line keyword-chooser-include";
  const includeGlobal = document.createElement("input");
  includeGlobal.type = "checkbox";
  includeGlobal.checked = custom?.includeGlobal ?? false;
  const includeText = document.createElement("span");
  includeText.textContent = "Also apply Global default";
  includeRow.append(includeGlobal, includeText);
  customFieldset.append(includeRow);

  const syncCustomVisibility = () => {
    customFieldset.hidden = chosenMode() !== "custom";
  };
  for (const radio of radios.values()) radio.addEventListener("change", syncCustomVisibility);

  const footer = document.createElement("div");
  footer.className = "dialog-footer";
  const actions = document.createElement("div");
  actions.className = "dialog-actions";
  const cancel = document.createElement("button");
  cancel.type = "button";
  cancel.className = "button secondary";
  cancel.textContent = "Cancel";
  const commit = document.createElement("button");
  commit.type = "button";
  commit.className = "button primary";
  commit.textContent = "Save";
  actions.append(cancel, commit);
  footer.append(actions);

  fields.append(hint, options, customFieldset);
  dialog.append(header, fields, footer);

  let closed = false;

  function chosenMode(): ChoiceMode {
    for (const [mode, radio] of radios) {
      if (radio.checked) return mode;
    }
    return "inherit";
  }

  function chosenValue(): KeywordChoice | undefined {
    switch (chosenMode()) {
      case "inherit":
        return undefined;
      case "global":
        return "global";
      case "off":
        return "off";
      case "custom": {
        const ids: string[] = [];
        for (const set of sets) {
          if (boxes.get(set.id)?.checked && !ids.includes(set.id)) ids.push(set.id);
        }
        return { ids, includeGlobal: includeGlobal.checked };
      }
    }
  }

  function finish(saveValue: boolean): void {
    if (closed) return;
    closed = true;
    const value = saveValue ? chosenValue() : undefined;
    if (dialog.open) dialog.close();
    dialog.remove();
    if (closeActive === dismiss) closeActive = null;
    if (opener && opener.isConnected && typeof opener.focus === "function") opener.focus();
    if (saveValue) save(value);
  }

  const dismiss = () => finish(false);

  cancel.addEventListener("click", dismiss);
  commit.addEventListener("click", () => finish(true));
  dialog.addEventListener("cancel", (event) => {
    event.preventDefault();
    dismiss();
  });
  dialog.addEventListener("keydown", (event) => {
    if (event.key !== "Escape") return;
    event.preventDefault();
    event.stopPropagation();
    dismiss();
  });
  dialog.addEventListener("close", dismiss);

  closeActive = dismiss;
  document.body.append(dialog);
  dialog.showModal();
  radioFor(selectedMode).focus();

  function radioFor(mode: ChoiceMode): HTMLInputElement {
    return radios.get(mode) ?? radios.get("inherit")!;
  }
}
