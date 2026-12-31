import type { KeywordChoice } from "./device-library";
import { emptyKeywordSet, regexSafetyError, type KeywordRule, type KeywordSet } from "./highlight";
import {
  builtInKeywordSets,
  formatKeywordStore,
  KEYWORD_DEFAULTS_VERSION,
  mergeBuiltInKeywordSets,
  parseKeywordStore,
} from "./keyword-defaults";
import { formatKeywordIni, parseKeywordIni, type KeywordIniList } from "./keyword-ini";
import { keys } from "./workspace";
import { noteWorkspaceSettingChanged } from "./workspace-sync";

function ruleKey(rule: KeywordRule) {
  return JSON.stringify([
    rule.pattern,
    rule.color,
    Boolean(rule.bold),
    Boolean(rule.reverse),
    Boolean(rule.underline),
    Boolean(rule.blink),
    Boolean(rule.caseSensitive),
    Boolean(rule.regex),
  ]);
}

/** Keyword sets shared by every open terminal. */
export class KeywordStore {
  private loaded: KeywordSet[] | null = null;

  constructor(private readonly defaults: () => readonly KeywordSet[] = builtInKeywordSets) {}

  get sets(): KeywordSet[] {
    if (!this.loaded) {
      const raw = localStorage.getItem(keys.keywords);
      const { sets, defaultsVersion } = parseKeywordStore(raw);
      // Merge bundled profiles in memory on first read of a fresh or upgraded
      // store; only an explicit save/replace persists the defaults sentinel.
      this.loaded = defaultsVersion >= KEYWORD_DEFAULTS_VERSION
        ? sets
        : mergeBuiltInKeywordSets(sets, this.defaults());
    }
    return this.loaded;
  }

  save() {
    localStorage.setItem(keys.keywords, formatKeywordStore(this.sets, KEYWORD_DEFAULTS_VERSION));
    noteWorkspaceSettingChanged();
  }

  reload() {
    this.loaded = null;
  }

  /**
   * Rules for a terminal. Omitted or `"global"` uses globally enabled sets;
   * `"off"` uses none; an object uses its selected set ids (regardless of their
   * global checkbox) first, then optionally the remaining global sets.
   */
  rules(choice: KeywordChoice = "global"): KeywordRule[] {
    if (choice === "off") return [];
    let chosen: KeywordSet[];
    if (choice === "global") {
      chosen = this.sets.filter((set) => set.enabled);
    } else {
      const byId = new Map(this.sets.map((set) => [set.id, set]));
      const seenSets = new Set<string>();
      chosen = [];
      for (const id of choice.ids ?? []) {
        if (seenSets.has(id)) continue;
        seenSets.add(id);
        const set = byId.get(id);
        if (set) chosen.push(set);
      }
      if (choice.includeGlobal) {
        for (const set of this.sets) {
          if (!set.enabled || seenSets.has(set.id)) continue;
          seenSets.add(set.id);
          chosen.push(set);
        }
      }
    }
    const seenRules = new Set<string>();
    const result: KeywordRule[] = [];
    for (const set of chosen) {
      for (const rule of set.rules) {
        if (rule.regex && regexSafetyError(rule.pattern)) continue;
        const key = ruleKey(rule);
        if (seenRules.has(key)) continue;
        seenRules.add(key);
        result.push(rule);
      }
    }
    return result;
  }

  replace(sets: KeywordSet[]) {
    this.loaded = sets;
    this.save();
  }
}

export const keywords = new KeywordStore();

/** Split optional comma-separated literal detection aliases, dropping blanks and case-insensitive duplicates. */
export function parseDetectionTerms(text: string): string[] {
  const terms: string[] = [];
  const seen = new Set<string>();
  for (const raw of text.split(",")) {
    const term = raw.replace(/[\u0000-\u001f\u007f]/g, "").trim();
    if (!term) continue;
    const key = term.toLowerCase();
    if (seen.has(key)) continue;
    seen.add(key);
    terms.push(term);
  }
  return terms;
}

export function formatDetectionTerms(terms: readonly string[] | undefined): string {
  return (terms ?? []).join(", ");
}

/** Filename without folders or the final extension, used as a default detection alias. */
export function keywordFileStem(fileName: string): string {
  const base = fileName.split(/[\\/]/).pop() ?? "";
  const dot = base.lastIndexOf(".");
  return (dot > 0 ? base.slice(0, dot) : base).trim();
}

function hasDetectionTerm(set: KeywordSet, term: string): boolean {
  const key = term.toLowerCase();
  return (set.detectionTerms ?? []).some((entry) => entry.toLowerCase() === key);
}

/**
 * Find the set a `.ini` import should update. A matching filename alias wins
 * (so edits survive a renamed set); otherwise a same-named set is reused only
 * when it has no aliases, or the filename stem matches that name. A same-named
 * set imported from a different file is left alone so the two do not overwrite
 * each other.
 */
export function findImportedKeywordSet(
  sets: readonly KeywordSet[],
  parsedName: string,
  fileName?: string,
): KeywordSet | undefined {
  const stem = fileName ? keywordFileStem(fileName) : "";
  if (stem) {
    const byTerm = sets.find((set) => hasDetectionTerm(set, stem));
    if (byTerm) return byTerm;
  }
  const nameKey = parsedName.toLowerCase();
  const sameName = sets.filter((set) => set.name.toLowerCase() === nameKey);
  if (!sameName.length) return undefined;
  if (!stem || stem.toLowerCase() === nameKey) return sameName[0];
  return sameName.find((set) => !(set.detectionTerms?.length));
}

/** Pick a free display name for an import whose internal list name already belongs to another file. */
export function uniqueKeywordSetName(sets: readonly KeywordSet[], baseName: string, fileName: string): string {
  const stem = keywordFileStem(fileName);
  const taken = new Set(sets.map((set) => set.name.toLowerCase()));
  const suffix = stem ? ` (${stem})` : "";
  const trimmedBase = baseName.slice(0, Math.max(1, 60 - suffix.length)).trim();
  const first = `${trimmedBase}${suffix}`;
  if (!taken.has(first.toLowerCase())) return first;
  for (let index = 2; ; index += 1) {
    const tail = `${suffix} ${index}`;
    const candidate = `${baseName.slice(0, Math.max(1, 60 - tail.length)).trim()}${tail}`;
    if (!taken.has(candidate.toLowerCase())) return candidate;
  }
}

/** Build the stored set for a parsed `.ini`, keeping an existing id, global state, and edited aliases. */
export function importedKeywordSet(
  existing: KeywordSet | undefined,
  parsed: KeywordIniList,
  globallyEnabled: boolean,
  fileName?: string,
): KeywordSet {
  const terms = [...(existing?.detectionTerms ?? [])];
  const stem = fileName ? keywordFileStem(fileName) : "";
  if (stem && stem.toLowerCase() !== parsed.name.toLowerCase()
    && !terms.some((term) => term.toLowerCase() === stem.toLowerCase())) {
    terms.push(stem);
  }
  return {
    id: existing ? existing.id : crypto.randomUUID(),
    name: parsed.name,
    enabled: globallyEnabled ? true : existing ? existing.enabled : false,
    rules: parsed.rules,
    ...(terms.length ? { detectionTerms: terms } : {}),
  };
}

const palette = ["#ffcc00", "#ff6b6b", "#6be6b7", "#88b7f3", "#c6a8ee", "#83d4e4"];
const flags = new Set(["bold", "reverse", "underline", "blink", "case", "regex"]);
const colorPattern = /^#[0-9a-f]{6}$/i;

export function formatRules(rules: KeywordRule[]): string {
  return rules
    .map((rule) => [
      rule.pattern,
      rule.color,
      rule.bold ? "bold" : "",
      rule.reverse ? "reverse" : "",
      rule.underline ? "underline" : "",
      rule.blink ? "blink" : "",
      rule.caseSensitive ? "case" : "",
      rule.regex ? "regex" : "",
    ].filter(Boolean).join(" | "))
    .join("\n");
}

export function parseRules(text: string): { rules: KeywordRule[]; error: string | null } {
  const rules: KeywordRule[] = [];
  for (const [index, raw] of text.split(/\r?\n/).entries()) {
    const line = raw.trim();
    if (!line || line.startsWith("#")) continue;
    // Split on every pipe, then peel the optional trailing flag words and
    // colour back off. Joining the rest preserves pipes inside regular
    // expressions such as `up|down`.
    const parts = line.split("|").map((part) => part.trim());
    let flagsText: string[] = [];
    while (parts.length > 1) {
      const last = parts[parts.length - 1].split(/\s+/).filter(Boolean);
      if (!last.length || !last.every((word) => flags.has(word.toLowerCase()))) break;
      flagsText = [...last.map((word) => word.toLowerCase()), ...flagsText];
      parts.pop();
    }
    let color = "";
    if (parts.length > 1 && colorPattern.test(parts[parts.length - 1])) {
      color = parts.pop()!;
    }
    const patternRaw = parts.join("|").trim();
    if (!patternRaw) {
      return { rules, error: `Line ${index + 1} needs a keyword.` };
    }
    if (patternRaw.length > 2048) {
      return { rules, error: `Line ${index + 1} is longer than 2048 characters.` };
    }
    const regex = flagsText.includes("regex");
    if (regex && regexSafetyError(patternRaw)) {
      return { rules, error: `Line ${index + 1} uses a regular expression that can backtrack catastrophically.` };
    }
    const chosen = color || palette[index % palette.length];
    rules.push({
      pattern: patternRaw,
      color: chosen as string,
      bold: flagsText.includes("bold"),
      reverse: flagsText.includes("reverse"),
      underline: flagsText.includes("underline"),
      blink: flagsText.includes("blink"),
      caseSensitive: flagsText.includes("case"),
      regex,
    });
    if (rules.length >= 500) {
      return { rules, error: "Use at most 500 keywords per set." };
    }
  }
  return { rules, error: null };
}

export function bindKeywordEditor() {
  const get = <T extends HTMLElement = HTMLElement>(id: string) => document.getElementById(id) as T;
  const list = get("keyword-sets");
  const form = get<HTMLFormElement>("keyword-form");
  const name = get<HTMLInputElement>("keyword-name");
  const detectionTerms = get<HTMLInputElement>("keyword-detection-terms");
  const rulesText = get<HTMLTextAreaElement>("keyword-rules");
  const enabled = get<HTMLInputElement>("keyword-enabled");
  const error = get("keyword-error");
  const reset = get<HTMLButtonElement>("keyword-reset");
  const importButton = get<HTMLButtonElement>("keyword-import");
  const importInput = get<HTMLInputElement>("keyword-import-file");
  const importGlobal = get<HTMLInputElement>("keyword-import-global");
  const importStatus = get("keyword-import-status");
  let editing: string | null = null;

  function showError(text = "") {
    error.textContent = text;
    error.hidden = !text;
  }

  function render() {
    list.replaceChildren();
    if (!keywords.sets.length) {
      const empty = document.createElement("p");
      empty.className = "library-message";
      empty.textContent = "No keyword sets yet. Add one below.";
      list.append(empty);
    }
    for (const set of keywords.sets) {
      const row = document.createElement("section");
      row.className = "keyword-set";
      const title = document.createElement("label");
      const toggle = document.createElement("input");
      toggle.type = "checkbox";
      toggle.checked = set.enabled;
      toggle.setAttribute("aria-label", `Enable ${set.name} globally`);
      toggle.title = "Enabled globally colours every terminal; leave off to use this set only where a device selects it";
      toggle.addEventListener("change", () => {
        set.enabled = toggle.checked;
        keywords.save();
      });
      const strong = document.createElement("strong");
      strong.textContent = set.name;
      const count = document.createElement("small");
      count.textContent = `${set.rules.length} ${set.rules.length === 1 ? "keyword" : "keywords"}`;
      title.append(toggle, strong, count);
      const actions = document.createElement("div");
      actions.className = "inline-controls";
      const edit = document.createElement("button");
      edit.type = "button";
      edit.className = "button small secondary";
      edit.textContent = "Edit";
      edit.addEventListener("click", () => load(set));
      const exportButton = document.createElement("button");
      exportButton.type = "button";
      exportButton.className = "button small secondary";
      exportButton.textContent = "Export .ini";
      exportButton.addEventListener("click", () => {
        showError();
        try {
          const file = `${set.name.replace(/[^a-z0-9._-]+/gi, "-").replace(/^-+|-+$/g, "") || "keywords"}.ini`;
          const url = URL.createObjectURL(new Blob([formatKeywordIni(set.name, set.rules)], { type: "text/plain" }));
          const download = document.createElement("a");
          download.href = url;
          download.download = file;
          download.click();
          setTimeout(() => URL.revokeObjectURL(url), 1000);
          importStatus.textContent = `Exported ${set.name}.`;
        } catch (failure) {
          showError(failure instanceof Error ? failure.message : "Export failed.");
        }
      });
      actions.append(edit, exportButton);
      const remove = document.createElement("button");
      remove.type = "button";
      remove.className = "button small secondary";
      remove.textContent = "Remove";
      remove.addEventListener("click", () => {
        keywords.replace(keywords.sets.filter((entry) => entry.id !== set.id));
        if (editing === set.id) clear();
        render();
      });
      actions.append(remove);
      row.append(title, actions);
      list.append(row);
    }
  }

  function clear() {
    editing = null;
    form.reset();
    enabled.checked = true;
    rulesText.value = "";
    name.value = "";
    detectionTerms.value = "";
    showError();
    get("keyword-editor-title").textContent = "Add keyword set";
  }

  function load(set: KeywordSet) {
    editing = set.id;
    name.value = set.name;
    detectionTerms.value = formatDetectionTerms(set.detectionTerms);
    enabled.checked = set.enabled;
    rulesText.value = formatRules(set.rules);
    get("keyword-editor-title").textContent = `Edit ${set.name}`;
    showError();
    name.focus();
  }

  reset.addEventListener("click", clear);
  importButton.addEventListener("click", () => importInput.click());
  importInput.addEventListener("change", async () => {
    const files = [...(importInput.files ?? [])];
    importInput.value = "";
    if (!files.length) return;
    showError();
    importStatus.textContent = "";
    try {
      const sets = [...keywords.sets];
      let imported = 0;
      let importedRules = 0;
      let skipped = 0;
      for (const file of files) {
        if (file.size > 1024 * 1024) throw new Error(`${file.name} is larger than 1 MB.`);
        const parsed = parseKeywordIni(await file.text(), file.name);
        const match = findImportedKeywordSet(sets, parsed.name, file.name);
        const existing = match ? sets.findIndex((entry) => entry.id === match.id) : -1;
        const target = existing >= 0
          ? parsed
          : { ...parsed, name: uniqueKeywordSetName(sets, parsed.name, file.name) };
        const set = importedKeywordSet(existing >= 0 ? sets[existing] : undefined, target, importGlobal.checked, file.name);
        if (existing >= 0) sets[existing] = set;
        else sets.push(set);
        imported += 1;
        importedRules += parsed.rules.length;
        skipped += parsed.skipped;
      }
      keywords.replace(sets);
      importGlobal.checked = false;
      render();
      const setLabel = imported === 1 ? "set" : "sets";
      const ruleLabel = importedRules === 1 ? "keyword" : "keywords";
      const skippedLabel = skipped ? ` Skipped ${skipped} record${skipped === 1 ? "" : "s"} this app cannot render.` : "";
      importStatus.textContent = `Imported ${imported} ${setLabel} with ${importedRules} ${ruleLabel}.${skippedLabel}`;
    } catch (failure) {
      showError(failure instanceof Error ? failure.message : "Import failed.");
    }
  });
  form.addEventListener("submit", (event) => {
    event.preventDefault();
    const parsed = parseRules(rulesText.value);
    if (parsed.error) {
      showError(parsed.error);
      return;
    }
    const label = name.value.trim();
    if (!label || label.length > 60) {
      showError("Enter a keyword set name of up to 60 characters.");
      return;
    }
    const terms = parseDetectionTerms(detectionTerms.value);
    const aliases = terms.length ? { detectionTerms: terms } : {};
    const set: KeywordSet = editing
      ? { id: editing, name: label, enabled: enabled.checked, rules: parsed.rules, ...aliases }
      : { ...emptyKeywordSet(label), enabled: enabled.checked, rules: parsed.rules, ...aliases };
    if (keywords.sets.some((entry) => entry.name === label && entry.id !== set.id)) {
      showError("A keyword set with that name already exists.");
      return;
    }
    keywords.replace(editing
      ? keywords.sets.map((entry) => entry.id === editing ? set : entry)
      : [...keywords.sets, set]);
    clear();
    render();
  });

  /** Render the keyword sets into their settings pane. */
  return {
    open() {
      clear();
      importStatus.textContent = "";
      render();
    },
    refresh() {
      if (editing && !keywords.sets.some((entry) => entry.id === editing)) clear();
      render();
    },
  };
}
