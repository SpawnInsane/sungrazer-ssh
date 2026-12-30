import { bindContextMenu, openContextMenu, type ContextAction } from "./context-menu";
import { saveText } from "./desktop";
import {
  COMMAND_COLORS, allCommandFolders, commandTree, newCommandId, normalizeFolderPath,
  parseCommandBackup, readCommands, readCommandState, serializeCommandBackup,
  validCommandBody, withinFolder, writeCommands, writeCommandState,
  type CommandColor, type CommandFolderNode, type CommandDockState, type SavedCommand,
} from "./command-library";
import type { SendScope } from "./command-window";
import {
  BUTTON_BAR_FUNCTIONS,
  COMMAND_FUNCTIONS,
  CREDENTIAL_FIELD_CHOICES,
  FUNCTION_LABELS,
  MENU_FUNCTIONS,
  SCROLL_BAR_FUNCTIONS,
  SSH_FUNCTIONS,
  TELNET_FUNCTIONS,
  TN3270_FUNCTIONS,
  VT_FUNCTIONS,
  isCommandFunction,
  isCredentialFieldChoice,
  isValidFunctionDetail,
  validScriptArguments,
  type CommandFunction,
  type CredentialFieldChoice,
  type FunctionChoice,
} from "./command-functions";
import { icon } from "./icons";

export interface CredentialOption {
  id: string;
  name: string;
  username: string;
}

export interface CommandDockActions {
  /** Run a saved command for the selected scope; resolves to the status text. */
  execute(command: SavedCommand, scope: SendScope): Promise<string>;
  /** Open the review composer for the active session; returns false when no session can take it. */
  review(command: SavedCommand): boolean;
  /** Number of sessions currently in the scope. */
  count(scope: SendScope): number;
  /** Shared saved logins available to the Credentials function. */
  credentials(): Promise<CredentialOption[]>;
  /** Focus the active terminal after the panel releases the keyboard. */
  focusSession(): void;
}

export interface CommandDockHandle {
  open(options?: { focusFilter?: boolean }): void;
  hide(): void;
  minimize(): void;
  unminimize(): void;
  toggle(): void;
  focusFilter(): void;
  /** Re-read synced commands and panel state. */
  reload(): void;
  readonly isOpen: boolean;
}

interface Selection {
  kind: "command" | "folder";
  id?: string;
  path?: string;
}

interface Clipboard {
  mode: "cut" | "copy";
  commands: SavedCommand[];
  folders: string[];
  sourceFolder?: string;
}

interface EditingFolder {
  mode: "new" | "rename";
  parent: string;
  source?: string;
}

interface Removing {
  kind: "command" | "folder";
  id?: string;
  path?: string;
}

const CONTROL_CHARS = /[\u0000-\u001f\u007f-\u009f\u202a-\u202e\u2066-\u2069]/u;
const MIN_WIDTH = 220;
const MAX_WIDTH = 520;

/** Keeps the docked Command Dock readable without dictating the workspace width. */
export function clampCommandDockWidth(width: number, viewport = 1280): number {
  const maximum = Math.max(MIN_WIDTH, Math.min(MAX_WIDTH, Math.round(viewport * 0.45)));
  const value = Number.isFinite(width) ? Math.round(width) : MIN_WIDTH;
  return Math.min(Math.max(value, MIN_WIDTH), maximum);
}

function uniqueFolders(paths: string[]): string[] {
  const seen = new Set<string>();
  const result: string[] = [];
  for (const path of paths) {
    const normalized = normalizeFolderPath(path);
    if (normalized && !seen.has(normalized)) {
      seen.add(normalized);
      result.push(normalized);
    }
  }
  return result;
}

function folderName(path: string): string {
  const parts = path.split("/");
  return parts[parts.length - 1] ?? path;
}

function folderParent(path: string): string {
  return path.includes("/") ? path.slice(0, path.lastIndexOf("/")) : "";
}

/** Wire the docked Command Dock: tree, toolbar, filter, properties dialogs, and backup. */
export function bindCommandDock(actions: CommandDockActions): CommandDockHandle {
  const get = <T extends HTMLElement = HTMLElement>(id: string) => document.getElementById(id) as T;
  const shellElement = document.querySelector<HTMLElement>(".app-shell");
  if (!shellElement) throw new Error("The workspace shell is missing.");
  const shell: HTMLElement = shellElement;
  const panel = get("command-dock");
  const minimizeButton = get<HTMLButtonElement>("command-dock-minimize");
  const expandButton = get<HTMLButtonElement>("command-dock-expand");
  const tree = get("command-dock-tree");
  const filter = get<HTMLInputElement>("command-filter");
  const status = get("command-dock-status");
  const resizer = get("command-dock-resizer");
  const toolbar = {
    send: get<HTMLButtonElement>("command-dock-send"),
    newCommand: get<HTMLButtonElement>("new-command"),
    cut: get<HTMLButtonElement>("cut-command"),
    copy: get<HTMLButtonElement>("copy-command"),
    paste: get<HTMLButtonElement>("paste-command"),
    remove: get<HTMLButtonElement>("delete-command"),
    properties: get<HTMLButtonElement>("command-properties"),
    newFolder: get<HTMLButtonElement>("new-command-folder"),
  };
  const editor = get<HTMLDialogElement>("command-editor");
  const editorForm = get<HTMLFormElement>("command-properties-form");
  const editorTitle = get("command-editor-title");
  const nameInput = get<HTMLInputElement>("command-name");
  const folderInput = get<HTMLInputElement>("command-folder");
  const bodyLabel = get("command-body-label");
  const bodyCaption = get("command-body-caption");
  const bodyInput = get<HTMLTextAreaElement>("command-body");
  const appendLabel = get("command-append-enter-label");
  const appendInput = get<HTMLInputElement>("command-append-enter");
  const escapeHint = get("command-escape-hint");
  const descriptionInput = get<HTMLInputElement>("command-description");
  const iconSelect = get<HTMLSelectElement>("command-icon-color");
  const functionSelect = get<HTMLSelectElement>("command-function");
  const choiceRow = get("command-choice-row");
  const choiceLabel = get("command-choice-label");
  const choiceSelect = get<HTMLSelectElement>("command-choice");
  const credentialSendLabel = get("command-credential-send-label");
  const credentialSendSelect = get<HTMLSelectElement>("command-credential-send");
  const pathField = get("command-path-field");
  const pathLabel = get("command-path-label");
  const pathInput = get<HTMLInputElement>("command-path");
  const argumentsField = get("command-arguments-field");
  const argumentsInput = get<HTMLInputElement>("command-arguments");
  const functionHint = get("command-function-hint");
  const editorError = get("command-editor-error");
  const folderOptions = get<HTMLDataListElement>("command-folder-options");
  const folderDialog = get<HTMLDialogElement>("command-folder-dialog");
  const folderForm = get<HTMLFormElement>("command-folder-form");
  const folderTitle = get("command-folder-title");
  const folderNameInput = get<HTMLInputElement>("command-folder-name");
  const folderError = get("command-folder-error");
  const removeDialog = get<HTMLDialogElement>("remove-command");
  const removeTitle = get("remove-command-title");
  const removeSubject = get("remove-command-name");
  const removeConfirm = get<HTMLButtonElement>("confirm-remove-command");
  const removeError = get<HTMLInputElement>("remove-command-error");
  const importButton = get<HTMLButtonElement>("import-commands");
  const exportButton = get<HTMLButtonElement>("export-commands");
  const importFile = get<HTMLInputElement>("command-import-file");
  const libraryStatus = document.getElementById("command-library-status");

  let commands = readCommands();
  let state = readCommandState();
  let selection: Selection | null = null;
  let clipboard: Clipboard | null = null;
  let editing: SavedCommand | null = null;
  let editingFolder: EditingFolder | null = null;
  let removing: Removing | null = null;

  function report(error: unknown): void {
    status.textContent = error instanceof Error ? error.message : String(error);
  }

  function setLibraryStatus(text: string): void {
    if (libraryStatus) libraryStatus.textContent = text;
  }

  function say(text: string): void {
    status.textContent = text;
  }

  // ---- panel layout -----------------------------------------------------

  function applyVisibility(): void {
    panel.hidden = !state.visible;
    expandButton.hidden = state.visible;
    shell?.classList.toggle("command-dock-open", state.visible);
  }

  function applyWidth(): void {
    if (state.width === null) shell?.style.removeProperty("--command-dock-width");
    else shell?.style.setProperty("--command-dock-width", `${clampCommandDockWidth(state.width, window.innerWidth)}px`);
    if (state.visible) {
      const width = state.width ?? Math.round(panel.getBoundingClientRect().width);
      if (width > 0) resizer.setAttribute("aria-valuenow", String(width));
    } else {
      resizer.removeAttribute("aria-valuenow");
    }
  }

  function updateState(next: CommandDockState, persist = true): boolean {
    try {
      if (persist) writeCommandState(next);
      state = next;
      applyVisibility();
      applyWidth();
      return true;
    } catch {
      say("Could not save the Command Dock layout.");
      return false;
    }
  }

  function commit(nextCommands: SavedCommand[], nextState: CommandDockState = state): boolean {
    try {
      writeCommands(nextCommands);
      if (nextState !== state) writeCommandState(nextState);
      commands = nextCommands;
      state = nextState;
      applyVisibility();
      applyWidth();
      render();
      refreshControls();
      return true;
    } catch {
      say("Could not save commands to local storage.");
      return false;
    }
  }

  // ---- dialogs ----------------------------------------------------------

  iconSelect.replaceChildren(new Option("Default", ""), ...COMMAND_COLORS.map((option) => new Option(option.label, option.id)));
  functionSelect.replaceChildren(...COMMAND_FUNCTIONS.map((definition) => new Option(definition.label, definition.id)));
  credentialSendSelect.replaceChildren(...CREDENTIAL_FIELD_CHOICES.map((option) => new Option(option.label, option.id)));

  const FUNCTION_HINTS: Partial<Record<CommandFunction, string>> = {
    "send-to-command-window": "Loads the text into the command window so it can be edited before it is sent. Send String codes are expanded, except pauses.",
    credentials: "Sends fields from a saved login to the active session only, after confirmation. Passwords stay in the system credential store. Save logins in Settings → Credentials.",
    menu: "Runs an application command, such as Copy selection or Reset terminal.",
    "scroll-bar": "Scrolls the terminal viewport in every open session in the chosen scope. This terminal has no horizontal scrollback, so column and page left or right actions report that they are unavailable.",
    telnet: "Sends Telnet control functions to open Telnet sessions in the chosen scope.",
    tn3270: "TN3270 actions require a TN3270 session. This app does not include a TN3270 emulator, so these commands report that when run.",
    vt: "Sends VT key codes to open sessions. Print screen opens a printable transcript; auto print and hold screen are not available in this terminal.",
    ssh: "Runs SSH session actions. BREAK uses the OpenSSH escape sequence; the agent cache is managed by the system ssh-agent.",
    "button-bar": "Shows, hides, or toggles the user button bar.",
    "run-script": "Starts a local script or executable with the arguments below. Quotes group arguments and backslash escapes the next character; no shell expansion is performed.",
    "launch-application": "Starts a local application from an absolute path, without a shell.",
  };

  function functionChoices(functionId: CommandFunction): { label: string; options: readonly FunctionChoice[] } | null {
    switch (functionId) {
      case "menu": return { label: "Menu action", options: MENU_FUNCTIONS };
      case "scroll-bar": return { label: "Scroll action", options: SCROLL_BAR_FUNCTIONS };
      case "telnet": return { label: "Telnet action", options: TELNET_FUNCTIONS };
      case "tn3270": return { label: "TN3270 key", options: TN3270_FUNCTIONS };
      case "vt": return { label: "VT key", options: VT_FUNCTIONS };
      case "ssh": return { label: "SSH action", options: SSH_FUNCTIONS };
      case "button-bar": return { label: "Button bar action", options: BUTTON_BAR_FUNCTIONS };
      default: return null;
    }
  }

  let credentialRequest = 0;

  async function loadCredentialChoices(selected: string, token: number): Promise<void> {
    let available: CredentialOption[] = [];
    let failure = "";
    try {
      available = await actions.credentials();
    } catch (error) {
      failure = error instanceof Error ? error.message : String(error);
    }
    if (token !== credentialRequest || functionSelect.value !== "credentials") return;
    const list = available.map((login) => new Option(login.username ? `${login.name} · ${login.username}` : login.name, login.id));
    if (selected && !available.some((login) => login.id === selected)) {
      list.push(new Option("Saved login unavailable", selected));
    }
    if (!list.length) list.push(new Option("No saved logins", ""));
    choiceSelect.replaceChildren(...list);
    if (selected) choiceSelect.value = selected;
    else if (available.length) choiceSelect.value = available[0].id;
    if (failure) functionHint.textContent = `Could not load saved logins: ${failure}`;
  }

  function syncFunctionFields(command: SavedCommand | null): void {
    const value = functionSelect.value;
    const functionId: CommandFunction = isCommandFunction(value) ? value : "send-string";
    const usesBody = functionId === "send-string" || functionId === "send-to-command-window";
    bodyLabel.hidden = !usesBody;
    bodyCaption.textContent = functionId === "send-to-command-window" ? "Text to load" : "Command text";
    bodyInput.required = usesBody;
    appendLabel.hidden = functionId !== "send-string";
    escapeHint.hidden = !usesBody;

    credentialRequest += 1;
    const token = credentialRequest;
    const choices = functionChoices(functionId);
    const usesCredentials = functionId === "credentials";
    choiceRow.hidden = !choices && !usesCredentials;
    choiceRow.classList.toggle("has-secondary", usesCredentials);
    credentialSendLabel.hidden = !usesCredentials;
    if (usesCredentials) {
      choiceLabel.textContent = "Saved login";
      choiceSelect.replaceChildren();
      void loadCredentialChoices(command?.detail ?? "", token);
    } else if (choices) {
      choiceLabel.textContent = choices.label;
      choiceSelect.replaceChildren(...choices.options.map((option) => new Option(option.label, option.id)));
      const wanted = command?.detail ?? "";
      choiceSelect.value = wanted && isValidFunctionDetail(functionId, wanted) ? wanted : choices.options[0]?.id ?? "";
    } else {
      choiceSelect.replaceChildren();
    }

    const usesPath = functionId === "run-script" || functionId === "launch-application";
    pathField.hidden = !usesPath;
    if (usesPath) {
      pathLabel.textContent = functionId === "run-script" ? "Script file" : "Application";
      pathInput.placeholder = functionId === "run-script"
        ? "Absolute path to a script or executable"
        : "Absolute path to an application";
      pathInput.value = command?.detail ?? "";
    } else {
      pathInput.value = "";
    }
    const usesArguments = functionId === "run-script";
    argumentsField.hidden = !usesArguments;
    argumentsInput.value = usesArguments ? command?.arguments ?? "" : "";
    credentialSendSelect.value = usesCredentials && command && isCredentialFieldChoice(command.credentialFields)
      ? command.credentialFields
      : "username";

    const hint = FUNCTION_HINTS[functionId];
    functionHint.hidden = !hint;
    functionHint.textContent = hint ?? "";
  }

  function updateFolderOptions(): void {
    folderOptions.replaceChildren(...allCommandFolders(commands, state.folders).map((path) => new Option(path, path)));
  }

  function showCommandEditor(command: SavedCommand | null, options: { duplicate?: boolean; folder?: string } = {}): void {
    const duplicate = options.duplicate === true;
    editing = duplicate ? null : command;
    editorForm.reset();
    editorError.hidden = true;
    editorTitle.textContent = duplicate ? "Duplicate command" : command ? "Command properties" : "New command";
    const functionId: CommandFunction = command && isCommandFunction(command.function) ? command.function : "send-string";
    functionSelect.value = functionId;
    if (command) {
      nameInput.value = duplicate ? `${command.name.slice(0, 73)} (copy)` : command.name;
      folderInput.value = command.folder;
      bodyInput.value = functionId === "send-string" || functionId === "send-to-command-window" ? command.body : "";
      appendInput.checked = functionId === "send-string" ? command.appendEnter : false;
      descriptionInput.value = command.description;
      iconSelect.value = command.iconColor;
    } else {
      nameInput.value = "";
      folderInput.value = options.folder ?? "";
      bodyInput.value = "";
      appendInput.checked = true;
      descriptionInput.value = "";
      iconSelect.value = "";
    }
    updateFolderOptions();
    syncFunctionFields(command);
    editor.showModal();
    nameInput.focus();
  }

  functionSelect.addEventListener("change", () => syncFunctionFields(null));

  editorForm.addEventListener("submit", (event) => {
    event.preventDefault();
    const name = nameInput.value.trim();
    const rawFolder = folderInput.value.trim();
    const folder = normalizeFolderPath(rawFolder);
    const description = descriptionInput.value.trim();
    if (!name || name.length > 80) {
      editorError.textContent = "Enter a command label of up to 80 characters.";
      editorError.hidden = false;
      return;
    }
    if ((rawFolder && CONTROL_CHARS.test(rawFolder)) || folder.length > 60) {
      editorError.textContent = "Enter a folder of up to 60 characters without hidden control characters.";
      editorError.hidden = false;
      return;
    }
    if (CONTROL_CHARS.test(description) || description.length > 250) {
      editorError.textContent = "Enter a description without hidden control characters.";
      editorError.hidden = false;
      return;
    }
    const rawFunction = functionSelect.value;
    if (!isCommandFunction(rawFunction)) {
      editorError.textContent = "Choose a valid command function.";
      editorError.hidden = false;
      return;
    }
    const functionId = rawFunction;
    let body = "";
    let detail = "";
    let scriptArguments = "";
    let credentialFields: CredentialFieldChoice = "username";
    let appendEnter = false;
    if (functionId === "send-string" || functionId === "send-to-command-window") {
      body = bodyInput.value;
      if (!validCommandBody(body)) {
        editorError.textContent = "Enter command text without hidden control characters.";
        editorError.hidden = false;
        return;
      }
      appendEnter = functionId === "send-string" ? appendInput.checked : false;
    } else if (functionId === "credentials") {
      detail = choiceSelect.value;
      const fieldValue = credentialSendSelect.value;
      if (!isCredentialFieldChoice(fieldValue)) {
        editorError.textContent = "Choose the saved login fields to send.";
        editorError.hidden = false;
        return;
      }
      credentialFields = fieldValue;
      if (!isValidFunctionDetail(functionId, detail)) {
        editorError.textContent = "Choose a saved login for the Credentials function.";
        editorError.hidden = false;
        return;
      }
    } else if (functionId === "run-script" || functionId === "launch-application") {
      detail = pathInput.value.trim();
      if (!isValidFunctionDetail(functionId, detail)) {
        editorError.textContent = functionId === "run-script"
          ? "Enter an absolute script path of up to 1024 characters without hidden control characters."
          : "Enter an absolute application path of up to 1024 characters without hidden control characters.";
        editorError.hidden = false;
        return;
      }
      if (functionId === "run-script") {
        scriptArguments = argumentsInput.value.trim();
        if (!validScriptArguments(scriptArguments)) {
          editorError.textContent = "Enter script arguments without hidden control characters.";
          editorError.hidden = false;
          return;
        }
      }
    } else {
      detail = choiceSelect.value;
      if (!isValidFunctionDetail(functionId, detail)) {
        editorError.textContent = `Choose a valid ${FUNCTION_LABELS[functionId]} detail.`;
        editorError.hidden = false;
        return;
      }
    }
    const colorValue = iconSelect.value;
    const iconColor: CommandColor | "" = COMMAND_COLORS.some(({ id }) => id === colorValue)
      ? colorValue as CommandColor
      : "";
    const nextCommand: SavedCommand = {
      id: editing?.id ?? newCommandId(),
      name,
      folder,
      function: functionId,
      body,
      description,
      iconColor,
      appendEnter,
      detail,
      arguments: scriptArguments,
      credentialFields,
    };
    const next = editing
      ? commands.map((entry) => entry.id === editing?.id ? nextCommand : entry)
      : [...commands, nextCommand];
    if (!commit(next)) {
      editorError.textContent = "Could not save this command to local storage.";
      editorError.hidden = false;
      return;
    }
    editor.close();
    editing = null;
    filter.value = "";
    selection = { kind: "command", id: nextCommand.id };
    render();
    refreshControls();
    focusCommand(nextCommand.id);
    say(editorTitle.textContent === "New command" ? "Command added." : "Command saved.");
  });
  editor.addEventListener("close", () => {
    editing = null;
  });

  function showFolderDialog(mode: "new" | "rename", parent: string, source = ""): void {
    editingFolder = { mode, parent, source };
    folderForm.reset();
    folderError.hidden = true;
    folderTitle.textContent = mode === "rename" ? "Rename folder" : "New folder";
    folderNameInput.value = mode === "rename" ? folderName(source) : "";
    folderDialog.showModal();
    folderNameInput.focus();
    folderNameInput.select();
  }

  folderForm.addEventListener("submit", (event) => {
    event.preventDefault();
    if (!editingFolder) return;
    const raw = folderNameInput.value.trim();
    if (!raw || raw.length > 60 || raw.includes("/") || CONTROL_CHARS.test(raw)) {
      folderError.textContent = "Enter a folder name without slashes or hidden control characters.";
      folderError.hidden = false;
      return;
    }
    const path = editingFolder.parent ? `${editingFolder.parent}/${raw}` : raw;
    if (path.length > 60) {
      folderError.textContent = "Folder paths can be up to 60 characters.";
      folderError.hidden = false;
      return;
    }
    const existing = new Set(allCommandFolders(commands, state.folders));
    if (editingFolder.mode === "new") {
      if (existing.has(path)) {
        folderError.textContent = "A folder with that name already exists.";
        folderError.hidden = false;
        return;
      }
      const nextState: CommandDockState = {
        ...state,
        folders: uniqueFolders([...state.folders, path]),
        collapsed: state.collapsed.filter((entry) => entry !== editingFolder?.parent),
      };
      if (!commit(commands, nextState)) {
        folderError.textContent = "Could not save this folder to local storage.";
        folderError.hidden = false;
        return;
      }
      folderDialog.close();
      editingFolder = null;
      filter.value = "";
      selection = { kind: "folder", path };
      render();
      refreshControls();
      focusFolder(path);
      say("Folder created.");
      return;
    }
    const source = editingFolder.source ?? "";
    if (path === source) {
      folderDialog.close();
      editingFolder = null;
      return;
    }
    if (existing.has(path) || withinFolder(path, source)) {
      folderError.textContent = "A folder with that name already exists.";
      folderError.hidden = false;
      return;
    }
    const remap = (value: string): string => value === source ? path : `${path}${value.slice(source.length)}`;
    const nextCommands = commands.map((command) => withinFolder(command.folder, source)
      ? { ...command, folder: remap(command.folder) }
      : command);
    const nextState: CommandDockState = {
      ...state,
      folders: uniqueFolders(state.folders.map((entry) => withinFolder(entry, source) ? remap(entry) : entry)),
      collapsed: uniqueFolders(state.collapsed.map((entry) => withinFolder(entry, source) ? remap(entry) : entry)),
    };
    if (!commit(nextCommands, nextState)) {
      folderError.textContent = "Could not rename this folder in local storage.";
      folderError.hidden = false;
      return;
    }
    folderDialog.close();
    editingFolder = null;
    selection = { kind: "folder", path };
    render();
    refreshControls();
    focusFolder(path);
    say("Folder renamed.");
  });
  folderDialog.addEventListener("close", () => {
    editingFolder = null;
  });

  function askRemoveCommand(command: SavedCommand): void {
    removing = { kind: "command", id: command.id };
    removeTitle.textContent = "Remove saved command?";
    removeSubject.textContent = `The command “${command.name}” will be removed from this device.`;
    removeConfirm.textContent = "Remove";
    removeError.hidden = true;
    removeDialog.showModal();
  }

  function askRemoveFolder(path: string): void {
    const count = commands.filter((command) => withinFolder(command.folder, path)).length;
    removing = { kind: "folder", path };
    removeTitle.textContent = "Delete folder?";
    removeSubject.textContent = `The folder “${path}” and its ${count} ${count === 1 ? "command" : "commands"} will be removed from this device.`;
    removeConfirm.textContent = "Delete folder";
    removeError.hidden = true;
    removeDialog.showModal();
  }

  removeConfirm.addEventListener("click", () => {
    if (!removing) return;
    const target = removing;
    let nextCommands = commands;
    let nextState = state;
    if (target.kind === "command") {
      nextCommands = commands.filter((command) => command.id !== target.id);
    } else {
      const path = target.path ?? "";
      nextCommands = commands.filter((command) => !withinFolder(command.folder, path));
      nextState = {
        ...state,
        folders: state.folders.filter((entry) => !withinFolder(entry, path)),
        collapsed: state.collapsed.filter((entry) => !withinFolder(entry, path)),
      };
    }
    try {
      writeCommands(nextCommands);
      if (nextState !== state) writeCommandState(nextState);
    } catch {
      removeError.textContent = "Could not update local command storage.";
      removeError.hidden = false;
      return;
    }
    commands = nextCommands;
    state = nextState;
    applyVisibility();
    applyWidth();
    if (selection?.kind === "command" && !commands.some((command) => command.id === selection?.id)) selection = null;
    if (selection?.kind === "folder" && target.kind === "folder" && withinFolder(selection.path ?? "", target.path ?? "")) selection = null;
    removeDialog.close();
    removing = null;
    render();
    refreshControls();
    say(target.kind === "command" ? "Command removed." : "Folder deleted.");
  });
  removeDialog.addEventListener("close", () => {
    removing = null;
  });

  // ---- selection and toolbar -------------------------------------------

  function selectedCommand(): SavedCommand | undefined {
    return selection?.kind === "command" ? commands.find((command) => command.id === selection?.id) : undefined;
  }

  function selectedFolder(): string | null {
    return selection?.kind === "folder" ? selection.path ?? "" : null;
  }

  function select(next: Selection | null): void {
    selection = next;
    applySelectionStyles();
    refreshControls();
  }

  function applySelectionStyles(): void {
    for (const row of tree.querySelectorAll<HTMLElement>(".command-row")) {
      const selected = selection?.kind === "command" && row.dataset.commandId === selection.id;
      row.classList.toggle("selected", selected);
      row.setAttribute("aria-selected", String(selected));
    }
    for (const row of tree.querySelectorAll<HTMLElement>(".command-folder-row")) {
      const selected = selection?.kind === "folder" && row.dataset.folderPath === selection.path;
      row.classList.toggle("selected", selected);
      row.setAttribute("aria-selected", String(selected));
      row.querySelector<HTMLElement>(".command-folder-select")?.setAttribute("aria-pressed", String(selected));
    }
  }

  function isAppCommand(functionId: CommandFunction): boolean {
    return functionId === "menu" || functionId === "button-bar"
      || functionId === "run-script" || functionId === "launch-application";
  }

  function invocationScope(command: SavedCommand, all: boolean): SendScope {
    if (command.function === "credentials" || isAppCommand(command.function)) return "active";
    return all ? "all" : "active";
  }

  function refreshControls(): void {
    const command = selectedCommand();
    const selected = command !== undefined || selectedFolder() !== null;
    toolbar.send.disabled = !command;
    toolbar.cut.disabled = !selected;
    toolbar.copy.disabled = !selected;
    toolbar.paste.disabled = !clipboard;
    toolbar.remove.disabled = !selected;
    toolbar.properties.disabled = !command;
    toolbar.send.title = command
      ? (command.function === "send-string"
        ? `Send ${command.name} to the active session`
        : `Run ${command.name}`)
      : "Run the selected command";
  }

  function focusCommand(id: string): void {
    const rows = [...tree.querySelectorAll<HTMLElement>(".command-row")];
    rows.find((row) => row.dataset.commandId === id)?.focus();
  }

  function focusFolder(path: string): void {
    const rows = [...tree.querySelectorAll<HTMLElement>(".command-folder-row")];
    rows.find((row) => row.dataset.folderPath === path)?.querySelector<HTMLElement>(".command-folder-select")?.focus();
  }

  function focusFirst(): void {
    const row = tree.querySelector<HTMLElement>(".command-row, .command-folder-select");
    if (row) row.focus();
    else filter.focus();
  }

  function targetFolder(): string {
    const command = selectedCommand();
    if (command) return command.folder;
    return selectedFolder() ?? "";
  }

  // ---- clipboard --------------------------------------------------------

  function copySelection(mode: "cut" | "copy"): void {
    const command = selectedCommand();
    if (command) {
      clipboard = { mode, commands: [{ ...command }], folders: [], sourceFolder: command.folder };
      say(mode === "cut" ? `Cut ${command.name}.` : `Copied ${command.name}.`);
      refreshControls();
      return;
    }
    const path = selectedFolder();
    if (path === null) return;
    const folderPaths = allCommandFolders(commands, state.folders)
      .filter((entry) => entry === path || withinFolder(entry, path));
    const folderCommands = commands.filter((entry) => withinFolder(entry.folder, path)).map((entry) => ({ ...entry }));
    clipboard = { mode, commands: folderCommands, folders: folderPaths, sourceFolder: path };
    say(mode === "cut" ? `Cut folder ${path}.` : `Copied folder ${path}.`);
    refreshControls();
  }

  function pasteBlocked(target: string): boolean {
    if (!clipboard || clipboard.mode !== "cut" || clipboard.folders.length === 0 || clipboard.sourceFolder === undefined) return false;
    return withinFolder(target, clipboard.sourceFolder);
  }

  function pasteClipboard(): void {
    if (!clipboard) return;
    const entry = clipboard;
    const target = targetFolder();
    if (pasteBlocked(target)) {
      say("Cannot move a folder into itself.");
      return;
    }
    let nextCommands: SavedCommand[] = [...commands];
    let nextFolders = [...state.folders];
    let nextCollapsed = [...state.collapsed];
    let count = 0;
    let selectAfter: Selection | null = null;

    if (entry.folders.length && entry.sourceFolder !== undefined) {
      const source = entry.sourceFolder;
      const baseName = folderName(source);
      const destinationBase = target ? `${target}/${baseName}` : baseName;
      const remap = (value: string): string => {
        const relative = value === source ? "" : value.slice(source.length + 1);
        return relative ? `${destinationBase}/${relative}` : destinationBase;
      };
      const existing = new Set(allCommandFolders(commands, state.folders));
      if ((entry.mode === "copy" || destinationBase !== source) && existing.has(destinationBase)) {
        say(`A folder named ${baseName} already exists there.`);
        return;
      }
      if (entry.mode === "copy") {
        const copies = entry.commands.map((command) => ({
          ...command,
          id: newCommandId(),
          folder: remap(command.folder),
        }));
        nextCommands = [...commands, ...copies];
        nextFolders = uniqueFolders([...nextFolders, ...entry.folders.map(remap)]);
        count = copies.length;
        if (copies.length) selectAfter = { kind: "command", id: copies[0].id };
        else selectAfter = { kind: "folder", path: destinationBase };
      } else {
        const moving = commands.filter((command) => withinFolder(command.folder, source));
        nextCommands = commands.map((command) => withinFolder(command.folder, source)
          ? { ...command, folder: remap(command.folder) }
          : command);
        nextFolders = uniqueFolders([
          ...nextFolders.filter((path) => !withinFolder(path, source)),
          ...entry.folders.map(remap),
        ]);
        nextCollapsed = uniqueFolders(nextCollapsed.map((path) => withinFolder(path, source) ? remap(path) : path));
        count = moving.length;
        selectAfter = { kind: "folder", path: destinationBase };
      }
    } else {
      if (entry.mode === "copy") {
        const copies = entry.commands.map((command) => ({ ...command, id: newCommandId(), folder: target }));
        nextCommands = [...commands, ...copies];
        count = copies.length;
        if (copies.length) selectAfter = { kind: "command", id: copies[0].id };
      } else {
        const ids = new Set(entry.commands.map((command) => command.id));
        const moving = commands.filter((command) => ids.has(command.id));
        if (!moving.length) {
          say("The cut command is no longer in the library.");
          clipboard = null;
          refreshControls();
          return;
        }
        nextCommands = commands.map((command) => ids.has(command.id) ? { ...command, folder: target } : command);
        count = moving.length;
        selectAfter = { kind: "command", id: moving[0].id };
      }
    }

    const nextState: CommandDockState = { ...state, folders: uniqueFolders(nextFolders), collapsed: uniqueFolders(nextCollapsed) };
    if (!commit(nextCommands, nextState)) return;
    if (entry.mode === "cut") clipboard = null;
    selection = selectAfter && selectAfter.kind === "command" && !nextCommands.some((command) => command.id === selectAfter?.id)
      ? null
      : selectAfter;
    render();
    refreshControls();
    if (selection?.kind === "command") focusCommand(selection.id ?? "");
    else if (selection?.kind === "folder") focusFolder(selection.path ?? "");
    if (entry.mode === "copy") say(`Pasted ${count} ${count === 1 ? "command" : "commands"}.`);
    else say(`Moved ${count} ${count === 1 ? "command" : "commands"}.`);
  }

  // ---- commands ---------------------------------------------------------

  async function runCommand(command: SavedCommand, scope: SendScope): Promise<void> {
    if ((command.function === "credentials" || isAppCommand(command.function)) && scope !== "active") {
      say(`${FUNCTION_LABELS[command.function]} commands run once and do not target multiple sessions.`);
      return;
    }
    try {
      say(await actions.execute(command, scope));
    } catch (error) {
      report(error);
    }
  }

  function reviewCommand(command: SavedCommand): void {
    if (!actions.review(command)) {
      say("Open a terminal session to review a command.");
      return;
    }
    say(`Opened ${command.name} in the command window.`);
  }

  function commandMenu(event: MouseEvent | KeyboardEvent, anchor: HTMLElement, command: SavedCommand): void {
    select({ kind: "command", id: command.id });
    const groups: ContextAction[][] = [];
    if (isAppCommand(command.function)) {
      groups.push([
        { label: command.function === "menu" ? "Run menu action" : "Run", run: () => runCommand(command, "active") },
      ]);
    } else if (command.function === "credentials") {
      groups.push([
        { label: "Send to active session", disabled: actions.count("active") === 0, run: () => runCommand(command, "active") },
      ]);
    } else {
      const verb = command.function === "send-to-command-window" ? "Load for" : "Send to";
      groups.push([
        { label: `${verb} active session`, disabled: actions.count("active") === 0, run: () => runCommand(command, "active") },
        { label: `${verb} visible sessions`, disabled: actions.count("visible") === 0, run: () => runCommand(command, "visible") },
        { label: `${verb} all sessions`, disabled: actions.count("all") === 0, run: () => runCommand(command, "all") },
      ]);
    }
    if (command.function === "send-string") {
      groups.push([
        { label: "Review in command window", disabled: actions.count("active") === 0, run: () => reviewCommand(command) },
      ]);
    }
    groups.push(
      [
        { label: "Cut", run: () => copySelection("cut") },
        { label: "Copy", run: () => copySelection("copy") },
        { label: "Duplicate…", run: () => showCommandEditor(command, { duplicate: true }) },
        { label: "Delete…", run: () => askRemoveCommand(command) },
      ],
      [
        { label: "Properties…", run: () => showCommandEditor(command) },
      ],
    );
    openContextMenu(event, anchor, command.name, groups, report);
  }

  function folderMenu(event: MouseEvent | KeyboardEvent, anchor: HTMLElement, path: string): void {
    select({ kind: "folder", path });
    openContextMenu(event, anchor, path, [
      [
        { label: "New command…", run: () => showCommandEditor(null, { folder: path }) },
        { label: "New folder…", run: () => showFolderDialog("new", path) },
      ],
      [
        { label: "Paste", disabled: !clipboard || pasteBlocked(path), run: pasteClipboard },
      ],
      [
        { label: "Rename folder…", run: () => showFolderDialog("rename", folderParent(path), path) },
        { label: "Delete folder…", run: () => askRemoveFolder(path) },
      ],
    ], report);
  }

  function renderCommandRow(command: SavedCommand): HTMLElement {
    const row = document.createElement("button");
    row.type = "button";
    row.className = "command-row";
    row.dataset.commandId = command.id;
    row.setAttribute("role", "treeitem");
    row.setAttribute("aria-selected", "false");
    row.title = command.description
      ? `${command.name} — ${command.description}`
      : `${command.function === "send-string" ? "Double-click to send" : "Double-click to run"} ${command.name}`;
    const glyph = document.createElement("span");
    glyph.className = "command-row-icon";
    glyph.innerHTML = icon("terminal");
    if (command.iconColor) glyph.style.color = `var(--command-color-${command.iconColor})`;
    const label = document.createElement("span");
    label.className = "command-row-label";
    label.textContent = command.name;
    row.append(glyph, label);
    row.addEventListener("click", () => select({ kind: "command", id: command.id }));
    row.addEventListener("dblclick", (event) => {
      event.preventDefault();
      void runCommand(command, invocationScope(command, event.shiftKey));
    });
    row.addEventListener("keydown", (event) => {
      if (event.key === "Enter") {
        event.preventDefault();
        void runCommand(command, invocationScope(command, event.shiftKey));
      } else if (event.key === "Delete") {
        event.preventDefault();
        askRemoveCommand(command);
      } else if (event.key === "F2") {
        event.preventDefault();
        showCommandEditor(command);
      }
    });
    bindContextMenu(row, row, (event, anchor) => commandMenu(event, anchor, command));
    return row;
  }

  function setCollapsed(path: string, collapsed: boolean): void {
    const next = new Set(state.collapsed);
    if (collapsed) next.add(path);
    else next.delete(path);
    if (!updateState({ ...state, collapsed: [...next] })) return;
    render();
    refreshControls();
    focusFolder(path);
  }

  function renderFolder(node: CommandFolderNode): HTMLElement {
    const group = document.createElement("div");
    group.className = "command-group";
    const row = document.createElement("div");
    row.className = "command-folder-row";
    row.dataset.folderPath = node.path;
    row.setAttribute("role", "treeitem");
    const expanded = Boolean(filter.value.trim()) || !state.collapsed.includes(node.path);
    row.setAttribute("aria-expanded", String(expanded));
    row.setAttribute("aria-selected", "false");

    const chevron = document.createElement("button");
    chevron.type = "button";
    chevron.className = "command-folder-chevron";
    chevron.setAttribute("aria-label", `${expanded ? "Collapse" : "Expand"} ${node.name}`);
    chevron.setAttribute("aria-expanded", String(expanded));
    chevron.innerHTML = `<span class="command-folder-arrow">${icon("chevron")}</span>`;
    chevron.addEventListener("click", (event) => {
      event.stopPropagation();
      setCollapsed(node.path, expanded);
    });

    const choose = document.createElement("button");
    choose.type = "button";
    choose.className = "command-folder-select";
    choose.title = node.path;
    choose.setAttribute("aria-label", node.name);
    const glyph = document.createElement("span");
    glyph.className = "command-folder-icon";
    glyph.innerHTML = icon("folder");
    const label = document.createElement("span");
    label.className = "command-folder-name";
    label.textContent = node.name;
    choose.append(glyph, label);
    choose.addEventListener("click", () => select({ kind: "folder", path: node.path }));
    choose.addEventListener("dblclick", (event) => {
      event.preventDefault();
      setCollapsed(node.path, expanded);
    });
    row.append(chevron, choose);
    bindContextMenu(row, choose, (event, anchor) => folderMenu(event, anchor, node.path));

    group.append(row);
    if (expanded) {
      const children = document.createElement("div");
      children.className = "command-folder-children";
      children.setAttribute("role", "group");
      for (const child of node.folders) children.append(renderFolder(child));
      for (const command of node.commands) children.append(renderCommandRow(command));
      group.append(children);
    }
    return group;
  }

  function render(): void {
    tree.replaceChildren();
    const root = commandTree(commands, state.folders, filter.value);
    // Top-level commands come first so a trailing empty folder cannot be read
    // as their parent.
    for (const command of root.commands) tree.append(renderCommandRow(command));
    for (const folder of root.folders) tree.append(renderFolder(folder));
    if (!root.folders.length && !root.commands.length) {
      const empty = document.createElement("p");
      empty.className = "library-message";
      empty.textContent = filter.value.trim()
        ? (filter.value.trim().endsWith("/") ? "No matching folders." : "No matching commands.")
        : "No commands yet. Use New command to add one.";
      tree.append(empty);
    }
    if (selection?.kind === "command") {
      const rows = [...tree.querySelectorAll<HTMLElement>(".command-row")];
      // The row may be hidden by a filter; keep the selection only while it is visible.
      if (!rows.some((row) => row.dataset.commandId === selection?.id)) selection = null;
    }
    if (selection?.kind === "folder") {
      const rows = [...tree.querySelectorAll<HTMLElement>(".command-folder-row")];
      if (!rows.some((row) => row.dataset.folderPath === selection?.path)) selection = null;
    }
    applySelectionStyles();
    updateFolderOptions();
  }

  // ---- import and export ------------------------------------------------

  function mergeFolders(base: string[], extra: string[]): string[] {
    return uniqueFolders([...base, ...extra]);
  }

  function dedupeKey(command: Omit<SavedCommand, "id">): string {
    return JSON.stringify([
      command.name, command.folder, command.function, command.body, command.description,
      command.iconColor, command.appendEnter, command.detail, command.arguments, command.credentialFields,
    ]);
  }

  importButton.addEventListener("click", () => importFile.click());
  importFile.addEventListener("change", async () => {
    const file = importFile.files?.[0];
    importFile.value = "";
    if (!file) return;
    try {
      if (file.size > 4 * 1024 * 1024) throw new Error("Choose a command backup no larger than 4 MB.");
      const parsed = parseCommandBackup(await file.text());
      const seen = new Set(commands.map(dedupeKey));
      const imported: SavedCommand[] = [];
      for (const entry of parsed.commands) {
        const key = dedupeKey(entry);
        if (seen.has(key)) continue;
        seen.add(key);
        imported.push({ ...entry, id: newCommandId() });
      }
      const nextCommands = [...commands, ...imported];
      const nextState = { ...state, folders: mergeFolders(state.folders, parsed.folders) };
      try {
        if (imported.length) writeCommands(nextCommands);
        if (nextState.folders.length !== state.folders.length) writeCommandState(nextState);
      } catch {
        throw new Error("Could not save imported commands to local storage.");
      }
      commands = nextCommands;
      state = nextState;
      applyVisibility();
      applyWidth();
      render();
      refreshControls();
      const message = imported.length
        ? `Imported ${imported.length} ${imported.length === 1 ? "command" : "commands"}.`
        : "No new commands to import.";
      say(message);
      setLibraryStatus(message);
    } catch (error) {
      const message = error instanceof Error ? error.message : "Could not import commands.";
      say(message);
      setLibraryStatus(message);
    }
  });

  exportButton.addEventListener("click", async () => {
    try {
      const data = serializeCommandBackup(commands, state.folders);
      if (await saveText("commands", data)) {
        say("Command backup saved.");
        setLibraryStatus("Command backup saved.");
      }
    } catch (error) {
      const message = error instanceof Error ? error.message : String(error);
      say(message);
      setLibraryStatus(message);
    }
  });

  // ---- panel controls ---------------------------------------------------

  function open(options: { focusFilter?: boolean } = {}): void {
    if (!state.visible && !updateState({ ...state, visible: true })) return;
    applyVisibility();
    applyWidth();
    render();
    refreshControls();
    if (options.focusFilter) filter.focus();
    else focusFirst();
  }

  function hide(): void {
    if (!state.visible) return;
    updateState({ ...state, visible: false });
    if (panel.contains(document.activeElement)) actions.focusSession();
  }

  function minimize(): void {
    if (!state.visible) return;
    if (!updateState({ ...state, visible: false })) return;
    expandButton.focus();
  }

  function unminimize(): void {
    if (state.visible) return;
    if (!updateState({ ...state, visible: true })) return;
    applyWidth();
    render();
    refreshControls();
    minimizeButton.focus();
  }

  function toggle(): void {
    if (state.visible) hide();
    else open();
  }

  function focusFilter(): void {
    if (!state.visible) open({ focusFilter: true });
    else {
      filter.focus();
      filter.select();
    }
  }

  minimizeButton.addEventListener("click", minimize);
  expandButton.addEventListener("click", unminimize);

  toolbar.send.addEventListener("click", () => {
    const command = selectedCommand();
    if (command) void runCommand(command, "active");
  });
  toolbar.newCommand.addEventListener("click", () => showCommandEditor(null, { folder: targetFolder() }));
  toolbar.cut.addEventListener("click", () => copySelection("cut"));
  toolbar.copy.addEventListener("click", () => copySelection("copy"));
  toolbar.paste.addEventListener("click", pasteClipboard);
  toolbar.remove.addEventListener("click", () => {
    const command = selectedCommand();
    if (command) askRemoveCommand(command);
    else if (selectedFolder() !== null) askRemoveFolder(selectedFolder() ?? "");
  });
  toolbar.properties.addEventListener("click", () => {
    const command = selectedCommand();
    if (command) showCommandEditor(command);
  });
  toolbar.newFolder.addEventListener("click", () => {
    const folder = selectedFolder();
    const parent = folder !== null ? folder : (selectedCommand()?.folder ?? "");
    showFolderDialog("new", parent);
  });

  filter.addEventListener("input", () => {
    render();
    refreshControls();
  });
  filter.addEventListener("keydown", (event) => {
    if (event.key === "Escape") {
      if (filter.value) {
        filter.value = "";
        render();
        refreshControls();
      } else if (state.visible) {
        hide();
      }
    }
  });

  bindContextMenu(tree, tree, (event, anchor) => {
    if (event.target instanceof Element && event.target.closest(".command-row, .command-folder-row")) return;
    select(null);
    openContextMenu(event, anchor, "Command Dock", [
      [
        { label: "New command…", run: () => showCommandEditor(null, { folder: "" }) },
        { label: "New folder…", run: () => showFolderDialog("new", "") },
      ],
      [
        { label: "Paste", disabled: !clipboard, run: pasteClipboard },
      ],
      [
        { label: "Import commands…", run: () => importFile.click() },
        { label: "Export commands…", run: () => exportButton.click() },
      ],
    ], report);
  });

  // Drag the left edge to resize the docked panel; double-click resets it.
  let drag: { pointerId: number; startX: number; startWidth: number } | null = null;
  resizer.addEventListener("pointerdown", (event) => {
    if (event.button !== 0 || !state.visible) return;
    drag = { pointerId: event.pointerId, startX: event.clientX, startWidth: panel.getBoundingClientRect().width };
    try {
      resizer.setPointerCapture(event.pointerId);
    } catch {
      // Pointer capture is best effort; dragging still tracks outside the handle.
    }
    shell.classList.add("command-dock-resizing");
    event.preventDefault();
  });
  resizer.addEventListener("pointermove", (event) => {
    if (!drag || event.pointerId !== drag.pointerId) return;
    state = { ...state, width: clampCommandDockWidth(drag.startWidth + drag.startX - event.clientX, window.innerWidth) };
    applyWidth();
  });
  function endDrag(event: PointerEvent): void {
    if (!drag || event.pointerId !== drag.pointerId) return;
    drag = null;
    try {
      resizer.releasePointerCapture(event.pointerId);
    } catch {
      // The capture may already be gone when the pointer is cancelled.
    }
    shell.classList.remove("command-dock-resizing");
    try {
      writeCommandState(state);
    } catch {
      say("Could not save the Command Dock width.");
    }
  }
  resizer.addEventListener("pointerup", endDrag);
  resizer.addEventListener("pointercancel", endDrag);
  resizer.addEventListener("dblclick", () => {
    updateState({ ...state, width: null });
  });
  resizer.addEventListener("keydown", (event) => {
    const current = state.width ?? panel.getBoundingClientRect().width;
    const step = event.shiftKey ? 48 : 16;
    let width = current;
    if (event.key === "ArrowLeft") width = current + step;
    else if (event.key === "ArrowRight") width = current - step;
    else if (event.key === "Home") width = MIN_WIDTH;
    else if (event.key === "End") width = MAX_WIDTH;
    else if (event.key === "Enter") {
      event.preventDefault();
      updateState({ ...state, width: null });
      return;
    } else {
      return;
    }
    event.preventDefault();
    updateState({ ...state, width: clampCommandDockWidth(width, window.innerWidth) });
  });
  window.addEventListener("resize", () => {
    if (!state.visible || state.width === null) return;
    const next = clampCommandDockWidth(state.width, window.innerWidth);
    if (next !== state.width) {
      state = { ...state, width: next };
      applyWidth();
    }
  });

  // ---- initial state ----------------------------------------------------

  updateFolderOptions();
  applyVisibility();
  applyWidth();
  render();
  refreshControls();

  function reload(): void {
    commands = readCommands();
    state = readCommandState();
    selection = null;
    if (editing && !commands.some((command) => command.id === editing?.id)) editing = null;
    updateFolderOptions();
    applyVisibility();
    applyWidth();
    render();
    refreshControls();
  }

  return {
    open,
    hide,
    minimize,
    unminimize,
    toggle,
    focusFilter,
    reload,
    get isOpen() {
      return state.visible;
    },
  };
}
