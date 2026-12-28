import { bindContextMenu, openContextMenu, type ContextAction } from "./context-menu";
import { saveText } from "./desktop";
import {
  COMMAND_COLORS, allCommandFolders, commandTree, newCommandId, normalizeFolderPath,
  parseCommandBackup, readCommands, readCommandState, serializeCommandBackup,
  validCommandBody, withinFolder, writeCommands, writeCommandState,
  type CommandColor, type CommandFolderNode, type CommandDockState, type SavedCommand,
} from "./command-library";
import type { SendScope } from "./command-window";
import { icon } from "./icons";

export interface CommandDockActions {
  /** Send a command body to every session in the scope; returns the recipient count. */
  send(scope: SendScope, body: string, appendEnter: boolean): Promise<number>;
  /** Open the review composer for the active session; returns false when no session can take it. */
  review(body: string, name: string): boolean;
  /** Number of sessions currently in the scope. */
  count(scope: SendScope): number;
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
  const closeButton = get<HTMLButtonElement>("command-dock-close");
  const minimizeButton = get<HTMLButtonElement>("command-dock-minimize");
  const expandButton = get<HTMLButtonElement>("command-dock-expand");
  const tree = get("command-dock-tree");
  const filter = get<HTMLInputElement>("command-filter");
  const status = get("command-dock-status");
  const resizer = get("command-dock-resizer");
  const toolsToggle = document.getElementById("command-dock-toggle") as HTMLButtonElement | null;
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
  const bodyInput = get<HTMLTextAreaElement>("command-body");
  const appendInput = get<HTMLInputElement>("command-append-enter");
  const descriptionInput = get<HTMLInputElement>("command-description");
  const iconSelect = get<HTMLSelectElement>("command-icon-color");
  const functionSelect = get<HTMLSelectElement>("command-function");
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
  const openButton = document.getElementById("open-command-dock") as HTMLButtonElement | null;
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
    const minimized = state.visible && state.minimized;
    panel.hidden = !state.visible || minimized;
    expandButton.hidden = !minimized;
    shell?.classList.toggle("command-dock-open", state.visible);
    shell?.classList.toggle("command-dock-minimized", minimized);
    toolsToggle?.setAttribute("aria-pressed", String(state.visible && !minimized));
  }

  function applyWidth(): void {
    if (state.width === null) shell?.style.removeProperty("--command-dock-width");
    else shell?.style.setProperty("--command-dock-width", `${clampCommandDockWidth(state.width, window.innerWidth)}px`);
    if (state.visible && !state.minimized) {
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

  function updateFolderOptions(): void {
    folderOptions.replaceChildren(...allCommandFolders(commands, state.folders).map((path) => new Option(path, path)));
  }

  function showCommandEditor(command: SavedCommand | null, options: { duplicate?: boolean; folder?: string } = {}): void {
    const duplicate = options.duplicate === true;
    editing = duplicate ? null : command;
    editorForm.reset();
    editorError.hidden = true;
    editorTitle.textContent = duplicate ? "Duplicate command" : command ? "Command properties" : "New command";
    functionSelect.value = "send-string";
    if (command) {
      nameInput.value = duplicate ? `${command.name.slice(0, 73)} (copy)` : command.name;
      folderInput.value = command.folder;
      bodyInput.value = command.body;
      appendInput.checked = command.appendEnter;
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
    editor.showModal();
    nameInput.focus();
  }

  editorForm.addEventListener("submit", (event) => {
    event.preventDefault();
    const name = nameInput.value.trim();
    const rawFolder = folderInput.value.trim();
    const folder = normalizeFolderPath(rawFolder);
    const body = bodyInput.value;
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
    if (!validCommandBody(body)) {
      editorError.textContent = "Enter command text without hidden control characters.";
      editorError.hidden = false;
      return;
    }
    if (CONTROL_CHARS.test(description) || description.length > 250) {
      editorError.textContent = "Enter a description without hidden control characters.";
      editorError.hidden = false;
      return;
    }
    const colorValue = iconSelect.value;
    const iconColor: CommandColor | "" = COMMAND_COLORS.some(({ id }) => id === colorValue)
      ? colorValue as CommandColor
      : "";
    const nextCommand: SavedCommand = {
      id: editing?.id ?? newCommandId(),
      name,
      folder,
      body,
      description,
      iconColor,
      appendEnter: appendInput.checked,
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
      ? `Send ${command.name} to the active session`
      : "Send the selected command to the active session";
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

  async function sendCommand(command: SavedCommand, scope: SendScope): Promise<void> {
    if (actions.count(scope) === 0) {
      say(scope === "active"
        ? "Open a terminal session to send this command."
        : scope === "visible"
          ? "No visible sessions to send to."
          : "No open sessions to send to.");
      return;
    }
    try {
      say(`Sending ${command.name}…`);
      const recipients = await actions.send(scope, command.body, command.appendEnter);
      if (!recipients) {
        say("No open sessions in that scope.");
        return;
      }
      const where = scope === "active" ? "the active session" : scope === "visible" ? "visible sessions" : "all sessions";
      say(`${command.name} sent to ${recipients} ${recipients === 1 ? "session" : "sessions"} (${where}).`);
    } catch (error) {
      report(error);
    }
  }

  function reviewCommand(command: SavedCommand): void {
    if (!actions.review(command.body, command.name)) {
      say("Open a terminal session to review a command.");
      return;
    }
    say(`Opened ${command.name} in the command window.`);
  }

  function commandMenu(event: MouseEvent | KeyboardEvent, anchor: HTMLElement, command: SavedCommand): void {
    select({ kind: "command", id: command.id });
    const groups: ContextAction[][] = [
      [
        { label: "Send to active session", disabled: actions.count("active") === 0, run: () => sendCommand(command, "active") },
        { label: "Send to visible sessions", disabled: actions.count("visible") === 0, run: () => sendCommand(command, "visible") },
        { label: "Send to all sessions", disabled: actions.count("all") === 0, run: () => sendCommand(command, "all") },
      ],
      [
        { label: "Review in command window", disabled: actions.count("active") === 0, run: () => reviewCommand(command) },
      ],
      [
        { label: "Cut", run: () => copySelection("cut") },
        { label: "Copy", run: () => copySelection("copy") },
        { label: "Duplicate…", run: () => showCommandEditor(command, { duplicate: true }) },
        { label: "Delete…", run: () => askRemoveCommand(command) },
      ],
      [
        { label: "Properties…", run: () => showCommandEditor(command) },
      ],
    ];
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
    row.title = command.description ? `${command.name} — ${command.description}` : `Double-click to send ${command.name}`;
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
      void sendCommand(command, event.shiftKey ? "all" : "active");
    });
    row.addEventListener("keydown", (event) => {
      if (event.key === "Enter") {
        event.preventDefault();
        void sendCommand(command, event.shiftKey ? "all" : "active");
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
    return JSON.stringify([command.name, command.folder, command.body, command.description, command.iconColor, command.appendEnter]);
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
    if ((!state.visible || state.minimized) && !updateState({ ...state, visible: true, minimized: false })) return;
    applyVisibility();
    applyWidth();
    render();
    refreshControls();
    if (options.focusFilter) filter.focus();
    else focusFirst();
  }

  function hide(): void {
    if (!state.visible) return;
    updateState({ ...state, visible: false, minimized: false });
    if (panel.contains(document.activeElement) || document.activeElement === expandButton) actions.focusSession();
  }

  function minimize(): void {
    if (!state.visible || state.minimized) return;
    if (!updateState({ ...state, minimized: true })) return;
    expandButton.focus();
  }

  function unminimize(): void {
    if (!state.visible || !state.minimized) return;
    if (!updateState({ ...state, minimized: false })) return;
    applyWidth();
    render();
    refreshControls();
    minimizeButton.focus();
  }

  function toggle(): void {
    if (!state.visible) open();
    else if (state.minimized) unminimize();
    else hide();
  }

  function focusFilter(): void {
    if (!state.visible || state.minimized) open({ focusFilter: true });
    else {
      filter.focus();
      filter.select();
    }
  }

  closeButton.addEventListener("click", hide);
  minimizeButton.addEventListener("click", minimize);
  expandButton.addEventListener("click", unminimize);
  toolsToggle?.addEventListener("click", () => toggle());
  openButton?.addEventListener("click", () => {
    const settingsDialog = document.getElementById("settings-window") as HTMLDialogElement | null;
    if (settingsDialog?.open) settingsDialog.close();
    open();
  });

  toolbar.send.addEventListener("click", () => {
    const command = selectedCommand();
    if (command) void sendCommand(command, "active");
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
    if (event.button !== 0 || !state.visible || state.minimized) return;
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

  return {
    open,
    hide,
    minimize,
    unminimize,
    toggle,
    focusFilter,
    get isOpen() {
      return state.visible && !state.minimized;
    },
  };
}
