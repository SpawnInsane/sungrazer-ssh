import { listen } from "@tauri-apps/api/event";
import * as desktop from "./desktop";
import type {
  Endpoint, RemoteEditDiff, RemoteEditStatus, SftpAuthPrompt, SftpEntry, SftpSearchHit, SftpTransferProgress,
  SessionKind,
} from "./desktop";
import { icon, type Icon } from "./icons";
import {
  applyProgress, applyResult, enqueue, formatBytes, localBaseName, localJoin, nextQueued,
  overwriteJob, rangeSelection, relativePath, remoteJoin, remoteParent, removeJob, retryJob,
  selectionDownloadTargets, setJobConnection, sortEntries,
  startJob, transferPercent, validEntryName, type TransferJob,
} from "./transfer-queue";

export interface ActiveTransferSession {
  key: string;
  label: string;
  kind: SessionKind;
  state: string;
  endpoint: Endpoint | null;
  profileId: string | null;
  usingVault: boolean;
  id: string | null;
}

export interface TransferPanelActions {
  /** The active terminal session, or null. */
  activeSession(): ActiveTransferSession | null;
  /** Return keyboard focus to the active terminal. */
  focusSession(): void;
  /** Ask the Command Dock to close so only one right-hand panel is open. */
  hideCommandDock?(): void;
  /** Parallel download connections from Settings → File transfer (1–8). */
  sftpDownloadWorkers?(): number;
}

export interface TransferPanelHandle {
  toggle(): void;
  open(): void;
  hide(): void;
  onSessionChange(): void;
  readonly isOpen: boolean;
}

interface RemoteEditView {
  editId: string;
  remotePath: string;
  localPath: string;
  fileName: string;
  size: number;
  sha256: string;
  status: RemoteEditStatus | null;
  savedSha256?: string;
  error?: string;
}

/** One rendered list row: a folder entry or a recursive search hit. */
interface TransferRowTarget {
  /** Label shown in the name cell (the relative path for search hits). */
  name: string;
  /** The entry's own base name, used for prompts and local file names. */
  entryName: string;
  /** Parent path of a nested search hit, shown under the base name. */
  folder?: string;
  /** Tooltip text; the full remote path for search hits. */
  title: string;
  /** Full remote path used by navigation and row actions. */
  path: string;
  kind: string;
  size: number;
  modified: number | null;
}

const MIN_WIDTH = 300;
const MAX_WIDTH = 560;
const WIDTH_KEY = "sungrazer-ssh-transfer-panel-width-v1";
const DEFAULT_WIDTH = 380;
const SEARCH_DEBOUNCE_MS = 250;

function errorMessage(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}

function clampWidth(width: number, viewport = 1280): number {
  const maximum = Math.max(MIN_WIDTH, Math.min(MAX_WIDTH, Math.round(viewport * 0.5)));
  const value = Number.isFinite(width) ? Math.round(width) : DEFAULT_WIDTH;
  return Math.min(Math.max(value, MIN_WIDTH), maximum);
}

function readStoredWidth(): number {
  try {
    const raw = localStorage.getItem(WIDTH_KEY);
    const parsed = raw === null ? Number.NaN : Number(raw);
    return Number.isFinite(parsed) ? clampWidth(parsed, window.innerWidth) : DEFAULT_WIDTH;
  } catch {
    return DEFAULT_WIDTH;
  }
}

function formatModified(seconds: number | null): string {
  if (seconds === null || !Number.isFinite(seconds) || seconds <= 0) return "—";
  const date = new Date(seconds * 1000);
  if (Number.isNaN(date.getTime())) return "—";
  return date.toLocaleDateString(undefined, { year: "numeric", month: "short", day: "numeric" });
}

function shortHash(hash: string | undefined): string {
  return hash ? hash.slice(0, 12) : "";
}

function editStatusText(edit: RemoteEditView): string {
  if (edit.error) return edit.error;
  const status = edit.status;
  if (!status) return "Checking for changes…";
  if (status.localChanged && status.remoteChanged) {
    return "Local and remote changes — saving back will overwrite the remote file";
  }
  if (status.localChanged) return "Local changes — ready to save back";
  if (status.remoteChanged) return "Remote file changed since opened";
  return "No local changes";
}

/** Wire the docked File transfer panel: remote browser, transfer queue, and remote edits. */
export function bindTransferPanel(actions: TransferPanelActions): TransferPanelHandle {
  const get = <T extends HTMLElement = HTMLElement>(id: string) => document.getElementById(id) as T;
  const shellElement = document.querySelector<HTMLElement>(".app-shell");
  if (!shellElement) throw new Error("The workspace shell is missing.");
  const shell: HTMLElement = shellElement;
  const panel = get("transfer-panel");
  const closeButton = get<HTMLButtonElement>("transfer-close");
  const expandButton = get<HTMLButtonElement>("transfer-expand");
  const openTransferButton = document.getElementById("open-transfer") as HTMLButtonElement | null;
  const sessionLine = get("transfer-session");
  const statusLine = get("transfer-status");
  const upButton = get<HTMLButtonElement>("transfer-up");
  const refreshButton = get<HTMLButtonElement>("transfer-refresh");
  const newFolderButton = get<HTMLButtonElement>("transfer-new-folder");
  const uploadButton = get<HTMLButtonElement>("transfer-upload");
  const pathForm = get<HTMLFormElement>("transfer-path-form");
  const pathInput = get<HTMLInputElement>("transfer-path");
  const searchInput = get<HTMLInputElement>("transfer-search");
  const searchInfo = get("transfer-search-info");
  const selectionBar = get("transfer-selection");
  const selectionCount = get("transfer-selection-count");
  const downloadSelectedButton = get<HTMLButtonElement>("transfer-download-selected");
  const clearSelectionButton = get<HTMLButtonElement>("transfer-clear-selection");
  const list = get("transfer-list");
  const queue = get("transfer-queue");
  const editsSection = get("transfer-edits-section");
  const editsList = get("transfer-edits");
  const resizer = get("transfer-resizer");

  const nameDialog = get<HTMLDialogElement>("transfer-name-dialog");
  const nameForm = get<HTMLFormElement>("transfer-name-form");
  const nameTitle = get("transfer-name-title");
  const nameInput = get<HTMLInputElement>("transfer-name-input");
  const nameSubmit = get<HTMLButtonElement>("transfer-name-submit");
  const nameError = get("transfer-name-error");

  const confirmDialog = get<HTMLDialogElement>("transfer-delete-dialog");
  const confirmTitle = get("transfer-delete-title");
  const confirmMessage = get("transfer-delete-name");
  const confirmButton = get<HTMLButtonElement>("transfer-delete-confirm");

  const diffDialog = get<HTMLDialogElement>("transfer-diff-dialog");
  const diffTitle = get("transfer-diff-title");
  const diffNote = get("transfer-diff-note");
  const diffOutput = get("transfer-diff-output");

  const authDialog = get<HTMLDialogElement>("transfer-auth-dialog");
  const authForm = get<HTMLFormElement>("transfer-auth-form");
  const authTitle = get("transfer-auth-title");
  const authPrompt = get("transfer-auth-prompt");
  const authInput = get<HTMLInputElement>("transfer-auth-input");
  const authCancel = get<HTMLButtonElement>("transfer-auth-cancel");
  const authError = get("transfer-auth-error");

  let isVisible = false;
  let connectionId: string | null = null;
  let connectionKey: string | null = null;
  let connectingKey: string | null = null;
  let connectedLabel = "";
  let lastFailedKey: string | null = null;
  let connectToken = 0;
  let home = "";
  let currentDir = "";
  let entries: SftpEntry[] = [];
  let listingBusy = false;
  let searchQuery = "";
  let searchHits: SftpSearchHit[] = [];
  let searchBusy = false;
  let searchTruncated = false;
  let searchToken = 0;
  let activeSearchId: string | null = null;
  let searchTimer: number | null = null;
  let selectedPaths = new Set<string>();
  let selectionAnchor: string | null = null;
  let renderedRows: TransferRowTarget[] = [];
  const rowElements = new Map<string, HTMLElement>();
  let downloadFolder: string | null = null;
  let jobs: TransferJob[] = [];
  let edits: RemoteEditView[] = [];
  let pollTimer: number | null = null;
  let polling = false;
  let reconciling = false;
  let reconcileAgain = false;
  let reconcileForce = false;
  let panelWidth = readStoredWidth();
  const authQueue: SftpAuthPrompt[] = [];
  let currentAuth: SftpAuthPrompt | null = null;

  function setStatus(text: string): void {
    statusLine.textContent = text;
  }

  function hasDirtyEdits(): boolean {
    return edits.some((edit) => edit.status?.localChanged === true);
  }

  function syncPressed(): void {
    openTransferButton?.setAttribute("aria-pressed", String(isVisible));
  }

  // ---- file selection ---------------------------------------------------

  function renderSelection(): void {
    const ready = Boolean(connectionId);
    const count = selectedPaths.size;
    const show = ready && count > 0;
    selectionBar.hidden = !show;
    selectionCount.textContent = show
      ? (count === 1 ? "1 file selected" : `${count} files selected`)
      : "";
    downloadSelectedButton.textContent = `Download selected (${count})`;
    downloadSelectedButton.setAttribute("aria-label", `Download ${count} selected files`);
    downloadSelectedButton.disabled = !ready;
    for (const [path, element] of rowElements) {
      const selected = selectedPaths.has(path);
      element.classList.toggle("transfer-row-selected", selected);
      if (selected) element.setAttribute("aria-selected", "true");
      else element.removeAttribute("aria-selected");
    }
  }

  function clearSelection(): void {
    if (selectedPaths.size === 0 && selectionAnchor === null) return;
    selectedPaths = new Set<string>();
    selectionAnchor = null;
    renderSelection();
  }

  function selectFile(row: TransferRowTarget, event: MouseEvent): void {
    const path = row.path;
    if (event.altKey || event.ctrlKey || event.metaKey) {
      if (selectedPaths.has(path)) {
        selectedPaths.delete(path);
        if (selectionAnchor === path) selectionAnchor = null;
      } else {
        selectedPaths.add(path);
        selectionAnchor = path;
      }
      renderSelection();
      return;
    }
    if (event.shiftKey) {
      const filePaths = renderedRows
        .filter((candidate) => candidate.kind !== "directory")
        .map((candidate) => candidate.path);
      if (selectionAnchor !== null && filePaths.includes(selectionAnchor) && filePaths.includes(path)) {
        selectedPaths = new Set(rangeSelection(filePaths, selectionAnchor, path));
        renderSelection();
        return;
      }
      selectedPaths = new Set([path]);
      selectionAnchor = path;
      renderSelection();
      return;
    }
    selectedPaths = new Set([path]);
    selectionAnchor = path;
    renderSelection();
  }

  // ---- connection lifecycle ---------------------------------------------

  async function releaseConnection(): Promise<void> {
    connectToken += 1;
    connectingKey = null;
    const hadPrompts = cancelPendingPrompts();
    if (hadPrompts) restoreFocusAfterPrompt();
    stopPolling();
    const running = jobs.find((job) => job.state === "running");
    if (running) {
      try {
        await desktop.sftpCancelTransfer(running.id);
      } catch {
        // The backend may already have torn the job down.
      }
    }
    jobs = [];
    const previousEdits = edits;
    edits = [];
    for (const edit of previousEdits) {
      try {
        await desktop.sftpDiscardRemoteEdit(edit.editId);
      } catch {
        // A discarded temp folder needs no further cleanup from the page.
      }
    }
    const oldId = connectionId;
    connectionId = null;
    connectionKey = null;
    connectedLabel = "";
    lastFailedKey = null;
    home = "";
    currentDir = "";
    entries = [];
    rowElements.clear();
    renderedRows = [];
    clearSelection();
    downloadFolder = null;
    listingBusy = false;
    resetSearch();
    pathInput.value = "";
    if (oldId) {
      try {
        await desktop.sftpClose(oldId);
      } catch {
        // Closing an already-closed connection is harmless.
      }
    }
    renderAll();
  }

  async function connectTo(session: ActiveTransferSession): Promise<void> {
    const token = ++connectToken;
    clearSelection();
    connectionKey = session.key;
    connectingKey = session.key;
    setStatus("Connecting…");
    renderAll();
    try {
      const connection = await desktop.sftpConnect(session.endpoint, session.usingVault, session.profileId);
      if (token !== connectToken) {
        void desktop.sftpClose(connection.id).catch(() => {});
        return;
      }
      connectionId = connection.id;
      connectedLabel = session.label;
      home = connection.home;
      currentDir = connection.home;
      downloadFolder = null;
      lastFailedKey = null;
      pathInput.value = currentDir;
      connectingKey = null;
      const listed = await loadDirectory(connection.home, token);
      if (listed && token === connectToken) setStatus("");
    } catch (error) {
      if (token !== connectToken) return;
      connectingKey = null;
      connectionId = null;
      lastFailedKey = connectionKey;
      setStatus(errorMessage(error));
    } finally {
      if (token === connectToken) renderAll();
    }
  }

  async function reconcileOnce(force: boolean): Promise<void> {
    const session = actions.activeSession();
    const eligibleKind = Boolean(session && (session.kind === "ssh" || session.kind === "sftp"));
    const dirty = hasDirtyEdits();

    if (!isVisible) {
      if ((connectionId || connectionKey) && (!eligibleKind || !session || session.key !== connectionKey)) {
        if (dirty) return;
        await releaseConnection();
      }
      return;
    }

    if (!session || !eligibleKind) {
      if (connectionId || (connectionKey && (!session || session.key !== connectionKey))) {
        if (dirty) {
          setStatus("Save or discard remote edits before closing File transfer.");
          return;
        }
        await releaseConnection();
      }
      sessionLine.textContent = "";
      setStatus("Select an SSH or SFTP session to use file transfer.");
      renderAll();
      return;
    }

    const switching = connectionKey !== null && session.key !== connectionKey;
    if (dirty && (switching || session.state !== "open")) {
      setStatus(switching
        ? "Resolve remote edits before switching devices."
        : "Save or discard remote edits before closing File transfer.");
      return;
    }

    if (session.state === "starting") {
      if (connectionId) await releaseConnection();
      sessionLine.textContent = session.label;
      setStatus("Connecting…");
      renderAll();
      return;
    }

    if (session.state !== "open") {
      if (connectionId) await releaseConnection();
      sessionLine.textContent = session.label;
      setStatus("Select an SSH or SFTP session to use file transfer.");
      renderAll();
      return;
    }

    if (connectionKey === session.key && (connectionId || connectingKey === session.key)) {
      return;
    }
    if (connectionKey === session.key && lastFailedKey === session.key && !force) return;

    if (switching) {
      if (edits.length) {
        await refreshAllEdits();
        if (hasDirtyEdits()) {
          setStatus("Resolve remote edits before switching devices.");
          renderEdits();
          return;
        }
      }
      await releaseConnection();
    }
    await connectTo(session);
  }

  async function reconcile(force = false): Promise<void> {
    if (reconciling) {
      reconcileAgain = true;
      reconcileForce = reconcileForce || force;
      return;
    }
    reconciling = true;
    try {
      let nextForce = force;
      do {
        reconcileAgain = false;
        reconcileForce = false;
        await reconcileOnce(nextForce);
        nextForce = reconcileForce;
      } while (reconcileAgain);
    } finally {
      reconciling = false;
    }
  }

  function onSessionChange(): void {
    void reconcile(false);
  }

  // ---- folder search ----------------------------------------------------

  function searchActive(): boolean {
    return searchQuery.length > 0;
  }

  function clearSearchTimer(): void {
    if (searchTimer !== null) {
      window.clearTimeout(searchTimer);
      searchTimer = null;
    }
  }

  function cancelActiveSearch(): void {
    if (!activeSearchId) return;
    const previous = activeSearchId;
    activeSearchId = null;
    void desktop.sftpCancelSearch(previous).catch(() => {});
  }

  function resetSearch(clearInput = true): void {
    clearSearchTimer();
    cancelActiveSearch();
    searchToken += 1;
    searchQuery = "";
    searchHits = [];
    searchBusy = false;
    searchTruncated = false;
    clearSelection();
    if (clearInput) searchInput.value = "";
  }

  async function runSearch(rawQuery: string): Promise<void> {
    const id = connectionId;
    if (!id) return;
    const query = rawQuery.trim();
    clearSearchTimer();
    clearSelection();
    if (!query) {
      resetSearch(false);
      renderAll();
      return;
    }
    cancelActiveSearch();
    const searchId = crypto.randomUUID();
    const token = ++searchToken;
    const dir = currentDir;
    activeSearchId = searchId;
    searchQuery = query;
    searchHits = [];
    searchTruncated = false;
    searchBusy = true;
    renderControls();
    renderSearchInfo();
    renderList();
    try {
      const result = await desktop.sftpSearch(id, dir, query, searchId);
      if (token !== searchToken || connectionId !== id || currentDir !== dir || activeSearchId !== searchId) return;
      activeSearchId = null;
      if (result.cancelled) {
        searchBusy = false;
        return;
      }
      clearSelection();
      searchHits = result.items;
      searchTruncated = result.truncated;
      searchBusy = false;
    } catch (error) {
      if (token !== searchToken || connectionId !== id || currentDir !== dir) return;
      activeSearchId = null;
      searchHits = [];
      searchTruncated = false;
      searchBusy = false;
      setStatus(errorMessage(error));
    } finally {
      if (token === searchToken) {
        renderControls();
        renderSearchInfo();
        renderList();
      }
    }
  }

  function scheduleSearch(): void {
    const value = searchInput.value.trim();
    clearSearchTimer();
    clearSelection();
    if (!value) {
      resetSearch(false);
      renderAll();
      return;
    }
    cancelActiveSearch();
    searchToken += 1;
    searchQuery = value;
    searchHits = [];
    searchTruncated = false;
    searchBusy = true;
    renderControls();
    renderSearchInfo();
    renderList();
    searchTimer = window.setTimeout(() => {
      searchTimer = null;
      void runSearch(searchInput.value);
    }, SEARCH_DEBOUNCE_MS);
  }

  async function refreshAfterMutation(): Promise<void> {
    if (searchActive()) {
      await runSearch(searchQuery);
      return;
    }
    await loadDirectory(currentDir);
  }

  // ---- directory browser ------------------------------------------------

  async function loadDirectory(path: string, token?: number): Promise<boolean> {
    const id = connectionId;
    if (!id) return false;
    clearSelection();
    resetSearch();
    listingBusy = true;
    renderControls();
    try {
      const listing = await desktop.sftpList(id, path);
      if (connectionId !== id || (token !== undefined && token !== connectToken)) return false;
      currentDir = listing.path;
      entries = sortEntries(listing.entries);
      pathInput.value = currentDir;
      return true;
    } catch (error) {
      if (connectionId !== id) return false;
      setStatus(errorMessage(error));
      return false;
    } finally {
      if (connectionId === id) {
        listingBusy = false;
        renderAll();
      }
    }
  }

  function actionButton(glyph: Icon, label: string, onClick: () => void, extraClass = ""): HTMLButtonElement {
    const button = document.createElement("button");
    button.type = "button";
    button.className = `icon-button transfer-row-action${extraClass ? ` ${extraClass}` : ""}`;
    button.title = label;
    button.setAttribute("aria-label", label);
    button.innerHTML = icon(glyph);
    button.addEventListener("click", (event) => {
      event.stopPropagation();
      onClick();
    });
    return button;
  }

  function textButton(label: string, className: string, onClick: () => void): HTMLButtonElement {
    const button = document.createElement("button");
    button.type = "button";
    button.className = `button small ${className}`;
    button.textContent = label;
    button.addEventListener("click", onClick);
    return button;
  }

  async function ensureDownloadFolder(): Promise<string | null> {
    if (downloadFolder) return downloadFolder;
    try {
      const folder = await desktop.sftpPickDownloadFolder();
      if (!folder) return null;
      downloadFolder = folder;
      return folder;
    } catch (error) {
      setStatus(errorMessage(error));
      return null;
    }
  }

  async function downloadEntry(entry: TransferRowTarget): Promise<void> {
    if (!connectionId) return;
    if (!validEntryName(entry.entryName)) {
      setStatus("This file name cannot be saved locally.");
      return;
    }
    const folder = await ensureDownloadFolder();
    if (!folder) return;
    const job: TransferJob = {
      id: crypto.randomUUID(),
      direction: "download",
      remotePath: entry.path,
      localPath: localJoin(folder, entry.entryName),
      name: entry.entryName,
      size: entry.size,
      transferred: 0,
      state: "queued",
      connectionId,
      overwrite: false,
      resume: false,
    };
    jobs = enqueue(jobs, job);
    renderQueue();
    pumpQueue();
  }

  async function downloadSelected(): Promise<void> {
    if (!connectionId) return;
    const rows = renderedRows.filter((row) => row.kind !== "directory" && selectedPaths.has(row.path));
    if (!rows.length) return;
    const eligible = rows.filter((row) => validEntryName(row.entryName));
    if (!eligible.length) {
      setStatus("These file names cannot be saved locally.");
      return;
    }
    const folder = await ensureDownloadFolder();
    if (!folder) return;
    if (!connectionId) return;
    const targets = selectionDownloadTargets(eligible.map((row) => ({
      name: row.entryName,
      relative: row.name.includes("/") ? row.name : undefined,
      path: row.path,
      size: row.size,
    })), folder);
    for (const target of targets) {
      const job: TransferJob = {
        id: crypto.randomUUID(),
        direction: "download",
        remotePath: target.remotePath,
        localPath: target.localPath,
        name: target.name,
        size: target.size,
        transferred: 0,
        state: "queued",
        connectionId,
        overwrite: false,
        resume: false,
      };
      jobs = enqueue(jobs, job);
    }
    setStatus(`Queued ${targets.length} download(s).`);
    clearSelection();
    renderQueue();
    pumpQueue();
  }

  async function uploadFiles(): Promise<void> {
    if (!connectionId) return;
    let picked: string[];
    try {
      picked = await desktop.sftpPickUploadFiles();
    } catch (error) {
      setStatus(errorMessage(error));
      return;
    }
    if (!picked.length) return;
    const id = connectionId;
    let queued = 0;
    for (const localPath of picked) {
      const name = localBaseName(localPath);
      if (!validEntryName(name)) {
        setStatus(`Skipped ${localPath}: the file name is not supported.`);
        continue;
      }
      const job: TransferJob = {
        id: crypto.randomUUID(),
        direction: "upload",
        remotePath: remoteJoin(currentDir, name),
        localPath,
        name,
        size: 0,
        transferred: 0,
        state: "queued",
        connectionId: id,
        overwrite: false,
        resume: false,
      };
      jobs = enqueue(jobs, job);
      queued += 1;
    }
    if (!queued) return;
    setStatus(`Queued ${queued} ${queued === 1 ? "upload" : "uploads"}.`);
    renderQueue();
    pumpQueue();
  }

  async function startRemoteEdit(entry: TransferRowTarget): Promise<void> {
    if (!connectionId) return;
    const id = connectionId;
    try {
      const session = await desktop.sftpStartRemoteEdit(id, entry.path);
      if (connectionId !== id) {
        void desktop.sftpDiscardRemoteEdit(session.editId).catch(() => {});
        return;
      }
      const edit: RemoteEditView = { ...session, status: null };
      edits = [...edits, edit];
      ensurePolling();
      renderEdits();
      setStatus(`Opened ${session.fileName} for editing.`);
      try {
        await desktop.sftpOpenLocalFile(session.localPath);
      } catch (error) {
        setStatus(errorMessage(error));
      }
      await refreshEditStatus(edit);
      renderEdits();
    } catch (error) {
      setStatus(errorMessage(error));
    }
  }

  async function renameEntry(entry: TransferRowTarget): Promise<void> {
    if (!connectionId) return;
    const next = await promptName("Rename item", entry.entryName, "Rename");
    if (next === null || next === entry.entryName) return;
    if (!validEntryName(next)) {
      setStatus("Enter a name without /, \\, :, or .. and without control characters.");
      return;
    }
    const id = connectionId;
    try {
      await desktop.sftpRename(id, entry.path, remoteJoin(remoteParent(entry.path), next));
      setStatus(`Renamed ${entry.entryName} to ${next}.`);
      await refreshAfterMutation();
    } catch (error) {
      setStatus(errorMessage(error));
    }
  }

  async function deleteEntry(entry: TransferRowTarget): Promise<void> {
    if (!connectionId) return;
    const isFolder = entry.kind === "directory";
    const confirmed = await confirmAction({
      title: isFolder ? "Delete folder?" : "Delete file?",
      message: isFolder
        ? `Delete the folder “${entry.entryName}” from the remote server? Only empty folders can be deleted.`
        : `Delete “${entry.entryName}” from the remote server?`,
      confirmLabel: isFolder ? "Delete folder" : "Delete file",
    });
    if (!confirmed) return;
    const id = connectionId;
    try {
      const path = entry.path;
      if (isFolder) await desktop.sftpRmdir(id, path);
      else await desktop.sftpRemove(id, path);
      setStatus(`Deleted ${entry.entryName}.`);
      await refreshAfterMutation();
    } catch (error) {
      setStatus(errorMessage(error));
    }
  }

  function newFolder(): void {
    if (!connectionId) return;
    void (async () => {
      const name = await promptName("New folder", "", "Create folder");
      if (name === null) return;
      if (!validEntryName(name)) {
        setStatus("Enter a name without /, \\, :, or .. and without control characters.");
        return;
      }
      const id = connectionId;
      if (!id) return;
      try {
        await desktop.sftpMkdir(id, remoteJoin(currentDir, name));
        setStatus(`Created folder ${name}.`);
        await refreshAfterMutation();
      } catch (error) {
        setStatus(errorMessage(error));
      }
    })();
  }

  // ---- transfer queue ---------------------------------------------------

  function pumpQueue(): void {
    if (!connectionId) return;
    const queued = nextQueued(jobs);
    if (!queued) return;
    if (queued.connectionId !== connectionId) {
      jobs = setJobConnection(jobs, queued.id, connectionId);
    }
    const job = jobs.find((entry) => entry.id === queued.id);
    if (!job) return;
    const id = connectionId;
    jobs = startJob(jobs, job.id);
    setStatus(`${job.direction === "upload" ? "Uploading" : "Downloading"} ${job.name}…`);
    renderQueue();
    const options = { jobId: job.id, resume: job.resume, overwrite: job.overwrite };
    const downloadWorkers = Math.min(8, Math.max(1, Math.round(actions.sftpDownloadWorkers?.() ?? 4)));
    const onProgress = (progress: SftpTransferProgress) => {
      jobs = applyProgress(jobs, job.id, progress);
      renderQueue();
    };
    const run = job.direction === "download"
      ? desktop.sftpDownload(id, job.remotePath, job.localPath, { ...options, workers: downloadWorkers }, onProgress)
      : desktop.sftpUpload(id, job.localPath, job.remotePath, options, onProgress);
    void run.then((result) => {
      jobs = applyResult(jobs, job.id, result);
    }).catch((error: unknown) => {
      jobs = applyResult(jobs, job.id, { status: "error", error: errorMessage(error) });
    }).finally(() => {
      renderQueue();
      if (!jobs.some((entry) => entry.state === "queued" || entry.state === "running")) setStatus("");
      pumpQueue();
    });
  }

  function cancelJob(job: TransferJob): void {
    setStatus(`Cancelling ${job.name}…`);
    void desktop.sftpCancelTransfer(job.id).catch((error: unknown) => setStatus(errorMessage(error)));
  }

  function renderQueue(): void {
    queue.replaceChildren();
    if (!jobs.length) {
      const empty = document.createElement("p");
      empty.className = "transfer-empty";
      empty.textContent = "No transfers yet.";
      queue.append(empty);
      return;
    }
    for (const job of jobs) {
      queue.append(renderJob(job));
    }
  }

  function renderJob(job: TransferJob): HTMLElement {
    const row = document.createElement("div");
    row.className = "transfer-job";
    row.dataset.state = job.state;
    row.setAttribute("role", "listitem");

    const head = document.createElement("div");
    head.className = "transfer-job-head";
    const title = document.createElement("strong");
    title.className = "transfer-job-name";
    title.textContent = `${job.direction === "upload" ? "Upload" : "Download"} · ${job.name}`;
    title.title = job.direction === "upload"
      ? `${job.localPath} → ${job.remotePath}`
      : `${job.remotePath} → ${job.localPath}`;
    const state = document.createElement("span");
    state.className = "transfer-job-state";
    state.textContent = job.state === "running"
      ? `${transferPercent(job.transferred, job.size)}%`
      : job.state === "queued" ? "Queued"
        : job.state === "done" ? "Done"
          : job.state === "failed" ? "Failed"
            : job.state === "cancelled" ? "Cancelled" : "Exists";
    head.append(title, state);
    row.append(head);

    if (job.state === "running") {
      const bar = document.createElement("div");
      bar.className = "transfer-progress";
      bar.setAttribute("role", "progressbar");
      bar.setAttribute("aria-valuemin", "0");
      bar.setAttribute("aria-valuemax", "100");
      bar.setAttribute("aria-valuenow", String(transferPercent(job.transferred, job.size)));
      bar.setAttribute("aria-label", `Transfer progress for ${job.name}`);
      const fill = document.createElement("div");
      fill.className = "transfer-progress-fill";
      fill.style.width = `${transferPercent(job.transferred, job.size)}%`;
      bar.append(fill);
      const detail = document.createElement("p");
      detail.className = "transfer-job-detail";
      detail.textContent = job.size > 0
        ? `${formatBytes(job.transferred)} of ${formatBytes(job.size)}`
        : formatBytes(job.transferred);
      row.append(bar, detail);
    } else if (job.state === "done") {
      const detail = document.createElement("p");
      detail.className = "transfer-job-detail transfer-job-done";
      const resumed = job.resumedFrom && job.resumedFrom > 0 ? ` · resumed at ${formatBytes(job.resumedFrom)}` : "";
      detail.textContent = `✓ ${formatBytes(job.size)}${resumed} · SHA-256 ${shortHash(job.sha256)}`;
      if (job.sha256) detail.title = job.sha256;
      row.append(detail);
    } else if (job.state === "failed") {
      const detail = document.createElement("p");
      detail.className = "transfer-job-detail transfer-job-error";
      detail.textContent = job.error ?? "The transfer failed.";
      row.append(detail);
    } else if (job.state === "cancelled") {
      const detail = document.createElement("p");
      detail.className = "transfer-job-detail";
      detail.textContent = job.transferred > 0
        ? `Cancelled at ${formatBytes(job.transferred)}`
        : "Cancelled";
      row.append(detail);
    } else if (job.state === "exists") {
      const detail = document.createElement("p");
      detail.className = "transfer-job-detail";
      detail.textContent = job.size > 0
        ? `Destination already exists (${formatBytes(job.size)}).`
        : "Destination already exists.";
      row.append(detail);
    }

    const actionsRow = document.createElement("div");
    actionsRow.className = "transfer-job-actions";
    if (job.state === "running") {
      const cancel = textButton("Cancel", "secondary", () => cancelJob(job));
      cancel.setAttribute("aria-label", `Cancel ${job.name}`);
      actionsRow.append(cancel);
    } else if (job.state === "exists") {
      const overwrite = textButton("Overwrite", "primary", () => {
        jobs = overwriteJob(jobs, job.id);
        renderQueue();
        pumpQueue();
      });
      overwrite.setAttribute("aria-label", `Overwrite ${job.name}`);
      const remove = textButton("Remove", "secondary", () => {
        jobs = removeJob(jobs, job.id);
        renderQueue();
      });
      actionsRow.append(overwrite, remove);
    } else if (job.state === "failed" || job.state === "cancelled") {
      const retry = textButton("Retry", "secondary", () => {
        jobs = retryJob(jobs, job.id);
        renderQueue();
        pumpQueue();
      });
      retry.setAttribute("aria-label", `Retry ${job.name}`);
      const remove = textButton("Remove", "secondary", () => {
        jobs = removeJob(jobs, job.id);
        renderQueue();
      });
      actionsRow.append(retry, remove);
    } else {
      const remove = textButton("Remove", "secondary", () => {
        jobs = removeJob(jobs, job.id);
        renderQueue();
      });
      actionsRow.append(remove);
    }
    row.append(actionsRow);
    return row;
  }

  // ---- remote edits -----------------------------------------------------

  function stopPolling(): void {
    if (pollTimer !== null) {
      window.clearInterval(pollTimer);
      pollTimer = null;
    }
    polling = false;
  }

  function ensurePolling(): void {
    if (edits.length && pollTimer === null) {
      pollTimer = window.setInterval(() => {
        void refreshAllEdits();
      }, 2000);
    } else if (!edits.length) {
      stopPolling();
    }
  }

  async function refreshEditStatus(edit: RemoteEditView): Promise<void> {
    try {
      edit.status = await desktop.sftpRemoteEditStatus(edit.editId);
      edit.error = undefined;
    } catch (error) {
      edit.error = errorMessage(error);
    }
  }

  async function refreshAllEdits(): Promise<void> {
    if (polling) return;
    polling = true;
    try {
      await Promise.all(edits.map((edit) => refreshEditStatus(edit)));
    } finally {
      polling = false;
    }
    renderEdits();
  }

  async function openEditFile(edit: RemoteEditView): Promise<void> {
    try {
      await desktop.sftpOpenLocalFile(edit.localPath);
    } catch (error) {
      setStatus(errorMessage(error));
      return;
    }
    await refreshEditStatus(edit);
    renderEdits();
  }

  async function diffEdit(edit: RemoteEditView): Promise<void> {
    try {
      const diff: RemoteEditDiff = await desktop.sftpRemoteEditDiff(edit.editId);
      diffTitle.textContent = `Changes — ${edit.fileName}`;
      if (diff.binary) {
        diffNote.hidden = false;
        diffNote.textContent = "This file contains binary data, so a line diff is not available.";
        diffOutput.textContent = "";
      } else {
        diffNote.hidden = true;
        diffNote.textContent = "";
        diffOutput.textContent = diff.lines.length ? diff.lines.join("\n") : "No line changes.";
      }
      diffDialog.showModal();
    } catch (error) {
      setStatus(errorMessage(error));
    }
  }

  async function saveEdit(edit: RemoteEditView): Promise<void> {
    if (!edit.status?.localChanged) return;
    try {
      if (!edit.status) await refreshEditStatus(edit);
      let force = false;
      if (edit.status?.remoteChanged) {
        const confirmed = await confirmAction({
          title: "Overwrite remote file?",
          message: "The remote file changed since it was opened. Saving back will overwrite those remote changes.",
          confirmLabel: "Overwrite",
        });
        if (!confirmed) {
          setStatus("Save cancelled.");
          return;
        }
        force = true;
      }
      let result = await desktop.sftpSaveRemoteEdit(edit.editId, force);
      if (result.status === "conflict") {
        const confirmed = await confirmAction({
          title: "Overwrite remote file?",
          message: "The remote file changed. Overwrite it?",
          confirmLabel: "Overwrite",
        });
        if (!confirmed) {
          setStatus("The remote file changed. Save cancelled.");
          return;
        }
        result = await desktop.sftpSaveRemoteEdit(edit.editId, true);
      }
      if (result.status !== "saved") {
        setStatus("The remote file changed. Save cancelled.");
        return;
      }
      edit.savedSha256 = result.sha256;
      edit.error = undefined;
      setStatus(`Saved ${edit.fileName}.`);
      await refreshEditStatus(edit);
      renderEdits();
    } catch (error) {
      setStatus(errorMessage(error));
    }
  }

  async function discardEdit(edit: RemoteEditView): Promise<void> {
    if (edit.status?.localChanged) {
      const confirmed = await confirmAction({
        title: "Discard local changes?",
        message: `Discard your changes to ${edit.fileName}? The remote file stays unchanged.`,
        confirmLabel: "Discard",
      });
      if (!confirmed) return;
    }
    try {
      await desktop.sftpDiscardRemoteEdit(edit.editId);
    } catch (error) {
      setStatus(errorMessage(error));
      return;
    }
    edits = edits.filter((entry) => entry.editId !== edit.editId);
    ensurePolling();
    renderEdits();
    setStatus(`Discarded ${edit.fileName}.`);
  }

  function renderEdits(): void {
    editsList.replaceChildren();
    editsSection.hidden = edits.length === 0;
    for (const edit of edits) {
      const row = document.createElement("div");
      row.className = "transfer-edit";
      row.dataset.dirty = String(Boolean(edit.status?.localChanged));
      row.setAttribute("role", "listitem");

      const head = document.createElement("div");
      head.className = "transfer-edit-head";
      const name = document.createElement("strong");
      name.className = "transfer-job-name";
      name.textContent = edit.fileName;
      name.title = edit.remotePath;
      const status = document.createElement("span");
      status.className = "transfer-edit-status";
      status.textContent = editStatusText(edit);
      head.append(name, status);
      row.append(head);

      if (edit.savedSha256) {
        const saved = document.createElement("p");
        saved.className = "transfer-job-detail";
        saved.textContent = `Saved · SHA-256 ${shortHash(edit.savedSha256)}`;
        saved.title = edit.savedSha256;
        row.append(saved);
      }

      const actionsRow = document.createElement("div");
      actionsRow.className = "transfer-job-actions transfer-edit-actions";
      actionsRow.append(
        textButton("Open", "secondary", () => void openEditFile(edit)),
        textButton("Diff", "secondary", () => void diffEdit(edit)),
      );
      const save = textButton("Save back", "primary", () => void saveEdit(edit));
      save.disabled = !edit.status?.localChanged;
      save.setAttribute("aria-label", `Save ${edit.fileName} back to the remote server`);
      actionsRow.append(save, textButton("Discard", "secondary", () => void discardEdit(edit)));
      row.append(actionsRow);
      editsList.append(row);
    }
  }

  // ---- dialogs ----------------------------------------------------------

  let nameResolver: ((value: string | null) => void) | null = null;
  let confirmResolver: ((value: boolean) => void) | null = null;

  function promptName(title: string, initial: string, confirmLabel: string): Promise<string | null> {
    nameTitle.textContent = title;
    nameInput.value = initial;
    nameSubmit.textContent = confirmLabel;
    nameError.hidden = true;
    nameError.textContent = "";
    nameDialog.showModal();
    nameInput.focus();
    nameInput.select();
    return new Promise((resolve) => {
      nameResolver = resolve;
    });
  }

  nameForm.addEventListener("submit", (event) => {
    event.preventDefault();
    const value = nameInput.value.trim();
    if (!validEntryName(value)) {
      nameError.textContent = "Enter a name without /, \\, :, or .. and without control characters.";
      nameError.hidden = false;
      return;
    }
    const resolve = nameResolver;
    nameResolver = null;
    nameDialog.close();
    resolve?.(value);
  });
  nameDialog.addEventListener("close", () => {
    if (nameDialog.open) return;
    const resolve = nameResolver;
    nameResolver = null;
    resolve?.(null);
  });

  // ---- authentication prompts -------------------------------------------

  function hasActiveTransferSession(): boolean {
    return connectingKey !== null || connectionId !== null;
  }

  function answerPromptSilently(promptId: string, answer: string | null): void {
    try {
      void desktop.sftpAnswerPrompt(promptId, answer).catch(() => {
        // The backend may already have closed this prompt.
      });
    } catch {
      // The browser preview has no backend to answer.
    }
  }

  function restoreFocusAfterPrompt(): void {
    if (currentAuth || authDialog.open) return;
    if (document.querySelector("dialog[open]")) return;
    actions.focusSession();
  }

  function showNextAuthPrompt(): void {
    if (currentAuth) return;
    while (authQueue.length) {
      const next = authQueue.shift()!;
      if (!isVisible || !hasActiveTransferSession()) {
        answerPromptSilently(next.id, null);
        continue;
      }
      currentAuth = next;
      authTitle.textContent = `Sign in to ${next.host}`;
      authPrompt.textContent = next.prompt;
      authInput.type = next.secret ? "password" : "text";
      authInput.value = "";
      authError.hidden = true;
      authError.textContent = "";
      authDialog.showModal();
      authInput.focus();
      return;
    }
  }

  function enqueueAuthPrompt(prompt: SftpAuthPrompt): void {
    if (!isVisible || !hasActiveTransferSession()) {
      answerPromptSilently(prompt.id, null);
      return;
    }
    authQueue.push(prompt);
    showNextAuthPrompt();
  }

  function finishCurrentPrompt(answer: string | null): void {
    const prompt = currentAuth;
    if (!prompt) return;
    currentAuth = null;
    if (authDialog.open) authDialog.close();
    answerPromptSilently(prompt.id, answer);
    showNextAuthPrompt();
    restoreFocusAfterPrompt();
  }

  function cancelPendingPrompts(): boolean {
    const pending: SftpAuthPrompt[] = [];
    if (currentAuth) pending.push(currentAuth);
    pending.push(...authQueue.splice(0));
    const wasOpen = authDialog.open;
    currentAuth = null;
    if (authDialog.open) authDialog.close();
    for (const prompt of pending) answerPromptSilently(prompt.id, null);
    return wasOpen || pending.length > 0;
  }

  authForm.addEventListener("submit", (event) => {
    event.preventDefault();
    if (!currentAuth) return;
    const value = authInput.value;
    if (!value.length) {
      authError.textContent = "Enter a value or Cancel.";
      authError.hidden = false;
      authInput.focus();
      return;
    }
    if (value.length > 1023) {
      authError.textContent = "Use a response of at most 1,023 characters.";
      authError.hidden = false;
      authInput.focus();
      return;
    }
    finishCurrentPrompt(value);
  });
  authCancel.addEventListener("click", () => finishCurrentPrompt(null));
  authDialog.addEventListener("cancel", (event) => {
    event.preventDefault();
    finishCurrentPrompt(null);
  });
  authDialog.addEventListener("close", () => {
    if (authDialog.open) return;
    if (currentAuth) finishCurrentPrompt(null);
  });

  function confirmAction(options: { title: string; message: string; confirmLabel: string }): Promise<boolean> {
    confirmTitle.textContent = options.title;
    confirmMessage.textContent = options.message;
    confirmButton.textContent = options.confirmLabel;
    confirmDialog.showModal();
    return new Promise((resolve) => {
      confirmResolver = resolve;
    });
  }

  confirmButton.addEventListener("click", () => {
    const resolve = confirmResolver;
    confirmResolver = null;
    confirmDialog.close();
    resolve?.(true);
  });
  confirmDialog.addEventListener("close", () => {
    if (confirmDialog.open) return;
    const resolve = confirmResolver;
    confirmResolver = null;
    resolve?.(false);
  });

  // ---- rendering --------------------------------------------------------

  function renderSessionLine(): void {
    if (connectionId && connectedLabel) {
      sessionLine.textContent = `Connected to ${connectedLabel}${home ? ` · ${home}` : ""}`;
      return;
    }
    const session = actions.activeSession();
    if (session && (session.kind === "ssh" || session.kind === "sftp")) {
      sessionLine.textContent = session.label;
    } else {
      sessionLine.textContent = "";
    }
  }

  function renderControls(): void {
    const ready = Boolean(connectionId);
    pathInput.disabled = !ready || listingBusy;
    upButton.disabled = !ready;
    refreshButton.disabled = !ready || listingBusy;
    newFolderButton.disabled = !ready;
    uploadButton.disabled = !ready;
    searchInput.disabled = !ready;
    renderSelection();
  }

  function renderSearchInfo(): void {
    if (!searchActive()) {
      searchInfo.hidden = true;
      searchInfo.textContent = "";
      return;
    }
    searchInfo.hidden = false;
    if (searchBusy) {
      searchInfo.textContent = "Searching…";
      return;
    }
    if (!searchHits.length) {
      searchInfo.textContent = "No matches";
      return;
    }
    const count = searchHits.length;
    const label = count === 1 ? "1 match" : `${count} matches`;
    searchInfo.textContent = searchTruncated ? `${label} · stopped early — refine the query` : label;
  }

  function emptyNote(text: string): HTMLParagraphElement {
    const empty = document.createElement("p");
    empty.className = "transfer-empty";
    empty.textContent = text;
    return empty;
  }

  function renderRow(row: TransferRowTarget): HTMLElement {
    const isFolder = row.kind === "directory";
    const element = document.createElement("div");
    element.className = "transfer-row";
    element.setAttribute("role", "listitem");
    if (!isFolder && selectedPaths.has(row.path)) {
      element.classList.add("transfer-row-selected");
      element.setAttribute("aria-selected", "true");
    }

    const name = document.createElement("button");
    name.type = "button";
    name.className = "transfer-row-name";
    name.title = row.title;
    const glyph = document.createElement("span");
    glyph.className = "transfer-row-icon";
    glyph.innerHTML = isFolder ? icon("folder") : row.kind === "symlink" ? icon("arrow") : "";
    const label = document.createElement("span");
    label.className = "transfer-row-label";
    if (row.folder) {
      // A nested search hit keeps its matching base name on the first line
      // and the parent folder underneath, so the match stays readable in the
      // narrow name column.
      label.classList.add("transfer-row-label-stacked");
      name.classList.add("transfer-row-name-stacked");
      element.classList.add("transfer-row-stacked");
      const file = document.createElement("span");
      file.className = "transfer-row-file";
      file.textContent = row.entryName;
      const subpath = document.createElement("span");
      subpath.className = "transfer-row-subpath";
      subpath.textContent = row.folder;
      label.append(file, subpath);
    } else {
      label.textContent = row.name;
    }
    name.append(glyph, label);
    if (isFolder) {
      name.setAttribute("aria-label", `Open folder ${row.name}`);
      const openFolder = (event: MouseEvent) => {
        if (event.shiftKey || event.altKey || event.ctrlKey || event.metaKey) {
          event.preventDefault();
          return;
        }
        void loadDirectory(row.path);
      };
      name.addEventListener("click", openFolder);
      name.addEventListener("dblclick", openFolder);
    } else {
      name.setAttribute("aria-label", row.name);
      name.addEventListener("click", (event) => selectFile(row, event));
    }

    const size = document.createElement("span");
    size.className = "transfer-row-size";
    size.textContent = isFolder ? "—" : formatBytes(row.size);

    const modified = document.createElement("span");
    modified.className = "transfer-row-modified";
    modified.textContent = formatModified(row.modified);
    if (row.modified && row.modified > 0) {
      const date = new Date(row.modified * 1000);
      if (!Number.isNaN(date.getTime())) modified.title = date.toLocaleString();
    }

    const actionsCell = document.createElement("span");
    actionsCell.className = "transfer-row-actions";
    if (isFolder) {
      actionsCell.append(
        actionButton("arrow", `Rename ${row.name}`, () => void renameEntry(row)),
        actionButton("trash", `Delete ${row.name}`, () => void deleteEntry(row)),
      );
    } else {
      actionsCell.append(
        actionButton("down", `Download ${row.name}`, () => void downloadEntry(row)),
        actionButton("edit", `Edit ${row.name}`, () => void startRemoteEdit(row)),
        actionButton("arrow", `Rename ${row.name}`, () => void renameEntry(row)),
        actionButton("trash", `Delete ${row.name}`, () => void deleteEntry(row)),
      );
    }

    element.append(name, size, modified, actionsCell);
    return element;
  }

  function renderList(): void {
    list.replaceChildren();
    rowElements.clear();
    renderedRows = [];
    if (!connectionId) return;
    const searching = searchActive();
    if (searching) {
      if (searchBusy) {
        list.append(emptyNote("Searching…"));
        return;
      }
      if (!searchHits.length) {
        list.append(emptyNote("No files match this search."));
        return;
      }
    } else if (!entries.length) {
      list.append(emptyNote("This folder is empty."));
      return;
    }
    const rows: TransferRowTarget[] = searching
      ? searchHits.map((hit) => {
        const relative = relativePath(currentDir, hit.path);
        const slash = relative.lastIndexOf("/");
        return {
          name: relative,
          entryName: hit.name,
          folder: slash > 0 ? relative.slice(0, slash) : undefined,
          title: hit.path,
          path: hit.path,
          kind: hit.kind,
          size: hit.size,
          modified: hit.modified,
        };
      })
      : entries.map((entry) => ({
        name: entry.name,
        entryName: entry.name,
        title: entry.name,
        path: remoteJoin(currentDir, entry.name),
        kind: entry.kind,
        size: entry.size,
        modified: entry.modified,
      }));
    renderedRows = rows;
    for (const row of rows) {
      const element = renderRow(row);
      rowElements.set(row.path, element);
      list.append(element);
    }
    renderSelection();
  }

  function renderAll(): void {
    renderSessionLine();
    renderControls();
    renderSearchInfo();
    renderList();
    renderSelection();
    renderQueue();
    renderEdits();
    syncPressed();
  }

  // ---- panel controls ---------------------------------------------------

  function applyWidth(): void {
    const width = clampWidth(panelWidth, window.innerWidth);
    resizer.setAttribute("aria-valuenow", String(width));
    if (isVisible) shell.style.setProperty("--command-dock-width", `${width}px`);
  }

  function saveWidth(): void {
    try {
      localStorage.setItem(WIDTH_KEY, String(panelWidth));
    } catch {
      // The panel width is a convenience; failing to remember it is harmless.
    }
  }

  function openPanel(): void {
    if (isVisible) return;
    actions.hideCommandDock?.();
    isVisible = true;
    panel.hidden = false;
    expandButton.hidden = true;
    shell.classList.add("transfer-open");
    applyWidth();
    syncPressed();
    renderAll();
    void reconcile(true);
    if (connectionId) pathInput.focus();
  }

  function hidePanel(): void {
    if (!isVisible) return;
    if (hasDirtyEdits()) {
      setStatus("Save or discard remote edits before closing File transfer.");
      return;
    }
    const hadPrompts = cancelPendingPrompts();
    isVisible = false;
    panel.hidden = true;
    expandButton.hidden = false;
    shell.classList.remove("transfer-open");
    shell.style.removeProperty("--command-dock-width");
    syncPressed();
    if (panel.contains(document.activeElement)) actions.focusSession();
    else if (hadPrompts) restoreFocusAfterPrompt();
  }

  closeButton.addEventListener("click", hidePanel);
  upButton.addEventListener("click", () => {
    if (!connectionId) return;
    void loadDirectory(remoteParent(currentDir));
  });
  refreshButton.addEventListener("click", () => {
    if (!connectionId) return;
    if (searchActive()) void runSearch(searchQuery);
    else void loadDirectory(currentDir);
  });
  newFolderButton.addEventListener("click", newFolder);
  uploadButton.addEventListener("click", () => void uploadFiles());
  downloadSelectedButton.addEventListener("click", () => void downloadSelected());
  clearSelectionButton.addEventListener("click", clearSelection);
  pathForm.addEventListener("submit", (event) => {
    event.preventDefault();
    if (!connectionId) return;
    const target = pathInput.value.trim() || home || "/";
    void loadDirectory(target);
  });
  pathInput.addEventListener("keydown", (event) => {
    if (event.key === "Escape") {
      pathInput.value = currentDir;
      actions.focusSession();
    }
  });
  searchInput.addEventListener("input", scheduleSearch);
  searchInput.addEventListener("search", () => {
    if (!searchInput.value.trim()) {
      resetSearch(false);
      renderAll();
    } else {
      scheduleSearch();
    }
  });
  searchInput.addEventListener("keydown", (event) => {
    if (event.key === "Escape") {
      event.preventDefault();
      searchInput.value = "";
      resetSearch(false);
      renderAll();
    }
  });

  // Drag the left edge to resize the docked panel; double-click resets it.
  let drag: { pointerId: number; startX: number; startWidth: number } | null = null;
  resizer.addEventListener("pointerdown", (event) => {
    if (event.button !== 0 || !isVisible) return;
    drag = { pointerId: event.pointerId, startX: event.clientX, startWidth: panel.getBoundingClientRect().width };
    try {
      resizer.setPointerCapture(event.pointerId);
    } catch {
      // Pointer capture is best effort; dragging still tracks outside the handle.
    }
    shell.classList.add("transfer-resizing");
    event.preventDefault();
  });
  resizer.addEventListener("pointermove", (event) => {
    if (!drag || event.pointerId !== drag.pointerId) return;
    panelWidth = clampWidth(drag.startWidth + drag.startX - event.clientX, window.innerWidth);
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
    shell.classList.remove("transfer-resizing");
    saveWidth();
  }
  resizer.addEventListener("pointerup", endDrag);
  resizer.addEventListener("pointercancel", endDrag);
  resizer.addEventListener("dblclick", () => {
    panelWidth = DEFAULT_WIDTH;
    applyWidth();
    saveWidth();
  });
  resizer.addEventListener("keydown", (event) => {
    const current = panelWidth;
    const step = event.shiftKey ? 48 : 16;
    let width = current;
    if (event.key === "ArrowLeft") width = current + step;
    else if (event.key === "ArrowRight") width = current - step;
    else if (event.key === "Home") width = MIN_WIDTH;
    else if (event.key === "End") width = MAX_WIDTH;
    else if (event.key === "Enter") {
      event.preventDefault();
      panelWidth = DEFAULT_WIDTH;
      applyWidth();
      saveWidth();
      return;
    } else {
      return;
    }
    event.preventDefault();
    panelWidth = clampWidth(width, window.innerWidth);
    applyWidth();
    saveWidth();
  });
  window.addEventListener("resize", () => {
    if (isVisible) applyWidth();
  });

  // ---- initial state ----------------------------------------------------

  try {
    void listen<SftpAuthPrompt>("sftp-auth-prompt", (event) => enqueueAuthPrompt(event.payload)).catch(() => {
      // The browser preview has no Tauri event bridge.
    });
  } catch {
    // The browser preview has no Tauri event bridge.
  }

  panel.hidden = true;
  expandButton.hidden = false;
  applyWidth();
  renderAll();
  setStatus("Select an SSH or SFTP session to use file transfer.");

  return {
    toggle() {
      if (isVisible) hidePanel();
      else openPanel();
    },
    open: openPanel,
    hide: hidePanel,
    onSessionChange,
    get isOpen() {
      return isVisible;
    },
  };
}
